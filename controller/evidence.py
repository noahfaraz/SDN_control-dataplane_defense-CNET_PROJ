"""Bounded controller evidence queue and durable shutdown accounting."""

import json
import logging
import os
from pathlib import Path

from ryu.lib import hub


class EvidenceWriter:
    def __init__(self, directory: Path, capacity: int, byte_capacity: int):
        self.stream = (directory / "controller.jsonl").open("xb")
        self.status_path = directory / "controller-evidence-status.json"
        self.queue = hub.Queue(capacity + 1)  # Reserve one slot for the shutdown marker.
        self.capacity = capacity
        self.byte_capacity = byte_capacity
        self.queued_bytes = 0
        self.loss = 0
        self.written = 0
        self.failed = False
        self.closed = False
        self.in_flight = False
        self.worker = None
        self.logger = logging.getLogger(__name__)

    def start(self):
        self.worker = hub.spawn(self._write)

    def emit(self, record):
        if self.failed or self.closed:
            self.loss += 1
            return
        try:
            line = (json.dumps(record, allow_nan=False, separators=(",", ":")) + "\n").encode()
        except (ValueError, TypeError):
            self.loss += 1
            self.logger.exception("Controller evidence serialization failed")
            return
        if self.queue.qsize() >= self.capacity or self.queued_bytes + len(line) > self.byte_capacity:
            self.loss += 1
            if self.loss == 1:
                self.logger.error("Controller evidence queue overflow")
            return
        self.queued_bytes += len(line)
        self.queue.put_nowait(line)

    def _write(self):
        while not self.failed:
            line = self.queue.get()
            if line is None:
                return
            self.queued_bytes -= len(line)
            self.in_flight = True
            try:
                self.stream.write(line)
                self.stream.flush()
            except OSError:
                self.failed = True
                self.loss += 1
                self.logger.exception("Controller evidence write failed")
                return
            finally:
                self.in_flight = False
            self.written += 1
            hub.sleep(0)

    def close(self, next_event_seq, omitted_reply_rows, timeout=2.0):
        if self.closed:
            return
        self.closed = True
        if self.worker is not None:
            self.queue.put_nowait(None)
            with hub.Timeout(timeout, False):
                self.worker.wait()
            if not self.worker.dead:
                self.failed = True
                self.loss += int(self.in_flight)
                hub.kill(self.worker)
        while not self.queue.empty():
            self.loss += int(self.queue.get_nowait() is not None)
        try:
            try:
                self.stream.flush()
                os.fsync(self.stream.fileno())
            finally:
                self.stream.close()
        except OSError:
            self.failed = True
            self.logger.exception("Controller evidence flush failed")
        status = dict(next_event_seq=next_event_seq, written_events=self.written, lost_events=self.loss,
                      omitted_reply_rows=omitted_reply_rows, writer_failed=self.failed,
                      complete=(self.written == next_event_seq and
                                not (self.failed or self.loss or omitted_reply_rows)))
        tmp = self.status_path.with_suffix(".tmp")
        published = False
        try:
            with tmp.open("x", encoding="utf-8") as stream:
                json.dump(status, stream)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            tmp.replace(self.status_path)
            published = True
            fd = os.open(str(self.status_path.parent), os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError:
            self.failed = True
            if published:
                try:
                    self.status_path.unlink()
                except OSError:
                    self.logger.exception("Controller evidence status could not be invalidated")
            # The supervisor must also require a clean exit. A filesystem that
            # refuses the unlink may still expose the previous marker.
            raise
