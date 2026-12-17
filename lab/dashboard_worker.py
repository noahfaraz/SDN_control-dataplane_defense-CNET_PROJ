"""Signal-safe entry point for the existing finite benign diagnostic."""

import argparse
import signal
import sys


def interrupted(_signum, _frame):
    raise InterruptedError("Dashboard requested a clean stop")


def main():
    # Install before importing the lab. A stop during imports cannot create a lab.
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    from pathlib import Path
    from lab.verify_mitigation import run, setLogLevel

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--enabled", action="store_true")
    args = parser.parse_args()
    setLogLevel("info")
    try:
        run(args.directory.resolve(), args.enabled)
    except InterruptedError as exc:
        print(str(exc), file=sys.stderr, flush=True)
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
