"""Make submission figures from saved evaluation results using ReportLab."""

import argparse
import json
from pathlib import Path

import pypdfium2
from reportlab.graphics.shapes import Drawing, Line, Rect, String
from reportlab.lib.colors import HexColor


INK = HexColor("#17273A")
MUTED = HexColor("#4B5B6F")
GRID = HexColor("#DCE4EB")
PAPER = HexColor("#FFFFFF")
BLUE = HexColor("#155C8C")
TEAL = HexColor("#007C70")
ORANGE = HexColor("#A74A19")
PALE = HexColor("#E5F3EF")
UNKNOWN = HexColor("#D5DBE4")


def text(drawing, x, y, value, size=11, color=INK, bold=False, align="start"):
    drawing.add(String(x, y, value, fontName="Helvetica-Bold" if bold else "Helvetica",
                       fontSize=size, fillColor=color, textAnchor=align))


def rect(drawing, x, y, w, h, color):
    drawing.add(Rect(x, y, w, h, strokeColor=None, fillColor=color))


def frame(title, description, height):
    drawing = Drawing(760, height)
    rect(drawing, 0, 0, 760, height, PAPER)
    text(drawing, 30, height-35, title, 21, bold=True)
    text(drawing, 30, height-57, description, 11, MUTED)
    return drawing


def write_png(drawing, path):
    pdf = pypdfium2.PdfDocument(drawing.asString("pdf"))
    try:
        bitmap = pdf[0].render(scale=2)
        try:
            bitmap.to_pil().save(path)
        finally:
            bitmap.close()
    finally:
        pdf.close()


def ablation_figure(summary):
    drawing = frame("What changing the detector changes", "Saved benign traces and an exact synthetic overlap check", 346)
    rows = {(r["run_id"], r["threshold_configuration"], r["policy"]): r for r in summary["comparisons"]}
    text(drawing, 30, 253, "Retained benign HTTP (A1)", 13, bold=True)
    text(drawing, 30, 235, "Network cycles that raised an alarm", 10, MUTED)
    text(drawing, 380, 253, "Synthetic A3 at 499 ms", 13, bold=True)
    text(drawing, 380, 235, "Qualified joint alarm by overlap setting", 10, MUTED)
    policies = (("unified", "Unified", BLUE), ("dp_only", "Data plane only", ORANGE), ("cp_only", "Control plane only", TEAL))
    for y, (policy, label, color) in zip((186, 137, 88), policies):
        scores = rows["a1-check", "original", policy]["windows"]["network_any"]
        text(drawing, 30, y+12, label, 11)
        x, width = 147, 180
        rect(drawing, x, y+7, width, 10, GRID)
        fp, usable = scores["fp"], scores["scored"]
        if fp:
            rect(drawing, x, y+7, width*fp/usable, 10, color)
        text(drawing, x+width+9, y+9, f"{fp}/{usable}", 10, color, bold=True)
    for y, name, scope in ((173, "original", "Original thresholds"), (110, "wide", "Wider thresholds")):
        text(drawing, 380, y+25, scope, 10, MUTED)
        for x, policy, label, color in ((380, "unified", "500 ms", UNKNOWN), (558, "overlap_1ns", "1 ns", PALE)):
            status = rows["synthetic-a3-overlap-499ms", name, policy]["episodes"]["joint"]["status"]
            display = {"detected": "Detected", "indeterminate": "Indeterminate", "missed": "Missed"}[status]
            rect(drawing, x, y-9, 160, 27, color)
            text(drawing, x+8, y, f"{label}  |  {display}", 10, bold=True)
    text(drawing, 30, 34, "The A1 comparison uses original settings. One of nine cycles was unavailable for DP-only and unified.", 9, MUTED)
    text(drawing, 30, 18, "The synthetic fixture has true workload overlap. Its measured evidence intersects for 499 ms.", 9, MUTED)
    return drawing


def benign_delivery(summary):
    drawing = frame("What a verified rule costs benign traffic", "Retained live Mininet diagnostic on two switches and four hosts", 310)
    disabled = next(r for r in summary["benign_diagnostic_costs"] if not r["defense_enabled"])
    rows = [r for r in summary["mitigation"] if r["stage"] == "verified_active"]
    action_ids = list(dict.fromkeys(r["action_id"] for r in rows))
    if len(action_ids) != 2:
        raise ValueError("Expected both saved diagnostic rules")
    text(drawing, 30, 216, "Window", 11, bold=True)
    text(drawing, 242, 216, "h1, selected ingress", 11, ORANGE, bold=True)
    text(drawing, 491, 216, "h3, reference ingress", 11, TEAL, bold=True)
    windows = [("Defense off", disabled["probe_totals"])]
    windows.extend((f"Rule {index} verified active", {r["source"]: r for r in rows if r["action_id"] == action})
                   for index, action in enumerate(action_ids, 1))
    for y, (name, probes) in zip((179, 134, 89), windows):
        text(drawing, 30, y+7, name, 11)
        for x, host, color in ((242, "h1", ORANGE), (491, "h3", TEAL)):
            total, received = (probes[host][key] for key in ("sent", "received"))
            width = 162
            rect(drawing, x, y+3, width, 12, GRID)
            if received:
                rect(drawing, x, y+3, width*received/total, 12, color)
            text(drawing, x+width+8, y+5, f"{received}/{total}", 11, color, bold=True)
    text(drawing, 30, 37, "Counts show unique probe receipts / probes sent. Defense off covers its full session.", 9, MUTED)
    text(drawing, 30, 21, "The enabled rows cover the two verified rule intervals from the same diagnostic run.", 9, MUTED)
    return drawing


def response_timing(manifest, replay, outcomes):
    drawing = frame("From joint alarm to service recovery", "Synthetic matched A3 enabled fixture. All times come from the fixture clock.", 345)
    case = next(r for r in manifest["runs"] if r["run_id"] == "synthetic-a3-on")
    score = next(r for r in replay["comparisons"] if r["run_id"] == case["run_id"] and r["threshold_configuration"] == "original")
    response = next(r for r in outcomes["runs"] if r["run_id"] == case["run_id"])
    onset = case["truth_joint_overlap"]["start_ns"]
    def elapsed(stamp):
        return (stamp-onset)/1e9

    stop = elapsed(case["truth_joint_overlap"]["end_ns"])
    start_x, axis, width = 290, 63, 433
    max_s = 13
    for tick in range(0, max_s, 2):
        x = start_x+width*tick/max_s
        drawing.add(Line(x, axis, x, 240, strokeColor=GRID, strokeWidth=0.6))
        text(drawing, x, axis-14, str(tick), 9, MUTED, align="middle")
    values = (
        ("Joint detector alarm", elapsed(score["episodes"]["joint"]["first_decision_ns"]), BLUE),
        ("Both rules verified", elapsed(max(a["verified_ns"] for a in response["actions"])), BLUE),
        ("Rule-attributed joint containment", elapsed(response["containment"]["joint"]["attributed"]["confirmation_ns"]), TEAL),
        ("Joint pressure ends", stop, ORANGE),
        ("Service recovery confirmed", elapsed(response["recovery"]["confirmation_ns"]), TEAL),
    )
    for y, (label, value, color) in zip((222, 186, 150, 114, 78), values):
        text(drawing, 30, y, label, 11)
        text(drawing, 276, y, f"{value:.3f} s", 10, color, bold=True, align="end")
        rect(drawing, start_x, y-1, width*value/max_s, 8, color)
    text(drawing, start_x+width/2, 36, "Seconds from scripted joint onset", 10, MUTED, align="middle")
    text(drawing, 30, 17, "Recovery was confirmed 5.650 s after pressure ended. It includes absence evidence and probe deadlines.", 9, MUTED)
    return drawing


def legacy_resources(summary):
    drawing = frame("Controller resources in the saved smoke pair", "Observed benign ping runs from Phase 2 with legacy instrumentation off and on", 494)
    panels = (("Interval CPU (%)", "controller_cpu_pct", lambda value: value, 236, 128, 0, 14, (0, 4, 8, 12)),
              ("Resident memory (MiB)", "controller_rss_bytes", lambda value: value/1024**2,
               66, 119, 56.00, 56.30, (56.00, 56.10, 56.20, 56.30)))
    for title, field, convert, base, height, lower, upper, ticks in panels:
        x0, width = 75, 635
        text(drawing, 30, base+height+20, title, 12, bold=True)
        for value in ticks:
            y = base+height*(value-lower)/(upper-lower)
            drawing.add(Line(x0, y, x0+width, y, strokeColor=GRID))
            text(drawing, x0-8, y-3, f"{value:.2f}".rstrip("0").rstrip("."), 9, MUTED, align="end")
        for i in range(6):
            x = x0+i*width/5
            text(drawing, x, base-14, str(i), 9, MUTED, align="middle")
        for run, color in zip(summary["runs"], (BLUE, ORANGE)):
            points = [(x0+width*stamp/5e9, base+height*(convert(value)-lower)/(upper-lower))
                      for stamp, value in zip(run["sample_offsets_ns"], run[field]) if value is not None]
            for (x1, y1), (x2, y2) in zip(points, points[1:]):
                drawing.add(Line(x1, y1, x2, y2, strokeColor=color, strokeWidth=2))
            for x, y in points:
                rect(drawing, x-2, y-2, 4, 4, color)
    text(drawing, 30, 406, "Instrumentation off", 11, BLUE, bold=True)
    text(drawing, 177, 406, "Instrumentation on", 11, ORANGE, bold=True)
    text(drawing, 390, 32, "Seconds from the first process sample", 10, MUTED, align="middle")
    text(drawing, 30, 15, "One smoke run per setting. The RSS axis is zoomed. The pair predates the full mitigation pipeline.", 9, MUTED)
    return drawing


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    def load(path):
        return json.loads((args.results / path).read_bytes())

    args.output.mkdir()
    figures = (
        ("ablation.png", ablation_figure(load("offline-ablation/summary.json"))),
        ("benign-delivery.png", benign_delivery(load("phase5-retained-recheck/summary.json"))),
        ("synthetic-timing.png", response_timing(load("synthetic-a2-a3/manifest.json"),
            load("synthetic-a2-a3-replay/summary.json"), load("synthetic-a2-a3-response/summary.json"))),
        ("retained-resources.png", legacy_resources(load("final-evaluation/legacy-resources.json"))),
    )
    for name, drawing in figures:
        write_png(drawing, args.output / name)
    print(f"Wrote {len(figures)} evaluation figures")


if __name__ == "__main__":
    main()
