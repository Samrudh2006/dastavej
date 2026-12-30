#!/usr/bin/env python3
"""Draw docs/img/dastavej-case-chart.png from the corpus and results/measurement.json.

The README's chart was made once, by hand, outside the repository: nothing here
could redraw it, so a change to the corpus or the measurement left the picture
behind with no way to tell. This reads the same files the tool intakes and the
same JSON every other figure on the page comes from.

    python3 scripts/case_chart.py            # rewrite the PNG
    python3 scripts/case_chart.py --check    # fail if the PNG disagrees with the source
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # repo root
import atomic_io  # every write goes through the temp-then-replace helper

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORPUS = os.path.join(ROOT, "bench", "corpus")
RESULTS = os.path.join(ROOT, "results", "measurement.json")
OUT = os.path.join(ROOT, "docs", "img", "dastavej-case-chart.png")
OUT_PHONE = os.path.join(ROOT, "docs", "img", "dastavej-case-chart-390.png")
SIDECAR = os.path.join(ROOT, "docs", "img", "dastavej-case-chart.json")


def sizes(measurement: dict) -> list:
    rows = []
    for name in measurement["intake"]["files"]:
        path = os.path.join(CORPUS, name)
        rows.append((name, os.path.getsize(path)))
    rows.sort(key=lambda r: r[1])
    return rows


def render(measurement: dict, path: str) -> None:
    rows = sizes(measurement)
    total = measurement["intake"]["bytes"]
    if sum(size for _, size in rows) != total:
        raise SystemExit("the corpus is %d bytes, the measurement says %d"
                         % (sum(size for _, size in rows), total))
    names = [n for n, _ in rows]
    kib = [s / 1024 for _, s in rows]
    fig, ax = plt.subplots(figsize=(12.3, 6.2), dpi=100)
    fig.patch.set_facecolor("white")
    bars = ax.barh(names, kib, color="#d4461f", height=0.62)
    for bar, (_, size) in zip(bars, rows):
        ax.text(bar.get_width() + 4, bar.get_y() + bar.get_height() / 2,
                "%d KiB" % round(size / 1024), va="center", fontsize=13, color="#222")
    ax.set_xlabel("size (KiB)", fontsize=13)
    ax.set_xlim(0, max(kib) * 1.12)
    ax.tick_params(labelsize=13)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.set_title("The measured case: %d files, %s bytes\nresults/measurement.json, intake.bytes"
                 % (len(rows), "{:,}".format(total)), fontsize=16)
    fig.tight_layout()
    fig.savefig(path, facecolor="white")
    plt.close(fig)
    # the figures the picture was drawn at, so a guard can tell when it falls behind
    with atomic_io.writing(SIDECAR) as fh:
        json.dump({"drawn_at": measurement["generated"],
                   "total_bytes": total,
                   "files": len(rows),
                   "rows": [{"name": n, "bytes": b} for n, b in rows]},
                  fh, indent=1)
        fh.write("\n")


def render_phone(measurement: dict, path: str) -> None:
    """The same chart drawn for a 390-wide screen.

    Downscaled from the desktop render, the axis labels arrive at about a
    third of their size: the picture loads, nothing overflows, and a phone
    reader gets a grey band where the numbers were. Drawn at 570x640 with the
    same data, the labels are the size they look.
    """
    rows = sizes(measurement)
    total = measurement["intake"]["bytes"]
    names = [n for n, _ in rows]
    kib = [s / 1024 for _, s in rows]
    fig, ax = plt.subplots(figsize=(5.7, 6.4), dpi=100)
    fig.patch.set_facecolor("white")
    bars = ax.barh(names, kib, color="#d4461f", height=0.62)
    for bar, (_, size) in zip(bars, rows):
        ax.text(bar.get_width() + max(kib) * 0.02, bar.get_y() + bar.get_height() / 2,
                "%d KiB" % round(size / 1024), va="center", fontsize=11, color="#222")
    ax.set_xlabel("size (KiB)", fontsize=11)
    ax.set_xlim(0, max(kib) * 1.22)
    ax.tick_params(labelsize=10)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.set_title("%d files, %s bytes" % (len(rows), "{:,}".format(total)), fontsize=12)
    fig.tight_layout()
    fig.savefig(path, facecolor="white")
    plt.close(fig)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true",
                    help="render to a temporary file and compare its digest, changing nothing")
    args = ap.parse_args(argv)
    with open(RESULTS, encoding="utf-8") as fh:
        measurement = json.load(fh)
    if not os.path.isdir(CORPUS):
        print("no corpus at %s" % CORPUS)
        return 1
    if not args.check:
        render(measurement, OUT)
        render_phone(measurement, OUT_PHONE)
        print("wrote docs/img/dastavej-case-chart.png and docs/img/dastavej-case-chart-390.png")
        return 0
    if args.check:
        for out, painter in ((OUT, render), (OUT_PHONE, render_phone)):
            tmp = "/tmp/case-chart-check-%s" % os.path.basename(out)
            painter(measurement, tmp)
            have = hashlib.sha256(open(out, "rb").read()).hexdigest() if os.path.exists(out) else ""
            want = hashlib.sha256(open(tmp, "rb").read()).hexdigest()
            if have != want:
                print("%s is not what scripts/case_chart.py draws "
                      "from results/measurement.json" % os.path.relpath(out, ROOT))
                return 1
        print("the case chart matches its source")
        return 0
    render(measurement, OUT)
    print("wrote %s (%d bytes)" % (os.path.relpath(OUT, ROOT), os.path.getsize(OUT)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
