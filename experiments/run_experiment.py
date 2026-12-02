#!/usr/bin/env python3
"""임계값 T를 5~17로 바꾸며 미탐·오탐 수와 처리 시간을 잰다. 계획은 PLAN.md 참고."""
import csv
import glob
import json
import os
import platform
import statistics
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
import ropecker as rp  # noqa: E402

for stream in (sys.stdout, sys.stderr):
    if hasattr(stream, "reconfigure"):
        stream.reconfigure(encoding="utf-8")

THRESHOLDS = range(5, 18)
MAX_GADGET_LEN = 6
VERDICT_REPEATS = 3
WARMUP, ROUNDS = 5, 30
OUT = os.path.join(ROOT, "results", "experiment")
os.makedirs(OUT, exist_ok=True)

paths = sorted(glob.glob(os.path.join(ROOT, "experiments", "inputs", "*.json")))
meta = {}
for p in paths:
    with open(p, encoding="utf-8") as f:
        raw = json.load(f)
    meta[p] = (raw["kind"], raw["length"])
n_attack = sum(k == "attack" for k, _ in meta.values())
n_normal = len(paths) - n_attack


def process_all(threshold):
    """입력 30개를 모두 읽고 판정한다 (시간 측정 단위)."""
    return [rp.detect(rp.load_case(p), threshold, MAX_GADGET_LEN) for p in paths]


verdict_rows, time_rows, summary = [], [], []
for t in THRESHOLDS:
    runs = [process_all(t) for _ in range(VERDICT_REPEATS)]
    stable = all([r["rop"] for r in run] == [r["rop"] for r in runs[0]] for run in runs)
    missed = false_pos = 0
    for p, r in zip(paths, runs[0]):
        kind, length = meta[p]
        missed += kind == "attack" and not r["rop"]
        false_pos += kind == "normal" and r["rop"]
        verdict_rows.append([t, os.path.basename(p), kind, length, len(r["past"]), len(r["future"]),
                             r["total"], "ROP 탐지" if r["rop"] else "정상"])
    for _ in range(WARMUP):
        process_all(t)
    per_input_us = []
    for rnd in range(1, ROUNDS + 1):
        start = time.perf_counter()
        process_all(t)
        us = (time.perf_counter() - start) / len(paths) * 1e6
        per_input_us.append(us)
        time_rows.append([t, rnd, f"{us:.1f}"])
    summary.append([t, missed, false_pos, "예" if stable else "아니오", ROUNDS,
                    f"{statistics.median(per_input_us):.1f}",
                    f"{min(per_input_us):.1f}~{max(per_input_us):.1f}"])


def write_csv(name, header, rows):
    with open(os.path.join(OUT, name), "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)


write_csv("raw_verdicts.csv", ["T", "input", "kind", "length", "past", "future", "total", "verdict"], verdict_rows)
write_csv("raw_times.csv", ["T", "round", "microseconds_per_input"], time_rows)
header = ["T", f"미탐 수 (공격 {n_attack}개 중)", f"오탐 수 (정상 {n_normal}개 중)", "3회 판정 동일",
          "시간 측정 횟수", "입력 1개당 시간 중앙값 (µs)", "범위 최소~최대 (µs)"]
write_csv("summary.csv", header, summary)

table = ["| " + " | ".join(header) + " |", "|" + " --- |" * len(header)]
table += ["| " + " | ".join(str(c) for c in row) + " |" for row in summary]
with open(os.path.join(OUT, "summary.md"), "w", encoding="utf-8") as f:
    f.write("\n".join(table) + "\n")

try:
    commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True,
                            text=True).stdout.strip() or "알 수 없음"
except OSError:
    commit = "알 수 없음"
with open(os.path.join(OUT, "env.txt"), "w", encoding="utf-8") as f:
    f.write(f"OS: {platform.platform()}\nPython: {platform.python_version()}\n"
            f"커밋(실행 시점): {commit}\n실행 명령: python experiments/run_experiment.py\n"
            f"입력: 공격 {n_attack}개, 정상 {n_normal}개 / 예열 {WARMUP}회, 측정 {ROUNDS}회, 제외 없음\n")
print("\n".join(table))
