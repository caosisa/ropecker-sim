#!/usr/bin/env python3
"""사후 분석(측정 후 추가): 실험 원본(raw_verdicts.csv)에서 원논문이 측정한 범위의 입력만 골라
T별 미탐·오탐 수를 다시 센다. 새로 측정하지 않는다.
원문 VII-A: 정상 실행의 최대 연쇄 길이 10, 실제 공격의 최소 연쇄 길이 17."""
import csv
import os
import sys

for stream in (sys.stdout, sys.stderr):
    if hasattr(stream, "reconfigure"):
        stream.reconfigure(encoding="utf-8")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "results", "experiment")
with open(os.path.join(OUT, "raw_verdicts.csv"), encoding="utf-8") as f:
    rows = [r for r in csv.DictReader(f)
            if (r["kind"] == "attack" and int(r["length"]) >= 17) or (r["kind"] == "normal" and int(r["length"]) <= 10)]
n_attack = len({r["input"] for r in rows if r["kind"] == "attack"})
n_normal = len({r["input"] for r in rows if r["kind"] == "normal"})
lines = [f"| T | 미탐 수 (공격 {n_attack}개 중, 길이 17~20) | 오탐 수 (정상 {n_normal}개 중, 깊이 0~10) |", "| --- | --- | --- |"]
for t in sorted({int(r["T"]) for r in rows}):
    sel = [r for r in rows if int(r["T"]) == t]
    missed = sum(r["kind"] == "attack" and r["verdict"] == "정상" for r in sel)
    false_pos = sum(r["kind"] == "normal" and r["verdict"] == "ROP 탐지" for r in sel)
    lines.append(f"| {t} | {missed} | {false_pos} |")
with open(os.path.join(OUT, "paper_range.md"), "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")
print("\n".join(lines))
