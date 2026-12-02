#!/usr/bin/env python3
"""13주차 추가 사례를 보호 적용 전·후로 실행하고 기대 결과와 비교한다.
사용: python scripts/run_extra.py [로그 폴더]   (기본 results/extra/after_fix)"""
import glob
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
OUT = sys.argv[1] if len(sys.argv) > 1 else "results/extra/after_fix"
os.makedirs(OUT, exist_ok=True)
ENV = dict(os.environ, PYTHONIOENCODING="utf-8")
VERDICT = {0: "정상", 1: "ROP 탐지", 2: "입력 오류"}


def run(path, extra):
    cmd = [sys.executable, "src/ropecker.py", path, *extra]
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", env=ENV)
    crashed = "Traceback" in p.stderr
    return p, ("비정상 종료(예외)" if crashed else VERDICT.get(p.returncode, "?")), "python " + " ".join(cmd[1:])


rows, mismatches = [], 0
for path in sorted(glob.glob("cases/extra/a*.json")):
    path = path.replace(os.sep, "/")
    with open(path, encoding="utf-8") as f:
        case = json.load(f)
    args = case.get("args", [])
    before, b_verdict, b_cmd = run(path, args + ["--no-protect"])
    after, a_verdict, a_cmd = run(path, args)
    note = ""
    if case.get("repeat"):  # 반복·동시 실행: 출력이 매번 같은지 확인
        with ThreadPoolExecutor(case["parallel"]) as ex:
            outs = list(ex.map(lambda _: run(path, args)[0], range(case["repeat"])))
        same = all((o.returncode, o.stdout) == (after.returncode, after.stdout) for o in outs)
        note = f" / {case['repeat']}회 반복(동시 {case['parallel']}): {'모두 같은 출력' if same else '출력이 달라짐'}"
        if not same:
            a_verdict = "반복 결과 불일치"
    ok = a_verdict == case["expect"]["verdict"] and after.returncode == case["expect"]["exit"]
    mismatches += not ok
    name = os.path.splitext(os.path.basename(path))[0]
    with open(f"{OUT}/{name}.log", "w", encoding="utf-8") as f:
        f.write(f"# {case['name']}\n# 방향: {case['direction']}\n"
                f"# 기대: {case['expect']['verdict']} (종료 코드 {case['expect']['exit']})\n\n"
                f"$ {b_cmd}\n{before.stdout}{before.stderr}[종료 코드] {before.returncode}\n\n"
                f"$ {a_cmd}\n{after.stdout}{after.stderr}[종료 코드] {after.returncode}{note}\n\n"
                f"# 결과: {'기대와 일치' if ok else '기대와 다름'}\n")
    rows.append(f"{'일치' if ok else '다름':<3} {name:<20} 기대 {case['expect']['verdict']}({case['expect']['exit']})"
                f" | 전 {b_verdict}({before.returncode}) | 후 {a_verdict}({after.returncode}){note}")

summary = "\n".join(rows) + f"\n\n기대와 다른 사례: {mismatches}개 / {len(rows)}개\n"
with open(f"{OUT}/SUMMARY.txt", "w", encoding="utf-8") as f:
    f.write(summary)
print(summary)
