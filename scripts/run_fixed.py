#!/usr/bin/env python3
"""고정 검증 사례 3종을 보호 적용 전·후로 실행하고 results/fixed/에 출력을 저장한다."""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
os.makedirs("results/fixed", exist_ok=True)
ENV = dict(os.environ, PYTHONIOENCODING="utf-8")

for case in ("normal", "attack", "boundary"):
    for mode, extra in (("before", ["--no-protect"]), ("after", [])):
        cmd = [sys.executable, "src/ropecker.py", f"cases/fixed/{case}.json", *extra]
        p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", env=ENV)
        shown = "python " + " ".join(cmd[1:])
        text = f"$ {shown}\n{p.stdout}{p.stderr}[종료 코드] {p.returncode}\n"
        with open(f"results/fixed/{case}_{mode}.log", "w", encoding="utf-8") as f:
            f.write(text)
        print(text)
