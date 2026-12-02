#!/usr/bin/env python3
"""실험 입력 30개를 만든다. 결과물(experiments/inputs/*.json)은 저장소에 들어 있다."""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
from make_cases import LONG, chain_case, h, normal_lbr  # noqa: E402

OUT = os.path.join(ROOT, "experiments", "inputs")


def attack(length):
    past = length // 2
    case = chain_case(f"공격: gadget {length}개 연쇄 (과거 {past} + 미래 {length - past})", past, length - past)
    return dict(case, kind="attack", length=length)


def normal(depth):
    """정상 프로그램: 작은 함수가 depth단계 중첩 호출된 뒤 차례로 복귀한다."""
    code, lbr = normal_lbr(16 - depth)
    sites = [0x5000 + i * 0x10 for i in range(depth)]
    for a in sites:
        code[h(a)] = ["op", "op", "op", "ret"]
    code[h(0x4FF0)] = ["op", "ret"]
    prev = 0x4FF1
    for a in sites:
        lbr.append({"from": h(prev), "to": h(a)})
        prev = a + 3
    code[h(0xF000)] = LONG
    return {"name": f"정상: 작은 함수 연속 복귀 깊이 {depth}", "code": code, "lbr": lbr,
            "stack": [h(0xF000)], "kind": "normal", "length": depth}


if __name__ == "__main__":
    os.makedirs(OUT, exist_ok=True)
    cases = {f"attack_{n:02d}.json": attack(n) for n in range(4, 21)}
    cases.update({f"normal_{d:02d}.json": normal(d) for d in range(0, 13)})
    for fname, case in cases.items():
        with open(os.path.join(OUT, fname), "w", encoding="utf-8") as f:
            json.dump(case, f, ensure_ascii=False, indent=1)
    print(f"입력 {len(cases)}개 생성: {OUT}")
