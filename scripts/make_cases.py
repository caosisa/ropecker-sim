#!/usr/bin/env python3
"""검증 사례 JSON을 만든 스크립트. 결과물(cases/*.json)이 저장소에 들어 있으므로
다시 실행할 필요는 없다. 사례를 어떻게 구성했는지 보여 주기 위해 남긴다."""
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GADGET = ["op", "op", "ret"]   # 명령어 3개, ret으로 끝남 -> gadget
LONG = ["op"] * 7 + ["ret"]    # 명령어 8개 -> 시작 주소는 gadget 아님 (6개 초과)


def h(n):
    return hex(n)


def normal_lbr(count, base=0x1000):
    """일반 호출·복귀 분기: 긴 함수의 끝(ret)에서 다른 긴 블록의 시작으로 복귀."""
    code, lbr = {}, []
    for i in range(count):
        a = base + i * 0x100
        code[h(a)] = LONG                  # ret은 a+7
        code[h(a + 0x80)] = LONG           # 복귀 지점(긴 블록)
        lbr.append({"from": h(a + 7), "to": h(a + 0x80)})
    return code, lbr


def gadget_chain(count, base=0x8000):
    """gadget count개를 0x10 간격으로 배치한다."""
    return {h(base + i * 0x10): GADGET for i in range(count)}, [base + i * 0x10 for i in range(count)]


def chain_case(name, past, future, break_at=None):
    """앞쪽은 일반 분기로 채우고, 최신 past개는 gadget -> gadget 분기로 채운다.
    스택에는 이어질 gadget future개를 놓고, 마지막은 gadget이 아닌 주소로 끝낸다."""
    code, lbr = normal_lbr(16 - past)
    gcode, gaddrs = gadget_chain(past + future)
    code.update(gcode)
    code[h(0x7000)] = GADGET  # 연쇄의 첫 gadget으로 뛰어드는 출발점
    prev_ret = 0x7002
    for a in gaddrs[:past]:
        lbr.append({"from": h(prev_ret), "to": h(a)})
        prev_ret = a + 2
    stack = [h(a) for a in gaddrs[past:]]
    code[h(0xF000)] = LONG
    if break_at is not None:
        stack.insert(break_at, h(0xF000))  # 연쇄 중간에 gadget이 아닌 블록을 끼움
    stack.append(h(0xF000))
    return {"name": name, "code": code, "lbr": lbr, "stack": stack}


def normal_case():
    # 일반 분기 14개 + 짧은 함수 끝부분(gadget 형태)으로 도착하는 최신 분기 2개.
    code, lbr = normal_lbr(14)
    code[h(0x6000)] = LONG
    code[h(0x6100)] = GADGET
    code[h(0x6200)] = GADGET
    lbr.append({"from": h(0x6007), "to": h(0x6100)})
    lbr.append({"from": h(0x6102), "to": h(0x6200)})
    code[h(0xF000)] = LONG
    return {"name": "정상: 일반 호출·복귀 분기, gadget 2개 연쇄 (과거 2 + 미래 0)",
            "code": code, "lbr": lbr, "stack": [h(0xF000)]}


CASES = {
    # 11주차에 고정한 검증 사례 3종
    "fixed/normal.json": normal_case(),
    "fixed/attack.json": chain_case("위반: gadget 17개 연쇄 (과거 9 + 미래 8)", 9, 8),
    "fixed/boundary.json": chain_case("경계: gadget 11개 연쇄 (과거 6 + 미래 5)", 6, 5),
    # 12주차 보완 확인용 (고정 사례 아님)
    "extra/w12_len10.json": chain_case("보완: gadget 10개 연쇄 (과거 5 + 미래 5)", 5, 5),
    "extra/w12_broken.json": chain_case("보완: gadget 14개이지만 미래 3번째 뒤에 비-gadget (과거 6 + 미래 3)", 6, 8, break_at=3),
}

if __name__ == "__main__":
    for fname, case in CASES.items():
        with open(os.path.join(ROOT, "cases", *fname.split("/")), "w", encoding="utf-8") as f:
            json.dump(case, f, ensure_ascii=False, indent=1)
        print("wrote", fname)
