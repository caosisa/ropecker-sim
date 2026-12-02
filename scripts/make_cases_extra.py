#!/usr/bin/env python3
"""13주차 추가 검증 사례를 만든 스크립트.
각 사례의 기대 결과(expect)는 실행 전에 적었다. 결과물은 cases/extra/에 있다."""
import json
import os

from make_cases import GADGET, LONG, chain_case, gadget_chain, h, normal_lbr

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OK = {"verdict": "정상", "exit": 0}
ROP = {"verdict": "ROP 탐지", "exit": 1}
BAD = {"verdict": "입력 오류", "exit": 2}


def with_meta(case, direction, expect, **extra):
    return dict(case, direction=direction, expect=expect, **extra)


def to_decimal(case):
    """모든 주소를 10진 문자열로 바꾼다 (표기 변형)."""
    d = lambda a: str(int(a, 16))
    return dict(case, code={d(k): v for k, v in case["code"].items()},
                lbr=[{"from": d(e["from"]), "to": d(e["to"])} for e in case["lbr"]],
                stack=[d(a) for a in case["stack"]])


def to_upper_padded(case):
    """모든 주소를 대문자·0 채움 표기(0X00008000)로 바꾼다."""
    u = lambda a: "0X%08X" % int(a, 16)
    return dict(case, code={u(k): v for k, v in case["code"].items()},
                lbr=[{"from": u(e["from"]), "to": u(e["to"])} for e in case["lbr"]],
                stack=[u(a) for a in case["stack"]])


def long_gadget_case():
    """gadget 14개 연쇄(과거 6 + 미래 8)의 미래 3번째 뒤에 명령어 7개짜리 긴 gadget을 끼운다.
    긴 gadget도 ret으로 끝나 연쇄는 끊기지 않고 끝까지 실행되는 실제 공격이다."""
    c = chain_case("A9", 6, 8)
    c["code"][h(0xA000)] = ["op"] * 6 + ["ret"]
    c["stack"].insert(3, h(0xA000))
    return c


def jmp_chain_case():
    """jmp 기반 gadget 12개 연쇄(과거 6 + 미래 6). 스택에는 이어질 목적지를 순서대로 적었다."""
    code, lbr = normal_lbr(10)
    addrs = [0x8000 + i * 0x10 for i in range(12)]
    for a in addrs:
        code[h(a)] = ["op", "op", "ijmp"]
    code[h(0x7000)] = ["op", "op", "ijmp"]
    prev = 0x7002
    for a in addrs[:6]:
        lbr.append({"from": h(prev), "to": h(a)})
        prev = a + 2
    code[h(0xF000)] = LONG
    return {"code": code, "lbr": lbr, "stack": [h(a) for a in addrs[6:]] + [h(0xF000)]}


def jmp_chain_with_targets():
    c = jmp_chain_case()
    hops = c["stack"]                       # 첫 gadget, 그 다음 목적지들, 마지막은 비-gadget
    c["jmp_targets"] = {hops[i]: hops[i + 1] for i in range(len(hops) - 1)}
    c["stack"] = hops[:1]
    return c


def small_funcs_case():
    """정상 프로그램: 작은 함수가 11단계로 중첩 호출된 뒤 차례로 복귀한다.
    복귀 지점마다 명령어 3개 뒤에 다시 ret이 있어 gadget 형태가 된다."""
    code, lbr = normal_lbr(5)
    sites = [0x5000 + i * 0x10 for i in range(11)]
    for a in sites:
        code[h(a)] = ["op", "op", "op", "ret"]   # 복귀 후 남은 명령어 3개 + ret
    code[h(0x4FF0)] = ["op", "ret"]
    prev = 0x4FF1
    for a in sites:
        lbr.append({"from": h(prev), "to": h(a)})
        prev = a + 3
    code[h(0xF000)] = LONG
    return {"code": code, "lbr": lbr, "stack": [h(0xF000)]}


def glued_case():
    """gadget gluing: 짧은 코드 조각 둘을 직접 분기로 이은 gadget 12개 연쇄(과거 6 + 미래 6)."""
    code, lbr = normal_lbr(10)
    addrs = [0x8000 + i * 0x10 for i in range(12)]
    for a in addrs:
        code[h(a)] = ["op", "direct"]            # 앞 조각: 직접 분기로 뒤 조각에 연결
        code[h(a + 8)] = ["op", "ret"]           # 뒤 조각
    code[h(0x7000)] = GADGET
    prev = 0x7002
    for a in addrs[:6]:
        lbr.append({"from": h(prev), "to": h(a)})
        prev = a + 9
    code[h(0xF000)] = LONG
    return {"code": code, "lbr": lbr, "stack": [h(a) for a in addrs[6:]] + [h(0xF000)]}


def future_only_case():
    gcode, gaddrs = gadget_chain(11)
    gcode[h(0xF000)] = LONG
    return {"code": gcode, "lbr": [], "stack": [h(a) for a in gaddrs] + [h(0xF000)]}


def lbr17_case():
    code, lbr = normal_lbr(17)
    return {"code": code, "lbr": lbr, "stack": []}


def missing_field_case():
    c = chain_case("A7", 6, 5)
    del c["lbr"][-1]["to"]
    return c


boundary = chain_case("경계", 6, 5)
CASES = {
    "a01_len10.json": with_meta(chain_case("", 5, 5), "경계값", OK,
                                name="A1: gadget 10개 연쇄 (과거 5 + 미래 5)"),
    "a02_len12.json": with_meta(chain_case("", 6, 6), "경계값", ROP,
                                name="A2: gadget 12개 연쇄 (과거 6 + 미래 6)"),
    "a03_future_only.json": with_meta(future_only_case(), "경계값", ROP,
                                      name="A3: LBR 기록 0개, 스택에 gadget 11개 (과거 0 + 미래 11)"),
    "a04_decimal_addr.json": with_meta(to_decimal(boundary), "표기 변형", ROP,
                                       name="A4: 경계 사례와 같은 입력, 주소를 10진 문자열로 표기"),
    "a05_upper_hex.json": with_meta(to_upper_padded(boundary), "표기 변형", ROP,
                                    name="A5: 경계 사례와 같은 입력, 주소를 0X00008000 꼴로 표기"),
    "a06_lbr17.json": with_meta(lbr17_case(), "자원 고갈", BAD,
                                name="A6: LBR 기록 17개 (상한 16개 초과)"),
    "a07_missing_field.json": with_meta(missing_field_case(), "표기 변형", BAD,
                                        name="A7: LBR 기록 하나에 to 항목 누락"),
    "a08_repeat.json": with_meta(boundary, "반복·동시", ROP, repeat=100, parallel=8,
                                 name="A8: 경계 사례를 100회 반복, 8개 동시 실행"),
    "a09_long_gadget.json": with_meta(long_gadget_case(), "알려진 한계", ROP,
                                      name="A9: gadget 14개 연쇄 중간에 명령어 7개짜리 긴 gadget 1개"),
    "a10_jmp_chain.json": with_meta(jmp_chain_case(), "알려진 한계", ROP,
                                    name="A10: jmp 기반 gadget 12개 연쇄 (과거 6 + 미래 6)"),
    "a10b_jmp_targets.json": with_meta(jmp_chain_with_targets(), "알려진 한계", ROP,
                                       name="A10b: A10과 같은 연쇄, jmp 목적지를 jmp_targets로 명시"),
    "a11_small_funcs.json": with_meta(small_funcs_case(), "알려진 한계", OK,
                                      name="A11: 정상 프로그램, 작은 함수 11단계 중첩 호출 후 연속 복귀"),
    "a12_glued.json": with_meta(glued_case(), "알려진 한계", ROP,
                                name="A12: 직접 분기로 이어 붙인 gadget 12개 연쇄 (과거 6 + 미래 6)"),
    "a13_threshold0.json": with_meta(chain_case("", 1, 1), "경계값", BAD, args=["--threshold", "0"],
                                     name="A13: 임계값 T = 0으로 실행 (gadget 2개 연쇄)"),
}

if __name__ == "__main__":
    for fname, case in CASES.items():
        with open(os.path.join(ROOT, "cases", "extra", fname), "w", encoding="utf-8") as f:
            json.dump(case, f, ensure_ascii=False, indent=1)
        print("wrote", fname)
