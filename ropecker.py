#!/usr/bin/env python3
"""ROPecker (NDSS 2014) 탐지 논리의 시뮬레이션 구현.

입력(JSON) -> gadget 분석 -> 과거(LBR)·미래(스택) 연쇄 합산 -> 임계값 판정 -> 출력
실제 LBR 레지스터와 커널 모듈 대신, 분기 기록과 스택을 파일로 받는다.
"""
import argparse
import json
import sys

INDIRECT = {"ret", "ijmp"}          # 간접 분기: ret, 간접 jmp/call
KNOWN = {"op", "direct"} | INDIRECT  # op: 일반 명령어, direct: 직접 분기
LBR_SIZE = 16                        # 원문 II-B: LBR 기록은 16개
EXIT_OK, EXIT_ROP, EXIT_INPUT = 0, 1, 2


class InputError(Exception):
    pass


# ---------- 1. 입력 처리 ----------
def addr(value):
    """'0x1000' 또는 정수를 정수 주소로 바꾼다."""
    try:
        return int(value, 16) if isinstance(value, str) else int(value)
    except (TypeError, ValueError):
        raise InputError(f"주소 형식 오류: {value!r}")


def load_case(path):
    try:
        with open(path, encoding="utf-8") as f:
            raw = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        raise InputError(f"입력 파일을 읽을 수 없음: {e}")

    code = {}  # 주소 -> 명령어 종류 (명령어 하나가 주소 1칸을 차지하는 단순 모델)
    for start, insns in raw.get("code", {}).items():
        base = addr(start)
        for i, kind in enumerate(insns):
            if kind not in KNOWN:
                raise InputError(f"알 수 없는 명령어 종류: {kind!r}")
            code[base + i] = kind

    lbr = [(addr(e["from"]), addr(e["to"])) for e in raw.get("lbr", [])]
    if len(lbr) > LBR_SIZE:
        raise InputError(f"LBR 기록은 최대 {LBR_SIZE}개 (입력 {len(lbr)}개)")
    stack = [addr(a) for a in raw.get("stack", [])]
    return {"name": raw.get("name", path), "code": code, "lbr": lbr, "stack": stack}


# ---------- 2. gadget 분석 (원문 V-A) ----------
def gadget_kind(code, start, max_len):
    """start에서 시작해 max_len개 이내에 간접 분기로 끝나고,
    그 사이에 직접 분기가 없으면 gadget. 종류('ret'/'ijmp') 또는 None을 돌려준다."""
    for i in range(max_len):
        kind = code.get(start + i)
        if kind is None or kind == "direct":
            return None
        if kind in INDIRECT:
            return kind
    return None


def build_gadget_db(code, max_len):
    return {a: k for a in code if (k := gadget_kind(code, a, max_len))}


# ---------- 3. 연쇄 합산 (원문 V-C) ----------
def past_chain(code, db, lbr):
    """LBR을 최신 기록부터 거꾸로 본다. 출발이 간접 분기이고 도착이 gadget인
    동안만 세고, 조건을 어긴 기록을 만나면 바로 멈춘다."""
    chain = []
    for src, dst in reversed(lbr):
        if code.get(src) not in INDIRECT or dst not in db:
            break
        chain.append(dst)
    return chain


def future_chain(db, stack):
    """스택의 반환 주소를 순서대로 따라간다. gadget이 아닌 주소를 만나면 멈춘다.
    jmp 기반 gadget은 다음 목적지를 알려면 에뮬레이션이 필요하므로(미구현, stub)
    그 gadget까지만 세고 멈춘다."""
    chain, stub_hit = [], False
    for target in stack:
        kind = db.get(target)
        if kind is None:
            break
        chain.append(target)
        if kind == "ijmp":
            stub_hit = True
            break
    return chain, stub_hit


# ---------- 4. 판정 ----------
def detect(case, threshold, max_len):
    db = build_gadget_db(case["code"], max_len)
    past = past_chain(case["code"], db, case["lbr"])
    future, stub_hit = future_chain(db, case["stack"])
    total = len(past) + len(future)
    return {
        "gadgets_in_db": len(db),
        "past": past,
        "future": future,
        "total": total,
        "threshold": threshold,
        "rop": total >= threshold,  # 판정 기준: 과거 + 미래 >= T
        "stub_hit": stub_hit,
    }


# ---------- 5. 출력 ----------
def fmt(addrs):
    return " ".join(hex(a) for a in addrs) if addrs else "(없음)"


def run(path, threshold, max_len, protect):
    case = load_case(path)
    print(f"[입력] {case['name']}")
    print(f"       LBR {len(case['lbr'])}개, 스택 반환 주소 {len(case['stack'])}개")

    if not protect:
        # 보호 미적용: 검사 없이 스택의 반환 주소를 끝까지 실행한다.
        print("[보호] 미적용 (검사 없음)")
        print(f"[결과] 실행 계속, 스택의 분기 {len(case['stack'])}개 모두 실행됨")
        return EXIT_OK

    r = detect(case, threshold, max_len)
    sign = ">=" if r["rop"] else "<"
    print(f"[보호] 적용 (T={threshold}, gadget 최대 길이={max_len})")
    print(f"[분석] gadget 시작 주소 {r['gadgets_in_db']}개 등록")
    print(f"[과거] 길이 {len(r['past'])}: {fmt(r['past'])}")
    print(f"[미래] 길이 {len(r['future'])}: {fmt(r['future'])}")
    if r["stub_hit"]:
        print("[참고] jmp 기반 gadget에서 미래 탐색 중단 (에뮬레이션 미구현)")
    print(f"[합산] {len(r['past'])} + {len(r['future'])} = {r['total']} {sign} {threshold}")
    if r["rop"]:
        print("[판정] ROP 탐지, 실행 중단")
        return EXIT_ROP
    print("[판정] 정상, 실행 계속")
    return EXIT_OK


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):  # Windows 콘솔에서도 한글이 깨지지 않게
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser(description="ROPecker gadget 연쇄 탐지 시뮬레이터")
    p.add_argument("case", help="입력 JSON 파일")
    p.add_argument("--threshold", "-t", type=int, default=11, help="임계값 T (기본 11)")
    p.add_argument("--max-gadget-len", type=int, default=6, help="gadget 최대 명령어 수 (기본 6)")
    p.add_argument("--no-protect", action="store_true", help="보호 미적용으로 실행")
    args = p.parse_args(argv)
    try:
        return run(args.case, args.threshold, args.max_gadget_len, not args.no_protect)
    except InputError as e:
        print(f"[오류] {e}", file=sys.stderr)
        return EXIT_INPUT


if __name__ == "__main__":
    sys.exit(main())
