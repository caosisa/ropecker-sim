import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import ropecker as rp  # noqa: E402


def result(name, threshold=11):
    return rp.detect(rp.load_case(os.path.join(ROOT, "cases", name)), threshold, 6)


# --- 단위: gadget 분석 ---
def test_gadget_definition():
    code = {i: k for i, k in enumerate(["op"] * 5 + ["ret"])}        # 6개, ret 종료
    assert rp.gadget_kind(code, 0, 6) == "ret"
    code = {i: k for i, k in enumerate(["op"] * 6 + ["ret"])}        # 7개 -> 초과
    assert rp.gadget_kind(code, 0, 6) is None
    code = {i: k for i, k in enumerate(["op", "direct", "ret"])}     # 직접 분기 포함
    assert rp.gadget_kind(code, 0, 6) is None
    assert rp.gadget_kind(code, 2, 6) == "ret"


# --- 고정 검증 사례 3종 (11주차) ---
def test_normal():
    r = result("normal.json")
    assert (len(r["past"]), len(r["future"]), r["rop"]) == (2, 0, False)


def test_attack():
    r = result("attack.json")
    assert (len(r["past"]), len(r["future"]), r["rop"]) == (9, 8, True)


def test_boundary():
    r = result("boundary.json")
    assert (len(r["past"]), len(r["future"]), r["rop"]) == (6, 5, True)


# --- 12주차 보완 확인 ---
def test_length_10_is_normal():
    r = result("extra_len10.json")
    assert (r["total"], r["rop"]) == (10, False)


def test_chain_stops_at_non_gadget():
    r = result("extra_broken.json")
    assert (len(r["past"]), len(r["future"]), r["rop"]) == (6, 3, False)


def test_past_stops_at_non_indirect_source():
    code = {0: "op", 1: "op", 2: "ret", 10: "direct"}
    db = rp.build_gadget_db(code, 6)
    # 최신 기록은 조건을 만족하지만, 그 앞 기록의 출발이 직접 분기 -> 거기서 중단
    assert rp.past_chain(code, db, [(2, 0), (10, 0), (2, 0)]) == [0]


def test_protect_off_never_stops():
    for name in ("normal.json", "attack.json", "boundary.json"):
        assert rp.main([os.path.join(ROOT, "cases", name), "--no-protect"]) == rp.EXIT_OK


def test_exit_codes():
    case = lambda n: os.path.join(ROOT, "cases", n)
    assert rp.main([case("normal.json")]) == rp.EXIT_OK
    assert rp.main([case("attack.json")]) == rp.EXIT_ROP
    assert rp.main([case("missing.json")]) == rp.EXIT_INPUT
