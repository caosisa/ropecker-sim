import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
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
    r = result("fixed/normal.json")
    assert (len(r["past"]), len(r["future"]), r["rop"]) == (2, 0, False)


def test_attack():
    r = result("fixed/attack.json")
    assert (len(r["past"]), len(r["future"]), r["rop"]) == (9, 8, True)


def test_boundary():
    r = result("fixed/boundary.json")
    assert (len(r["past"]), len(r["future"]), r["rop"]) == (6, 5, True)


# --- 경계 아래와 합산 중단 ---
def test_length_10_is_normal():
    r = result("extra/a01_len10.json")
    assert (r["total"], r["rop"]) == (10, False)


def test_future_stops_at_non_gadget():
    code = {0: "op", 1: "ret", 10: "op", 11: "ret", 20: "op"}
    db = rp.build_gadget_db(code, 6)
    assert rp.future_chain(db, [0, 20, 10]) == ([0], False)


def test_past_stops_at_non_indirect_source():
    code = {0: "op", 1: "op", 2: "ret", 10: "direct"}
    db = rp.build_gadget_db(code, 6)
    # 최신 기록은 조건을 만족하지만, 그 앞 기록의 출발이 직접 분기 -> 거기서 중단
    assert rp.past_chain(code, db, [(2, 0), (10, 0), (2, 0)]) == [0]


def test_protect_off_never_stops():
    for name in ("normal.json", "attack.json", "boundary.json"):
        assert rp.main([os.path.join(ROOT, "cases", "fixed", name), "--no-protect"]) == rp.EXIT_OK


def test_exit_codes():
    case = lambda n: os.path.join(ROOT, "cases", "fixed", n)
    assert rp.main([case("normal.json")]) == rp.EXIT_OK
    assert rp.main([case("attack.json")]) == rp.EXIT_ROP
    assert rp.main([case("missing.json")]) == rp.EXIT_INPUT


# --- 13주차: 반례 수정 확인 ---
def test_decimal_and_hex_addresses():
    assert rp.addr("32768") == rp.addr("0x8000") == rp.addr("0X00008000") == rp.addr(32768) == 0x8000
    for bad in ("", "8g", "-1", None, True, 1.5 if False else "0x"):
        try:
            rp.addr(bad)
        except rp.InputError:
            continue
        raise AssertionError(f"오류가 나야 함: {bad!r}")


def week13(name, *extra):
    return rp.main([os.path.join(ROOT, "cases", "extra", name), *extra])


def test_c1_decimal_notation_same_as_boundary():
    assert week13("a04_decimal_addr.json") == rp.EXIT_ROP


def test_c2_missing_field_is_input_error():
    assert week13("a07_missing_field.json") == rp.EXIT_INPUT


def test_c3_threshold_below_one_is_input_error():
    assert week13("a13_threshold0.json", "--threshold", "0") == rp.EXIT_INPUT
    assert week13("a01_len10.json", "--max-gadget-len", "0") == rp.EXIT_INPUT


def test_c4_jmp_targets_followed():
    case = rp.load_case(os.path.join(ROOT, "cases", "extra", "a10b_jmp_targets.json"))
    r = rp.detect(case, 11, 6)
    assert (len(r["past"]), len(r["future"]), r["rop"], r["stub_hit"]) == (6, 6, True, False)


def test_jmp_target_cycle_terminates():
    code = {0: "op", 1: "ijmp"}
    db = rp.build_gadget_db(code, 6)
    chain, _ = rp.future_chain(db, [0], {0: 0})
    assert len(chain) == rp.FUTURE_LIMIT


def test_malformed_structures_are_input_errors(tmp_path):
    for body in ('[]', '{"code": []}', '{"lbr": [1]}', '{"stack": 5}', '{"code": {"0x1": ["nop"]}}'):
        f = tmp_path / "bad.json"
        f.write_text(body, encoding="utf-8")
        assert rp.main([str(f)]) == rp.EXIT_INPUT, body
