# ROPecker 연쇄 탐지 시뮬레이터

- 논문: ROPecker: A Generic and Practical Approach for Defending Against ROP Attacks (Cheng 외, NDSS 2014)
- 팀: 11 (임동연, 202102558)

ROPecker의 탐지 논리를 시뮬레이션으로 구현한 명령행 도구입니다. 코드 이미지, LBR 분기 기록, 스택의 반환 주소를 JSON으로 받아 gadget 연쇄 길이(과거 + 미래)를 세고, 임계값 T 이상이면 ROP 공격으로 판정합니다.

## 실행 환경

- OS: Ubuntu 24.04, Windows 11에서 확인 (Python만 있으면 동작)
- 언어·버전: Python 3.11 이상 (3.11, 3.12, 3.13에서 확인)
- 필요한 패키지: 실행에는 없음(표준 라이브러리만 사용). 테스트에만 pytest 필요

## 설치

```bash
git clone https://github.com/caosisa/ropecker-sim.git
cd ropecker-sim
pip install pytest   # 테스트를 돌릴 때만
```

## 실행

```bash
# 사례 하나 실행 (보호 적용)
python ropecker.py cases/attack.json --threshold 11

# 같은 입력을 보호 미적용으로 실행
python ropecker.py cases/attack.json --no-protect

# 고정 사례 3종을 보호 적용 전·후로 모두 실행하고 logs/에 저장
python run_all.py

# 단위·사례 테스트
python -m pytest -q tests
```

옵션: `--threshold N`(임계값 T, 기본 11), `--max-gadget-len N`(gadget 최대 명령어 수, 기본 6), `--no-protect`(검사 없이 실행).

종료 코드: 0 = 정상(실행 계속), 1 = ROP 탐지(실행 중단), 2 = 입력 오류.

### 입력 형식

```json
{
  "name": "사례 설명",
  "code":  { "0x8000": ["op", "op", "ret"] },
  "lbr":   [ { "from": "0x7002", "to": "0x8000" } ],
  "stack": [ "0x8010" ]
}
```

- `code`: 시작 주소별 명령어 목록. 명령어 하나가 주소 1칸을 차지합니다. 종류는 `op`(일반), `direct`(직접 분기), `ret`, `ijmp`(간접 jmp/call).
- `lbr`: 분기 기록(출발, 도착). 오래된 것부터 최신 순으로 최대 16개.
- `stack`: 검사 시점 이후 차례로 꺼내질 반환 주소.

### 판정 기준

1. gadget: 시작 주소에서 명령어 6개 이내에 간접 분기(`ret`, `ijmp`)로 끝나고, 그 사이에 직접 분기가 없는 구간.
2. 과거 길이: LBR을 최신 기록부터 거꾸로 보며 "출발이 간접 분기이고 도착이 gadget"인 기록 수. 조건을 어긴 기록에서 멈춥니다.
3. 미래 길이: 스택의 반환 주소를 순서대로 보며 gadget인 주소 수. gadget이 아닌 주소에서 멈춥니다.
4. 과거 + 미래 ≥ T이면 ROP 탐지, 아니면 정상.

## 검증 사례

공통 설정: T = 11, gadget 최대 길이 6. 11주차에 고정한 사례이며 수정하지 않습니다.

| 구분 | 입력 | 기대 결과 |
| --- | --- | --- |
| 정상 | `cases/normal.json`: 일반 호출·복귀 분기, gadget 2개 연쇄 (과거 2 + 미래 0) | 2 < 11, 정상 (종료 코드 0) |
| 위반 | `cases/attack.json`: gadget 17개 연쇄 (과거 9 + 미래 8) | 17 ≥ 11, ROP 탐지 (종료 코드 1) |
| 경계 | `cases/boundary.json`: gadget 11개 연쇄 (과거 6 + 미래 5) | 11 ≥ 11, ROP 탐지 (종료 코드 1) |

보완 확인용 입력(고정 사례 아님): `cases/extra_len10.json`(길이 10, 정상), `cases/extra_broken.json`(연쇄 중간에 비-gadget, 합산 중단).

사례 파일은 `make_cases.py`로 만들었고, 실행 로그는 `logs/`에 있습니다.

## 원논문과의 차이

- 커널 모듈과 실제 LBR 레지스터 대신 분기 기록을 JSON 파일로 받습니다.
- 실제 x86 디스어셈블 대신 명령어를 종류 4가지로만 표현합니다. 비정렬(unaligned) gadget은 다루지 않습니다.
- ret 기반 gadget은 스택 칸 하나만 소비한다고 가정합니다(원문은 pop 등에 따른 스택 오프셋을 계산).
- jmp 기반 gadget의 미래 목적지 계산(에뮬레이션)은 미구현입니다. 해당 gadget까지만 세고 멈춥니다.
- sliding window(검사 시점 결정)는 미구현입니다. 입력 하나를 검사 시점 하나로 봅니다.
- 원문은 연쇄 길이가 임계값을 "초과"하면 공격이라고 쓰지만, 이 구현은 "T 이상"으로 판정합니다.

## 참고 자료

- 원논문: https://www.ndss-symposium.org/wp-content/uploads/2017/09/02_1_1.pdf
- 참고한 코드·라이브러리: 없음 (Python 표준 라이브러리, 테스트에 pytest)
- AI 활용: Claude로 구현 코드, 검증 사례 파일, README 초안을 작성하고 실행 결과로 확인함
