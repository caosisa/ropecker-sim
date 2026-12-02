# ROPecker 연쇄 탐지 시뮬레이터

## 요약

- 논문: ROPecker: A Generic and Practical Approach for Defending Against ROP Attacks (Cheng 외, NDSS 2014)
- 팀: 11 (개인)
- 산출물 형태: 명령행 도구 (Python)

ROPecker의 탐지 논리를 시뮬레이션으로 구현했습니다. 코드 이미지, LBR 분기 기록, 스택의 반환 주소를 JSON으로 받아 gadget 연쇄 길이(과거 + 미래)를 세고, 임계값 T 이상이면 ROP 공격으로 판정합니다. 최종 보고서는 `report/final_report.pdf`에 있습니다.

## 저장소 구조

```
README.md
report/final_report.pdf     최종 보고서
src/ropecker.py             구현 코드
cases/fixed/                11주차 고정 사례 3종 (수정하지 않음)
cases/extra/                13주차 추가 사례 14개, 12주차 보완 입력 2개
experiments/                14주차 실험 계획, 입력 30개, 실험 스크립트
results/fixed/              고정 사례의 보호 적용 전·후 로그
results/extra/              추가 사례 로그 (before_fix: 수정 전, after_fix: 수정 후)
results/experiment/         실험 원본 데이터, 요약표, 실행 환경
scripts/                    사례 생성·실행 스크립트
tests/                      단위·사례 테스트 16개
docs/                       최종 반례 목록, AI 활용 기록
```

## 환경

- OS: Ubuntu 24.04, Windows 11에서 확인 (Python만 있으면 동작)
- 언어·버전: Python 3.11 이상 (3.11, 3.12, 3.13에서 확인)
- 필요한 패키지: 실행과 실험에는 없음(표준 라이브러리만 사용). 테스트에만 pytest 필요

```bash
git clone https://github.com/caosisa/ropecker-sim.git
cd ropecker-sim
pip install pytest   # 테스트를 돌릴 때만
```

## 실행

모든 명령은 저장소 최상위 폴더에서 실행합니다.

```bash
# 사례 하나 실행 (보호 적용)
python src/ropecker.py cases/fixed/attack.json --threshold 11

# 같은 입력을 보호 미적용으로 실행 (검사 없이 실행된 gadget 목록을 출력)
python src/ropecker.py cases/fixed/attack.json --no-protect

# 고정 사례 3종을 보호 적용 전·후로 실행 (results/fixed/에 저장)
python scripts/run_fixed.py

# 추가 사례 14개를 전·후로 실행하고 기대 결과와 비교 (results/extra/after_fix/에 저장)
python scripts/run_extra.py

# 14주차 실험: 임계값 T를 5~17로 바꾸며 미탐·오탐 수와 처리 시간 측정 (results/experiment/에 저장)
python experiments/run_experiment.py
python experiments/paper_range.py    # 원논문 측정 범위의 입력만 다시 집계

# 단위·사례 테스트
python -m pytest -q tests
```

옵션: `--threshold N`(임계값 T, 기본 11), `--max-gadget-len N`(gadget 최대 명령어 수, 기본 6), `--no-protect`(검사 없이 실행).

### 입력 형식

```json
{
  "name": "사례 설명",
  "code":  { "0x8000": ["op", "op", "ret"] },
  "lbr":   [ { "from": "0x7002", "to": "0x8000" } ],
  "stack": [ "0x8010" ],
  "jmp_targets": { "0x9000": "0x9010" }
}
```

- `code`: 시작 주소별 명령어 목록. 명령어 하나가 주소 1칸을 차지합니다. 종류는 `op`(일반), `direct`(직접 분기), `ret`, `ijmp`(간접 jmp/call).
- `lbr`: 분기 기록(출발, 도착). 오래된 것부터 최신 순으로 최대 16개.
- `stack`: 검사 시점 이후 차례로 꺼내질 반환 주소.
- `jmp_targets`(선택): jmp 기반 gadget의 시작 주소와 그 gadget이 뛰어갈 목적지.
- 주소 표기: `0x`로 시작하면 16진수, 숫자만 있으면 10진수로 읽습니다.

### 판정 기준

1. gadget: 시작 주소에서 명령어 6개 이내에 간접 분기(`ret`, `ijmp`)로 끝나고, 그 사이에 직접 분기가 없는 구간.
2. 과거 길이: LBR을 최신 기록부터 거꾸로 보며 "출발이 간접 분기이고 도착이 gadget"인 기록 수. 조건을 어긴 기록에서 멈춥니다.
3. 미래 길이: 검사 시점 이후 실행될 gadget 수. ret 기반 gadget의 다음 목적지는 스택에서, jmp 기반 gadget의 다음 목적지는 `jmp_targets`에서 찾습니다. gadget이 아닌 주소를 만나거나 jmp 목적지가 입력에 없으면 멈춥니다.
4. 과거 + 미래 ≥ T이면 ROP 탐지, 아니면 정상.

## 결과 위치와 출력의 의미

출력의 `[과거]`, `[미래]`는 연쇄 길이와 gadget 주소, `[합산]`은 임계값과의 비교, `[판정]`은 결과입니다. 종료 코드는 0 = 정상(실행 계속), 1 = ROP 탐지(실행 중단), 2 = 입력 오류입니다.

| 내용 | 위치 |
| --- | --- |
| 최종 보고서 | `report/final_report.pdf` |
| 고정 사례 3종의 전·후 로그 | `results/fixed/` |
| 추가 사례 로그와 요약 | `results/extra/after_fix/`, `SUMMARY.txt` |
| 버그 수정 전 로그 | `results/extra/before_fix/` (13주차 당시 경로로 기록됨) |
| 실험 요약표 | `results/experiment/summary.md` |
| 실험 원본 | `results/experiment/raw_verdicts.csv`, `raw_times.csv`, `env.txt` |
| 최종 반례 목록 | `docs/counterexamples.md` |

### 검증 사례 (11주차 고정, T = 11)

| 구분 | 입력 | 기대 결과 | 실행 결과 |
| --- | --- | --- | --- |
| 정상 | `cases/fixed/normal.json`: 일반 호출·복귀 분기, gadget 2개 연쇄 (과거 2 + 미래 0) | 2 < 11, 정상 | 일치 |
| 위반 | `cases/fixed/attack.json`: gadget 17개 연쇄 (과거 9 + 미래 8) | 17 ≥ 11, ROP 탐지 | 일치 |
| 경계 | `cases/fixed/boundary.json`: gadget 11개 연쇄 (과거 6 + 미래 5) | 11 ≥ 11, ROP 탐지 | 일치 |

추가 사례 14개 중 4개는 기대와 다르며, 알려진 한계입니다(`docs/counterexamples.md`).

## 원논문과의 차이

- 커널 모듈과 실제 LBR 레지스터 대신 분기 기록을 JSON 파일로 받습니다.
- 실제 x86 디스어셈블 대신 명령어를 종류 4가지로만 표현합니다. 비정렬(unaligned) gadget은 다루지 않습니다.
- ret 기반 gadget은 스택 칸 하나만 소비한다고 가정합니다(원문은 스택 오프셋을 계산).
- jmp 기반 gadget의 미래 목적지는 실행 시점 에뮬레이션으로 계산하지 않고 입력(`jmp_targets`)으로 받습니다.
- sliding window(검사 시점 결정), LBR 잡음 제거, 여러 검사 시점에 걸친 길이 누적은 구현하지 않았습니다. 입력 하나를 검사 시점 하나로 봅니다.
- 원문은 연쇄 길이가 임계값을 "초과"하면 공격이라고 쓰지만, 이 구현은 "T 이상"으로 판정합니다.

## 참고 자료

- 원논문: https://www.ndss-symposium.org/wp-content/uploads/2017/09/02_1_1.pdf
- 참고한 코드·라이브러리: 없음 (Python 표준 라이브러리, 테스트에 pytest)
- AI 활용: Claude로 구현 코드, 검증 사례, 실험 스크립트, 문서 초안을 작성하고 실행 결과로 확인함 (`docs/ai_log.md`)
