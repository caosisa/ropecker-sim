# ROPecker 연쇄 탐지 시뮬레이터

## 요약

- 논문: ROPecker: A Generic and Practical Approach for Defending Against ROP Attacks (Cheng 외, NDSS 2014)
- 팀: 11 (개인)
- 산출물 형태: 명령행 도구 (Python)

코드 이미지, LBR 분기 기록, 스택의 반환 주소를 JSON으로 받아 gadget 연쇄 길이(과거 + 미래)를 세고, 임계값 T 이상이면 ROP 공격으로 판정합니다. 설계, 결과, 원논문과의 차이는 `report/final_report.pdf`에 있습니다.

## 환경

- OS: Ubuntu 24.04, Windows 11에서 확인
- 언어·버전: Python 3.11 이상 (3.11, 3.12, 3.13에서 확인)
- 패키지: 실행과 실험에는 없음. 테스트에만 pytest 필요

```bash
git clone https://github.com/caosisa/ropecker-sim.git
cd ropecker-sim
pip install pytest   # 테스트를 돌릴 때만
```

## 실행

저장소 최상위 폴더에서 실행합니다.

```bash
# 사례 하나 실행 (보호 적용 / 미적용)
python src/ropecker.py cases/fixed/attack.json --threshold 11
python src/ropecker.py cases/fixed/attack.json --no-protect

# 고정 사례 3종을 보호 적용 전·후로 실행
python scripts/run_fixed.py

# 추가 사례 14개를 실행하고 기대 결과와 비교
python scripts/run_extra.py

# 실험: 임계값 T를 5~17로 바꾸며 미탐·오탐 수와 처리 시간 측정
python experiments/run_experiment.py
python experiments/paper_range.py

# 테스트
python -m pytest -q tests
```

옵션: `--threshold N`(임계값, 기본 11), `--max-gadget-len N`(gadget 최대 명령어 수, 기본 6), `--no-protect`(검사 없이 실행).

## 결과 위치

출력의 `[과거]`, `[미래]`는 연쇄 길이와 gadget 주소, `[합산]`은 임계값과의 비교, `[판정]`은 결과입니다. 종료 코드는 0 = 정상, 1 = ROP 탐지, 2 = 입력 오류입니다.

| 내용 | 위치 |
| --- | --- |
| 최종 보고서 | `report/final_report.pdf` |
| 11주차 고정 사례 3종 | `cases/fixed/` |
| 13주차 추가 사례·반례 (기대 결과는 파일의 `expect`) | `cases/extra/` |
| 고정 사례의 보호 적용 전·후 로그 | `results/fixed/` |
| 추가 사례 로그 (버그 수정 전 / 후) | `results/extra/before_fix/`, `results/extra/after_fix/` |
| 실험 계획과 입력 | `experiments/PLAN.md`, `experiments/inputs/` |
| 실험 요약표와 원본 | `results/experiment/` |
