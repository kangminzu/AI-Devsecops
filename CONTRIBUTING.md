# 기여하기

버그를 제보할 때는 Python·운영체제 버전, 사용한 입력 방식, 관찰한 단계와 예상 결과를 적어 주세요. 공유할 수 있는 작은 예제나 비식별화한 오류 메시지가 있으면 재현이 쉽습니다. [GitHub Issues](https://github.com/kangminzu/AI-Devsecops/issues)

## 개발 환경

[빠른 시작](README.md#빠른-시작)과 같은 Python 3.12 이상 환경을 사용합니다. 아래 예시는 Python 3.13입니다. 저장소 루트에서 실행하세요.

```sh
python3.13 -m venv .venv
.venv/bin/python -m pip install -e '.[dev]'
.venv/bin/ruff check ai_devsecops tests scripts deploy
.venv/bin/python -m pytest -q
```

로컬 앱은 `.venv/bin/ai-devsecops serve`로 시작합니다. `AI_DEVSECOPS_DATA_DIR`로 테스트용 DB와 저장 경로를 따로 지정할 수 있습니다. systemd 격리·디스크·시간 제한 검사는 등록한 Linux 런타임이 있을 때 실행됩니다. [Linux 검증 환경](deploy/README.md)

## 변경 제안

- 패치 후보 선정과 판정은 [분석 코드](ai_devsecops/analysis/), 격리 실행과 검사는 [Worker](ai_devsecops/worker/), 웹과 CLI는 [제품 패키지](ai_devsecops/)에 있습니다.
- 사례별 조건은 [examples](examples/)의 편집 가능한 계약에 담습니다. 새 생태계나 provider는 원본과 승인 후보를 각각 실행하고, 실제 검사 범위와 실패 사례를 PR에 기록해 주세요.
- 수정한 동작과 실행한 검사를 PR에 함께 적어 주세요. 지원 입력이나 설치 조건이 바뀌면 [README](README.md)와 관련 예제를 함께 갱신해 주세요.
