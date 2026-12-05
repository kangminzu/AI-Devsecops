# 예제와 실행 계약

처음 사용한다면 저장소에 포함된 **npm 예제 ZIP**을 등록하세요. 웹 서버만으로 입력 파일 5개와 빌드·테스트 정보를 확인할 수 있습니다. 실제 패치 검증을 진행할 때는 해당 프로젝트의 실행 계약을 Worker에 사용합니다. [설치와 첫 작업 등록](../README.md#빠른-시작)

| 확인할 내용 | 입력 | 실행 계약 또는 기록 |
|---|---|---|
| npm 패키지 업데이트 | [예제 ZIP](npm-demo.zip) · [Node.js 소스](npm-demo/) | [npm 원본·후보 검사 조건](demo-contract.json) |
| Python 업데이트와 import 변경 | [Flask 소스와 테스트](python-demo/) | [Python 검사 조건](python-demo.contract.json) · [패키지별 실측](../ai_devsecops/demo_data/package-runs.json) |
| 바이너리 정적 분석 | [심볼 보존·제거 ELF를 만드는 C 예제](binary-demo/README.md) | [참조 원본의 입출력 계약](binary-demo/contract.json) |

## 계약을 바꿔 실행하기

작업 화면의 **실행 계약 편집**에서 사례에 맞는 JSON을 열어 빌드·테스트 명령, HTTP 경로와 기대 응답을 확인하고 저장합니다. 같은 계약으로 원본을 실행하고, 현재 변경안을 승인한 뒤 후보를 재검증합니다. [Worker 설치](../deploy/README.md)

npm 예제 ZIP을 소스에서 다시 만들려면 저장소 루트에서 실행하세요.

```sh
.venv/bin/python scripts/prepare_demo.py --output output/demo/source.zip
```
