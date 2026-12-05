# 패치 검증 실습

설치 없이 [데모 영상](https://kangminzu.github.io/AI-Devsecops/#video)을 재생하거나 [실행 결과와 원본 JSON](https://kangminzu.github.io/AI-Devsecops/#results)을 열 수 있습니다. 아래 절차는 자신의 서버에서 새 작업을 검증할 때 사용합니다.

AI-DevSecOps는 GitHub 저장소 또는 소스 ZIP을 등록하고, 취약 의존성의 변경 후보를 검토한 뒤 같은 실행 계약으로 원본과 승인 후보를 비교합니다. 설치 후에는 `http://127.0.0.1:8766/demo`에서 패키지에 포함된 읽기 전용 사례를 먼저 볼 수 있습니다.

처음에는 [npm 예제 ZIP](../examples/npm-demo.zip)을 사용하세요. Linux에서 원본과 후보를 실행하려면 [Worker 설치 안내](../deploy/README.md)를 따라 런타임을 등록합니다. 입력별로 [npm 계약](../examples/demo-contract.json)과 [Python 계약](../examples/python-demo.contract.json)을 제공합니다. 설치형 데모에서도 두 예제의 [기존 실행 기록](../ai_devsecops/demo_data/package-runs.json)을 확인할 수 있습니다.

## 작업 순서

1. 웹에서 **GitHub 저장소**를 선택하고 URL과 ref를 입력하거나 소스 ZIP을 올립니다. 서비스는 입력 ref를 commit으로 고정하고 원본 아카이브의 SHA-256을 저장합니다.
2. **의존성 스캔**으로 설치 패키지와 보안 권고를 확인합니다. 원본에 lockfile이 없으면 생성한 해석 결과를 원본 파일과 구분해 표시합니다.
3. **계획과 diff 생성**에서 허용 후보, 선택 근거, manifest·lockfile·선택 소스 파일의 변경을 검토합니다.
4. 프로젝트의 빌드·테스트·HTTP 조건을 담은 실행 계약을 저장하고 **원본 Baseline**을 실행합니다.
5. 원본이 통과하면 현재 원본·계획·계약·Baseline에 결합된 승인 해시를 확인한 뒤 **이 diff 승인**을 선택합니다.
6. **승인된 후보 적용·재검증**으로 후보를 별도 작업 공간에서 실행합니다. 대상 CVE, 수정 버전, 새 HIGH/CRITICAL 항목, 기능 검사와 HTTP 응답을 원본과 비교합니다.

빠른 시작의 가상환경에서도 CLI로 목록과 상태를 조회할 수 있습니다. Lima를 사용하면 주소의 포트를 `18766`으로 바꾸세요.

```sh
.venv/bin/ai-devsecops --url http://127.0.0.1:8766 list
.venv/bin/ai-devsecops --url http://127.0.0.1:8766 show RUN_ID
```

## 예제의 검사 조건

| 예제 | 원본과 후보에 적용하는 검사 |
| --- | --- |
| lodash | Node.js 빌드와 테스트를 실행하고 `/health`에서 준비 상태, `/demo`에서 정렬한 결과를 확인합니다. |
| Flask | Python 기능 검사 두 건의 통과 출력을 확인한 뒤 `/`의 HTTP 상태와 HTML 이스케이프 결과를 검사합니다. |

계약에서 지정한 출력 조건은 종료 코드와 함께 검사합니다. 원하는 동작을 바꾸면 계약을 갱신하고 원본부터 다시 실행합니다.

## 실행 경계

- 실행 환경의 문제를 원본 소스를 수정해 우회하지 않습니다. 사례별 조건은 실행 계약에서 명시합니다.
- 계약이나 계획이 바뀌면 기존 Baseline과 승인은 무효입니다. 새 원본 검사와 승인이 필요합니다.
- Worker는 정제된 manifest·lockfile만 설치 단계에 사용하며, npm 설치는 `npm ci --ignore-scripts`로 수행합니다.
- 의존성 설치 단계만 허용된 레지스트리에 연결할 수 있습니다. 빌드·테스트·기동과 HTTP 검사는 사설 네트워크에서 실행합니다.
- Docker provider는 명시적으로 허용한 개발 경로입니다. 운영용 검증은 Linux systemd Worker를 사용합니다.

## 결과 해석

`verified`는 현재 실행 계약의 기능·HTTP 검사와 패키지 보안 비교 정책을 모두 통과한 결과입니다. 대상 CVE가 제거돼도 기능 검사가 실패하면 후보는 통과하지 않습니다. 반대로 전체 발견 수가 같아도 대상 CVE의 결과는 달라질 수 있으므로, 대상 패키지·CVE와 원본/후보 receipt를 함께 확인합니다.

소스 모델은 선택 사항입니다. 기본 규칙과 사용자가 직접 제공한 수정은 외부 모델을 호출하지 않습니다. 모델을 켜더라도 선택한 기존 소스 파일의 수정안만 받을 수 있으며, 새 명령·경로·테스트 설정은 허용하지 않습니다. 모든 후보는 동일한 Baseline·승인·Retest를 거칩니다.

## 내 작업의 검증 기록 내보내기

작업 화면 주소에서 `/runs/` 뒤의 ID를 복사합니다. 다음 예시는 빠른 시작으로 실행한 로컬 서버용입니다. 배포 서버에서는 해당 작업을 보관한 데이터 디렉터리에 읽기 권한이 있는 계정으로 실행하세요.

```sh
RUN_ID="작업-화면에서-복사한-ID"
AI_DEVSECOPS_DATA_DIR="$PWD/data" .venv/bin/python -m ai_devsecops.evidence \
  --run "$RUN_ID" --output "output/evidence/$RUN_ID"
```

새 출력 디렉터리에는 완료한 단계의 변경 diff와 실행 기록, 파일별 해시와 크기가 담긴 `manifest.json`이 생성됩니다. 내보낸 파일에는 등록한 소스가 포함될 수 있습니다.
