# 구현 구조와 입출력 계약

## 경계

웹과 CLI는 같은 `Workflow`를 사용한다. LangGraph는 요청된 단계를 호출하고, SQLite는 최신 run 상태를, SHA-256 객체 저장소는 단계별 입력과 결과를 보존한다. Planner는 후보 ID 선택만 할 수 있다. 사용자 승인과 실행 계약은 별도 경계다.

## 권고 검색과 패치 근거

npm과 Python에서 Trivy가 탐지한 CVE마다 아래 세 곳을 조회한다. 검색 결과에는 조회한 URL, 수집 시각, 원문 SHA-256이 남는다.

| 자료 | 패치 검토에 쓰는 정보 |
| --- | --- |
| GitHub Reviewed Advisory | CVE, 패키지, 설치 버전의 영향 범위, 수정 버전이 모두 맞으면 패치 후보로 제안한다. |
| OSV | 해당 CVE와 연결된 패키지 권고에서 설치 버전이 속한 취약 구간의 종료 버전을 확인한다. 후보의 수정 버전과 일치하면 추가 근거로 표시한다. OSV가 제공하는 GHSA는 GitHub 권고의 재배포본이며, PYSEC은 PyPA의 자료다. |
| CVE List | CVE를 발행한 기관(CNA)과 해당 기관이 기재한 제품·버전 정보를 원문에서 확인한다. |

세 검색어로 순위를 합산해 화면에는 최대 세 문서를 제시한다. 패치 버전은 순위와 관계없이 수집한 구조화 권고에서 대조한다. 보조 자료를 조회하지 못하면 해당 출처의 오류를 기록한다. 스캔과 권고 검색 이후의 설치·기동·기능 검사는 별도로 Linux Worker에서 실행한다. [OSV API](https://google.github.io/osv.dev/api/) · [CVE 레코드 형식](https://cveproject.github.io/cve-schema/schema/docs/)

공개 예제로 같은 검사를 실행하려면 Linux와 Python 3.13, Node.js·npm, Trivy 0.76.2가 설치된 호스트에서 저장소를 설치한 후 아래 명령을 실행한다. 두 예제가 같은 스캐너 DB를 사용한다. JSON에는 입력·스캔 해시, GitHub와 OSV의 일치 구간, CVE 발행처, 수집 시각이 기록된다. [실측 JSON](evidence/patch-retrieval.json)

```sh
AI_DEVSECOPS_DATA_DIR=output/rag-demo .venv/bin/ai-devsecops prepare-db
.venv/bin/python scripts/check-patch-evidence.py output/rag-demo output/patch-retrieval.json
```

## 프로젝트별 실행 환경

GitHub·ZIP 등록 단계에서 관찰한 프로젝트 선언으로 실행 계약 초안을 만든다. 웹에서 사용자가 검사 조건을 검토해 저장하고 원본 검사를 요청한다. Worker는 등록된 Linux 이미지와 자원·네트워크 제한을 사용해 원본을 실행한다. 승인을 받은 후보에도 같은 계약을 적용한다. [실행 계약 예제](../examples/README.md) · [관리자용 Worker 설치](../deploy/README.md)

## 실제 배포 구조

```mermaid
flowchart TB
    U["브라우저 · 원격 CLI"] --> T["Caddy · HTTPS · 요청 크기/시간 제한"]
    subgraph L["단일 Linux 노드 · Debian 13 / systemd 257+"]
        T --> A["웹 API · 소유 권한 · Host/Origin · 요청 한도"]
        A -->|"HTTP 202"| Q[("SQLite 영속 큐 · 실행별 ID · 취소 상태")]
        Q --> C["별도 큐 서비스 · 입력 해시 재확인 · 순차 실행"]
        C --> P["별도 정적 파서 · npm/Python 해석 · Trivy · 공식 권고"]
        C --> R["패키지 계획 · 소스 수정안 · 전체 diff"]
        A --> G["사용자 승인 · Policy Gate"]
        G --> Q
        A <--> D[("원본 · SHA-256 증거 · 감사 기록")]
        C <--> D
        C --> J["Worker 전송 전 실행 ID 영속화"]
        J -->|"인증된 루프백 HTTP"| W["Worker 제어 · root · 동시 1개"]
        J -->|"응답 유실 시 취소 확인 · 재시작 복구"| C
        W <--> D
        W --> V["작업별 ext4 · 용량 예약"]
        W --> S["systemd transient service · UID 65532"]
        I["등록된 Node/Python SquashFS · SHA-256"] --> S
        V --> S
        S --> N["빌드/검사 · 사설 PID/IPC/네트워크 · 자원 한도"]
        H["HTTP 관찰자 · UID 65531"] -->|"같은 사설 루프백"| S
        P --> X["등록 호스트 전용 CONNECT relay · 공인 IP 고정"]
        S -->|"정제된 메타데이터 설치 단계만"| X
        F["nftables UID 정책 · Worker cgroup IP 제한"] --> X
        C --> E["동일 조건 비교 · Claim Judge · 실행 receipt"]
        E --> D
        C --> GC["보존/삭제 · 참조 확인 · 공유 객체 유지"]
    end
    X --> O["npm · PyPI · GitHub 공식 API"]
    R -.->|"운영자 정책 + 요청별 선택 파일"| M["선택형 소스 모델"]
```

각 작업은 Linux 커널의 별도 네임스페이스에서 실행합니다. API·큐·Worker는 같은 노드의 로컬 디스크와 파일 잠금을 사용합니다. 큐는 단일 노드 영속화이며 다중 호스트 메시지 브로커나 네트워크 SQLite 공유 구조가 아닙니다.

설치 서비스의 등록·분석·계획·소스 수정·검증은 영속 큐에서 처리한다. 업로드 동시 2개, 한 run당 활성 job 1개, 기본 대기 32개·소비자 1개를 강제한다. 큐는 프로세스별 파일 잠금과 SQLite 트랜잭션으로 중복 실행을 차단한다. 입력 해시와 Policy Gate는 dequeue 후 다시 검사한다. ZIP·바이너리 파서, API, 큐, Worker 제어 프로세스는 각각 자원 한도가 있다. 긴 HTTP 요청을 유지할 필요 없이 UI·CLI가 job을 조회한다.

Worker는 실행 전 등록 런타임·계약·원본·계획·DB를 다시 확인한다. 작업용 ext4의 `disk_mb`를 미리 예약하고, 메모리는 운영자 한도(기본 노드 RAM에서 1 GiB 제외)를 넘으면 중단한다. 기본 `disk_mb`는 4096이다. 자원 부족과 격리 실패는 호스트 실행으로 대체하지 않는다. Docker provider는 명시적으로 허용한 데모 경로이며 ext4 디스크 강제 한도는 systemd provider에 적용된다.

의존성 가져오기는 정제된 manifest/lockfile의 `npm ci --ignore-scripts` 또는 해시 고정 Python wheel 설치에만 네트워크를 연다. 공개 구성의 UID 방화벽은 relay 우회를 차단하고 relay는 허용 호스트의 공인 DNS 결과에만 연결한다. 설치된 의존성은 빌드 전후 해시가 같아야 하므로 프로젝트 빌드로 버전 메타데이터나 패키지 바이트를 교체할 수 없다. 제출물 빌드·네이티브 재빌드·테스트·기동은 사설 네트워크에서 수행한다. HTTP 검사자는 소스/작업 디렉터리를 마운트하지 않고 별도 UID를 사용한다. 완료 receipt를 Worker에도 영속화하며 서비스 재시작 시 자신에게 결합된 transient unit과 남은 볼륨을 회수하고 미완료 요청은 `interrupted`로 남긴다. 재시작은 새 승인이나 성공 결과를 만들지 않는다.

| 모듈 | 구현 파일 | 입력 | 출력과 다음 소비자 |
|---|---|---|---|
| 등록·Recovery | `sources.py`, `recovery.py`, `service.py` | GitHub URL + ref | 고정 commit·원본 ZIP 해시·프로필 → 스캐너 |
| Scanner·권고 검색 | `analysis/scanner.py`, `advisories.py`, `rag.py` | manifest·lock·동일 DB, CVE ID | findings·구성요소·공식 권고 원문 해시 → 후보 생성 |
| 후보 생성 | `analysis/remediation.py`, `workflow.py`, `python.py` | 스캐너 수정 버전·공식 권고의 영향 범위 | 직접 npm·PyPI 의존성의 허용 후보 집합 → Planner |
| Bounded Planner | `analysis/planner.py` | 최대 32개 허용 후보, 버전·심각도·major 여부·근거 | `selected_id` 또는 stop, 이유·입출력 해시 → 계획 생성 |
| 계획 생성 | `analysis/workflow.py`, `source_patch.py` | 허용된 후보 ID·원본·선택 소스 | manifest/lock/source before·after 해시, diff, plan hash → 계약·승인 |
| Policy Gate | `policy.py`, `operations.py` | 저장된 계획·계약·Baseline·승인 요청 | named checks, allowed/denied, 실패 이유·요청 주체 → 실행 또는 409 |
| Typed Executor | `worker/api.py`, `contracts.py`, `verify.py` | 인증된 job binding, 엄격한 스키마의 계약, 파일 해시 | 설치·빌드·테스트·기동 receipt와 산출물 hash → 보안 비교 |
| 격리 provider | `worker/systemd.py`, `container.py`, `npm.py`, `python.py` | 등록된 런타임·자원 제한·argv | 비특권 격리 실행의 종료 코드·출력·canary 결과 |
| Retest | `worker/verify.py`, `analysis/remediation.py` | 실제 설치 패키지 목록, 동일 DB·런타임·계약 | 대상 CVE 제거, 수정 버전 관찰, 신규 HIGH/CRITICAL 차단, 기능 결과 |
| Claim Judge | `analysis/judge.py` | 계획·승인·원본/후보 receipt의 구조화된 증거 | 주장별 supported / contradicted / insufficient_evidence |
| Evidence | `analysis/storage.py`, `evidence.py` | 단계별 결과와 receipt | 객체 hash, 감사 이벤트, 작업별 내보내기 bundle |

큐·Worker 취소는 실행별 ID에 묶는다. 취소가 제출보다 먼저 도착해도 tombstone이 실행을 차단한다. 실행 중 취소는 자식 프로세스 그룹과 Worker unit을 종료하고 볼륨 정리를 기다린다. cleanup 실패 노드는 새 작업을 거절한다. 큐 강제 종료 후에는 남은 Worker 실행을 취소하고 `interrupted`로 기록하며 자동 재승인·재실행하지 않는다. 완료와 취소가 경합하면 SQLite의 최종 트랜잭션이 승인 무효화와 취소 상태를 함께 저장한다.

`dispatch.py`는 전송 전에 실행 ID를 저장하고, 응답의 실행 ID와 완료 증거 또는 인증된 취소 완료를 확인한 뒤에만 기록을 제거한다. 응답·취소 연결을 모두 잃으면 job은 `cancelling`, run은 `cleanup_pending`으로 유지한다. 큐 복구 전까지 해당 run의 변경·삭제와 저장소 GC를 막는다. 이 기록은 동기 호출과 백업 복원에도 남으며 큐 기동 시 정리한다. 프로세스 실행 helper는 부모의 종료 여부와 별개로 남은 같은 프로세스 그룹을 정리하고, 실행 제한·서비스 종료로 인한 취소도 승인과 상태에 함께 반영한다.

소스 모델은 스캐너 기반 패키지 계획을 보조한다. 임의 취약 코드 전체를 탐지·수리하는 모델 성능을 입증한 기능은 아니다. 기본 규칙과 직접 제공 패치는 외부 모델을 호출하지 않는다. 모델은 명시한 소스 파일의 수정 내용만 반환할 수 있고 기존 테스트·설정·새 경로·명령은 수정 범위 밖이다. 모든 수정은 동일한 원본/후보 실행을 거친다.

## 포함된 데모 데이터

설치형 `/demo`는 패키지에 포함된 [npm·Python 실행 기록](../ai_devsecops/demo_data/package-runs.json)을 읽어 lodash와 Flask의 원본·후보를 비교한다. 여기서 각 후보의 대상 CVE, 변경 파일, 테스트와 HTTP 검사 결과를 확인할 수 있다.

## 하나의 작업이 연결되는 순서

```mermaid
sequenceDiagram
    participant U as 사용자
    participant A as 웹·영속 큐·Workflow
    participant P as Bounded Planner
    participant G as Policy Gate
    participant W as Typed Executor
    participant E as Evidence
    participant J as Claim Judge
    U->>A: GitHub URL + ref
    A->>E: commit·source hash·scan·권고 원문
    A->>P: 허용 후보 집합 + 근거
    P-->>A: selected_id + reason 또는 stop
    A->>E: 후보 집합·선택·diff·plan hash
    U->>A: 실행 계약 저장 + Baseline 요청
    A->>G: 원본·계획·계약 결합 검사
    G->>W: 인증된 baseline job
    W->>E: 설치·빌드·기능 검사·설치 목록 재스캔
    W-->>A: Baseline receipt
    U->>A: 현재 승인 해시 승인
    A->>G: source + plan + contract + baseline 해시
    G->>W: 승인된 candidate job
    W->>E: 승인 파일 적용·빌드·동일 조건 Retest
    W-->>A: 보안·기능 비교 receipt
    A->>J: 주장과 원본·후보 증거
    J-->>A: 주장별 판정 + 실패 이유
    A-->>U: 결과·한계·증거 링크
```

원본 Baseline 실패 시 승인 단계로 진행하지 않는다. 승인 뒤 계약이나 diff를 변경하면 새 Baseline과 승인이 필요하다. 모델 출력에 명령어·새 파일 경로·허용되지 않은 ID가 들어오면 중단한다. 외부 모델 연결이 없으면 `bounded_rule`을 표시하며 AI 모델의 실제 추론 결과로 서술하지 않는다.

## 성공과 주장의 범위

`verified`는 현재 계약의 모든 실행 검사와 패키지 보안 비교 정책이 통과했다는 뜻이다. 애플리케이션 전체의 취약점이 사라졌다는 뜻은 아니다. Claim Judge는 현재 결정론적 증거 검사 모듈이며, 별도 LLM Judge 성능을 측정한 결과가 아니다.

원본/후보의 test argv·cwd·종료 코드, build argv, HTTP 상태·본문 조건, source·contract·plan·runtime·DB·artifact hash를 함께 확인한다. 계약의 `stdout_contains`는 테스트 집계 등 추가 출력 조건을 표현한다. Worker가 조건을 검사하고 API와 Claim Judge가 기록된 stdout으로 재확인하므로, 기대 집계가 누락되면 종료 코드 0이어도 통과하지 않는다. Candidate 결과의 `passed: true` 문자열만으로 주장을 승인하지 않는다. 패키지 버전 검사만으로 실제 공격 경로가 차단됐다고 단정하지 않는다.
