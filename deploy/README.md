# Linux 검증 Worker 배포

한 Linux 노드에서 API, 영속 큐 소비자, Worker를 별도 systemd 서비스로 실행합니다. API와 큐는 일반 서비스 계정으로 실행하고, Worker만 시스템 매니저를 제어합니다. 제출물은 UID 65532로 제한합니다. 웹 8766, 인증 Worker 8767, 출구 relay 8889는 루프백에서만 수신하며 외부 TLS는 Caddy가 담당합니다.

이 문서는 관리자용 설치·운영 절차입니다. 작업 생성과 승인·재검증 순서는 [데모 안내](../docs/demo-guide.md)를 따릅니다.

## 프로젝트별 실행 계약과 노드 준비의 구분

소스 ZIP 또는 GitHub 저장소를 등록하면 웹은 관찰된 `package.json`의 `scripts.build`·`scripts.test`만으로 실행 계약 초안을 만듭니다. Python은 실행 방식과 예상 검사 건수를 정적으로 확인할 수 없으므로 `requirements.txt`가 있어도 테스트 argv를 자동으로 넣지 않습니다. 초안에는 허용된 `node`·`python` argv만 들어가며, 확인하지 못한 테스트나 HTTP 검사는 빈 상태로 남겨 사람이 추가합니다. npm·Python 혼합 입력도 실행 루트를 나누어 등록할 때까지 보류합니다. 등록 단계에서는 패키지를 설치하거나 원본을 실행하거나 승인을 만들지 않습니다.

이는 프로젝트별 검사 조건의 제안이며 호스트 준비와는 다릅니다. 런타임 SquashFS·Worker 계정·systemd 권한은 이 문서의 관리자 설치 절차로만 준비합니다. 웹과 큐는 등록된 런타임 SHA-256만 기록하고, SquashFS 경로와 systemd 제어 권한은 Worker에만 있습니다. 계약을 저장한 뒤에만 기존 Baseline·후보 검증 흐름에서 해당 argv를 실행합니다.

## 전용 Debian 서버에서 시작

Debian 13의 amd64 또는 arm64 노드와 systemd 257 이상이 필요합니다. 커널은 cgroup v2, SquashFS, loop, ext4를 지원해야 합니다. 서비스 노드에 Python 3.12 이상과 venv, Node·npm, OpenSSL, e2fsprogs를 준비합니다. 설치기는 고정 버전의 Trivy를 확인하며 UID/GID 65532(`ai-devsecops-job`)와 65531(`ai-devsecops-probe`)가 비어 있지 않으면 중단합니다.

저장소를 복제하고 [빠른 시작](../README.md#빠른-시작)으로 Python 가상환경을 준비합니다. 노드의 8766 포트를 다른 웹 서비스가 사용 중이면 먼저 해제합니다.

```sh
.venv/bin/python -m pip wheel --no-deps --wheel-dir dist .
sudo sh deploy/bootstrap-debian.sh "$PWD/dist/ai_devsecops-0.1.0-py3-none-any.whl"
systemctl is-active ai-devsecops-web ai-devsecops-queue ai-devsecops-worker
```

세 서비스가 `active`이면 웹은 `http://127.0.0.1:8766`에서 대기합니다. 공개 주소를 만들려면 [HTTPS 공개 구성](#https-공개-구성과-보존)을 마칩니다.

## Apple Silicon Mac에서 Worker 실행

Lima 2.3 이상과 빠른 시작에서 만든 Python 가상환경이 필요합니다. [VM 설정](linux-vm.yaml)은 Debian 13에 CPU 2개, RAM 5 GiB, 디스크 24 GiB를 할당합니다. 저장소 루트에서 실행하세요.

```sh
export LIMA_HOME="$PWD/data/linux-vm"
limactl start --name=ai-devsecops --tty=false deploy/linux-vm.yaml
.venv/bin/python -m pip wheel --no-deps --wheel-dir dist .
limactl copy -r deploy ai-devsecops:/tmp/
limactl copy dist/ai_devsecops-0.1.0-py3-none-any.whl ai-devsecops:/tmp/
limactl shell --workdir=/tmp ai-devsecops sudo sh /tmp/deploy/bootstrap-debian.sh /tmp/ai_devsecops-0.1.0-py3-none-any.whl
```

설치가 끝나면 Mac에서 [Worker가 연결된 작업 화면](http://127.0.0.1:18766)을 엽니다. VM을 멈출 때는 `limactl stop ai-devsecops`, 다시 켤 때는 같은 `LIMA_HOME`에서 `limactl start ai-devsecops`를 실행합니다.

## 런타임 준비

빌드 호스트에는 mmdebstrap, squashfs-tools, xz-utils와 CA 인증서가 필요합니다. 런타임에는 C/C++ 도구, Python, `python3-setuptools`를 포함하고, 사용할 Node Linux 배포 tarball과 공식 SHA-256을 준비합니다. Node 버전은 실행할 제출물의 `engines.node`와 일치해야 합니다.

```sh
sudo ./deploy/build-runtime.sh "$NODE_ARCHIVE" "$NODE_SHA256" "$PWD/node.squashfs"
RUNTIME_SHA256=$(sha256sum node.squashfs | cut -d' ' -f1)
sudo ./deploy/install-linux.sh "$PWD/node.squashfs" "$RUNTIME_SHA256"
```

설치기는 전용 계정, Python 환경, 검토된 런타임과 웹·큐·Worker 서비스를 설치합니다. Worker 토큰은 최초 설치 시 만들고 재설치 시 보존합니다. 설정과 토큰은 관리자만 읽을 수 있는 `/etc/ai-devsecops/`에 두고, 작업 데이터는 `/var/lib/ai-devsecops/`에 둡니다. 계약에 런타임 해시가 비어 있으면 Baseline에서 등록한 해시를 기록하고 후보에서 다시 대조합니다.

## 실행 경계와 지원 범위

- Worker는 등록한 SquashFS 경로와 SHA-256을 확인하며 원본·후보에 같은 런타임을 사용합니다.
- 작업은 읽기 전용 소스, 별도 쓰기 작업 공간, 비특권 UID, 메모리·CPU·프로세스 제한, PID·IPC·네트워크 네임스페이스에서 실행합니다. `disk_mb`는 작업별 ext4 파일시스템으로 강제합니다.
- 의존성 설치만 정제된 lockfile을 통해 허용된 레지스트리에 연결할 수 있습니다. npm 설치는 `npm ci --ignore-scripts`를 사용합니다. 네이티브 재빌드, 빌드, 테스트, 기동은 사설 네트워크에서 수행합니다.
- HTTP 검사는 별도 비특권 서비스가 같은 사설 네트워크의 루프백으로 요청합니다. 검사 프로세스에 소스나 작업 디렉터리를 마운트하지 않습니다.
- 자원 부족·격리 실패는 호스트 실행으로 대체하지 않습니다. Worker 기본 메모리 상한은 노드 RAM에서 1 GiB를 제외한 값이며 `AI_DEVSECOPS_MAX_JOB_MEMORY_MB`로 더 낮출 수 있습니다.
- 기본 provider는 Linux systemd입니다. Docker provider는 명시적으로 허용한 개발 경로이며 systemd의 ext4 디스크 강제 한도와 동일하지 않습니다.

Python 입력은 Linux Python 3.13의 루트 `requirements.txt`와 버전 조건이 있는 PyPI wheel을 지원합니다. URL·로컬 경로·환경 marker·sdist·빌드 backend, Poetry·uv·모노레포 자동 인식은 지원하지 않습니다. npm과 Python이 함께 있는 루트는 나누어 등록합니다. 소스 수정은 기존 `.py`, JS, TS 파일만 대상으로 하며 테스트·설정·숨김 경로와 계약이 직접 실행하는 테스트 파일은 거절합니다.

권고 수집기는 등록된 HTTPS 목적지인 `api.github.com`, `api.osv.dev`, `cveawg.mitre.org`에서 공개 권고 식별자를 조회합니다. 기존 단일 노드에서 패키지를 갱신했다면 `ai-devsecops-egress`와 웹·큐 서비스를 다시 시작해 새 출처 설정을 적용하세요.

소스 모델은 기본값이 `disabled`입니다. 운영자가 `AI_DEVSECOPS_SOURCE_MODEL_POLICY=local|external`, OpenAI 호환 endpoint·모델·키를 명시해야 합니다. 외부 endpoint의 호스트는 `/etc/ai-devsecops/egress.env`의 `AI_DEVSECOPS_EGRESS_HOSTS`에도 등록합니다. 모델에는 요청에서 선택한 기존 파일만 보낼 수 있고, 응답 해시와 모델 이름은 작업 기록에 남습니다.

## 작업 재개, 취소와 백업

Worker 요청은 전송 전에 실행 ID를 영속화합니다. 응답이나 취소 연결을 모두 잃으면 해당 작업은 `cleanup_pending`으로 남으며 변경·삭제·가비지 수집을 막습니다. 큐 복구는 정리를 먼저 시도하고, 자동 재실행이나 자동 승인은 하지 않습니다. Worker가 정리 실패를 보고하면 관리자가 원인을 해결한 뒤 Worker를 재시작해야 합니다.

기존 데이터를 옮길 때는 원본 서비스를 중지한 상태에서 SQLite, 원본·결과 객체, 스캔 DB와 해석 캐시를 일관된 백업으로 복원합니다. 서비스 계정에 대상 데이터 디렉터리의 읽기·쓰기 권한을 부여합니다. 새 설치에는 데이터가 없으면 초기화합니다.

```sh
sudo sh deploy/backup-linux.sh /var/backups/ai-devsecops.tar.gz
sudo /opt/ai-devsecops/venv/bin/python -I -m ai_devsecops.maintenance restore \
  /var/backups/ai-devsecops.tar.gz BACKUP_SHA256 /var/lib/ai-devsecops-restored
```

백업은 API, 큐, Worker 순서로 중지한 뒤 원래 켜져 있던 서비스를 복구합니다. SQLite 큐, 원본·결과 객체, 권고, DB, Worker journal과 취소 tombstone을 포함합니다. 임시 실행 볼륨, OS 실행 파일, 자격 증명은 제외합니다. 복원은 새 디렉터리에서만 허용하며 archive와 파일 해시·경로·SQLite 무결성을 검사합니다. 중단된 작업은 자동 재실행하거나 재승인하지 않습니다.

## 영속 큐와 운영 명령

설치 서비스는 `AI_DEVSECOPS_QUEUE=1`입니다. 등록, scan, plan, repair, baseline, verify는 HTTP 202와 `job`을 반환합니다. UI와 CLI는 run/job ID로 상태를 조회·취소·재시도합니다. 승인이나 계약 변경은 활성 작업이 있으면 409입니다. 큐의 기본값은 대기 32개, run당 활성 작업 1개, 소비자 1개입니다.

```sh
ai-devsecops --url https://your-domain.example show RUN_ID
ai-devsecops --url https://your-domain.example cancel RUN_ID JOB_ID
ai-devsecops --url https://your-domain.example retry RUN_ID JOB_ID
ai-devsecops --url https://your-domain.example delete RUN_ID
```

## HTTPS 공개 구성과 보존

공개 구성에는 전용 노드와 실제 도메인, 보존 기간이 필요합니다. `caddy`, `nftables`, `curl`을 설치한 뒤 다음을 실행합니다.

```sh
sudo apt-get install caddy nftables curl
sudo /opt/ai-devsecops/venv/bin/python deploy/configure-public.py \
  https://your-domain.example --retention-days RETENTION_DAYS
```

구성기는 UID별 nftables 정책과 CONNECT relay를 설치합니다. 분석 계정과 의존성 설치 단계는 등록한 HTTPS 호스트만 relay로 접근합니다. IP literal, 비공개 DNS 결과, 메타데이터 주소, 미등록 호스트는 거절합니다. Worker 제어 서비스는 systemd IP 제한으로 루프백만 허용하고, 빌드·테스트·기동은 사설 네트워크를 유지합니다. 다른 서비스의 nft table은 지우지 않습니다. 방화벽이나 relay가 기동하지 않으면 공개 앱을 먼저 시작하지 마십시오.

DNS와 외부 80/443 연결이 준비되면 Caddy가 공개 인증서를 발급하고 갱신합니다. [Caddy 자동 HTTPS 조건](https://caddyserver.com/docs/automatic-https)을 확인합니다. `--internal`은 공개 CA 검증용이 아닙니다.

공개 앱은 origin, 보존 기간, 큐, 출구 제한 설정이 빠지면 기동을 거절합니다. HTTPS cookie/HttpOnly/SameSite, Origin·Host 검사, 본문 상한(업로드 96 MiB, JSON 1 MiB), IP별 등록 기본 6회/시간·변경 60회/분을 적용합니다. 전체 run 1000개, 클라이언트별 50개, 여유 공간 512 MiB가 기본입니다. [운영 환경 변수 예제](operations.env.example)를 참고합니다.

소유자가 삭제하면 즉시 조회·수정 권한을 제거합니다. 활성 작업은 먼저 취소·정리해야 합니다. 큐는 보존 기간이 지난 비활성 작업을 주기적으로 제거하고, 남은 작업·권고에서 참조되지 않는 객체만 회수합니다. 취소 tombstone은 지연 요청 차단을 위해 최소 7일 보존합니다. 독립 백업의 암호화·보존 정책과 경보 수신자는 운영자가 별도로 관리합니다.

`/healthz`는 API 생존을, `/readyz`는 디스크 여유·큐 heartbeat와 공개 모드 Worker 연결을 확인합니다. 프로세스별 자원 제한과 실패 시 재시작은 systemd 서비스에 선언합니다.
