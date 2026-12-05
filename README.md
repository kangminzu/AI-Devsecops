# ![AI-DevSecOps — Software analysis and recovery](docs/images/project-header.svg)

**AI-DevSecOps는 AI 에이전트로 소스 코드와 바이너리를 분석하고, 취약점 수정부터 복구 결과 검증까지 연결하는 DevSecOps 플랫폼을 목표로 합니다.**

현재 소스 경로에서는 보안 권고를 검색해 npm·Python 패치를 제안하고, 승인한 변경을 격리된 Linux Worker에서 검증합니다. 바이너리 경로에서는 ELF·PE·Mach-O의 정적 분석 보고서를 제공합니다. 바이너리에서 소스를 복원하고 다시 빌드해 원본과 비교하는 기능은 개발 목표입니다.

[▶ 데모 영상](https://kangminzu.github.io/AI-Devsecops/#video) · [실행 결과](https://kangminzu.github.io/AI-Devsecops/#results) · [빠른 시작](#빠른-시작) · [예제](examples/README.md) · [English](docs/quickstart.en.md) · [MIT](LICENSE)

<a href="https://kangminzu.github.io/AI-Devsecops/#video">
  <picture>
    <source media="(prefers-reduced-motion: reduce)" srcset="docs/images/demo-preview.png">
    <img src="docs/media/demo-preview.gif" alt="데모 영상 재생 · 예제 등록과 패치 결과 미리보기" width="800">
  </picture>
</a>

**[데모 영상 재생](https://kangminzu.github.io/AI-Devsecops/#video)** · [MP4 다운로드](https://kangminzu.github.io/AI-Devsecops/demo.mp4)

예제 ZIP을 등록하고 자동으로 제안된 빌드·테스트 조건을 검토합니다. 이어서 Linux Worker에서 측정한 lodash와 Flask의 원본·패치 결과를 비교합니다.

## 빠른 시작

macOS 또는 Linux에서 Git과 Python 3.12 이상을 준비하세요. 아래 예시의 `python3.13`은 설치된 버전에 따라 `python3.12`로 바꿀 수 있습니다.

```sh
git clone https://github.com/kangminzu/AI-Devsecops.git
cd AI-Devsecops
python3.13 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/ai-devsecops serve
```

서버를 켜 둔 상태에서 **[로컬 데모](http://127.0.0.1:8766/demo)**를 여세요. 데모는 설치 패키지에 포함된 실행 기록을 보여주므로 Worker나 모델 키 없이 오프라인에서도 열립니다. 서버는 `Ctrl+C`로 종료합니다.

### 예제 등록

[작업 화면](http://127.0.0.1:8766)에서 **소스 ZIP**을 선택하고, 저장소의 `examples/npm-demo.zip`을 올린 뒤 **등록하고 프로필 보기**를 누르세요. 파일 5개와 Node.js 빌드·테스트 명령이 보이면 등록이 끝난 것입니다. [예제 소스](examples/npm-demo/)

CLI를 사용하려면 같은 저장소에서 두 번째 터미널을 열어 아래 명령을 실행하세요. 브라우저와 CLI는 각자의 작업 목록을 사용합니다.

```sh
.venv/bin/ai-devsecops --url http://127.0.0.1:8766 zip examples/npm-demo.zip
.venv/bin/ai-devsecops --url http://127.0.0.1:8766 list
```

### 프로젝트별 환경 구성

소스를 등록하면 작업 화면에 **실행 계약 초안**이 표시됩니다. 시스템은 프로젝트에서 확인한 파일과 선언을 바탕으로 격리 환경과 빌드·테스트 조건을 제안합니다. 예를 들어 npm 예제에서는 `package.json`의 `scripts.build`와 `scripts.test`에서 명령을 가져옵니다. 사용자가 제안을 검토해 계약을 저장하고, 원본이 통과한 뒤 변경안을 승인하면 Worker가 같은 조건으로 후보를 실행합니다. [환경과 검사 조건 예제](examples/README.md)

빠른 시작의 웹 서버에서는 등록과 초안 확인까지 가능합니다. 실제 격리 실행에는 웹·큐와 연결된 Linux Worker 및 등록된 런타임이 필요합니다. [Linux Worker 설치](deploy/README.md)

## 검증 결과

| 패치 | 발견 건수 | 기능 검사 |
| --- | --- | --- |
| **lodash** · `4.17.20 → 4.17.21` | 4 → 2 | 테스트와 HTTP 2건 통과 |
| **Flask** · `2.2.2 → 2.2.5` 및 import 수정 | 10 → 9 | 테스트와 HTTP 1건 통과 |

발견 건수는 원본 → 후보 순서이며 각 작업은 동일한 스캐너 DB를 사용했습니다. 두 후보 모두 대상 CVE가 사라졌고 실행 계약의 테스트와 HTTP 검사를 통과했습니다. [npm·Python 실행 기록](ai_devsecops/demo_data/package-runs.json)

### 패치 근거 검색

lodash `4.17.20 → 4.17.21`은 GitHub Reviewed와 OSV가 같은 GHSA를 제공합니다. Flask `2.2.2 → 2.2.5`는 GitHub 권고와 OSV의 PyPA 기록이 일치했습니다. Flask의 다른 수정 버전인 `2.3.2`는 `2.3.0`부터 시작하는 구간에 해당합니다. 각 예제의 CVE 발행 기관과 원문도 확인할 수 있습니다. [두 예제의 검색 기록](docs/evidence/patch-retrieval.json) · [출처와 재현 방법](docs/architecture.md#권고-검색과-패치-근거)

## 사용 가이드

| 작업 | 준비 사항 | 안내 |
| --- | --- | --- |
| 의존성 스캔 | Trivy 0.76.2와 스캐너 DB. npm은 Node.js·npm, Python은 Linux Python 3.13 | `.venv/bin/ai-devsecops prepare-db` 실행 후 작업 화면에서 **의존성 스캔** 선택 |
| 패치 검증 | 격리된 Linux Worker와 빌드·테스트·HTTP 조건을 담은 실행 계약 | [Worker 설치](deploy/README.md) · [원본 실행과 후보 검증](docs/demo-guide.md) |
| 바이너리 정적 분석 | ELF·PE·Mach-O 파일 | 작업 화면의 **바이너리** 탭 · [바이너리 예제](examples/binary-demo/README.md) |

패치 검증은 npm 직접 의존성과 Linux Python 3.13의 루트 `requirements.txt`·PyPI wheel을 지원합니다. [지원 범위와 시스템 구조](docs/architecture.md)

<details>
<summary>설치·접속 문제 해결</summary>

- **가상환경 생성 중 `No module named encodings`가 나오는 경우** — `python3.13 -c "import os, sys; print(os.path.realpath(sys.executable))"`로 실제 인터프리터 경로를 확인하세요. 빠른 시작의 가상환경 생성 명령에서 `python3.13`을 이 경로로 바꿔 실행합니다.
- **기본 포트가 사용 중인 경우** — `.venv/bin/ai-devsecops serve --port 8768`로 실행하고 [8768 포트의 데모](http://127.0.0.1:8768/demo)를 여세요.

</details>

## 기여

버그를 제보할 때는 사용한 입력과 문제가 발생한 단계를 함께 알려주세요. 개발 환경 설정과 테스트 명령은 기여 안내에 있습니다. [기여 안내](CONTRIBUTING.md) · [GitHub Issues](https://github.com/kangminzu/AI-Devsecops/issues)
