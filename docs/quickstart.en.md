# ![AI-DevSecOps — Software analysis and recovery](images/project-header.svg)

[한국어 README](../README.md) · [Examples and contracts](../examples/README.md) · [Contributing](../CONTRIBUTING.md) · [MIT license](../LICENSE)

AI-DevSecOps aims to connect source and binary analysis, vulnerability remediation, and recovery verification in an agent-based DevSecOps platform. Today it proposes patches for supported npm and Python inputs, tests approved changes in an isolated Linux worker, and generates static profiles for ELF, PE, and Mach-O binaries. Binary-to-source recovery and rebuild verification are planned. The web interface is in Korean.

[Watch the demo](https://kangminzu.github.io/AI-Devsecops/#video) · [Explore the recorded results](https://kangminzu.github.io/AI-Devsecops/#results)

## Quick start

Use Git and Python 3.12 or newer on macOS or Linux. These commands use Python 3.13. Substitute `python3.12` if you have 3.12, or use `python3` after checking `python3 --version`.

```sh
git clone https://github.com/kangminzu/AI-Devsecops.git
cd AI-Devsecops
python3.13 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/ai-devsecops serve
```

Keep the server running and open the **[local demo](http://127.0.0.1:8766/demo)**. Compare the original and patched lodash and Flask projects, including their tests, HTTP checks and vulnerability counts. These recorded results work offline after installation, without a worker or model key. Press `Ctrl+C` in the server terminal to stop it.

You can also inspect the results directly on GitHub. [Demo screenshot](images/demo-preview.png) · [Package measurements](../ai_devsecops/demo_data/package-runs.json)

If creating the virtual environment fails with a missing `encodings` module, check the actual interpreter path with `python3.13 -c "import os, sys; print(os.path.realpath(sys.executable))"`. Use that path in place of `python3.13` when creating the virtual environment.

## Register a first project

In the [local workspace](http://127.0.0.1:8766), choose **소스 ZIP** (source ZIP), select `examples/npm-demo.zip` in the clone, and click **등록하고 프로필 보기** (register and view profile). The new run shows a source digest, five files, and Node.js build and test commands.

For a CLI-owned run, open a second terminal in the clone and run both commands. The browser and CLI each have their own workspace identity.

```sh
.venv/bin/ai-devsecops --url http://127.0.0.1:8766 zip examples/npm-demo.zip
.venv/bin/ai-devsecops --url http://127.0.0.1:8766 list
```

Source registration also prepares a draft execution contract from observed project files. For the npm sample, the build and test commands come from its `package.json` scripts. Review the draft in the workspace and add any application-specific HTTP checks. Executing the original and the approved candidate requires a configured Linux worker. [Worker setup](../deploy/README.md)

## Verify your own patch

| Task | Requirements and guide |
|---|---|
| Inspect a source project | Submit a public GitHub URL, optional ref, or ZIP in the web UI. |
| Scan and review a diff | Install Trivy 0.76.2. npm inputs use Node.js and npm. Python inputs require Linux with Python 3.13. From the clone, run `.venv/bin/ai-devsecops prepare-db`, then choose **의존성 스캔** (dependency scan). |
| Test a patch | Configure a [Linux worker](../deploy/README.md) and review the [execution contract](../examples/README.md). Run the original first, then approve the changes to test the candidate under the same conditions. [Walkthrough](demo-guide.md) |
| Inspect a binary | Choose **바이너리** (binary) for an ELF, PE, or Mach-O file and download its static report. [Reference example](../examples/binary-demo/README.md) |

Patch inputs currently cover direct npm dependencies and Linux Python 3.13 projects using root requirements and PyPI wheels. If the default port is busy, start the web server with `serve --port 8768` and open `http://127.0.0.1:8768/demo`.

[Architecture](architecture.md) · [Development and tests](../CONTRIBUTING.md) · [Report an issue](https://github.com/kangminzu/AI-Devsecops/issues)
