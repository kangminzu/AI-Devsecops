"""Start loopback web and authenticated worker with one ephemeral service secret."""

import argparse
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-dir", type=Path, default=Path("data"))
    parser.add_argument("--web-port", type=int, default=8768)
    parser.add_argument("--worker-port", type=int, default=8769)
    parser.add_argument(
        "--docker-image",
        help="Explicitly enable the optional Docker provider with a pinned Linux image",
    )
    args = parser.parse_args()
    env = dict(os.environ)
    env.update(
        AI_DEVSECOPS_DATA_DIR=str(args.data_dir.resolve()),
        AI_DEVSECOPS_WORKER_URL=f"http://127.0.0.1:{args.worker_port}",
        AI_DEVSECOPS_WORKER_TOKEN=secrets.token_hex(32),
    )
    if args.docker_image:
        from ai_devsecops.worker.contracts import Contract

        Contract(
            provider="docker",
            image=args.docker_image,
            tests=[{"argv": ["node", "--test"]}],
        )
        env.update(
            AI_DEVSECOPS_ENABLE_DOCKER="1", AI_DEVSECOPS_NODE_IMAGE=args.docker_image
        )
    else:
        env.pop("AI_DEVSECOPS_ENABLE_DOCKER", None)
    children = []
    try:
        for action, port in (("worker", args.worker_port), ("serve", args.web_port)):
            children.append(
                subprocess.Popen(
                    [
                        sys.executable,
                        "-m",
                        "ai_devsecops.cli",
                        action,
                        "--host",
                        "127.0.0.1",
                        "--port",
                        str(port),
                    ],
                    env=env,
                )
            )
        print(
            f"Web: http://127.0.0.1:{args.web_port} | Worker: authenticated loopback",
            flush=True,
        )
        while all(p.poll() is None for p in children):
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        for child in children:
            if child.poll() is None:
                child.terminate()
        for child in children:
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


if __name__ == "__main__":
    main()
