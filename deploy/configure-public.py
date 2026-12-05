#!/usr/bin/env python3
"""Configure the declared single-node TLS ingress after operator choices.

Requires Debian's caddy, nftables and curl. --internal is for VM acceptance,
and never represents a public-CA certificate or an Internet deployment.
"""

import argparse
import json
import os
import re
import subprocess
from pathlib import Path
from urllib.parse import urlsplit


def run(argv, **kwargs):
    return subprocess.run(
        argv, check=True, capture_output=True, text=True, timeout=90, **kwargs
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("origin")
    parser.add_argument("--retention-days", type=int, required=True)
    parser.add_argument("--internal", action="store_true")
    args = parser.parse_args()
    url = urlsplit(args.origin)
    if os.geteuid() != 0 or not 1 <= args.retention_days <= 365:
        raise ValueError("Root and explicit retention of 1–365 days are required")
    if (
        url.scheme != "https"
        or not url.hostname
        or not re.fullmatch(r"[a-z0-9.-]+", url.hostname)
        or url.path not in {"", "/"}
        or url.query
        or url.fragment
        or url.username
        or url.password
    ):
        raise ValueError("A single HTTPS origin is required")
    if args.internal and url.hostname != "localhost":
        raise ValueError("The VM internal-CA test uses localhost")
    if not args.internal and (
        url.hostname == "localhost"
        or "." not in url.hostname
        or url.port not in {None, 443}
    ):
        raise ValueError("Public mode requires a public DNS name on port 443")
    deploy = Path(__file__).resolve().parent
    run(["sh", str(deploy / "enforce-egress.sh")])
    for name in ("ai-devsecops-web", "ai-devsecops-queue"):
        run(["systemctl", "stop", name])
    checks = {}
    prefix = [
        "runuser",
        "-u",
        "ai-devsecops",
        "--",
        "curl",
        "--max-time",
        "20",
        "--silent",
        "--show-error",
        "--output",
        "/dev/null",
        "--write-out",
        "%{http_code}",
    ]
    for host in ("registry.npmjs.org", "pypi.org", "api.github.com"):
        result = run(
            [
                *prefix,
                "--proxy",
                "http://127.0.0.1:8889",
                "--noproxy",
                "",
                "https://" + host,
            ]
        )
        checks["allowed_" + host] = result.stdout in {"200", "301", "302"}
    denied = subprocess.run(
        [*prefix, "--noproxy", "*", "https://1.1.1.1"],
        capture_output=True,
        text=True,
        timeout=25,
        check=False,
    )
    checks["direct_egress_denied"] = denied.returncode != 0
    for host in ("169.254.169.254", "example.com"):
        denied = subprocess.run(
            [
                *prefix,
                "--proxy",
                "http://127.0.0.1:8889",
                "--noproxy",
                "",
                "https://" + host,
            ],
            capture_output=True,
            text=True,
            timeout=25,
            check=False,
        )
        checks["denied_" + host] = denied.returncode != 0 and "403" in denied.stderr
    if not all(checks.values()):
        raise RuntimeError("Egress acceptance failed: " + json.dumps(checks))
    settings = Path("/etc/ai-devsecops/operations.env")
    existing = settings.read_text().splitlines() if settings.exists() else []
    values = {
        "AI_DEVSECOPS_PUBLIC": "1",
        "AI_DEVSECOPS_PUBLIC_URL": args.origin.rstrip("/"),
        "AI_DEVSECOPS_RETENTION_DAYS": str(args.retention_days),
        "AI_DEVSECOPS_QUEUE": "1",
        "AI_DEVSECOPS_EGRESS_ENFORCED": "1",
        "AI_DEVSECOPS_EGRESS_PROXY": "http://127.0.0.1:8889",
        "HTTPS_PROXY": "http://127.0.0.1:8889",
        "HTTP_PROXY": "http://127.0.0.1:8889",
        "NO_PROXY": "127.0.0.1,localhost",
    }
    lines = [line for line in existing if line.split("=", 1)[0] not in values]
    lines.extend(k + "=" + v for k, v in values.items())
    settings.write_text("\n".join(lines) + "\n")
    settings.chmod(0o600)
    site = url.netloc
    config = "{\n servers {\n  timeouts {\n   read_header 10s\n   read_body 120s\n   idle 60s\n  }\n }\n}\n"
    config += site + " {\n" + (" tls internal\n" if args.internal else "")
    config += (
        " request_body {\n  max_size 96MiB\n }\n reverse_proxy 127.0.0.1:8766\n}\n"
    )
    candidate = Path("/etc/caddy/ai-devsecops.Caddyfile")
    candidate.write_text(config)
    run(["caddy", "validate", "--config", str(candidate), "--adapter", "caddyfile"])
    Path("/etc/caddy/Caddyfile").write_text(
        "import /etc/caddy/ai-devsecops.Caddyfile\n"
    )
    run(
        [
            "systemctl",
            "restart",
            "ai-devsecops-worker",
            "ai-devsecops-queue",
            "ai-devsecops-web",
            "caddy",
        ]
    )
    result = {
        "origin": args.origin,
        "retention_days": args.retention_days,
        "tls_mode": "internal_vm_only"
        if args.internal
        else "public_acme_pending_validation",
        "egress": checks,
    }
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
