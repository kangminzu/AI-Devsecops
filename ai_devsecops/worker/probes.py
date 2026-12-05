import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request

from ..analysis.common import sha
from ..analysis.process import _Capture, _drain, _terminate_group


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class ContainerProbes:
    @staticmethod
    def _port():
        try:
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                return listener.getsockname()[1]
        except PermissionError as exc:
            raise ValueError(
                "SETUP_REQUIRED: host denied local socket binding (EPERM); "
                "start the Native app from a terminal with local network permission"
            ) from exc

    def serve(self, command, probes, environment=None):
        process = subprocess.Popen(
            self.command(command["argv"]),
            cwd=self.project
            if command.get("cwd", ".") == "."
            else self.project / command["cwd"],
            env=self.environment(environment),
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        stdout, stderr = _Capture(100000), _Capture(20000)
        readers = [
            threading.Thread(target=_drain, args=(stream, capture), daemon=True)
            for stream, capture in ((process.stdout, stdout), (process.stderr, stderr))
        ]
        for reader in readers:
            reader.start()
        observations = []
        deadline = time.monotonic() + min(command.get("timeout_seconds", 30), 1800)
        try:
            for probe in probes:
                observation = None
                while time.monotonic() < deadline:
                    if self.cancel_event and self.cancel_event.is_set():
                        raise ValueError("Workspace HTTP verification cancelled")
                    try:
                        observation = self.visit(probe)
                        break
                    except (OSError, urllib.error.URLError):
                        if process.poll() is not None:
                            break
                        time.sleep(0.1)
                observations.append(
                    observation
                    or {
                        "path": probe["path"],
                        "passed": False,
                        "error": "service_not_ready",
                    }
                )
        finally:
            _terminate_group(process)
            process.wait(timeout=3)
            for reader in readers:
                reader.join(timeout=2)
        return {
            "passed": all(row["passed"] for row in observations),
            "visits": observations,
            "stdout": stdout.text(),
            "stderr": stderr.text(),
            "process_reaped": True,
        }

    def visit(self, probe):
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), NoRedirect()
        )
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.port}" + probe["path"]
        )
        try:
            response = opener.open(request, timeout=2)
        except urllib.error.HTTPError as exc:
            response = exc
        with response:
            body = response.read(1024**2).decode("utf-8", "replace")
            return {
                "path": probe["path"],
                "status": response.status,
                "passed": response.status == probe["status"]
                and (
                    probe.get("body_contains") is None or probe["body_contains"] in body
                ),
                "body_sha256": sha(body.encode()),
                "transport": "scoped_loopback_tcp",
            }
