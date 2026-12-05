"""Cancelable, bounded child-process execution for trusted worker adapters.

Adapters pass fixed argument vectors to this helper.  It never invokes a shell,
and cancellation or timeout terminates the entire child process group.
"""

from __future__ import annotations

import os
import signal
import subprocess
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from ..execution import current_event


@dataclass(frozen=True)
class ProcessResult:
    args: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str

    @property
    def argv(self) -> tuple[str, ...]:
        """Compatibility alias for audit-oriented callers."""
        return self.args


class ProcessExecutionError(RuntimeError):
    def __init__(self, message: str, result: ProcessResult):
        super().__init__(message)
        self.result = result


class ExecutionCancelled(ProcessExecutionError):
    """The worker lost authorization or received a cancellation request."""


class ExecutionTimedOut(ProcessExecutionError):
    """The caller's bounded execution time elapsed."""


class _Capture:
    def __init__(self, limit: int):
        self.limit = limit
        self.value = bytearray()
        self.lock = threading.Lock()

    def append(self, chunk: bytes) -> None:
        with self.lock:
            self.value.extend(chunk)
            if len(self.value) > self.limit:
                del self.value[: len(self.value) - self.limit]

    def text(self) -> str:
        with self.lock:
            return bytes(self.value).decode("utf-8", errors="replace")


def _drain(stream, capture: _Capture) -> None:
    try:
        while chunk := stream.read(65536):
            capture.append(chunk)
    finally:
        stream.close()


def _write_stdin(stream, payload: bytes) -> None:
    """Feed private stdin without blocking the cancellation/deadline loop.

    A target may never read stdin.  Broken-pipe errors are expected when the
    child exits or is terminated before consuming the optional private input;
    its exit status remains the authoritative command result.
    """
    try:
        stream.write(payload)
        stream.flush()
    except (BrokenPipeError, OSError, ValueError):
        pass
    finally:
        try:
            stream.close()
        except OSError:
            pass


def _terminate_group(
    process: subprocess.Popen[bytes], grace_seconds: float = 3.0
) -> None:
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    deadline = time.monotonic() + grace_seconds
    while time.monotonic() < deadline:
        process.poll()
        try:
            os.killpg(process.pid, 0)
        except ProcessLookupError:
            return
        time.sleep(0.05)
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def run_process(
    argv: Sequence[str],
    *,
    cwd: Path | str | None = None,
    timeout_seconds: float = 60.0,
    cancel_event: threading.Event | None = None,
    input_data: str | None = None,
    stdout_limit: int = 200_000,
    stderr_limit: int = 20_000,
    env: Mapping[str, str] | None = None,
) -> ProcessResult:
    """Run a fixed command vector, terminating it on timeout or cancellation.

    Output pipes are continuously drained, but only their final bounded tails
    are retained.  The returned command is therefore suitable for audit logs
    without allowing a verbose child process to exhaust worker memory.
    """
    if cancel_event is None:
        cancel_event = current_event.get()
    command = tuple(argv)
    if not command or any(not isinstance(part, str) or not part for part in command):
        raise ValueError("argv must be a non-empty sequence of non-empty strings")
    if timeout_seconds <= 0 or stdout_limit < 0 or stderr_limit < 0:
        raise ValueError("execution limits must be positive")
    directory = str(Path(cwd)) if cwd is not None else None
    if input_data is not None and (
        not isinstance(input_data, str) or len(input_data.encode()) > 65536
    ):
        raise ValueError("input_data must be a string of at most 64 KiB")
    # Do not spawn a child merely to terminate it when the worker has already
    # lost its lease or received a cancellation request.
    if cancel_event is not None and cancel_event.is_set():
        raise ExecutionCancelled(
            "Child process cancelled before start",
            ProcessResult(command, 125, "", "Execution cancelled before process start"),
        )
    process = subprocess.Popen(
        command,
        cwd=directory,
        stdin=subprocess.PIPE if input_data is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        start_new_session=True,
        **({"env": dict(env)} if env is not None else {}),
    )
    assert process.stdout is not None and process.stderr is not None
    stdout, stderr = _Capture(stdout_limit), _Capture(stderr_limit)
    readers = [
        threading.Thread(target=_drain, args=(process.stdout, stdout), daemon=True),
        threading.Thread(target=_drain, args=(process.stderr, stderr), daemon=True),
    ]
    for reader in readers:
        reader.start()
    writer = None
    if input_data is not None:
        assert process.stdin is not None
        writer = threading.Thread(
            target=_write_stdin,
            args=(process.stdin, input_data.encode()),
            daemon=True,
        )
        writer.start()
    deadline = time.monotonic() + timeout_seconds
    cancelled = timed_out = group_terminated = False
    try:
        while process.poll() is None:
            if cancel_event is not None and cancel_event.is_set():
                cancelled = True
                _terminate_group(process)
                group_terminated = True
                break
            if time.monotonic() >= deadline:
                timed_out = True
                _terminate_group(process)
                group_terminated = True
                break
            time.sleep(0.05)
        process.wait(timeout=1)
    finally:
        # The leader may have exited while a descendant still owns our pipes.
        # No adapter child is allowed to outlive this bounded invocation.
        if not group_terminated:
            _terminate_group(process, grace_seconds=0)
        process.wait(timeout=1)
        for reader in readers:
            reader.join(timeout=1)
        if writer is not None:
            writer.join(timeout=0.2)
            if writer.is_alive():
                # The child is already reaped or being terminated above.  Close
                # its pipe to wake an exceptional platform-level blocked write.
                try:
                    process.stdin.close()
                except (OSError, ValueError):
                    pass
                writer.join(timeout=0.8)
    result = ProcessResult(
        command,
        process.returncode if process.returncode is not None else 124,
        stdout.text(),
        stderr.text(),
    )
    if cancelled:
        raise ExecutionCancelled("Child process cancelled", result)
    if timed_out:
        raise ExecutionTimedOut("Child process timed out", result)
    return result
