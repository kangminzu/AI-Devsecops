import os
import signal
import subprocess
import sys
import threading
import time

import pytest

from ai_devsecops.analysis.process import (
    ExecutionCancelled,
    ExecutionTimedOut,
    run_process,
)


@pytest.mark.parametrize("ending", ["parent_exit", "cancel", "timeout"])
def test_invocation_reaps_sigterm_resistant_descendant(tmp_path, ending):
    heartbeat = tmp_path / "heartbeat"
    child = (
        "import signal,time; from pathlib import Path; signal.signal(signal.SIGTERM,signal.SIG_IGN); print('READY',flush=True); p=Path("
        + repr(str(heartbeat))
        + ");\nwhile True: p.write_text(str(time.monotonic())); time.sleep(0.05)"
    )
    parent = (
        "import subprocess,sys,time; child=subprocess.Popen([sys.executable,'-c',"
        + repr(child)
        + "],stdout=subprocess.PIPE); assert child.stdout.readline()==b'READY\\n'; print(child.pid,flush=True); "
        + ("sys.exit(0)" if ending == "parent_exit" else "time.sleep(30)")
    )
    cancel = threading.Event()
    timer = threading.Timer(0.6, cancel.set) if ending == "cancel" else None
    if timer:
        timer.start()
    pid = None
    try:
        if ending == "parent_exit":
            result = run_process([sys.executable, "-c", parent], timeout_seconds=5)
            assert result.returncode == 0
        else:
            with pytest.raises(
                ExecutionCancelled if timer else ExecutionTimedOut
            ) as stopped:
                run_process(
                    [sys.executable, "-c", parent],
                    cancel_event=cancel,
                    timeout_seconds=5 if timer else 0.6,
                )
            result = stopped.value.result
        pid = int(result.stdout.strip())
        before = heartbeat.read_text()
        time.sleep(0.2)
        assert heartbeat.read_text() == before, (
            "Descendant continued after invocation returned"
        )
        status = subprocess.run(
            ["ps", "-o", "stat=", "-p", str(pid)],
            text=True,
            capture_output=True,
            check=False,
        ).stdout.strip()
        assert not status or status.startswith("Z"), status
    finally:
        if timer:
            timer.cancel()
        if pid:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
