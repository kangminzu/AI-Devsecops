"""Cooperative cancellation shared by the queue, adapters and Worker.

Cleanup is deliberately shielded: stopping a job must still stop its units and
unmount its disk. Context variables also propagate through LangGraph tasks.
"""

from contextlib import contextmanager
from contextvars import ContextVar

current_event = ContextVar("execution_cancel_event", default=None)
current_id = ContextVar("execution_id", default=None)


@contextmanager
def execution(event, identity=None):
    token = current_event.set(event)
    identifier = current_id.set(identity)
    try:
        yield
    finally:
        current_id.reset(identifier)
        current_event.reset(token)


@contextmanager
def cleanup():
    token = current_event.set(None)
    try:
        yield
    finally:
        current_event.reset(token)


def checkpoint():
    event = current_event.get()
    if event is not None and event.is_set():
        raise RuntimeError("작업이 취소됐습니다.")
