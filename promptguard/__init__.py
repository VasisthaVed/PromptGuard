"""
PromptGuard — programmatic API for prompt-injection screening.

Run from the repository root (or with the project root on ``PYTHONPATH``).

Example::

    from promptguard import GuardEngine

    engine = GuardEngine()
    result = engine.scan(user_message, session_id=f\"user:{user_id}\", no_advice=True)
    if result.should_block:
        raise PermissionError(\"blocked\")
"""

from engine import GuardEngine, GuardResult

__version__ = "1.2.0"
__all__ = ["GuardEngine", "GuardResult", "__version__"]
