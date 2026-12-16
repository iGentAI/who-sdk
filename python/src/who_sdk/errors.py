from __future__ import annotations

from typing import Any


class WhoError(Exception):
    """Structured error raised by the Who SDK."""

    def __init__(
        self,
        message: str,
        code: str = "WHO_ERROR",
        status: int | None = None,
        payload: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.status = status
        self.payload = payload or {}
