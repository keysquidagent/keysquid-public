"""Errors raised by the Keysquid SDK."""


class KeysquidError(Exception):
    """``status`` is the agent's HTTP status (0 for network errors and timeouts)."""

    def __init__(self, message: str, status: int = 0, retryable: bool = False):
        super().__init__(message)
        self.status = status
        self.retryable = retryable


class KeysquidAuthError(KeysquidError):
    """Login was refused (401/403 from an auth endpoint)."""

    def __init__(self, message: str, status: int):
        super().__init__(message, status, False)
