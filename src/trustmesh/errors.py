"""Exception types. Anything derived from :class:`SecurityError` means "refuse"."""


class SecurityError(Exception):
    """A security check failed. ``code`` is a stable, machine-readable reason."""

    def __init__(self, code: str, message: str = ""):
        super().__init__(message or code)
        self.code = code


class DecodeError(SecurityError):
    """Untrusted bytes did not have the one encoding that TrustMesh accepts."""

    def __init__(self, message: str):
        super().__init__("decode.malformed", message)
