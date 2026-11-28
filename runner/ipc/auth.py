"""Constant-time role authentication for broker UDS IPC."""

from dataclasses import dataclass
import hmac
from typing import Literal

Role = Literal["worker", "operator", "stop_relay"]


class AuthError(Exception):
    """Raised on missing/malformed credentials (401) or wrong role (403)."""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


@dataclass(frozen=True)
class BrokerCredentials:
    """Distinct role credentials; never log or echo."""

    worker_token: str
    operator_token: str
    stop_relay_token: str

    def __post_init__(self) -> None:
        tokens = (self.worker_token, self.operator_token, self.stop_relay_token)
        if any(not isinstance(t, str) or len(t) < 16 for t in tokens):
            raise ValueError("all role credentials must be nonempty strings (>=16 chars)")
        if len(set(tokens)) != 3:
            raise ValueError("worker, operator, and stop_relay tokens must be distinct")

    def authenticate(self, auth_headers: list[str]) -> Role:
        """Strictly parse single Bearer Authorization header and match role in constant time."""
        if len(auth_headers) != 1:
            raise AuthError(401, "AUTH_REQUIRED", "authentication required")
        raw = auth_headers[0]
        if not raw.startswith("Bearer "):
            raise AuthError(401, "AUTH_REQUIRED", "invalid authorization scheme")
        token = raw[len("Bearer ") :]
        if not token or any(ch.isspace() for ch in token):
            raise AuthError(401, "AUTH_REQUIRED", "malformed bearer credential")

        matched: Role | None = None
        for role, expected in (
            ("worker", self.worker_token),
            ("operator", self.operator_token),
            ("stop_relay", self.stop_relay_token),
        ):
            if hmac.compare_digest(token.encode("utf-8"), expected.encode("utf-8")):
                matched = role  # continue checking all entries for uniform timing
        if matched is None:
            raise AuthError(401, "AUTH_REQUIRED", "invalid bearer credential")
        return matched


def require_role(auth_headers: list[str], creds: BrokerCredentials, allowed: frozenset[Role]) -> Role:
    """Authenticate caller and enforce exact role allowlist before revealing state."""
    role = creds.authenticate(auth_headers)
    if role not in allowed:
        raise AuthError(403, "NOT_ALLOWED", "role not permitted for route")
    return role
