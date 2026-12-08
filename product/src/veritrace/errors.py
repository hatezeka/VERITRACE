"""Product error taxonomy mapped to uniform, non-revealing HTTP responses."""

from __future__ import annotations


class VeritraceError(Exception):
    status = 500
    code = "INTERNAL_ERROR"
    public_message = "The operation could not be completed."

    def __init__(self, message: str | None = None, *, detail: dict | None = None):
        super().__init__(message or self.public_message)
        self.message = message or self.public_message
        self.detail = detail or {}


class BadRequest(VeritraceError):
    status, code, public_message = 400, "BAD_REQUEST", "The request is invalid."


class Unauthenticated(VeritraceError):
    status, code, public_message = 401, "UNAUTHENTICATED", "Authentication is required."


class NotVisible(VeritraceError):
    """Used for both 'does not exist' and 'exists but not permitted' to avoid discovery."""

    status, code, public_message = 404, "NOT_FOUND", "The resource was not found."


class Forbidden(VeritraceError):
    """Only for operations on resources the caller can already see (e.g. self-approval)."""

    status, code, public_message = 403, "FORBIDDEN", "The operation is not permitted."


class Conflict(VeritraceError):
    status, code, public_message = 409, "CONFLICT", "The request conflicts with existing state."


class PayloadTooLarge(VeritraceError):
    status, code, public_message = 413, "PAYLOAD_TOO_LARGE", "The evidence exceeds the configured size bound."


class UnsupportedMediaType(VeritraceError):
    status, code, public_message = 415, "UNSUPPORTED_MEDIA_TYPE", "The request media type is not supported."


class RateLimited(VeritraceError):
    status, code, public_message = 429, "RATE_LIMITED", "Too many attempts; try again later."


class DependencyUnavailable(VeritraceError):
    status, code, public_message = 503, "DEPENDENCY_UNAVAILABLE", "A required dependency is unavailable."


class StateNotReady(VeritraceError):
    status, code, public_message = 409, "STATE_NOT_READY", "The resource is not in a state that permits this operation."
