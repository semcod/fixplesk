"""Public exceptions with stable machine-readable error codes."""


class FixpleskError(Exception):
    """An expected, actionable failure."""

    error_code = "FIXPLESK-ERR-000"

    def __init__(self, message: str = "", *, error_code: str | None = None):
        super().__init__(message)
        if error_code is not None:
            self.error_code = error_code


class ConfigurationError(FixpleskError):
    error_code = "FIXPLESK-CFG-001"


class AuthorizationError(FixpleskError):
    error_code = "FIXPLESK-AUTH-001"


class CapabilityError(FixpleskError):
    error_code = "FIXPLESK-CAP-001"


class CollectionError(FixpleskError):
    error_code = "FIXPLESK-COL-001"


class RuleError(FixpleskError):
    error_code = "FIXPLESK-RULE-001"


class ExecutionError(FixpleskError):
    error_code = "FIXPLESK-EXEC-001"


class TransportError(FixpleskError):
    error_code = "FIXPLESK-TRN-001"


class PrivacyError(FixpleskError):
    """Outbound privacy policy failed; do not send or retry raw input."""

    error_code = "FIXPLESK-PRIV-001"
