"""Public exceptions; messages must not contain provider credentials."""

class FixpleskError(Exception):
    """An expected, actionable failure."""

class ConfigurationError(FixpleskError):
    pass

class AuthorizationError(FixpleskError):
    pass

class CapabilityError(FixpleskError):
    pass

class CollectionError(FixpleskError):
    pass

class RuleError(FixpleskError):
    pass

class ExecutionError(FixpleskError):
    pass

class TransportError(FixpleskError):
    pass

class PrivacyError(FixpleskError):
    """Outbound privacy policy failed; do not send or retry raw input."""
