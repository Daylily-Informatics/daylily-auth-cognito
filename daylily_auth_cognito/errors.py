"""Public failures. No HTTP framework or credential values in these errors."""


class AuthError(Exception):
    """Authentication operation failed."""


class InvalidCredentials(AuthError):
    """Invalid or expired evidence, including an invalid login transaction."""


class AccessDenied(AuthError):
    """Authenticated but lacks a required scope or grant."""


class Unavailable(AuthError):
    """Provider or application storage unavailable."""
