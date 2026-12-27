class SSHKeysmithError(Exception):
    """Base application error."""


class KeyAlreadyExistsError(SSHKeysmithError):
    """Raised when a key would be overwritten."""


class InvalidKeyNameError(SSHKeysmithError):
    """Raised when a key name is unsafe."""


class KeyNotFoundError(SSHKeysmithError):
    """Raised when a requested key does not exist."""
