"""Exception types used across the package."""


class PqVaultError(Exception):
    """Base class for every error this package raises on purpose."""


class KemError(PqVaultError):
    """Key encapsulation failed: bad input, wrong key, or tampered ciphertext."""


class SealError(KemError):
    """A sealed blob could not be opened (wrong key, wrong AAD, or tampering)."""


class SignatureError(PqVaultError):
    """A signature was malformed or did not verify."""


class TokenError(PqVaultError):
    """A token was malformed, expired, revoked, or signed by an unknown key."""


class ScopeError(TokenError):
    """The token is valid but does not carry a scope the route requires."""


class VaultLocked(PqVaultError):
    """The vault has not been unlocked yet."""


class VaultAuthError(PqVaultError):
    """Wrong password, or the wrapped master key failed authentication."""


class SecretNotFound(PqVaultError):
    """No secret is stored under that name."""
