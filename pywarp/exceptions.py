from collections.abc import Iterator
from contextlib import contextmanager

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm


class VerificationError(ValueError):
    """A WebAuthn verification check failed."""


class ClientDataError(VerificationError):
    """The signed client data is invalid for this ceremony."""


class ChallengeError(VerificationError):
    """The ceremony challenge is invalid or no longer usable."""


class AuthenticatorDataError(VerificationError):
    """The authenticator data is malformed or fails a ceremony check."""


class CredentialError(VerificationError):
    """The credential key or its account binding is invalid."""


class AttestationError(VerificationError):
    """The attestation object or its statement is invalid."""


class SignatureVerificationError(VerificationError):
    """A cryptographic signature failed verification."""


class CertificateTrustError(VerificationError):
    """A certificate is invalid or its trust path cannot be verified."""


class MetadataVerificationError(VerificationError):
    """The FIDO metadata document failed validation."""


class ExtensionVerificationError(VerificationError):
    """The WebAuthn extension output is invalid."""


@contextmanager
def _signature_errors() -> Iterator[None]:
    try:
        yield
    except (InvalidSignature, UnsupportedAlgorithm) as exc:
        raise SignatureVerificationError("Invalid or unsupported signature") from exc
