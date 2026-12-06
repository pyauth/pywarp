# mypy: implicit-reexport
"""
See https://www.w3.org/TR/webauthn-3/#sctn-api
"""

from .attestation import FIDOU2FAttestationStatement
from .credentials import Credential
from .exceptions import (
    AttestationError,
    AuthenticatorDataError,
    CertificateTrustError,
    ChallengeError,
    ClientDataError,
    CredentialError,
    ExtensionVerificationError,
    MetadataVerificationError,
    SignatureVerificationError,
    VerificationError,
)
from .prf import PRFInputs, PRFOutputs, PRFValues
from .rp import AuthenticationOptions, CredentialIdentity, RegistrationOptions, RelyingPartyManager
from .trust import CertificateTrust
