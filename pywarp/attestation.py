from dataclasses import KW_ONLY, dataclass
from typing import TypedDict

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from .authenticators import AuthenticatorData
from .cose import Algorithms, KeyTypes
from .credentials import Credential
from .exceptions import VerificationError
from .trust import CertificateTrust


@dataclass(frozen=True)
class ValidatedAttestation:
    type: str
    _: KW_ONLY
    trust_path: tuple[x509.Certificate, ...]
    credential: Credential


class _U2FStatement(TypedDict):
    x5c: list[bytes]
    sig: bytes


class AttestationStatement:
    validated_attestation = ValidatedAttestation


class TPMAttestationStatement(AttestationStatement):
    def __init__(self) -> None:
        raise NotImplementedError()


class FIDOU2FAttestationStatement(AttestationStatement):
    def __init__(self, att_stmt: _U2FStatement, *, trust: CertificateTrust) -> None:
        self.att_stmt = att_stmt
        self.trust = trust
        if (
            set(att_stmt) != {"x5c", "sig"}
            or not isinstance(att_stmt["x5c"], list)
            or len(att_stmt["x5c"]) != 1
            or not isinstance(att_stmt["x5c"][0], bytes)
            or not isinstance(att_stmt["sig"], bytes)
        ):
            raise VerificationError("U2F attestation requires a single certificate")
        der_cert = att_stmt["x5c"][0]
        self.att_cert = x509.load_der_x509_certificate(der_cert)
        public_key = self.att_cert.public_key()
        if not isinstance(public_key, ec.EllipticCurvePublicKey) or not isinstance(public_key.curve, ec.SECP256R1):
            raise VerificationError("The U2F attestation certificate must contain a P-256 public key")
        self.cert_public_key = public_key
        self.signature = att_stmt["sig"]

    def validate(
        self, authenticator_data: AuthenticatorData, *, rp_id_hash: bytes, client_data_hash: bytes
    ) -> ValidatedAttestation:
        # See https://www.w3.org/TR/webauthn-3/#sctn-fido-u2f-attestation, "Verification procedure"
        credential = authenticator_data.credential
        if credential is None or credential.id is None:
            raise VerificationError("Missing attested credential or credential ID")
        key = credential.public_key
        if key.key_type != KeyTypes.EC2 or key.algorithm != Algorithms.ES256 or key.ec_id != 1:
            raise VerificationError("U2F credentials require an ES256 key on P-256")
        if len(credential.public_key.x) != 32 or len(credential.public_key.y) != 32:
            raise VerificationError("U2F public key coordinates must each be 32 bytes")
        public_key_u2f = b"\x04" + credential.public_key.x + credential.public_key.y
        verification_data = b"\x00" + rp_id_hash + client_data_hash + credential.id + public_key_u2f
        self.cert_public_key.verify(self.signature, verification_data, ec.ECDSA(hashes.SHA256()))
        chain = self.trust.verify([self.att_cert])
        return self.validated_attestation(type="Basic", trust_path=tuple(chain), credential=credential)
