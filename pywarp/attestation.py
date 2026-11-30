from dataclasses import KW_ONLY, dataclass
from typing import TypedDict

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from .authenticators import AuthenticatorData
from .cose import Algorithms, KeyTypes
from .credentials import Credential
from .exceptions import VerificationError
from .fido.metadata import FIDOMetadataClient


@dataclass(frozen=True)
class ValidatedAttestation:
    type: str
    _: KW_ONLY
    trust_path: str
    credential: Credential


class _U2FStatement(TypedDict):
    x5c: list[bytes]
    sig: bytes


class AttestationStatement:
    validated_attestation = ValidatedAttestation


class TPMAttestationStatement(AttestationStatement):
    def __init__(self) -> None:
        raise NotImplementedError()


class FIDOU2FAttestationStatement(AttestationStatement, FIDOMetadataClient):
    def __init__(self, att_stmt: _U2FStatement) -> None:
        self.att_stmt = att_stmt
        if len(self.att_stmt["x5c"]) != 1:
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
        key_id = x509.SubjectKeyIdentifier.from_public_key(self.cert_public_key).digest.hex()
        att_root_cert_chain = self.metadata_for_key_id(key_id)["attestationRootCertificates"]

        # TODO: implement full cert chain validation
        # See https://cryptography.io/en/latest/x509/reference/#cryptography.x509.Certificate.tbs_certificate_bytes
        # See https://github.com/pyca/cryptography/issues/2381
        # See https://github.com/wbond/certvalidator
        if len(att_root_cert_chain) != 1:
            raise VerificationError("Expected a single attestation root certificate")
        att_root_cert = x509.load_der_x509_certificate(att_root_cert_chain[0].encode())
        root_public_key = att_root_cert.public_key()
        signature_hash_algorithm = self.att_cert.signature_hash_algorithm
        if not isinstance(root_public_key, rsa.RSAPublicKey) or signature_hash_algorithm is None:
            raise VerificationError("Expected an RSA-signed attestation certificate")
        root_public_key.verify(
            self.att_cert.signature,
            self.att_cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            signature_hash_algorithm,
        )
        return self.validated_attestation(type="Basic", trust_path="x5c", credential=credential)
