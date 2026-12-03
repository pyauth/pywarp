from dataclasses import dataclass
from typing import TypeVar

from cryptography import x509
from cryptography.hazmat import asn1
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa

from .authenticators import AuthenticatorData
from .cose import Algorithms, KeyTypes, MLDSAPublicKeyTypes
from .credentials import Credential
from .exceptions import AttestationError, _signature_errors
from .trust import CertificateTrust, _load_certificate

_FIDO_AAGUID_EXTENSION_OID = x509.ObjectIdentifier("1.3.6.1.4.1.45724.1.1.4")


@_signature_errors()
def verify_certificate_signature(
    certificate: x509.Certificate, *, algorithm: int, signature: bytes, signed_data: bytes
) -> None:
    key = certificate.public_key()
    ec_algorithms: dict[int, tuple[type[ec.EllipticCurve], type[hashes.HashAlgorithm]]] = {
        -7: (ec.SECP256R1, hashes.SHA256),
        -35: (ec.SECP384R1, hashes.SHA384),
        -36: (ec.SECP521R1, hashes.SHA512),
    }
    if isinstance(key, ec.EllipticCurvePublicKey) and algorithm in ec_algorithms:
        curve, digest = ec_algorithms[algorithm]
        if not isinstance(key.curve, curve):
            raise AttestationError("Attestation curve does not match the algorithm")
        key.verify(signature, signed_data, ec.ECDSA(digest()))
    elif isinstance(key, rsa.RSAPublicKey) and algorithm in (-257, -258, -259, -37, -38, -39):
        rsa_hashes: dict[int, type[hashes.HashAlgorithm]] = {
            -257: hashes.SHA256,
            -258: hashes.SHA384,
            -259: hashes.SHA512,
            -37: hashes.SHA256,
            -38: hashes.SHA384,
            -39: hashes.SHA512,
        }
        rsa_digest = rsa_hashes[algorithm]()
        scheme = (
            padding.PSS(padding.MGF1(rsa_digest), rsa_digest.digest_size)
            if algorithm in (-37, -38, -39)
            else padding.PKCS1v15()
        )
        key.verify(signature, signed_data, scheme, rsa_digest)
    elif isinstance(key, ed25519.Ed25519PublicKey) and algorithm in (-8, -19):
        key.verify(signature, signed_data)
    elif isinstance(key, ed448.Ed448PublicKey) and algorithm == -53:
        key.verify(signature, signed_data)
    elif algorithm in MLDSAPublicKeyTypes and isinstance(key, MLDSAPublicKeyTypes[algorithm]):
        key.verify(signature, signed_data)
    else:
        raise AttestationError("Unsupported attestation algorithm for the certificate key")


def certificate_path(statement: dict[str, object]) -> list[x509.Certificate]:
    path = statement.get("x5c")
    if not isinstance(path, list) or not path or not all(isinstance(cert, bytes) for cert in path):
        raise AttestationError("Missing attestation certificate path")
    return [_load_certificate(cert) for cert in path]


_T = TypeVar("_T")


def _decode_extension(schema: type[_T], *, data: bytes) -> _T:
    try:
        return asn1.decode_der(schema, data)
    except ValueError as exc:
        raise AttestationError("Invalid DER attestation extension") from exc


def validate_aaguid(certificate: x509.Certificate, *, aaguid: bytes | None) -> None:
    try:
        extension = certificate.extensions.get_extension_for_oid(_FIDO_AAGUID_EXTENSION_OID)
    except x509.ExtensionNotFound:
        return
    if extension.critical or not isinstance(extension.value, x509.UnrecognizedExtension):
        raise AttestationError("Invalid attestation AAGUID extension")
    if _decode_extension(bytes, data=extension.value.value) != aaguid:
        raise AttestationError("The attestation certificate AAGUID differs from the authenticator AAGUID")


def verify_packed(
    statement: dict[str, object],
    *,
    auth_data: AuthenticatorData,
    client_data_hash: bytes,
    allow_self: bool,
    trust: CertificateTrust | None,
) -> Credential:
    credential = auth_data.credential
    algorithm, signature = statement.get("alg"), statement.get("sig")
    if credential is None or type(algorithm) is not int or not isinstance(signature, bytes):
        raise AttestationError("Invalid packed attestation statement")
    data = auth_data.raw_auth_data + client_data_hash
    if "x5c" not in statement:
        if not allow_self or statement.keys() != {"alg", "sig"} or credential.public_key.algorithm != algorithm:
            raise AttestationError("Invalid or disallowed self attestation")
        credential.verify(signature, signed_data=data)
        return credential
    if trust is None or statement.keys() != {"alg", "sig", "x5c"}:
        raise AttestationError("Invalid or untrusted packed attestation")
    chain = certificate_path(statement)
    certificate = chain[0]
    subject = certificate.subject
    if certificate.version != x509.Version.v3 or any(
        not subject.get_attributes_for_oid(oid)
        for oid in (x509.NameOID.COUNTRY_NAME, x509.NameOID.ORGANIZATION_NAME, x509.NameOID.COMMON_NAME)
    ):
        raise AttestationError("Invalid packed attestation certificate subject or version")
    units = subject.get_attributes_for_oid(x509.NameOID.ORGANIZATIONAL_UNIT_NAME)
    if len(units) != 1 or units[0].value != "Authenticator Attestation":
        raise AttestationError("Invalid packed attestation organizational unit")
    try:
        ca = certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound as exc:
        raise AttestationError("Missing packed attestation basic constraints") from exc
    if ca:
        raise AttestationError("A packed attestation leaf cannot be a CA")
    validate_aaguid(certificate, aaguid=auth_data.aaguid)
    verify_certificate_signature(certificate, algorithm=algorithm, signature=signature, signed_data=data)
    trust.verify(chain)
    return credential


@dataclass(frozen=True)
class ValidatedAttestation:
    type: str
    trust_path: tuple[x509.Certificate, ...]
    credential: Credential


class AttestationStatement:
    validated_attestation = ValidatedAttestation


class FIDOU2FAttestationStatement(AttestationStatement):
    def __init__(self, att_stmt: dict[str, object], *, trust: CertificateTrust) -> None:
        self.att_stmt = att_stmt
        self.trust = trust
        if (
            set(att_stmt) != {"x5c", "sig"}
            or not isinstance(att_stmt["x5c"], list)
            or len(att_stmt["x5c"]) != 1
            or not isinstance(att_stmt["x5c"][0], bytes)
            or not isinstance(att_stmt["sig"], bytes)
        ):
            raise AttestationError("U2F attestation requires a single certificate")
        der_cert = att_stmt["x5c"][0]
        self.att_cert = _load_certificate(der_cert)
        public_key = self.att_cert.public_key()
        if not isinstance(public_key, ec.EllipticCurvePublicKey) or not isinstance(public_key.curve, ec.SECP256R1):
            raise AttestationError("The U2F attestation certificate must contain a P-256 public key")
        self.cert_public_key = public_key
        self.signature = att_stmt["sig"]

    def validate(
        self, authenticator_data: AuthenticatorData, *, rp_id_hash: bytes, client_data_hash: bytes
    ) -> ValidatedAttestation:
        # See https://www.w3.org/TR/webauthn-3/#sctn-fido-u2f-attestation, "Verification procedure"
        credential = authenticator_data.credential
        if credential is None or credential.id is None:
            raise AttestationError("Missing attested credential or credential ID")
        key = credential.public_key
        if key.key_type != KeyTypes.EC2 or key.algorithm != Algorithms.ES256 or key.ec_id != 1:
            raise AttestationError("U2F credentials require an ES256 key on P-256")
        if len(credential.public_key.x) != 32 or len(credential.public_key.y) != 32:
            raise AttestationError("U2F public key coordinates must each be 32 bytes")
        public_key_u2f = b"\x04" + credential.public_key.x + credential.public_key.y
        verification_data = b"\x00" + rp_id_hash + client_data_hash + credential.id + public_key_u2f
        with _signature_errors():
            self.cert_public_key.verify(self.signature, verification_data, ec.ECDSA(hashes.SHA256()))
        chain = self.trust.verify([self.att_cert])
        return self.validated_attestation(type="Basic", trust_path=tuple(chain), credential=credential)
