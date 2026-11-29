"""WebAuthn Level 3 §8.3 verification for TPM 2.0 RSA and NIST EC signing keys."""

import hashlib
import re
from io import BytesIO

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.x509.oid import ObjectIdentifier

from .attestation import validate_aaguid, verify_certificate_signature
from .authenticators import AuthenticatorData
from .credentials import CredentialPublicKey
from .exceptions import VerificationError

# TCG TPM 2.0 Library, Part 2: TPM_ALG_ID, TPM_ECC_CURVE, TPMS_ATTEST and TPMT_PUBLIC.
_RSA = 0x0001
_NULL = 0x0010
_RSASSA = 0x0014
_RSAPSS = 0x0016
_ECDSA = 0x0018
_ECC = 0x0023
_HASH_NAMES = {0x000B: "sha256", 0x000C: "sha384", 0x000D: "sha512"}
_SIGNATURE_SCHEMES = {
    -7: (_ECDSA, 0x000B),
    -35: (_ECDSA, 0x000C),
    -36: (_ECDSA, 0x000D),
    -257: (_RSASSA, 0x000B),
    -258: (_RSASSA, 0x000C),
    -259: (_RSASSA, 0x000D),
    -37: (_RSAPSS, 0x000B),
    -38: (_RSAPSS, 0x000C),
    -39: (_RSAPSS, 0x000D),
}
_ECC_CURVES = {0x0003: ec.SECP256R1, 0x0004: ec.SECP384R1, 0x0005: ec.SECP521R1}
_AIK_CERTIFICATE = ObjectIdentifier("2.23.133.8.3")
_TPM_MANUFACTURER = ObjectIdentifier("2.23.133.2.1")
_TPM_MODEL = ObjectIdentifier("2.23.133.2.2")
_TPM_VERSION = ObjectIdentifier("2.23.133.2.3")


class _TPMBuffer(BytesIO):
    """Read the fixed-width integers and uint16-sized byte fields in WebAuthn TPM statements."""

    def __init__(self, data: bytes) -> None:
        if len(data) > 0xFFFF:
            raise VerificationError("TPM structure exceeds its wire size limit")
        super().__init__(data)

    def take(self, count: int) -> bytes:
        value = self.read(count)
        if len(value) != count:
            raise VerificationError("Truncated TPM structure")
        return value

    def u16(self) -> int:
        return int.from_bytes(self.take(2), "big")

    def u32(self) -> int:
        return int.from_bytes(self.take(4), "big")

    def sized_bytes(self) -> bytes:
        return self.take(self.u16())

    def finish(self) -> None:
        if self.read(1):
            raise VerificationError("Unexpected trailing TPM data")


def _credential_name(pub_area: bytes, *, credential_key: CredentialPublicKey) -> bytes:
    area = _TPMBuffer(pub_area)
    key_type, name_alg = area.u16(), area.u16()
    if name_alg not in _HASH_NAMES:
        raise VerificationError("Unsupported TPM public name algorithm")
    attributes = area.u32()
    if not attributes & (1 << 18):  # TPMA_OBJECT.sign
        raise VerificationError("TPM credential is not a signing key")
    name_hash = hashlib.new(_HASH_NAMES[name_alg], pub_area)
    if len(area.sized_bytes()) not in (0, name_hash.digest_size):
        raise VerificationError("Invalid TPM authorization policy digest")
    key = credential_key.cryptography_key
    if area.u16() != _NULL:
        raise VerificationError("Unsupported TPM symmetric signing-key parameters")
    scheme = area.u16()
    if scheme != _NULL and _SIGNATURE_SCHEMES.get(credential_key.algorithm) != (scheme, area.u16()):
        raise VerificationError("TPM signing scheme differs from the credential algorithm")
    if key_type == _RSA and isinstance(key, rsa.RSAPublicKey):
        bits, exponent = area.u16(), area.u32()
        modulus = area.sized_bytes()
        numbers = key.public_numbers()
        if (
            bits != key.key_size
            or len(modulus) != (bits + 7) // 8
            or (exponent or 65537) != numbers.e
            or int.from_bytes(modulus, "big") != numbers.n
        ):
            raise VerificationError("TPM RSA public key differs from the credential")
    elif key_type == _ECC and isinstance(key, ec.EllipticCurvePublicKey):
        curve = _ECC_CURVES.get(area.u16())
        if curve is None or not isinstance(key.curve, curve) or area.u16() != _NULL:
            raise VerificationError("Invalid TPM EC signing-key parameters")
        x, y = area.sized_bytes(), area.sized_bytes()
        numbers_ec = key.public_numbers()
        size = (key.key_size + 7) // 8
        if not (0 < len(x) <= size and 0 < len(y) <= size):
            raise VerificationError("Invalid TPM EC coordinate size")
        if int.from_bytes(x, "big") != numbers_ec.x or int.from_bytes(y, "big") != numbers_ec.y:
            raise VerificationError("TPM EC public key differs from the credential")
    else:
        raise VerificationError("TPM key type differs from the credential or is unsupported")
    area.finish()
    return name_alg.to_bytes(2, "big") + name_hash.digest()


def _verify_cert_info(cert_info: bytes, *, expected_digest: bytes, expected_name: bytes) -> None:
    info = _TPMBuffer(cert_info)
    if info.u32() != 0xFF544347 or info.u16() != 0x8017:  # TPM_GENERATED_VALUE, TPM_ST_ATTEST_CERTIFY
        raise VerificationError("Expected a TPM certify attestation")
    info.sized_bytes()  # qualifiedSigner
    if info.sized_bytes() != expected_digest:
        raise VerificationError("TPM extraData does not bind the ceremony")
    info.take(17 + 8)  # TPMS_CLOCK_INFO, firmwareVersion (ignored under §8.3)
    if info.sized_bytes() != expected_name:
        raise VerificationError("TPM certified Name differs from the credential public area")
    info.sized_bytes()  # TPMS_CERTIFY_INFO.qualifiedName
    info.finish()


def _has_tpm_device_attributes(name: x509.Name) -> bool:
    for oid in (_TPM_MANUFACTURER, _TPM_MODEL, _TPM_VERSION):
        values = name.get_attributes_for_oid(oid)
        if len(values) != 1:
            return False
        value = values[0].value
        if not isinstance(value, str) or not value:
            return False
        if oid != _TPM_MODEL and re.fullmatch(r"id:[0-9A-F]{8}", value) is None:
            return False
    return True


def _verify_aik_certificate(certificate: x509.Certificate, *, aaguid: bytes | None) -> None:
    if certificate.version != x509.Version.v3 or certificate.subject:
        raise VerificationError("TPM AIK certificate must be version 3 with an empty subject")
    try:
        san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        eku = certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        constraints = certificate.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound as exc:
        raise VerificationError("Missing required TPM AIK certificate extension") from exc
    if not san.critical or not any(
        _has_tpm_device_attributes(name) for name in san.value.get_values_for_type(x509.DirectoryName)
    ):
        raise VerificationError("Invalid TPM manufacturer, model or version in AIK certificate")
    if constraints.ca or _AIK_CERTIFICATE not in eku:
        raise VerificationError("Invalid TPM AIK certificate usage")
    validate_aaguid(certificate, aaguid=aaguid)


def _signature_value(sig: bytes, *, certificate: x509.Certificate, scheme: int, hash_alg: int) -> bytes:
    # §8.3 describes TPMT_SIGNATURE. The published §16.13 vector and WebAuthn
    # authenticators also supply the ECDSA DER or RSA signature directly.
    key = certificate.public_key()
    if scheme == _ECDSA and isinstance(key, ec.EllipticCurvePublicKey) and sig.startswith(b"\x30"):
        return sig
    if scheme in (_RSASSA, _RSAPSS) and isinstance(key, rsa.RSAPublicKey) and len(sig) == (key.key_size + 7) // 8:
        return sig
    envelope = _TPMBuffer(sig)
    if (envelope.u16(), envelope.u16()) != (scheme, hash_alg):
        raise VerificationError("TPM signature identifiers differ from the attestation algorithm")
    if scheme == _ECDSA:
        r, s = envelope.sized_bytes(), envelope.sized_bytes()
        signature = encode_dss_signature(int.from_bytes(r, "big"), int.from_bytes(s, "big"))
    else:
        signature = envelope.sized_bytes()
    envelope.finish()
    return signature


def verify_tpm_attestation(
    statement: dict[str, object], *, auth_data: AuthenticatorData, client_data_hash: bytes
) -> list[x509.Certificate]:
    """Verify a TPM 2.0 certify statement and return its leaf-first AttCA trust path."""
    if statement.keys() != {"ver", "alg", "x5c", "sig", "certInfo", "pubArea"} or statement["ver"] != "2.0":
        raise VerificationError("Invalid TPM 2.0 attestation statement")
    algorithm = statement["alg"]
    if type(algorithm) is not int or algorithm not in _SIGNATURE_SCHEMES:
        raise VerificationError("Unsupported TPM attestation algorithm")
    scheme, hash_alg = _SIGNATURE_SCHEMES[algorithm]
    pub_area, cert_info, sig = statement["pubArea"], statement["certInfo"], statement["sig"]
    if not isinstance(pub_area, bytes) or not isinstance(cert_info, bytes) or not isinstance(sig, bytes):
        raise VerificationError("Expected binary TPM attestation fields")
    if auth_data.credential is None:
        raise VerificationError("Missing attested TPM credential")
    name = _credential_name(pub_area, credential_key=auth_data.credential.public_key)
    signed_digest = hashlib.new(_HASH_NAMES[hash_alg], auth_data.raw_auth_data + client_data_hash).digest()
    _verify_cert_info(cert_info, expected_digest=signed_digest, expected_name=name)
    certs = statement["x5c"]
    if not isinstance(certs, list) or not certs or not all(isinstance(item, bytes) for item in certs):
        raise VerificationError("Invalid TPM certificate chain")
    try:
        chain = [x509.load_der_x509_certificate(item) for item in certs]
    except ValueError as exc:
        raise VerificationError("Invalid TPM X.509 certificate") from exc
    _verify_aik_certificate(chain[0], aaguid=auth_data.aaguid)
    signature = _signature_value(sig, certificate=chain[0], scheme=scheme, hash_alg=hash_alg)
    verify_certificate_signature(chain[0], algorithm=algorithm, signature=signature, signed_data=cert_info)
    return chain
