from io import BytesIO

import cbor2
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa

from ._cbor import MAX_COSE_KEY_BYTES, load_cbor
from .cose import (
    AKPParams,
    AlgorithmCurveIds,
    Algorithms,
    EC2Params,
    EllipticCurves,
    KeyTypes,
    MLDSAPublicKey,
    MLDSAPublicKeyTypes,
    Params,
    RSAParams,
    SignatureAlgorithms,
)
from .exceptions import CredentialError, _signature_errors


def _key_bytes(parameters: dict[int, object], *, label: int) -> bytes:
    value = parameters.get(label)
    if not isinstance(value, bytes) or not value:
        raise CredentialError("Invalid byte string in COSE public key")
    return value


class CredentialPublicKey:
    """Decode a WebAuthn credential public key from a CBOR-encoded COSE_Key."""

    def __init__(self, cbor_cose_key: bytes | BytesIO) -> None:
        stream = BytesIO(cbor_cose_key) if isinstance(cbor_cose_key, bytes) else cbor_cose_key
        start = stream.tell()
        try:
            # All supported COSE_Key types are flat maps with integer labels.
            cose_key = load_cbor(stream, max_bytes=MAX_COSE_KEY_BYTES, max_depth=1)
        except cbor2.CBORDecodeError as exc:
            raise CredentialError("Invalid CBOR credential public key") from exc
        end = stream.tell()
        if isinstance(cbor_cose_key, bytes) and end != len(cbor_cose_key):
            raise CredentialError("Unexpected trailing credential public key data")
        stream.seek(start)
        self.cbor_cose_key = stream.read(end - start)
        if not isinstance(cose_key, dict) or any(type(label) is not int for label in cose_key):
            raise CredentialError("Expected an integer-labelled COSE public key")
        key_type = cose_key.get(Params.KTY)
        algorithm = cose_key.get(Params.ALG)
        if type(key_type) is not int or type(algorithm) is not int:
            raise CredentialError("Invalid COSE key type or algorithm")
        self.key_type: int = key_type
        self.algorithm: int = algorithm
        self.cryptography_key: (
            ec.EllipticCurvePublicKey
            | rsa.RSAPublicKey
            | ed25519.Ed25519PublicKey
            | ed448.Ed448PublicKey
            | MLDSAPublicKey
        )
        if self.key_type in (KeyTypes.EC2, KeyTypes.OKP):
            crv = cose_key.get(EC2Params.Curve)
            if type(crv) is not int or crv != AlgorithmCurveIds.get(algorithm):
                raise CredentialError("COSE curve does not match the credential algorithm")
            self.ec_id: int = crv
            self.x = _key_bytes(cose_key, label=EC2Params.X)
        if self.key_type == KeyTypes.EC2:
            if cose_key.keys() != {1, 3, -1, -2, -3} or self.ec_id not in EllipticCurves:
                raise CredentialError("Invalid EC2 public key parameters")
            self.y = _key_bytes(cose_key, label=EC2Params.Y)
            curve = EllipticCurves[self.ec_id]()
            size = (curve.key_size + 7) // 8
            if len(self.x) != size or len(self.y) != size:
                raise CredentialError("Invalid EC2 public key coordinates")
            try:
                self.cryptography_key = ec.EllipticCurvePublicKey.from_encoded_point(curve, b"\x04" + self.x + self.y)
            except (ValueError, UnsupportedAlgorithm) as exc:
                raise CredentialError("Invalid EC2 public key point") from exc
        elif self.key_type == KeyTypes.RSA:
            if cose_key.keys() != {1, 3, -1, -2} or self.algorithm != Algorithms.RS256:
                raise CredentialError("Invalid RSA public key parameters")
            self.n = _key_bytes(cose_key, label=RSAParams.N)
            self.e = _key_bytes(cose_key, label=RSAParams.E)
            if len(self.n) > 2048 or len(self.e) > 32:
                raise CredentialError("RS256 modulus or public exponent exceeds the supported size")
            modulus = int.from_bytes(self.n, "big")
            if modulus.bit_length() < 2048:
                raise CredentialError("An RS256 credential requires an RSA modulus of at least 2048 bits")
            try:
                self.cryptography_key = rsa.RSAPublicNumbers(int.from_bytes(self.e, "big"), modulus).public_key()
            except (ValueError, UnsupportedAlgorithm) as exc:
                raise CredentialError("Invalid RSA public key") from exc
        elif self.key_type == KeyTypes.OKP:
            if cose_key.keys() != {1, 3, -1, -2} or self.algorithm not in (Algorithms.EdDSA, Algorithms.Ed448):
                raise CredentialError("Invalid OKP public key parameters")
            try:
                if self.algorithm == Algorithms.EdDSA:
                    self.cryptography_key = ed25519.Ed25519PublicKey.from_public_bytes(self.x)
                else:
                    self.cryptography_key = ed448.Ed448PublicKey.from_public_bytes(self.x)
            except (ValueError, UnsupportedAlgorithm) as exc:
                raise CredentialError("Invalid Edwards public key") from exc
        elif self.key_type == KeyTypes.AKP:
            key_class = MLDSAPublicKeyTypes.get(algorithm)
            if cose_key.keys() != {Params.KTY, Params.ALG, AKPParams.PUB} or key_class is None:
                raise CredentialError("Invalid AKP public key parameters")
            public_bytes = _key_bytes(cose_key, label=AKPParams.PUB)
            try:
                self.cryptography_key = key_class.from_public_bytes(public_bytes)
            except ValueError as exc:
                raise CredentialError("Invalid ML-DSA public key") from exc
            except UnsupportedAlgorithm as exc:
                raise CredentialError("ML-DSA is unavailable in the cryptographic backend") from exc
        else:
            raise CredentialError("Unsupported COSE key type")

    def __bytes__(self) -> bytes:
        return self.cbor_cose_key


class Credential:
    def __init__(
        self, credential_id: bytes | None = None, *, credential_public_key: bytes | BytesIO | None = None
    ) -> None:
        if credential_public_key is None:
            raise TypeError("A credential public key is required")
        self.id = credential_id
        self.public_key = CredentialPublicKey(credential_public_key)

    @_signature_errors()
    def verify(self, signature: bytes, *, signed_data: bytes) -> None:
        """Verify a WebAuthn signature over authenticator data and the client data hash."""

        key = self.public_key.cryptography_key
        if isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(signature, signed_data, ec.ECDSA(SignatureAlgorithms[self.public_key.algorithm]()))
        elif isinstance(key, rsa.RSAPublicKey):
            key.verify(signature, signed_data, padding.PKCS1v15(), hashes.SHA256())
        else:
            key.verify(signature, signed_data)
