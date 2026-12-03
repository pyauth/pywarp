from enum import IntEnum

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa


class Params:
    """
    See https://www.iana.org/assignments/cose
    """

    KTY = 1
    ALG = 3


class KeyTypes(IntEnum):
    OKP = 1
    EC2 = 2
    RSA = 3
    AKP = 7


class EC2Params(IntEnum):
    Curve = -1
    X = -2
    Y = -3


class RSAParams(IntEnum):
    N = -1
    E = -2
    D = -3


class AKPParams(IntEnum):
    """COSE Algorithm Key Pair parameters for WebAuthn public keys (RFC 9964)."""

    PUB = -1


EllipticCurves: dict[int, type[ec.EllipticCurve]] = {
    1: ec.SECP256R1,
    2: ec.SECP384R1,
    3: ec.SECP521R1,
}


class Algorithms(IntEnum):
    ES256 = -7
    ES384 = -35
    ES512 = -36
    RS256 = -257
    EdDSA = -8
    Ed448 = -53
    ML_DSA_44 = -48
    ML_DSA_65 = -49
    ML_DSA_87 = -50


MLDSAPublicKey = mldsa.MLDSA44PublicKey | mldsa.MLDSA65PublicKey | mldsa.MLDSA87PublicKey
_MLDSA_PARAMETERS: dict[Algorithms, tuple[type[MLDSAPublicKey], int]] = {
    Algorithms.ML_DSA_44: (mldsa.MLDSA44PublicKey, 1312),
    Algorithms.ML_DSA_65: (mldsa.MLDSA65PublicKey, 1952),
    Algorithms.ML_DSA_87: (mldsa.MLDSA87PublicKey, 2592),
}
MLDSAPublicKeyTypes: dict[int, type[MLDSAPublicKey]] = {
    alg: key_type for alg, (key_type, _) in _MLDSA_PARAMETERS.items()
}


def _supported_credential_algorithms() -> tuple[Algorithms, ...]:
    algorithms = list(Algorithms)
    for algorithm, (key_type, public_key_size) in _MLDSA_PARAMETERS.items():
        # FIPS 204 pkDecode accepts every byte string of the parameter set's public key size.
        try:
            key_type.from_public_bytes(bytes(public_key_size))
        except (UnsupportedAlgorithm, ValueError):
            algorithms.remove(algorithm)
    return tuple(algorithms)


AlgorithmCurveIds: dict[int, int] = {
    Algorithms.ES256: 1,
    Algorithms.ES384: 2,
    Algorithms.ES512: 3,
    Algorithms.EdDSA: 6,
    Algorithms.Ed448: 7,
}


SignatureAlgorithms: dict[int, type[hashes.HashAlgorithm]] = {
    -7: hashes.SHA256,
    -35: hashes.SHA384,
    -36: hashes.SHA512,
}
