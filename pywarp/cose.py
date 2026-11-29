from enum import IntEnum

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec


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


class EC2Params(IntEnum):
    Curve = -1
    X = -2
    Y = -3


class RSAParams(IntEnum):
    N = -1
    E = -2
    D = -3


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
