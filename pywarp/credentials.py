from io import BytesIO

import cbor2
from cryptography.hazmat.primitives.asymmetric import ec

from .cose import EC2Params, EllipticCurves, KeyTypes, Params, RSAParams, SignatureAlgorithms
from .exceptions import VerificationError


class CredentialPublicKey:
    def __init__(self, cbor_cose_key: bytes | BytesIO) -> None:
        stream = BytesIO(cbor_cose_key) if isinstance(cbor_cose_key, bytes) else cbor_cose_key
        start = stream.tell()
        try:
            cose_key = cbor2.load(stream, allow_duplicate_keys=False, allow_indefinite=False)
        except cbor2.CBORDecodeError as exc:
            raise VerificationError("Invalid CBOR credential public key") from exc
        self.cbor_cose_key = bytes(stream.getbuffer()[start : stream.tell()])
        print("Init CPK from COSE", cose_key)
        self.key_type: int = cose_key[Params.KTY]
        self.algorithm: int = cose_key[Params.ALG]
        if self.key_type == KeyTypes.EC2:
            self.ec_id: int = cose_key[EC2Params.Curve]
            self.x: bytes = cose_key[EC2Params.X]
            self.y: bytes = cose_key[EC2Params.Y]
        elif self.key_type == KeyTypes.RSA:
            self.n: bytes = cose_key[RSAParams.N]
            self.e: bytes = cose_key[RSAParams.E]

    def __bytes__(self) -> bytes:
        return self.cbor_cose_key


class Credential:
    def __init__(
        self, credential_id: bytes | None = None, credential_public_key: bytes | BytesIO | None = None
    ) -> None:
        if credential_public_key is None:
            raise TypeError("A credential public key is required")
        self.id = credential_id
        self.public_key = CredentialPublicKey(credential_public_key)

    def verify(self, signature: bytes, signed_data: bytes) -> None:
        ec_curve = EllipticCurves[self.public_key.ec_id]()
        ec_pk_numbers = ec.EllipticCurvePublicNumbers(
            int.from_bytes(self.public_key.x, byteorder="big"),
            int.from_bytes(self.public_key.y, byteorder="big"),
            ec_curve,
        )
        ec_public_key = ec_pk_numbers.public_key()
        sig_alg = SignatureAlgorithms[self.public_key.algorithm]
        ec_public_key.verify(signature, signed_data, ec.ECDSA(sig_alg()))
