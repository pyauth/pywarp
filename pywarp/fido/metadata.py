import base64
from datetime import date, datetime, timezone
from typing import TypedDict, cast

import jwt
import requests
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from ..exceptions import VerificationError
from ..trust import CertificateTrust


class _MetadataEntry(TypedDict, total=False):
    attestationCertificateKeyIdentifiers: list[str]
    metadataStatement: "_MetadataStatement"


class _MetadataTOC(TypedDict):
    entries: list[_MetadataEntry]
    nextUpdate: str
    no: int


class _MetadataStatement(TypedDict):
    attestationRootCertificates: list[str]


class FIDOMetadataClient:
    """Read signed FIDO Metadata Service v3 BLOBs using configured signing roots."""

    mds_url = "https://mds.fidoalliance.org/"

    def __init__(self, signing_trust: CertificateTrust) -> None:
        self.signing_trust = signing_trust
        self._metadata_toc: _MetadataTOC | None = None

    @property
    def metadata_toc(self) -> _MetadataTOC:
        today = datetime.now(timezone.utc).date()
        if self._metadata_toc is not None and today < date.fromisoformat(self._metadata_toc["nextUpdate"]):
            return self._metadata_toc
        res = requests.get(self.mds_url, timeout=10)
        res.raise_for_status()
        header = jwt.get_unverified_header(res.content)
        alg = header.get("alg")
        if alg not in ("RS256", "ES256"):
            raise VerificationError("Unsupported metadata signature algorithm")
        chain = header.get("x5c")
        if not isinstance(chain, list) or not chain or not all(isinstance(item, str) for item in chain):
            raise VerificationError("Missing metadata signing certificate")
        certificates = [x509.load_der_x509_certificate(base64.b64decode(item, validate=True)) for item in chain]
        self.signing_trust.verify(certificates)
        key = certificates[0].public_key()
        if isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1) and alg == "ES256":
            payload = jwt.decode(res.content, key=key, algorithms=["ES256"])
        elif isinstance(key, rsa.RSAPublicKey) and alg == "RS256":
            payload = jwt.decode(res.content, key=key, algorithms=["RS256"])
        else:
            raise VerificationError("Metadata signature algorithm does not match the certificate key")
        if not isinstance(payload.get("nextUpdate"), str) or today >= date.fromisoformat(payload["nextUpdate"]):
            raise VerificationError("Expired metadata statement")
        if not isinstance(payload.get("entries"), list) or not isinstance(payload.get("no"), int):
            raise VerificationError("Invalid metadata statement")
        if self._metadata_toc is not None and payload["no"] < self._metadata_toc["no"]:
            raise VerificationError("Stale metadata sequence number")
        self._metadata_toc = cast(_MetadataTOC, payload)
        return self._metadata_toc

    def metadata_for_key_id(self, key_id: str) -> _MetadataStatement:
        for entry in self.metadata_toc["entries"]:
            if key_id in entry.get("attestationCertificateKeyIdentifiers", []) and "metadataStatement" in entry:
                return entry["metadataStatement"]
        raise KeyError("No metadata found for key ID {}".format(key_id))
