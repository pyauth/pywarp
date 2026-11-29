import base64
import json
from functools import lru_cache
from typing import TypedDict, cast

import jwt
import requests
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec

from ..exceptions import VerificationError


class _MetadataEntry(TypedDict, total=False):
    url: str
    attestationCertificateKeyIdentifiers: list[str]


class _MetadataTOC(TypedDict):
    entries: list[_MetadataEntry]


class _MetadataStatement(TypedDict):
    attestationRootCertificates: list[str]


class FIDOMetadataClient:
    mds_url = "https://mds.fidoalliance.org/"
    _metadata_toc: _MetadataTOC | None = None

    @property
    def metadata_toc(self) -> _MetadataTOC:
        if self._metadata_toc is None:
            res = requests.get(self.mds_url)
            res.raise_for_status()
            jwt_header = jwt.get_unverified_header(res.content)
            if jwt_header.get("alg") != "ES256":
                raise VerificationError("Unsupported metadata signature algorithm")
            cert = x509.load_der_x509_certificate(jwt_header["x5c"][0].encode())
            public_key = cert.public_key()
            if not isinstance(public_key, ec.EllipticCurvePublicKey):
                raise VerificationError("Expected an EC public key for the ES256 metadata signature")
            # FIXME: test coverage
            self._metadata_toc = cast(_MetadataTOC, jwt.decode(res.content, key=public_key, algorithms=["ES256"]))
        return self._metadata_toc

    @lru_cache(64)
    def metadata_for_key_id(self, key_id: str) -> _MetadataStatement:
        for e in self.metadata_toc["entries"]:
            if key_id in e.get("attestationCertificateKeyIdentifiers", []):
                break
        else:
            raise KeyError("No metadata found for key ID {}".format(key_id))
        res = requests.get(e["url"])
        res.raise_for_status()
        return cast(_MetadataStatement, json.loads(base64.b64decode(res.content).decode()))
