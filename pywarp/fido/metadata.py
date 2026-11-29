import base64
from datetime import date, datetime, timezone
from typing import Any, TypedDict, cast
from urllib.parse import urlsplit

import jwt
import requests
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from ..exceptions import VerificationError
from ..trust import CertificateStatusCheck, CertificateTrust


class _MetadataEntry(TypedDict, total=False):
    attestationCertificateKeyIdentifiers: list[str]
    metadataStatement: "_MetadataStatement"


class _MetadataTOC(TypedDict):
    entries: list[_MetadataEntry]
    nextUpdate: str
    no: int


class _MetadataStatement(TypedDict):
    attestationRootCertificates: list[str]


def _https_origin(url: str) -> tuple[str, int]:
    prepared = requests.Request("GET", url).prepare().url
    if prepared is None:
        raise VerificationError("Missing metadata URL")
    parts = urlsplit(prepared)
    if parts.scheme != "https" or not parts.hostname or parts.username is not None or parts.password is not None:
        raise VerificationError("Invalid metadata HTTPS origin")
    return parts.hostname, parts.port if parts.port is not None else 443


def _signing_certificates(header: dict[str, Any], *, blob_url: str) -> list[x509.Certificate] | None:
    if "x5u" in header:
        url = header["x5u"]
        if not isinstance(url, str) or _https_origin(url) != _https_origin(blob_url):
            raise VerificationError("Metadata certificate URL must have the same origin as the BLOB")
        response = requests.get(url, timeout=10, allow_redirects=False)
        response.raise_for_status()
        if response.status_code != 200:
            raise VerificationError("Metadata certificate URL did not return the chain")
        return x509.load_pem_x509_certificates(response.content)
    if "x5c" in header:
        chain = header["x5c"]
        if not isinstance(chain, list) or not chain or not all(isinstance(item, str) for item in chain):
            raise VerificationError("Invalid metadata signing certificate chain")
        return [x509.load_der_x509_certificate(base64.b64decode(item, validate=True)) for item in chain]
    return None


class FIDOMetadataClient:
    """Read signed FIDO Metadata Service v3 BLOBs using configured signing roots."""

    mds_url = "https://mds.fidoalliance.org/"

    def __init__(
        self,
        signing_trust: CertificateTrust,
        *,
        check_signer_status: CertificateStatusCheck,
    ) -> None:
        """Provide current CRL status for the BLOB signer and its issuer, including a directly trusted signer."""
        self.signing_trust = signing_trust
        self.check_signer_status = check_signer_status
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
        certificates = _signing_certificates(header, blob_url=res.url)
        paths = (
            [self.signing_trust.verify(certificates)]
            if certificates is not None
            else [[root] for root in self.signing_trust.roots]
        )
        for path in paths:
            signer = path[0]
            key = signer.public_key()
            try:
                if (
                    isinstance(key, ec.EllipticCurvePublicKey)
                    and isinstance(key.curve, ec.SECP256R1)
                    and alg == "ES256"
                ):
                    payload = jwt.decode(res.content, key=key, algorithms=["ES256"])
                elif isinstance(key, rsa.RSAPublicKey) and alg == "RS256":
                    payload = jwt.decode(res.content, key=key, algorithms=["RS256"])
                else:
                    continue
            except jwt.InvalidSignatureError:
                continue
            issuer = path[1] if len(path) > 1 else signer
            if not self.check_signer_status(signer, issuer=issuer):
                raise VerificationError("Metadata signer status is unavailable or invalid")
            if certificates is None:
                # The configured trust anchor is itself the signing key when the JWS omits its chain.
                now = datetime.now(timezone.utc)
                if not signer.not_valid_before_utc <= now <= signer.not_valid_after_utc:
                    raise VerificationError("Metadata signing anchor is outside its validity period")
                try:
                    usage = signer.extensions.get_extension_for_class(x509.KeyUsage).value
                except x509.ExtensionNotFound:
                    pass
                else:
                    if not usage.digital_signature:
                        raise VerificationError("Metadata signing anchor does not permit digital signatures")
            break
        else:
            raise VerificationError("No trusted certificate verifies the metadata signature")
        if not isinstance(payload.get("nextUpdate"), str) or today >= date.fromisoformat(payload["nextUpdate"]):
            raise VerificationError("Expired metadata statement")
        if not isinstance(payload.get("entries"), list) or type(payload.get("no")) is not int:
            raise VerificationError("Invalid metadata statement")
        if self._metadata_toc is not None and payload["no"] <= self._metadata_toc["no"]:
            raise VerificationError("Stale metadata sequence number")
        self._metadata_toc = cast(_MetadataTOC, payload)
        return self._metadata_toc

    def metadata_for_key_id(self, key_id: str) -> _MetadataStatement:
        for entry in self.metadata_toc["entries"]:
            if key_id in entry.get("attestationCertificateKeyIdentifiers", []) and "metadataStatement" in entry:
                return entry["metadataStatement"]
        raise KeyError("No metadata found for key ID {}".format(key_id))
