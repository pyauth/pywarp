import base64
from datetime import date, datetime, timezone
from typing import Any, TypedDict, cast
from urllib.parse import urlsplit

import jwt
import requests
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from ..exceptions import MetadataVerificationError
from ..trust import CertificateStatusCheck, CertificateTrust, _certificate_errors, _load_certificate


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
    try:
        prepared = requests.Request("GET", url).prepare().url
        parts = urlsplit(prepared or "")
        port = parts.port
    except (requests.RequestException, ValueError) as exc:
        raise MetadataVerificationError("Invalid metadata HTTPS origin") from exc
    if prepared is None:
        raise MetadataVerificationError("Missing metadata URL")
    if parts.scheme != "https" or not parts.hostname or parts.username is not None or parts.password is not None:
        raise MetadataVerificationError("Invalid metadata HTTPS origin")
    return parts.hostname, port if port is not None else 443


def _signing_certificates(header: dict[str, Any], *, blob_url: str) -> list[x509.Certificate] | None:
    if "x5u" in header:
        url = header["x5u"]
        if not isinstance(url, str) or _https_origin(url) != _https_origin(blob_url):
            raise MetadataVerificationError("Metadata certificate URL must have the same origin as the BLOB")
        response = requests.get(url, timeout=10, allow_redirects=False)
        response.raise_for_status()
        if response.status_code != 200:
            raise MetadataVerificationError("Metadata certificate URL did not return the chain")
        with _certificate_errors():
            return x509.load_pem_x509_certificates(response.content)
    if "x5c" in header:
        chain = header["x5c"]
        if not isinstance(chain, list) or not chain or not all(isinstance(item, str) for item in chain):
            raise MetadataVerificationError("Invalid metadata signing certificate chain")
        try:
            encoded = [base64.b64decode(item, validate=True) for item in chain]
        except ValueError as exc:
            raise MetadataVerificationError("Invalid base64 metadata signing certificate") from exc
        return [_load_certificate(item) for item in encoded]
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
        try:
            header = jwt.get_unverified_header(res.content)
        except jwt.PyJWTError as exc:
            raise MetadataVerificationError("Invalid metadata signing header") from exc
        alg = header.get("alg")
        if alg not in ("RS256", "ES256"):
            raise MetadataVerificationError("Unsupported metadata signature algorithm")
        certificates = _signing_certificates(header, blob_url=res.url)
        paths = (
            [self.signing_trust.verify(certificates)]
            if certificates is not None
            else [[root] for root in self.signing_trust.roots]
        )
        last_signature_error = None
        for path in paths:
            signer = path[0]
            with _certificate_errors():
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
            except jwt.InvalidSignatureError as exc:
                last_signature_error = exc
                continue
            except (jwt.PyJWTError, TypeError, ValueError, OverflowError) as exc:
                raise MetadataVerificationError("Invalid signed metadata document") from exc
            issuer = path[1] if len(path) > 1 else signer
            if not self.check_signer_status(signer, issuer=issuer):
                raise MetadataVerificationError("Metadata signer status is unavailable or invalid")
            if certificates is None:
                # The configured trust anchor is itself the signing key when the JWS omits its chain.
                now = datetime.now(timezone.utc)
                if not signer.not_valid_before_utc <= now <= signer.not_valid_after_utc:
                    raise MetadataVerificationError("Metadata signing anchor is outside its validity period")
                with _certificate_errors():
                    try:
                        usage = signer.extensions.get_extension_for_class(x509.KeyUsage).value
                    except x509.ExtensionNotFound:
                        usage = None
                if usage is not None and not usage.digital_signature:
                    raise MetadataVerificationError("Metadata signing anchor does not permit digital signatures")
            break
        else:
            if last_signature_error is not None:
                raise MetadataVerificationError("Invalid metadata signature") from last_signature_error
            raise MetadataVerificationError("No trusted signing key matches the metadata algorithm")
        try:
            next_update = date.fromisoformat(payload["nextUpdate"])
        except (KeyError, ValueError, TypeError) as exc:
            raise MetadataVerificationError("Invalid metadata nextUpdate date") from exc
        if today >= next_update:
            raise MetadataVerificationError("Expired metadata statement")
        if not isinstance(payload.get("entries"), list) or type(payload.get("no")) is not int:
            raise MetadataVerificationError("Invalid metadata statement")
        if self._metadata_toc is not None and payload["no"] <= self._metadata_toc["no"]:
            raise MetadataVerificationError("Stale metadata sequence number")
        self._metadata_toc = cast(_MetadataTOC, payload)
        return self._metadata_toc

    def metadata_for_key_id(self, key_id: str) -> _MetadataStatement:
        for entry in self.metadata_toc["entries"]:
            if not isinstance(entry, dict):
                raise MetadataVerificationError("Invalid metadata entry")
            identifiers = entry.get("attestationCertificateKeyIdentifiers", [])
            if not isinstance(identifiers, list):
                raise MetadataVerificationError("Invalid metadata key identifiers")
            if key_id not in identifiers or "metadataStatement" not in entry:
                continue
            statement = entry["metadataStatement"]
            roots = statement.get("attestationRootCertificates") if isinstance(statement, dict) else None
            if not isinstance(roots, list) or not all(isinstance(item, str) for item in roots):
                raise MetadataVerificationError("Invalid metadata attestation roots")
            return statement
        raise MetadataVerificationError(f"No metadata found for key ID {key_id}")
