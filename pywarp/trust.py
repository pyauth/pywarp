from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Protocol

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.x509.verification import ExtensionPolicy, PolicyBuilder, Store
from cryptography.x509.verification import VerificationError as CertificateVerificationError

from .exceptions import CertificateTrustError


@contextmanager
def _certificate_errors() -> Iterator[None]:
    try:
        yield
    except (
        CertificateVerificationError,
        ValueError,
        UnsupportedAlgorithm,
        x509.InvalidVersion,
        x509.DuplicateExtension,
        x509.UnsupportedGeneralNameType,
    ) as exc:
        raise CertificateTrustError("Invalid certificate or untrusted certificate chain") from exc


def _load_certificate(data: bytes) -> x509.Certificate:
    with _certificate_errors():
        certificate = x509.load_der_x509_certificate(data)
        # cryptography decodes these fields lazily. Validate them at the input boundary.
        _ = certificate.version, certificate.subject, certificate.extensions, certificate.public_key()
    return certificate


class CertificateStatusCheck(Protocol):
    def __call__(self, certificate: x509.Certificate, /, *, issuer: x509.Certificate) -> bool: ...


@dataclass(frozen=True)
class CertificateTrust:
    """Trusted roots and optional intermediate certificates from application configuration.

    Certificates supplied by the peer can help to build the path. Only configured roots
    can anchor it. check_intermediate_status confirms the current status of every
    intermediate. Android key attestation also uses it for the credential certificate
    and trust anchor. The anchor is passed as its own issuer.
    """

    roots: tuple[x509.Certificate, ...]
    intermediates: tuple[x509.Certificate, ...] = ()
    check_intermediate_status: CertificateStatusCheck | None = None

    def _require_good_status(self, certificate: x509.Certificate, *, issuer: x509.Certificate) -> None:
        if self.check_intermediate_status is None or not self.check_intermediate_status(certificate, issuer=issuer):
            raise CertificateTrustError("Certificate status is unavailable or invalid")

    def verify(self, certificates: list[x509.Certificate]) -> list[x509.Certificate]:
        if not self.roots or not certificates:
            raise CertificateTrustError("A certificate chain and configured trust anchor are required")
        verifier = (
            PolicyBuilder()
            .store(Store(list(self.roots)))
            .extension_policies(
                ca_policy=ExtensionPolicy.webpki_defaults_ca(),
                # Attestation and metadata certificates have their own end-entity profiles.
                ee_policy=ExtensionPolicy.permit_all(),
            )
            .build_client_verifier()
        )
        with _certificate_errors():
            chain = verifier.verify(certificates[0], [*certificates[1:], *self.intermediates]).chain
            try:
                key_usage = certificates[0].extensions.get_extension_for_class(x509.KeyUsage).value
            except x509.ExtensionNotFound:
                key_usage = None
        if key_usage is not None and not key_usage.digital_signature:
            raise CertificateTrustError("The certificate does not permit digital signatures")
        for intermediate, issuer in zip(chain[1:-1], chain[2:]):
            self._require_good_status(intermediate, issuer=issuer)
        return chain
