from dataclasses import KW_ONLY, dataclass
from typing import Protocol

from cryptography import x509
from cryptography.x509.verification import ExtensionPolicy, PolicyBuilder, Store
from cryptography.x509.verification import VerificationError as CertificateVerificationError

from .exceptions import VerificationError


class CertificateStatusCheck(Protocol):
    def __call__(self, certificate: x509.Certificate, /, *, issuer: x509.Certificate) -> bool: ...


@dataclass(frozen=True)
class CertificateTrust:
    """Trusted roots and optional intermediate certificates from application configuration.

    Certificates supplied by the peer can help to build the path. Only configured roots
    can anchor it. For a path containing an intermediate, check_intermediate_status must
    confirm current good status for that certificate against its issuer (e.g. by CRL or OCSP).
    """

    roots: tuple[x509.Certificate, ...]
    _: KW_ONLY
    intermediates: tuple[x509.Certificate, ...] = ()
    check_intermediate_status: CertificateStatusCheck | None = None

    def verify(self, certificates: list[x509.Certificate]) -> list[x509.Certificate]:
        if not self.roots or not certificates:
            raise VerificationError("A certificate chain and configured trust anchor are required")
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
        try:
            chain = verifier.verify(certificates[0], [*certificates[1:], *self.intermediates]).chain
        except CertificateVerificationError as exc:
            raise VerificationError("Untrusted certificate chain") from exc
        try:
            key_usage = certificates[0].extensions.get_extension_for_class(x509.KeyUsage).value
        except x509.ExtensionNotFound:
            pass
        else:
            if not key_usage.digital_signature:
                raise VerificationError("The certificate does not permit digital signatures")
        for intermediate, issuer in zip(chain[1:-1], chain[2:]):
            if self.check_intermediate_status is None or not self.check_intermediate_status(
                intermediate, issuer=issuer
            ):
                raise VerificationError("Intermediate certificate status is unavailable or invalid")
        return chain
