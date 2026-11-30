import base64
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock, patch

import jwt
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from pywarp import CertificateTrust, MetadataVerificationError, VerificationError
from pywarp.fido.metadata import FIDOMetadataClient


def make_certificate(
    name: str, *, ca: bool, issuer: tuple[x509.Certificate, ec.EllipticCurvePrivateKey] | None = None
) -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    signer = key if issuer is None else issuer[1]
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject if issuer is None else issuer[0].subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(not ca, False, False, False, False, ca, ca, False, False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), critical=False)
        .sign(signer, hashes.SHA256())
    )
    return cert, key


class TestCertificateTrust(unittest.TestCase):
    def test_metadata_uses_configured_signing_root(self) -> None:
        root = make_certificate("MDS root", ca=True)
        signer, key = make_certificate("MDS signer", ca=False, issuer=root)
        other, _ = make_certificate("Different root", ca=True)
        payload = {
            "entries": [
                {"attestationCertificateKeyIdentifiers": ["other-id"], "metadataStatement": {}},
                {
                    "attestationCertificateKeyIdentifiers": ["id"],
                    "metadataStatement": {"attestationRootCertificates": []},
                },
            ],
            "nextUpdate": (datetime.now(timezone.utc).date() + timedelta(days=1)).isoformat(),
            "no": 1,
        }
        chain = [base64.b64encode(c.public_bytes(serialization.Encoding.DER)).decode() for c in [signer, root[0]]]
        token = jwt.encode(payload, key, algorithm="ES256", headers={"x5c": chain})
        with patch("pywarp.fido.metadata.requests.get") as get:
            get.return_value.content = token.encode()
            check_signer = Mock(return_value=True)
            trusted = FIDOMetadataClient(CertificateTrust((root[0],)), check_signer_status=check_signer)
            self.assertEqual(trusted.metadata_for_key_id("id"), {"attestationRootCertificates": []})
            with self.assertRaisesRegex(MetadataVerificationError, "attestation roots"):
                trusted.metadata_for_key_id("other-id")
            check_signer.assert_called_once_with(signer, issuer=root[0])
            check_signer.return_value = False
            with self.assertRaisesRegex(VerificationError, "signer status"):
                FIDOMetadataClient(CertificateTrust((root[0],)), check_signer_status=check_signer).metadata_toc
            check_signer.return_value = True
            with self.assertRaises(VerificationError):
                FIDOMetadataClient(CertificateTrust((other,)), check_signer_status=check_signer).metadata_toc

    def test_metadata_signing_keys_from_same_origin_or_configuration(self) -> None:
        root = make_certificate("MDS root", ca=True)
        signer, key = make_certificate("MDS signer", ca=False, issuer=root)
        blob_url = "https://mds.example.org/"
        chain_url = blob_url + "signer.pem"
        payload = {
            "entries": [],
            "no": 1,
            "nextUpdate": (datetime.now(timezone.utc).date() + timedelta(days=1)).isoformat(),
        }
        certificate_response = Mock(status_code=200, content=signer.public_bytes(serialization.Encoding.PEM))

        def blob(headers: dict[str, object]) -> Mock:
            token = jwt.encode(payload, key, algorithm="ES256", headers=headers)
            return Mock(url=blob_url, content=token.encode())

        trust = CertificateTrust((root[0],))
        check = Mock(return_value=True)
        with patch("pywarp.fido.metadata.requests.get") as get:
            # A same-origin x5u takes precedence over x5c.
            get.side_effect = [blob({"x5u": chain_url, "x5c": []}), certificate_response]
            self.assertEqual(FIDOMetadataClient(trust, check_signer_status=check).metadata_toc["no"], 1)
            get.assert_called_with(chain_url, timeout=10, allow_redirects=False)
            check.assert_called_once_with(signer, issuer=root[0])
            for url in (
                "https://other.example.org/chain",
                "http://mds.example.org/chain",
                "https://mds.example.org:444/chain",
            ):
                get.reset_mock()
                get.side_effect = [blob({"x5u": url})]
                with self.subTest(url=url), self.assertRaisesRegex(VerificationError, "origin"):
                    FIDOMetadataClient(trust, check_signer_status=check).metadata_toc
                get.assert_called_once()
            get.side_effect = [blob({"x5u": chain_url}), Mock(status_code=302)]
            with self.assertRaisesRegex(VerificationError, "did not return"):
                FIDOMetadataClient(trust, check_signer_status=check).metadata_toc
            direct, direct_key = make_certificate("Configured signer", ca=False)
            token = jwt.encode(payload, direct_key, algorithm="ES256").encode()
            get.side_effect = [Mock(url=blob_url, content=token)]
            self.assertEqual(
                FIDOMetadataClient(CertificateTrust((root[0], direct)), check_signer_status=check).metadata_toc["no"], 1
            )
            check.assert_called_with(direct, issuer=direct)

    def test_chain_building_and_status(self) -> None:
        root = make_certificate("Root", ca=True)
        intermediate = make_certificate("Intermediate", ca=True, issuer=root)
        leaf, _ = make_certificate("Attestation", ca=False, issuer=intermediate)
        other, _ = make_certificate("Different root", ca=True)
        checked: list[tuple[x509.Certificate, x509.Certificate]] = []

        def good_status(cert: x509.Certificate, *, issuer: x509.Certificate) -> bool:
            checked.append((cert, issuer))
            return True

        trust = CertificateTrust((root[0],), intermediates=(intermediate[0],), check_intermediate_status=good_status)
        self.assertEqual(trust.verify([leaf]), [leaf, intermediate[0], root[0]])
        self.assertEqual(checked, [(intermediate[0], root[0])])
        for policy in (
            CertificateTrust((root[0],)),
            CertificateTrust((root[0],), check_intermediate_status=lambda cert, *, issuer: False),
            CertificateTrust((other,), check_intermediate_status=good_status),
        ):
            with self.subTest(policy=policy), self.assertRaises(VerificationError):
                policy.verify([leaf, intermediate[0], root[0]])
