import hashlib
import json
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, call

import cbor2
from attestation_fixtures import registration_fixture
from cryptography import x509
from cryptography.hazmat import asn1

from pywarp.android import (
    _KEY_DESCRIPTION,
    _AuthorizationList,
    _KeyDescription,
    _RootOfTrust,
    _validate_description,
    verify_android_key,
)
from pywarp.attestation import certificate_path
from pywarp.exceptions import CertificateTrustError, VerificationError


class TestAndroidAuthorizations(unittest.TestCase):
    def test_checks_certificate_status_for_leaf_and_root(self) -> None:
        statement, auth_data, client_hash, trust = registration_fixture("16.14")
        leaf = certificate_path(statement)[0]
        root = trust.roots[0]
        check = Mock(return_value=True)
        policy = replace(trust, check_intermediate_status=check)
        credential = verify_android_key(statement, auth_data=auth_data, client_data_hash=client_hash, trust=policy)
        self.assertIs(credential, auth_data.credential)
        self.assertEqual(check.call_args_list, [call(leaf, issuer=root), call(root, issuer=root)])

        with self.assertRaises(CertificateTrustError):
            verify_android_key(statement, auth_data=auth_data, client_data_hash=client_hash, trust=trust)
        for revoked in (leaf, root):
            with self.subTest(revoked=revoked.subject), self.assertRaises(CertificateTrustError):
                policy = replace(trust, check_intermediate_status=lambda cert, *, issuer: cert != revoked)
                verify_android_key(statement, auth_data=auth_data, client_data_hash=client_hash, trust=policy)

    def test_key_description_constraints(self) -> None:
        fixtures = json.loads((Path(__file__).parent / "fixtures" / "webauthn-3.json").read_text(encoding="utf-8"))
        registration = next(v["registration"] for v in fixtures["vectors"] if v["name"] == "16.14")
        client_hash = hashlib.sha256(bytes.fromhex(registration["clientDataJSON"])).digest()
        statement = cbor2.loads(bytes.fromhex(registration["attestationObject"]))["attStmt"]
        extension = (
            x509.load_der_x509_certificate(statement["x5c"][0]).extensions.get_extension_for_oid(_KEY_DESCRIPTION).value
        )
        assert isinstance(extension, x509.UnrecognizedExtension)
        description = asn1.decode_der(_KeyDescription, extension.value)
        _validate_description(extension.value, client_data_hash=client_hash)
        generated = _AuthorizationList(origin=0)
        signing = _AuthorizationList(purpose=asn1.SetOf([2]))
        split = replace(description, software_enforced=generated, hardware_enforced=signing)
        _validate_description(asn1.encode_der(split), client_data_hash=client_hash)
        with self.assertRaisesRegex(VerificationError, "challenge"):
            _validate_description(extension.value, client_data_hash=b"wrong")
        for software, hardware in (
            (replace(generated, all_applications=asn1.Null()), signing),
            (generated, replace(signing, all_applications=asn1.Null())),
            (replace(generated, origin=2), signing),
            (_AuthorizationList(), signing),
            (generated, _AuthorizationList()),
            (generated, _AuthorizationList(purpose=asn1.SetOf([0, 2]))),
        ):
            with self.subTest(software=software, hardware=hardware), self.assertRaises(VerificationError):
                altered = replace(description, software_enforced=software, hardware_enforced=hardware)
                _validate_description(asn1.encode_der(altered), client_data_hash=client_hash)

    def test_root_of_trust_requires_verified_boot_hash(self) -> None:
        # verifiedBootKey, deviceLocked, verifiedBootState, verifiedBootHash
        current = bytes.fromhex("30 0c  04 01 6b  01 01 ff  0a 01 00  04 01 68")
        self.assertEqual(asn1.decode_der(_RootOfTrust, current).verified_boot_hash, b"h")
        without_boot_hash = bytes.fromhex("30 09  04 01 6b  01 01 ff  0a 01 00")
        with self.assertRaises(ValueError):
            asn1.decode_der(_RootOfTrust, without_boot_hash)

    def test_rollback_resistance_tag(self) -> None:
        tag_303 = bytes.fromhex("30 06  bf 82 2f 02  05 00")
        self.assertIsInstance(asn1.decode_der(_AuthorizationList, tag_303).rollback_resistance, asn1.Null)
        tag_703 = bytes.fromhex("30 06  bf 85 3f 02  05 00")
        with self.assertRaises(ValueError):
            asn1.decode_der(_AuthorizationList, tag_703)
