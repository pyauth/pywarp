import hashlib
import json
import struct
import unittest
from collections.abc import Mapping
from unittest.mock import Mock

import cbor2

from pywarp import Credential, RelyingPartyManager, VerificationError
from pywarp.backends import ChallengeAccount, CredentialStorageBackend
from pywarp.util import b64url_encode


class TestRelyingPartyOrigins(unittest.TestCase):
    def setUp(self) -> None:
        self.backend = Mock(spec=CredentialStorageBackend)
        self.backend.get_challenge_account.return_value = ChallengeAccount(
            "user@example.com", frozenset({b"credential"}), b"user@example.com"
        )
        self.backend.get_user_handle.return_value = b"user@example.com"
        self.backend.get_credential_ids_for_user.return_value = [b"credential"]
        self.backend.get_credential_for_user.return_value = Mock(spec=Credential, id=b"credential")
        self.rp = RelyingPartyManager("Example", "example.com", self.backend)

    def ceremony(self, kind: str, rp_id: str, **client_fields: object) -> Mapping[str, object]:
        client_data = json.dumps(
            {"type": f"webauthn.{kind}", "challenge": b64url_encode(bytes(32)), **client_fields}
        ).encode()
        auth_data = struct.pack(">32sBI", hashlib.sha256(rp_id.encode()).digest(), 1, 0)
        if kind == "create":
            attestation = cbor2.dumps({"fmt": "fido-u2f", "authData": auth_data, "attStmt": {}})
            return self.rp.register(client_data, attestation, b"user@example.com", session_id="session")
        return self.rp.verify(
            auth_data, client_data, b"signature", None, b"credential", b"user@example.com", session_id="session"
        )

    def test_both_ceremonies_reject_untrusted_contexts(self) -> None:
        cases: list[tuple[str, dict[str, object], str]] = [
            ("other.example", {"origin": "https://example.com"}, "RP ID hash"),
            ("example.com", {}, "origin"),
            ("example.com", {"origin": "https://other.example.com"}, "origin"),
            ("example.com", {"origin": "https://example.com:8443"}, "origin"),
            ("example.com", {"origin": "https://example.com", "crossOrigin": True}, "Cross-origin"),
            ("example.com", {"origin": "https://example.com", "crossOrigin": 0}, "Cross-origin"),
            ("example.com", {"origin": "https://example.com", "topOrigin": "https://example.com"}, "Cross-origin"),
        ]
        for kind in ("create", "get"):
            for rp_id, fields, error in cases:
                with (
                    self.subTest(kind=kind, rp_id=rp_id, fields=fields),
                    self.assertRaisesRegex(VerificationError, error),
                ):
                    self.ceremony(kind, rp_id, **fields)
        self.backend.add_credential_for_user.assert_not_called()
        self.backend.get_credential_for_user.assert_not_called()

    def test_configured_origins_and_rp_id(self) -> None:
        origins = {"https://login.example.com", "https://accounts.example.com:8443"}
        self.rp = RelyingPartyManager("Example", "example.com", self.backend, expected_origins=origins)
        for origin in origins:
            with self.subTest(origin=origin):
                self.assertIs(self.ceremony("get", "example.com", origin=origin, crossOrigin=False)["verified"], True)
        origins.add("https://changed.example.com")
        with self.assertRaisesRegex(VerificationError, "origin"):
            self.ceremony("get", "example.com", origin="https://changed.example.com")
        with self.assertRaisesRegex(VerificationError, "origin"):
            self.ceremony("get", "example.com", origin="https://example.com")
        self.assertEqual(
            self.rp.get_registration_options("user@example.com", session_id="session")["rp"],
            {"id": "example.com", "name": "Example"},
        )
        self.assertEqual(
            self.rp.get_authentication_options("user@example.com", session_id="session")["rpId"], "example.com"
        )

    def test_default_origin(self) -> None:
        self.assertIs(self.ceremony("get", "example.com", origin="https://example.com")["verified"], True)
        with self.assertRaises(AttributeError):
            setattr(self.rp, "rp_id", None)

    def test_embedded_assertions_require_the_configured_top_origin(self) -> None:
        self.rp = RelyingPartyManager(
            "Example", "example.com", self.backend, expected_top_origins={"https://portal.example.org"}
        )
        fields = {"origin": "https://example.com", "crossOrigin": True}
        self.assertTrue(
            self.ceremony("get", "example.com", **fields, topOrigin="https://portal.example.org")["verified"]
        )
        with self.assertRaises(VerificationError):
            self.ceremony("get", "example.com", **fields, topOrigin="https://other.example.org")
        with self.assertRaises(VerificationError):
            self.ceremony("get", "example.com", **fields)

    def test_invalid_configuration(self) -> None:
        for rp_id in ("", "https://example.com", "example.com:443", "*.example.com", "faß.de", "a" * 64 + ".com"):
            with self.subTest(rp_id=rp_id), self.assertRaises(ValueError):
                RelyingPartyManager("Example", rp_id)
        for origins in (
            [],
            ["http://example.com"],
            ["https://a@example.com"],
            ["https://example.com/path"],
            ["https://faß.de"],
        ):
            with self.subTest(origins=origins), self.assertRaises(ValueError):
                RelyingPartyManager("Example", "example.com", expected_origins=origins)

    def test_internationalized_rp_uses_browser_ascii_name(self) -> None:
        self.rp = RelyingPartyManager("Example", "XN--FA-HIA.DE", self.backend)
        self.assertEqual(self.rp.rp_id, "xn--fa-hia.de")
        self.assertTrue(self.ceremony("get", "xn--fa-hia.de", origin="https://xn--fa-hia.de")["verified"])
        with self.assertRaises(VerificationError):
            self.ceremony("get", "xn--fa-hia.de", origin="https://fass.de")
