import hashlib
import json
import struct
import unittest
from unittest.mock import Mock

import cbor2

from pywarp import Credential, CredentialIdentity, RelyingPartyManager, VerificationError
from pywarp.backends import AccountSnapshot, CredentialStorageBackend
from pywarp.util import b64url_encode
from test import authentication_json, registration_json


class TestRelyingPartyOrigins(unittest.TestCase):
    expected_identity: CredentialIdentity = {
        "email": "user@example.com",
        "user_handle": b64url_encode(b"opaque handle"),
        "credential_id": b64url_encode(b"credential"),
        "public_key_algorithm": -7,
    }

    def setUp(self) -> None:
        self.backend = Mock(spec=CredentialStorageBackend)
        account = AccountSnapshot(
            "user@example.com", credential_ids=frozenset({b"credential"}), user_handle=b"opaque handle"
        )
        self.backend.get_authentication_account.return_value = account
        self.backend.get_challenge_account.return_value = account
        self.backend.get_or_create_user_handle.return_value = b"opaque handle"
        self.backend.get_credential_ids_for_user.return_value = [b"credential"]
        self.backend.get_credential_for_user.return_value = Mock(
            spec=Credential, id=b"credential", public_key=Mock(algorithm=-7)
        )
        self.rp = RelyingPartyManager("Example", rp_id="example.com", credential_storage_backend=self.backend)

    def ceremony(self, kind: str, rp_id: str, **client_fields: object) -> CredentialIdentity:
        client_data = json.dumps(
            {"type": f"webauthn.{kind}", "challenge": b64url_encode(bytes(32)), **client_fields}
        ).encode()
        auth_data = struct.pack(">32sBI", hashlib.sha256(rp_id.encode()).digest(), 1, 0)
        if kind == "create":
            attestation = cbor2.dumps({"fmt": "fido-u2f", "authData": auth_data, "attStmt": {}})
            return self.rp.finish_registration(
                registration_json(b"credential", client_data=client_data, attestation=attestation),
                expected_email="user@example.com",
                session_id="session",
            )
        return self.rp.finish_authentication(
            authentication_json(b"credential", client_data=client_data, auth_data=auth_data, signature=b"signature"),
            expected_email="user@example.com",
            session_id="session",
        )

    def test_both_ceremonies_reject_untrusted_contexts(self) -> None:
        cases: list[tuple[str, dict[str, object], str]] = [
            ("other.example", {"origin": "https://example.com"}, "RP ID hash"),
            ("example.com", {}, "origin"),
            ("example.com", {"origin": "https://other.example.com"}, "origin"),
            ("example.com", {"origin": "https://example.com:8443"}, "origin"),
            ("example.com", {"origin": "https://example.com", "crossOrigin": True}, "Unsupported WebAuthn origin"),
            ("example.com", {"origin": "https://example.com", "crossOrigin": 0}, "Unsupported WebAuthn origin"),
            ("example.com", {"origin": "https://example.com", "topOrigin": None}, "top origin"),
            ("example.com", {"origin": "https://example.com", "topOrigin": "https://other.example"}, "top origin"),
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
        self.rp = RelyingPartyManager(
            "Example", rp_id="example.com", credential_storage_backend=self.backend, expected_origins=origins
        )
        for origin in origins:
            with self.subTest(origin=origin):
                result = self.ceremony("get", "example.com", origin=origin, crossOrigin=False, topOrigin=origin)
                self.assertEqual(result, self.expected_identity)
        for kind in ("create", "get"):
            with self.subTest(kind=kind), self.assertRaisesRegex(VerificationError, "top origin"):
                self.ceremony(
                    kind,
                    "example.com",
                    origin="https://login.example.com",
                    topOrigin="https://accounts.example.com:8443",
                )
        origins.add("https://changed.example.com")
        with self.assertRaisesRegex(VerificationError, "origin"):
            self.ceremony("get", "example.com", origin="https://changed.example.com")
        with self.assertRaisesRegex(VerificationError, "origin"):
            self.ceremony("get", "example.com", origin="https://example.com")
        self.assertEqual(
            self.rp.start_registration("user@example.com", session_id="session")["rp"],
            {"id": "example.com", "name": "Example"},
        )
        self.assertEqual(self.rp.start_authentication("user@example.com", session_id="session")["rpId"], "example.com")

    def test_default_origin(self) -> None:
        self.assertEqual(self.ceremony("get", "example.com", origin="https://example.com"), self.expected_identity)
        with self.assertRaises(AttributeError):
            setattr(self.rp, "rp_id", None)

    def test_invalid_configuration(self) -> None:
        with self.assertRaisesRegex(TypeError, "credential_storage_backend"):
            RelyingPartyManager("Example", rp_id="example.com")  # type: ignore[call-arg]
        for rp_id in ("", "https://example.com", "example.com:443", "*.example.com", "faß.de", "a" * 64 + ".com"):
            with self.subTest(rp_id=rp_id), self.assertRaises(ValueError):
                RelyingPartyManager("Example", rp_id=rp_id, credential_storage_backend=self.backend)
        for origins in (
            [],
            ["http://example.com"],
            ["https://a@example.com"],
            ["https://example.com/path"],
            ["https://faß.de"],
        ):
            with self.subTest(origins=origins), self.assertRaises(ValueError):
                RelyingPartyManager(
                    "Example", rp_id="example.com", credential_storage_backend=self.backend, expected_origins=origins
                )

    def test_internationalized_rp_uses_browser_ascii_name(self) -> None:
        self.rp = RelyingPartyManager("Example", rp_id="XN--FA-HIA.DE", credential_storage_backend=self.backend)
        self.assertEqual(self.rp.rp_id, "xn--fa-hia.de")
        self.assertEqual(self.ceremony("get", "xn--fa-hia.de", origin="https://xn--fa-hia.de"), self.expected_identity)
        with self.assertRaises(VerificationError):
            self.ceremony("get", "xn--fa-hia.de", origin="https://fass.de")
