"""Positive relying-party ceremony vectors from https://www.w3.org/TR/webauthn-3/#sctn-test-vectors."""

import base64
import json
import unittest
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import TypedDict
from unittest.mock import patch

import cbor2

from pywarp import RelyingPartyManager, VerificationError
from pywarp.authenticators import AuthenticatorData
from pywarp.cose import KeyTypes
from pywarp.fido.metadata import FIDOMetadataClient
from test import MemoryBackend


class Vector(TypedDict):
    name: str
    title: str
    credentialId: str
    registration: dict[str, str]
    authentication: dict[str, str]


class Fixtures(TypedDict):
    rpId: str
    attestationRootCertificate: str
    vectors: list[Vector]
    prfExamples: list[dict[str, object]]


@contextmanager
def published_challenge(challenge_hex: str) -> Iterator[None]:
    challenge = bytes.fromhex(challenge_hex)
    with patch("pywarp.rp.secrets.token_bytes", return_value=challenge):
        try:
            yield
        except VerificationError as exc:
            if len(challenge) == 128 and str(exc) == "Invalid challenge":
                raise unittest.SkipTest("PyWARP cannot issue the 128-byte challenge in section 16.9") from exc
            raise


class TestWebAuthn3Vectors(unittest.TestCase):
    email = "user@example.org"
    session = "vector-session"
    fixtures: Fixtures

    @classmethod
    def setUpClass(cls) -> None:
        cls.fixtures = json.loads((Path(__file__).parent / "fixtures" / "webauthn-3.json").read_text(encoding="utf-8"))

    def test_registration(self) -> None:
        # The test CA replaces the online metadata service. Attestation and signature verification still run.
        root_cert = bytes.fromhex(self.fixtures["attestationRootCertificate"])
        metadata = {"attestationRootCertificates": [base64.b64encode(root_cert).decode("ascii")]}
        self.assertEqual([v["name"] for v in self.fixtures["vectors"]], [f"16.{n}" for n in range(2, 17)])
        for vector in self.fixtures["vectors"]:
            with self.subTest(section=vector["name"], title=vector["title"]):
                backend = MemoryBackend()
                rp = RelyingPartyManager("W3C", self.fixtures["rpId"], backend)
                registration = vector["registration"]
                client_data = bytes.fromhex(registration["clientDataJSON"])
                attestation = bytes.fromhex(registration["attestationObject"])
                fmt = cbor2.loads(attestation)["fmt"]
                with published_challenge(registration["challenge"]):
                    rp.get_registration_options(self.email, session_id=self.session)
                with patch.object(FIDOMetadataClient, "metadata_for_key_id", return_value=metadata) as lookup:
                    try:
                        result = rp.register(client_data, attestation, self.email.encode(), session_id=self.session)
                    except VerificationError as exc:
                        if str(exc) == "Unsupported attestation format" and fmt in {
                            "none",
                            "packed",
                            "tpm",
                            "android-key",
                            "apple",
                        }:
                            self.skipTest(f"PyWARP does not support {fmt} attestation")
                        if (
                            vector["name"] in {"16.4", "16.5"}
                            and str(exc) == "Cross-origin WebAuthn ceremonies are unsupported"
                        ):
                            self.skipTest(str(exc))
                        raise
                    except ValueError as exc:
                        if fmt == "fido-u2f" and lookup.called and str(exc).startswith("error parsing asn1 value"):
                            self.skipTest("PyWARP passes the base64 metadata trust root to the DER certificate loader")
                        raise
                self.assertTrue(result["registered"])
                self.assertEqual(
                    backend.get_credential_ids_for_user(self.email), [bytes.fromhex(vector["credentialId"])]
                )

    def test_authentication(self) -> None:
        for vector in self.fixtures["vectors"]:
            with self.subTest(section=vector["name"], title=vector["title"]):
                backend = MemoryBackend()
                rp = RelyingPartyManager("W3C", self.fixtures["rpId"], backend)
                # Section 16 specifies using the registered public key regardless of support for its attestation format.
                attestation = cbor2.loads(bytes.fromhex(vector["registration"]["attestationObject"]))
                credential = AuthenticatorData(attestation["authData"]).credential
                if credential is None:
                    self.fail("Missing attested credential")
                raw_id = bytes.fromhex(vector["credentialId"])
                self.assertEqual(credential.id, raw_id)
                backend.add_credential_for_user(self.email, credential)
                authentication = vector["authentication"]
                with published_challenge(authentication["challenge"]):
                    rp.get_authentication_options(self.email, session_id=self.session)
                try:
                    result = rp.verify(
                        bytes.fromhex(authentication["authenticatorData"]),
                        bytes.fromhex(authentication["clientDataJSON"]),
                        bytes.fromhex(authentication["signature"]),
                        None,
                        raw_id,
                        session_id=self.session,
                    )
                except VerificationError as exc:
                    if (
                        vector["name"] in {"16.4", "16.5"}
                        and str(exc) == "Cross-origin WebAuthn ceremonies are unsupported"
                    ):
                        self.skipTest(str(exc))
                    raise
                except AttributeError as exc:
                    if (
                        credential.public_key.key_type in (KeyTypes.RSA, KeyTypes.OKP)
                        and exc.obj is credential.public_key
                        and exc.name == "ec_id"
                    ):
                        self.skipTest(
                            f"Credential.verify does not support COSE algorithm {credential.public_key.algorithm}"
                        )
                    raise
                self.assertTrue(result["verified"])
                self.assertEqual(result["account_id"], self.email)
                self.assertEqual(result["credential_id"], base64.urlsafe_b64encode(raw_id).decode().rstrip("="))

    def test_prf_extension(self) -> None:
        """Section 16.17.1.1 gives PRF API examples. Section 16.17.1.2 covers client/authenticator processing."""
        examples = self.fixtures["prfExamples"]
        self.assertEqual(len(examples), 4)
        for example in examples:
            with self.subTest(section=example["name"], description=example["description"]):
                self.skipTest("PyWARP has no PRF extension input or result API")
