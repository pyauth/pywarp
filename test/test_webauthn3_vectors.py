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
from cryptography import x509

from pywarp import CertificateTrust, PRFInputs, PRFOutputs, PRFValues, RelyingPartyManager, VerificationError
from pywarp.authenticators import AuthenticatorData
from pywarp.util import b64url_decode, b64url_encode
from test import MemoryBackend, authentication_json, make_ec_credential, registration_json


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
    prfExamples: list["PRFExample"]
    prfCtapExamples: list["PRFCtapExample"]


class PRFVectorInputs(TypedDict, total=False):
    eval: dict[str, str]
    evalByCredential: dict[str, dict[str, str]]


class PRFExample(TypedDict, total=False):
    name: str
    description: str
    inputs: PRFVectorInputs
    resultBytes: str


class PRFCtapExample(TypedDict):
    name: str
    eval: dict[str, str]
    results: dict[str, str]


def vector_values(values: dict[str, str]) -> PRFValues:
    return PRFValues(
        bytes.fromhex(values["first"]), second=bytes.fromhex(values["second"]) if "second" in values else None
    )


@contextmanager
def published_challenge(rp: RelyingPartyManager, challenge_hex: str) -> Iterator[None]:
    challenge = bytes.fromhex(challenge_hex)
    rp.challenge_size = len(challenge)
    with patch("pywarp.rp.secrets.token_bytes", return_value=challenge) as random_bytes:
        yield
        random_bytes.assert_called_once_with(len(challenge))


class TestWebAuthn3Vectors(unittest.TestCase):
    email = "user@example.org"
    session = "vector-session"
    fixtures: Fixtures

    @classmethod
    def setUpClass(cls) -> None:
        cls.fixtures = json.loads((Path(__file__).parent / "fixtures" / "webauthn-3.json").read_text(encoding="utf-8"))

    def relying_party(
        self, backend: MemoryBackend, trust: dict[str, CertificateTrust] | None = None
    ) -> RelyingPartyManager:
        return RelyingPartyManager(
            "W3C",
            rp_id=self.fixtures["rpId"],
            credential_storage_backend=backend,
            attestation_trust=trust,
            allow_none_attestation=True,
            allow_self_attestation=True,
        )

    @contextmanager
    def check_vector_origin(self, section: str) -> Iterator[None]:
        if section in {"16.4", "16.5"}:
            with self.assertRaisesRegex(VerificationError, "^Unsupported WebAuthn origin$"):
                yield
            self.skipTest("This vector uses an unsupported WebAuthn origin")
        else:
            yield

    def test_registration(self) -> None:
        root_cert = x509.load_der_x509_certificate(bytes.fromhex(self.fixtures["attestationRootCertificate"]))
        trust = {fmt: CertificateTrust((root_cert,)) for fmt in ("fido-u2f", "packed", "tpm")}
        trust["android-key"] = CertificateTrust((root_cert,), check_intermediate_status=lambda cert, *, issuer: True)
        self.assertEqual([v["name"] for v in self.fixtures["vectors"]], [f"16.{n}" for n in range(2, 17)])
        for vector in self.fixtures["vectors"]:
            with self.subTest(section=vector["name"], title=vector["title"]), self.check_vector_origin(vector["name"]):
                backend = MemoryBackend()
                rp = self.relying_party(backend, trust)
                registration = vector["registration"]
                credential_json = registration_json(
                    bytes.fromhex(vector["credentialId"]),
                    client_data=bytes.fromhex(registration["clientDataJSON"]),
                    attestation=bytes.fromhex(registration["attestationObject"]),
                )
                with published_challenge(rp, registration["challenge"]):
                    rp.start_registration(self.email, session_id=self.session)
                if vector["name"] == "16.15":
                    with self.assertRaisesRegex(VerificationError, "^Unsupported attestation format$"):
                        rp.finish_registration(credential_json, expected_email=self.email, session_id=self.session)
                    self.skipTest("Apple anonymous attestation is unsupported")
                result = rp.finish_registration(credential_json, expected_email=self.email, session_id=self.session)
                self.assertEqual(result["credential_id"], b64url_encode(bytes.fromhex(vector["credentialId"])))
                self.assertEqual(
                    backend.get_credential_ids_for_user(self.email), [bytes.fromhex(vector["credentialId"])]
                )

    def test_registration_checks_the_browser_credential_id(self) -> None:
        vector = self.fixtures["vectors"][0]
        registration = vector["registration"]
        backend = MemoryBackend()
        rp = self.relying_party(backend)
        with published_challenge(rp, registration["challenge"]):
            rp.start_registration(self.email, session_id=self.session)
        response = registration_json(
            b"another credential",
            client_data=bytes.fromhex(registration["clientDataJSON"]),
            attestation=bytes.fromhex(registration["attestationObject"]),
        )
        with self.assertRaisesRegex(VerificationError, "does not match the attested credential"):
            rp.finish_registration(response, expected_email=self.email, session_id=self.session)
        self.assertEqual(backend.get_credential_ids_for_user(self.email), [])

    def test_u2f_registration_requires_trusted_root(self) -> None:
        rp = self.relying_party(MemoryBackend())
        vector = next(v for v in self.fixtures["vectors"] if v["name"] == "16.16")
        registration = vector["registration"]
        with published_challenge(rp, registration["challenge"]):
            rp.start_registration(self.email, session_id=self.session)
        with self.assertRaisesRegex(VerificationError, "Configure trusted attestation certificates for fido-u2f"):
            rp.finish_registration(
                registration_json(
                    bytes.fromhex(vector["credentialId"]),
                    client_data=bytes.fromhex(registration["clientDataJSON"]),
                    attestation=bytes.fromhex(registration["attestationObject"]),
                ),
                expected_email=self.email,
                session_id=self.session,
            )

    def test_authentication(self) -> None:
        for vector in self.fixtures["vectors"]:
            with self.subTest(section=vector["name"], title=vector["title"]), self.check_vector_origin(vector["name"]):
                backend = MemoryBackend()
                rp = self.relying_party(backend)
                # Section 16 specifies using the registered public key regardless of support for its attestation format.
                attestation = cbor2.loads(bytes.fromhex(vector["registration"]["attestationObject"]))
                registration_data = AuthenticatorData(attestation["authData"])
                credential = registration_data.credential
                if credential is None:
                    self.fail("Missing attested credential")
                raw_id = bytes.fromhex(vector["credentialId"])
                self.assertEqual(credential.id, raw_id)
                backend.add_credential_for_user(
                    self.email, credential=credential, sign_count=registration_data.signature_counter
                )
                authentication = vector["authentication"]
                with published_challenge(rp, authentication["challenge"]):
                    rp.start_authentication(self.email, session_id=self.session)
                result = rp.finish_authentication(
                    authentication_json(
                        raw_id,
                        client_data=bytes.fromhex(authentication["clientDataJSON"]),
                        auth_data=bytes.fromhex(authentication["authenticatorData"]),
                        signature=bytes.fromhex(authentication["signature"]),
                    ),
                    session_id=self.session,
                )
                self.assertEqual(result["email"], self.email)
                self.assertEqual(result["credential_id"], base64.urlsafe_b64encode(raw_id).decode().rstrip("="))

    def test_prf_extension(self) -> None:
        """Section 16.17.1.1 gives PRF API examples."""
        examples = self.fixtures["prfExamples"]
        self.assertEqual(len(examples), 4)
        for example in examples:
            with self.subTest(section=example["name"], description=example["description"]):
                inputs = example["inputs"]
                default = vector_values(inputs["eval"]) if "eval" in inputs else None
                per_key = {b64url_decode(k): vector_values(v) for k, v in inputs.get("evalByCredential", {}).items()}
                prf = PRFInputs(default, eval_by_credential=per_key or None)
                backend = MemoryBackend()
                rp = self.relying_party(backend)
                if not per_key:
                    registration_options = rp.start_registration(self.email, session_id=self.session, prf=prf)
                    self.assertEqual(registration_options["extensions"], {"prf": prf.as_json()})
                    self.assertEqual(
                        PRFOutputs.from_client_extensions({"prf": {"enabled": True}}, registration=True),
                        PRFOutputs(enabled=True),
                    )
                credential_id = next(iter(per_key), b"vector-key")
                backend.add_credential_for_user(
                    self.email, credential=make_ec_credential(credential_id)[0], sign_count=0
                )
                authentication_options = rp.start_authentication(self.email, session_id=self.session, prf=prf)
                expected: dict[str, object] = {}
                if "eval" in inputs:
                    expected["eval"] = {k: b64url_encode(bytes.fromhex(v)) for k, v in inputs["eval"].items()}
                if "evalByCredential" in inputs:
                    expected["evalByCredential"] = {
                        key: {k: b64url_encode(bytes.fromhex(v)) for k, v in values.items()}
                        for key, values in inputs["evalByCredential"].items()
                    }
                self.assertEqual(json.loads(json.dumps(authentication_options))["extensions"]["prf"], expected)
                self.assertEqual(PRFOutputs.from_client_extensions({"prf": {}}, registration=False), PRFOutputs())
                for selected in [default, *per_key.values()]:
                    if selected is None:
                        continue
                    first = bytes.fromhex(example.get("resultBytes", "ab" * 32))
                    second = (
                        None if selected.second is None else first if selected.first == selected.second else bytes(32)
                    )
                    values = PRFValues(first, second=second)
                    output = PRFOutputs.from_client_extensions(
                        {"prf": {"results": values.as_json()}}, registration=False
                    )
                    self.assertEqual(output, PRFOutputs(results=values))

    def test_prf_ctap_examples(self) -> None:
        """Section 16.17.1.2 supplies RP inputs and client results for three CTAP2 exchanges."""
        examples = self.fixtures["prfCtapExamples"]
        self.assertEqual(len(examples), 3)
        backend = MemoryBackend()
        backend.add_credential_for_user(self.email, credential=make_ec_credential(b"prf-credential")[0], sign_count=0)
        rp = self.relying_party(backend)
        for example in examples:
            with self.subTest(example=example["name"]):
                prf = PRFInputs(eval=vector_values(example["eval"]))
                expected_eval = {
                    name: base64.urlsafe_b64encode(bytes.fromhex(value)).decode().rstrip("=")
                    for name, value in example["eval"].items()
                }
                registration = rp.start_registration(self.email, session_id=self.session, prf=prf)
                authentication = rp.start_authentication(self.email, session_id=self.session, prf=prf)
                for options in (registration, authentication):
                    self.assertEqual(json.loads(json.dumps(options))["extensions"]["prf"], {"eval": expected_eval})
                client_results = {
                    name: base64.urlsafe_b64encode(bytes.fromhex(value)).decode().rstrip("=")
                    for name, value in example["results"].items()
                }
                output = PRFOutputs.from_client_extensions({"prf": {"results": client_results}}, registration=False)
                self.assertEqual(output, PRFOutputs(results=vector_values(example["results"])))

    def test_prf_checks_credential_scope_and_result_size(self) -> None:
        request = PRFInputs(eval_by_credential={b"id": PRFValues(b"")})
        with self.assertRaises(ValueError):
            request.as_json()
        with self.assertRaises(ValueError):
            request.as_json(allowed_ids=[b"other"])
        self.assertIsNone(PRFOutputs.from_client_extensions({}, registration=False))
        with self.assertRaises(VerificationError):
            PRFOutputs.from_client_extensions({"prf": {"results": {"first": "YQ"}}}, registration=False)
