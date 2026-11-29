import hashlib
import json
from pathlib import Path

import cbor2
from cryptography import x509

from pywarp.authenticators import AuthenticatorData
from pywarp.trust import CertificateTrust


def registration_fixture(section: str) -> tuple[dict[str, object], AuthenticatorData, bytes, CertificateTrust]:
    fixtures = json.loads((Path(__file__).parent / "fixtures" / "webauthn-3.json").read_text(encoding="utf-8"))
    registration = next(vector["registration"] for vector in fixtures["vectors"] if vector["name"] == section)
    attestation = cbor2.loads(bytes.fromhex(registration["attestationObject"]))
    root = x509.load_der_x509_certificate(bytes.fromhex(fixtures["attestationRootCertificate"]))
    client_hash = hashlib.sha256(bytes.fromhex(registration["clientDataJSON"])).digest()
    return attestation["attStmt"], AuthenticatorData(attestation["authData"]), client_hash, CertificateTrust((root,))
