"""Android key attestation certificate schema and WebAuthn §8.4 verification."""

from typing import Annotated

from cryptography import x509
from cryptography.hazmat import asn1

from .attestation import _decode_extension, certificate_path, verify_certificate_signature
from .authenticators import AuthenticatorData
from .credentials import Credential
from .exceptions import AttestationError
from .trust import CertificateTrust

_KEY_DESCRIPTION = x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.1.17")


@asn1.sequence
class _RootOfTrust:
    verified_boot_key: bytes
    device_locked: bool
    verified_boot_state: asn1.TLV
    verified_boot_hash: bytes


# https://source.android.com/docs/security/features/keystore/attestation
@asn1.sequence
class _AuthorizationList:
    purpose: Annotated[asn1.SetOf[int] | None, asn1.Explicit(1)] = None
    algorithm: Annotated[int | None, asn1.Explicit(2)] = None
    key_size: Annotated[int | None, asn1.Explicit(3)] = None
    block_mode: Annotated[asn1.SetOf[int] | None, asn1.Explicit(4)] = None
    digest: Annotated[asn1.SetOf[int] | None, asn1.Explicit(5)] = None
    padding: Annotated[asn1.SetOf[int] | None, asn1.Explicit(6)] = None
    caller_nonce: Annotated[asn1.Null | None, asn1.Explicit(7)] = None
    min_mac_length: Annotated[int | None, asn1.Explicit(8)] = None
    ec_curve: Annotated[int | None, asn1.Explicit(10)] = None
    ml_dsa_variant: Annotated[int | None, asn1.Explicit(11)] = None
    rsa_public_exponent: Annotated[int | None, asn1.Explicit(200)] = None
    mgf_digest: Annotated[asn1.SetOf[int] | None, asn1.Explicit(203)] = None
    rollback_resistance: Annotated[asn1.Null | None, asn1.Explicit(303)] = None
    early_boot_only: Annotated[asn1.Null | None, asn1.Explicit(305)] = None
    active_date_time: Annotated[int | None, asn1.Explicit(400)] = None
    origination_expire_date_time: Annotated[int | None, asn1.Explicit(401)] = None
    usage_expire_date_time: Annotated[int | None, asn1.Explicit(402)] = None
    usage_count_limit: Annotated[int | None, asn1.Explicit(405)] = None
    user_secure_id: Annotated[int | None, asn1.Explicit(502)] = None
    no_auth_required: Annotated[asn1.Null | None, asn1.Explicit(503)] = None
    user_auth_type: Annotated[int | None, asn1.Explicit(504)] = None
    auth_timeout: Annotated[int | None, asn1.Explicit(505)] = None
    allow_while_on_body: Annotated[asn1.Null | None, asn1.Explicit(506)] = None
    trusted_user_presence_required: Annotated[asn1.Null | None, asn1.Explicit(507)] = None
    trusted_confirmation_required: Annotated[asn1.Null | None, asn1.Explicit(508)] = None
    unlocked_device_required: Annotated[asn1.Null | None, asn1.Explicit(509)] = None
    all_applications: Annotated[asn1.Null | None, asn1.Explicit(600)] = None
    application_id: Annotated[bytes | None, asn1.Explicit(601)] = None
    creation_date_time: Annotated[int | None, asn1.Explicit(701)] = None
    origin: Annotated[int | None, asn1.Explicit(702)] = None
    root_of_trust: Annotated[_RootOfTrust | None, asn1.Explicit(704)] = None
    os_version: Annotated[int | None, asn1.Explicit(705)] = None
    os_patch_level: Annotated[int | None, asn1.Explicit(706)] = None
    attestation_application_id: Annotated[bytes | None, asn1.Explicit(709)] = None
    attestation_id_brand: Annotated[bytes | None, asn1.Explicit(710)] = None
    attestation_id_device: Annotated[bytes | None, asn1.Explicit(711)] = None
    attestation_id_product: Annotated[bytes | None, asn1.Explicit(712)] = None
    attestation_id_serial: Annotated[bytes | None, asn1.Explicit(713)] = None
    attestation_id_imei: Annotated[bytes | None, asn1.Explicit(714)] = None
    attestation_id_meid: Annotated[bytes | None, asn1.Explicit(715)] = None
    attestation_id_manufacturer: Annotated[bytes | None, asn1.Explicit(716)] = None
    attestation_id_model: Annotated[bytes | None, asn1.Explicit(717)] = None
    vendor_patch_level: Annotated[int | None, asn1.Explicit(718)] = None
    boot_patch_level: Annotated[int | None, asn1.Explicit(719)] = None
    device_unique_attestation: Annotated[asn1.Null | None, asn1.Explicit(720)] = None
    attestation_id_second_imei: Annotated[bytes | None, asn1.Explicit(723)] = None
    module_hash: Annotated[bytes | None, asn1.Explicit(724)] = None


@asn1.sequence
class _KeyDescription:
    attestation_version: int
    attestation_security_level: asn1.TLV
    keymaster_version: int
    keymaster_security_level: asn1.TLV
    challenge: bytes
    unique_id: bytes
    software_enforced: _AuthorizationList
    hardware_enforced: _AuthorizationList


def _validate_description(encoded: bytes, *, client_data_hash: bytes) -> None:
    description = _decode_extension(_KeyDescription, data=encoded)
    if description.challenge != client_data_hash:
        raise AttestationError("Android attestation challenge differs from the client data hash")
    # cryptography represents ASN.1 ENUMERATED using a TLV.
    for level in (description.attestation_security_level, description.keymaster_security_level):
        if level.tag_bytes != b"\x0a" or bytes(level.data) not in (b"\x00", b"\x01", b"\x02"):
            raise AttestationError("Invalid Android attestation security level")
    lists = (description.software_enforced, description.hardware_enforced)
    for auth in lists:
        if auth.all_applications is not None:
            raise AttestationError("Android credential permits all applications")
        if auth.root_of_trust is not None:
            state = auth.root_of_trust.verified_boot_state
            if state.tag_bytes != b"\x0a" or bytes(state.data) not in (b"\x00", b"\x01", b"\x02", b"\x03"):
                raise AttestationError("Invalid Android verified boot state")
    if {auth.origin for auth in lists if auth.origin is not None} != {0}:
        raise AttestationError("Android credential was not generated by the keystore")
    if {p for auth in lists if auth.purpose is not None for p in auth.purpose.as_list()} != {2}:
        raise AttestationError("Android credential is not restricted to signing")


def verify_android_key(
    statement: dict[str, object],
    *,
    auth_data: AuthenticatorData,
    client_data_hash: bytes,
    trust: CertificateTrust | None,
) -> Credential:
    credential = auth_data.credential
    algorithm, signature = statement.get("alg"), statement.get("sig")
    if (
        trust is None
        or credential is None
        or statement.keys() != {"x5c", "alg", "sig"}
        or type(algorithm) is not int
        or not isinstance(signature, bytes)
    ):
        raise AttestationError("Invalid or untrusted Android key attestation")
    chain = certificate_path(statement)
    leaf = chain[0]
    if leaf.public_key() != credential.public_key.cryptography_key:
        raise AttestationError("Android attestation certificate differs from the credential public key")
    verify_certificate_signature(
        leaf, algorithm=algorithm, signature=signature, signed_data=auth_data.raw_auth_data + client_data_hash
    )
    verified_chain = trust.verify(chain)
    # verify() checked the intermediates. Android requires a status check for every certificate.
    if len(verified_chain) > 1:
        trust._require_good_status(leaf, issuer=verified_chain[1])
    root = verified_chain[-1]
    trust._require_good_status(root, issuer=root)
    # Only the first key description issued by the trusted attestation hierarchy is authoritative.
    for issuer in verified_chain[1:]:
        try:
            issuer.extensions.get_extension_for_oid(_KEY_DESCRIPTION)
        except x509.ExtensionNotFound:
            continue
        raise AttestationError("Android attestation is subordinate to an attested key")
    try:
        extension = leaf.extensions.get_extension_for_oid(_KEY_DESCRIPTION)
    except x509.ExtensionNotFound as exc:
        raise AttestationError("Missing Android key description") from exc
    if not isinstance(extension.value, x509.UnrecognizedExtension):
        raise AttestationError("Invalid Android key description")
    _validate_description(extension.value.value, client_data_hash=client_data_hash)
    return credential
