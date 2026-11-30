import struct
from io import BytesIO

import cbor2

from .credentials import Credential
from .exceptions import AuthenticatorDataError


class AuthenticatorData:
    def __init__(self, auth_data: bytes) -> None:
        self.raw_auth_data = auth_data
        if len(auth_data) < 37:
            raise AuthenticatorDataError("Incomplete authenticator data")
        self.rp_id_hash: bytes
        self.signature_counter: int
        self.rp_id_hash, flag_byte, self.signature_counter = struct.unpack(">32s1sI", auth_data[:37])
        flags = [bool(int(i)) for i in format(ord(flag_byte), "08b")]
        (
            self.extension_data_included,
            self.attested_credential_data_included,
            _,
            _,
            _,
            self.user_verified,
            _,
            self.user_present,
        ) = flags
        self.credential: Credential | None = None
        self.aaguid: bytes | None = None
        remaining = BytesIO(auth_data[37:])
        if self.attested_credential_data_included:
            header = remaining.read(18)
            if len(header) != 18:
                raise AuthenticatorDataError("Incomplete attested credential data")
            self.aaguid, credential_id_length = struct.unpack(">16sH", header)
            if not 1 <= credential_id_length <= 1023:
                raise AuthenticatorDataError("Credential ID must be between 1 and 1023 bytes")
            credential_id = remaining.read(credential_id_length)
            if len(credential_id) != credential_id_length:
                raise AuthenticatorDataError("Incomplete credential ID")
            self.credential = Credential(credential_id, credential_public_key=remaining)
        if self.extension_data_included:
            try:
                extensions = cbor2.load(remaining, allow_duplicate_keys=False, allow_indefinite=False)
            except cbor2.CBORDecodeError as exc:
                raise AuthenticatorDataError("Invalid authenticator extensions") from exc
            if not isinstance(extensions, dict) or not all(isinstance(key, str) for key in extensions):
                raise AuthenticatorDataError("Expected a map of authenticator extension outputs")
        if remaining.read(1):
            raise AuthenticatorDataError("Unexpected trailing authenticator data")
