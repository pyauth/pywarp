"""Decoder settings for WebAuthn's CTAP2 CBOR profile."""

from io import BytesIO
from typing import NoReturn

import cbor2

MAX_FIELD_BYTES = 64 * 1024
MAX_EXTENSION_BYTES = 16 * 1024
MAX_COSE_KEY_BYTES = 4 * 1024


class _RejectTags(dict[int, cbor2.SemanticDecoderCallback]):
    def __missing__(self, tag: int) -> NoReturn:
        # cbor2 consults this mapping before dispatching even its built-in tags.
        raise cbor2.CBORDecodeError(f"CBOR tag {tag} is forbidden in WebAuthn")


def load_cbor(stream: BytesIO, *, max_bytes: int, max_depth: int = 4, string_keys_only: bool = False) -> object:
    """Read one item within its byte budget, leaving any following item in the stream."""
    start = stream.tell()
    window = BytesIO(stream.read(max_bytes))
    stream.seek(start)
    value = cbor2.load(
        window,
        semantic_decoders=_RejectTags(),
        max_depth=max_depth,
        allow_duplicate_keys=False,
        allow_indefinite=False,
        strict_hashable_types=string_keys_only,
    )
    stream.seek(start + window.tell())
    return value
