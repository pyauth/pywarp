"""Relying-party inputs and JSON results for the WebAuthn prf client extension."""

from collections.abc import Collection, Mapping
from dataclasses import dataclass, field

from .exceptions import ExtensionVerificationError
from .util import b64url_decode, b64url_encode


@dataclass(frozen=True)
class PRFValues:
    first: bytes
    second: bytes | None = None

    def as_json(self) -> dict[str, str]:
        values = {"first": b64url_encode(self.first)}
        if self.second is not None:
            values["second"] = b64url_encode(self.second)
        return values


@dataclass(frozen=True)
class PRFInputs:
    """Request support with PRFInputs(), or supply default and per-credential inputs."""

    eval: PRFValues | None = None
    eval_by_credential: Mapping[bytes, PRFValues] | None = None

    def as_json(self, *, allowed_ids: Collection[bytes] | None = None) -> dict[str, object]:
        options: dict[str, object] = {}
        if self.eval is not None:
            options["eval"] = self.eval.as_json()
        if self.eval_by_credential is not None:
            if allowed_ids is None:
                raise ValueError("evalByCredential is supported only during authentication")
            if any(not key or key not in allowed_ids for key in self.eval_by_credential):
                raise ValueError("Every PRF credential ID must be present in allowCredentials")
            options["evalByCredential"] = {
                b64url_encode(key): values.as_json() for key, values in self.eval_by_credential.items()
            }
        return options


def _result_bytes(value: object) -> bytes:
    if isinstance(value, str) and len(value) == 43:
        try:
            decoded = b64url_decode(value)
        except ValueError as exc:
            raise ExtensionVerificationError("Invalid PRF result encoding") from exc
        if len(decoded) == 32 and b64url_encode(decoded) == value:
            return decoded
    raise ExtensionVerificationError("A PRF result must encode 32 bytes as base64url")


@dataclass(frozen=True)
class PRFOutputs:
    """Optional, unsigned client output. Keep encryption key material with its intended consumer."""

    enabled: bool | None = None
    results: PRFValues | None = field(default=None, repr=False)

    @classmethod
    def from_client_extensions(cls, extensions: Mapping[str, object], *, registration: bool) -> "PRFOutputs | None":
        """Read clientExtensionResults from a credential's JSON representation."""
        if "prf" not in extensions:
            return None
        output = extensions["prf"]
        if not isinstance(output, dict):
            raise ExtensionVerificationError("Invalid PRF extension result")
        enabled = output.get("enabled")
        if registration and not isinstance(enabled, bool):
            raise ExtensionVerificationError("A registration PRF result must report enabled")
        if not registration and "enabled" in output:
            raise ExtensionVerificationError("An authentication PRF result cannot report enabled")
        results = None
        if "results" in output:
            values = output["results"]
            if not isinstance(values, dict) or enabled is False:
                raise ExtensionVerificationError("Invalid PRF evaluation results")
            results = PRFValues(
                _result_bytes(values.get("first")),
                second=_result_bytes(values["second"]) if "second" in values else None,
            )
        return cls(enabled, results=results)
