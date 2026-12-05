"""FastAPI routes for WebAuthn enrollment and sign-in."""

from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager
from typing import Literal, Protocol

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from .exceptions import VerificationError
from .rp import AuthenticationOptions, CredentialIdentity, RegistrationOptions, RelyingPartyManager


class _VerificationErrorResponse(BaseModel):
    detail: str


class _AuthenticationOptionsRequest(BaseModel):
    email: str = Field(min_length=1, max_length=320)


class _BrowserCredential(BaseModel):
    model_config = ConfigDict(extra="allow")
    type: Literal["public-key"]
    id: str
    rawId: str


class _AuthenticatorResponse(BaseModel):
    model_config = ConfigDict(extra="allow")
    clientDataJSON: str


class _AttestationResponse(_AuthenticatorResponse):
    attestationObject: str


class _AssertionResponse(_AuthenticatorResponse):
    authenticatorData: str
    signature: str
    userHandle: str | None = None


class RegistrationCredential(_BrowserCredential):
    """The browser's registration credential JSON, including any additional browser fields."""

    response: _AttestationResponse


class AuthenticationCredential(_BrowserCredential):
    """The browser's authentication credential JSON with the original encoded signed data."""

    response: _AssertionResponse


class CredentialIdentityResponse(BaseModel):
    """HTTP response for completed registration and authentication ceremonies."""

    email: str
    user_handle: str
    credential_id: str
    public_key_algorithm: int


class SignInHandler(Protocol):
    """Synchronous callback that establishes a login using the request or response."""

    def __call__(self, identity: CredentialIdentity, /, *, request: Request, response: Response) -> None: ...


@contextmanager
def _ceremony() -> Iterator[None]:
    try:
        yield
    except VerificationError as exc:
        raise HTTPException(status_code=400, detail="WebAuthn ceremony failed") from exc


class WebAuthnRouter(APIRouter):
    """Mount four POST routes with ``app.include_router(router, prefix="/webauthn")``.

    Supply FastAPI dependencies for the browser's server-issued session ID and
    the account authorized to enroll a credential. Both registration routes call
    the account dependency, which should raise an HTTP error for unauthorized
    requests. Authentication starts with an email and completes with the browser's
    credential JSON. The synchronous ``on_sign_in`` callback receives the verified
    ``CredentialIdentity`` and can use the request and response to establish a login session.

    FastAPI resolves sync or async dependencies and runs the synchronous
    relying party in its worker pool. The router calls ``on_sign_in`` directly
    with the verified identity, request and response. Use an application-owned
    finish route to await an async login service or return a custom response.
    """

    def __init__(
        self,
        relying_party: RelyingPartyManager,
        *,
        session_id: Callable[..., str | Awaitable[str]],
        enrollment_email: Callable[..., str | Awaitable[str]],
        on_sign_in: SignInHandler,
    ) -> None:
        super().__init__(
            responses={400: {"description": "WebAuthn ceremony failed", "model": _VerificationErrorResponse}}
        )

        # Describe the options without filtering additional WebAuthn fields from the response.
        @self.post("/register/options", response_model=None, responses={200: {"model": RegistrationOptions}})
        def start_registration(
            *, email: str = Depends(enrollment_email), session: str = Depends(session_id)
        ) -> RegistrationOptions:
            with _ceremony():
                return relying_party.start_registration(email, session_id=session)

        @self.post("/register", response_model=CredentialIdentityResponse)
        def finish_registration(
            credential: RegistrationCredential,
            *,
            email: str = Depends(enrollment_email),
            session: str = Depends(session_id),
        ) -> CredentialIdentity:
            with _ceremony():
                return relying_party.finish_registration(
                    credential.model_dump(), expected_email=email, session_id=session
                )

        @self.post("/authenticate/options", response_model=None, responses={200: {"model": AuthenticationOptions}})
        def start_authentication(
            account: _AuthenticationOptionsRequest, *, session: str = Depends(session_id)
        ) -> AuthenticationOptions:
            with _ceremony():
                return relying_party.start_authentication(account.email, session_id=session)

        @self.post("/authenticate", response_model=CredentialIdentityResponse)
        def finish_authentication(
            credential: AuthenticationCredential,
            *,
            request: Request,
            response: Response,
            session: str = Depends(session_id),
        ) -> CredentialIdentity:
            with _ceremony():
                identity = relying_party.finish_authentication(credential.model_dump(), session_id=session)
            on_sign_in(identity, request=request, response=response)
            return identity
