"""FastAPI routes for WebAuthn enrollment and sign-in."""

from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager
from typing import Literal, Protocol

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from .exceptions import VerificationError
from .rp import RelyingPartyManager, VerifiedAssertion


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


class _AuthenticationResult(BaseModel):
    verified: Literal[True]
    email: str
    credential_id: str


class SignInHandler(Protocol):
    """Application callback that establishes a login from the verified identity."""

    def __call__(self, assertion: VerifiedAssertion, /, *, request: Request, response: Response) -> None: ...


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
    credential JSON. The synchronous sign-in callback can use the request and
    response to rotate a session and log in the verified account.

    The router runs the synchronous relying party and sign-in callback in
    FastAPI's worker pool. FastAPI resolves sync or async dependencies as usual.
    """

    def __init__(
        self,
        relying_party: RelyingPartyManager,
        *,
        session_id: Callable[..., str | Awaitable[str]],
        enrollment_email: Callable[..., str | Awaitable[str]],
        on_sign_in: SignInHandler,
    ) -> None:
        super().__init__()

        @self.post("/register/options")
        def registration_options(
            *, email: str = Depends(enrollment_email), session: str = Depends(session_id)
        ) -> dict[str, object]:
            with _ceremony():
                return relying_party.get_registration_options(email, session_id=session)

        @self.post("/register")
        def register(
            credential: RegistrationCredential,
            *,
            email: str = Depends(enrollment_email),
            session: str = Depends(session_id),
        ) -> dict[str, bool]:
            with _ceremony():
                return relying_party.register(credential.model_dump(), email=email, session_id=session)

        @self.post("/authenticate/options")
        def authentication_options(
            account: _AuthenticationOptionsRequest, *, session: str = Depends(session_id)
        ) -> dict[str, object]:
            with _ceremony():
                return dict(relying_party.get_authentication_options(account.email, session_id=session))

        @self.post("/authenticate")
        def authenticate(
            credential: AuthenticationCredential,
            *,
            request: Request,
            response: Response,
            session: str = Depends(session_id),
        ) -> _AuthenticationResult:
            with _ceremony():
                assertion = relying_party.verify(credential.model_dump(), session_id=session)
            on_sign_in(assertion, request=request, response=response)
            return _AuthenticationResult(**assertion)
