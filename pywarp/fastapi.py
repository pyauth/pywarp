"""FastAPI routes for WebAuthn registration and sign-in."""

from collections.abc import Awaitable, Callable, Iterator, Mapping
from contextlib import contextmanager
from typing import Annotated, Protocol

from fastapi import APIRouter, Body, Depends, HTTPException, Request, Response

from .exceptions import VerificationError
from .rp import CredentialIdentity, RelyingPartyManager


class SignInHandler(Protocol):
    """Synchronous application callback that establishes a login after verification."""

    def __call__(self, identity: CredentialIdentity, /, *, request: Request, response: Response) -> None: ...


@contextmanager
def _verification_errors() -> Iterator[None]:
    try:
        yield
    except VerificationError as exc:
        raise HTTPException(status_code=400, detail="WebAuthn ceremony failed") from exc


def create_router(
    relying_party: RelyingPartyManager,
    *,
    session_id: Callable[..., str | Awaitable[str]],
    enrollment_email: Callable[..., str | Awaitable[str]],
    on_sign_in: SignInHandler,
) -> APIRouter:
    """Build four POST routes to mount with ``app.include_router(router, prefix="/webauthn")``.

    Supply a session dependency that returns the same application-issued ID at start
    and finish. Both registration routes call ``enrollment_email`` to authorize the
    account. After credential verification, ``on_sign_in`` runs synchronously and can
    check the account's login policy before setting a cookie or response header.
    """
    # FastAPI supplies neither a user model nor a session store. The host app supplies both.
    router = APIRouter()

    @router.post("/register/options")
    def start_registration(
        *, email: str = Depends(enrollment_email), session: str = Depends(session_id)
    ) -> Mapping[str, object]:
        with _verification_errors():
            return relying_party.start_registration(email, session_id=session)

    @router.post("/register")
    def finish_registration(
        credential: dict[str, object],
        *,
        email: str = Depends(enrollment_email),
        session: str = Depends(session_id),
    ) -> CredentialIdentity:
        with _verification_errors():
            return relying_party.finish_registration(credential, expected_email=email, session_id=session)

    @router.post("/authenticate/options")
    def start_authentication(
        email: Annotated[str, Body(embed=True, min_length=1, max_length=320)], *, session: str = Depends(session_id)
    ) -> Mapping[str, object]:
        with _verification_errors():
            return relying_party.start_authentication(email, session_id=session)

    @router.post("/authenticate")
    def finish_authentication(
        credential: dict[str, object], *, request: Request, response: Response, session: str = Depends(session_id)
    ) -> CredentialIdentity:
        with _verification_errors():
            identity = relying_party.finish_authentication(credential, session_id=session)
        on_sign_in(identity, request=request, response=response)
        return identity

    return router
