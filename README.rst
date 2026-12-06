PyWARP: Python Web Authentication Relying Party library
=======================================================

**PyWARP** is an implementation of the W3C `WebAuthn <https://www.w3.org/TR/webauthn-3/>`_ standard's Relying Party
component in Python. The WebAuthn standard is used to provide advanced authentication security for two-factor,
multifactor and passwordless authentication models through the use of dedicated hardware security keys and biometric
devices such as `Yubico YubiKey <https://www.yubico.com/>`_,
`Google Titan <https://store.google.com/us/product/titan_security_key_kit>`_,
`TPM <https://en.wikipedia.org/wiki/Trusted_Platform_Module>`_, and
`Touch ID <https://en.wikipedia.org/wiki/Touch_ID>`_. PyWARP's design goal is to provide an
`ergonomic <https://github.com/google/mundane/blob/master/DESIGN.md>`_ and intuitive API to guide the implementer with good
defaults and trusted dependencies.

Compared to earlier two-factor standards like HOTP (`RFC 4226 <https://tools.ietf.org/html/rfc4226>`_) and TOTP
(`RFC 6238 <https://tools.ietf.org/html/rfc6238>`_), the
`FIDO U2F <https://en.wikipedia.org/wiki/Universal_2nd_Factor>`_ profile of WebAuthn uses asymmetric cryptography to
avoid using a shared secret design, which strengthens your authentication solution against server-side attacks. Hardware
U2F also sequesters the client secret in a dedicated single-purpose device, which strengthens your clients against
client-side attacks. And by automating scoping of credentials to relying party IDs (application origin/domain names),
WebAuthn/U2F adds protection against phishing attacks.

PyWARP implements the *Relying Party* component of WebAuthn. A Relying Party is a server-side application that instructs
the browser (user agent) to use WebAuthn APIs to authenticate its users.

**PyWARP** lets a Python web application register credentials and sign in users with
`WebAuthn <https://www.w3.org/TR/webauthn-3/>`_. The application is the *relying party* (RP).
It sends a challenge to the browser and verifies the response. PyWARP aims to make these
operations straightforward to use through sensible defaults and trusted dependencies.

WebAuthn calls one registration or authentication a `ceremony <https://www.w3.org/TR/webauthn-3/#ceremony>`_.
It includes what the user does, such as touching a security key, and the messages exchanged
by the browser, authenticator and relying party. An *application session* lets the site recognize
requests from the same browser. It can begin before sign-in and span several ceremonies.

In a registration ceremony, the user's *authenticator* creates a credential with a public and a private key.
The application stores the credential ID and public key. In an authentication ceremony, the authenticator uses the
private key to sign data that includes the application's fresh challenge. The browser sends this
signed response, called an *authentication assertion*, to the application. PyWARP checks the
signature with the stored public key. The private key stays under the authenticator's control.

An authenticator can be a hardware security key or a device's built-in authenticator.
For example, a Mac can use Touch ID to verify the user before signing. A *discoverable*
credential is one the authenticator can find for an RP without receiving its credential ID.
Passkeys are discoverable credentials. A hardware security key can also hold non-discoverable
credentials, which need their IDs supplied at sign-in.

The `Django <https://github.com/pyauth/pywarp/tree/main/examples/django>`__,
`FastAPI <https://github.com/pyauth/pywarp/tree/main/examples/fastapi>`__, and
`Flask <https://github.com/pyauth/pywarp/tree/main/examples/flask>`__ demos show how to register and sign in
with an email address and a security key or a device with Touch ID.

In addition to reading the `WebAuthn standard <https://www.w3.org/TR/webauthn-3/>`_, we recommend that implementers read
the `OWASP Authentication Cheat Sheet <https://www.owasp.org/index.php/Authentication_Cheat_Sheet>`_ and
`NIST SP 800-63-3: Digital Authentication Guideline <https://pages.nist.gov/800-63-3/>`_ for a high level overview of
authentication best practices.

Installation
------------
::

    pip install pywarp

PyWARP requires Python 3.11 or later.

PyWARP depends on `cryptography <https://github.com/pyca/cryptography>`_, which in turn requires OpenSSL and CFFI. See
the `cryptography installation docs <https://cryptography.io/en/latest/installation/>`_ for more details.

Using PyWARP
------------

The examples below use SQLite and SQLAlchemy 2. Install them with
``python -m pip install pywarp "SQLAlchemy>=2"``. The RP ID scopes a credential to a domain.
For a page at ``https://login.example.org:8443``, the RP ID can be ``login.example.org``
or its registrable parent domain ``example.org``. The browser prevents a phishing site on an
unrelated domain from requesting credentials for that RP ID.

PyWARP checks the page's *origin*, which includes the scheme, host and port. By default,
it expects ``https://<rp_id>``. When the page uses a subdomain of the RP ID or a non-default
port, include its full origin in ``expected_origins``.

.. code-block:: python

    from secrets import token_urlsafe

    from sqlalchemy import create_engine

    from pywarp import RelyingPartyManager, VerificationError
    from pywarp.sqlalchemy import SQLAlchemyBackend

    engine = create_engine("sqlite:///passkeys.sqlite3")
    backend = SQLAlchemyBackend(engine)
    backend.metadata.create_all(engine)
    rp = RelyingPartyManager(
        "Example",
        rp_id="example.org",
        expected_origins=["https://login.example.org:8443"],
        credential_storage_backend=backend,
    )

    def webauthn_session_id(session):
        if "webauthn_session_id" not in session:
            session["webauthn_session_id"] = token_urlsafe(32)
        return session["webauthn_session_id"]

The start and finish handlers run on separate HTTP requests. Pass your framework's session
to the helper on both requests. It reuses one ``session_id`` for the application session.
PyWARP generates a fresh challenge for each ceremony and checks that the response belongs
to the same session. It rejects expired or reused challenges. On ``VerificationError``, fail
the request before changing login state.

WebAuthn also defines an `authenticator session <https://www.w3.org/TR/webauthn-3/#authenticator-session>`_.
That is the connection between the browser and the authenticator. Your application manages its own session.

The start handler returns a JSON-ready dictionary. Its Python type is
``pywarp.RegistrationOptions`` or ``pywarp.AuthenticationOptions``. In the browser, pass those options to
the appropriate function below and POST its result as JSON to the finish handler
with the same session cookie and the framework's CSRF protection.

.. code-block:: javascript

    async function createCredential(options) {
        const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(options);
        const credential = await navigator.credentials.create({publicKey});
        return credential.toJSON();
    }

    async function getAssertion(options) {
        const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options);
        const credential = await navigator.credentials.get({publicKey});
        return credential.toJSON();
    }

Sign up and sign in with a passkey
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Your signup flow reserves a new account name and places it in
``session["signup_email"]``. Enforce that reservation across competing signup
requests. If the address is used for account recovery, verify mailbox ownership.
Use the reserved account for both registration handlers.

.. code-block:: python

    def signup_options(session):
        return rp.start_registration(
            session["signup_email"], session_id=webauthn_session_id(session), require_user_verification=True
        )

    def complete_signup(credential, *, session):
        return rp.finish_registration(
            credential, expected_email=session["signup_email"], session_id=webauthn_session_id(session),
            require_user_verification=True,
        )

Activate the reserved account after registration succeeds. PyWARP has stored the
credential ID and public key for that account. The sign-in handlers below take the email
entered on the sign-in form and rely on the authenticator to find a discoverable credential.
PyWARP sets ``residentKey`` to ``"preferred"`` at registration. An authenticator can therefore
create a non-discoverable credential, which needs its ID in the sign-in options.

.. code-block:: python

    def signin_options(email, *, session):
        return rp.start_authentication(
            email, session_id=webauthn_session_id(session), require_user_verification=True
        )

    def complete_signin(credential, *, session):
        return rp.finish_authentication(
            credential, session_id=webauthn_session_id(session), require_user_verification=True
        )

Both finish methods return a ``pywarp.CredentialIdentity`` dictionary describing the
verified credential and its account. The ``email`` is the application's account name.
The opaque ``user_handle`` stays the same across an account's credentials, and
``credential_id`` identifies one enrolled credential. The user handle and credential ID
are unpadded base64url strings. ``public_key_algorithm``
is the integer COSE algorithm ID for the credential's public key. PyWARP supplies
the verified account handle even when the authenticator omits ``userHandle`` on
sign-in. Check that the returned account is active before creating its login session.

These sign-in options and the packaged Django, FastAPI and Flask sign-in routes omit
``allowCredentials`` to keep the account's enrolled credential IDs private. A browser can
select only a discoverable credential in this flow. The standalone demos send stored IDs
for the email entered on the form so non-discoverable credentials work there too. Doing
this before authentication can reveal whether an email is enrolled.

For MFA or step-up, use an application route that obtains the account from the pending
login or authenticated session. Pass its enrolled IDs in ``credential_ids``, bind the
challenge to the pending action, and supply the expected account at completion, as in
`Use a credential for multifactor or step-up authentication`_.

Enroll another credential for a signed-in account
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Authorize the account-settings action on **both** requests. Read the account
from the signed-in session. PyWARP includes its enrolled credentials in the
browser's exclusion list and adds the new credential to that account. The optional
``display_name`` in ``start_registration`` names the **account** in the browser's account
picker. If users give individual credentials nicknames such as "Travel key", store the
nickname in your application alongside the account and credential ID.

.. code-block:: python

    def add_key_options(session):
        return rp.start_registration(session["email"], session_id=webauthn_session_id(session))

    def complete_add_key(credential, *, session):
        return rp.finish_registration(
            credential, expected_email=session["email"], session_id=webauthn_session_id(session)
        )

Use a credential for multifactor or step-up authentication
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

In multifactor authentication (MFA), the user proves control of two or more distinct factors.
For example, after checking a password, ask the user to sign with an enrolled credential.
Step-up authentication asks an already signed-in user for additional proof before a sensitive
action, such as changing account recovery settings. For a pending login, use the account whose
password you checked. For a sensitive action, use the account in the signed-in session. Send that
account's credential IDs to the browser so the authenticator can also find a non-discoverable credential.

.. code-block:: python

    def key_check_options(session, *, email, action_id):
        ids = backend.get_credential_ids_for_user(email)
        if not ids:
            raise VerificationError("No credential enrolled for this account")
        binding = token_urlsafe(32)
        options = rp.start_authentication(
            email, session_id=binding, credential_ids=ids, require_user_verification=True
        )
        session["pending_key_check"] = {"binding": binding, "email": email, "action_id": action_id}
        return options

    def complete_key_check(credential, *, session, authorize):
        pending = session["pending_key_check"]
        identity = rp.finish_authentication(
            credential, expected_email=pending["email"], session_id=pending["binding"],
            require_user_verification=True,
        )
        del session["pending_key_check"]
        authorize(pending["action_id"], identity=identity)
        return identity

Supply an application callback that completes the pending login or action for the verified account.
Here the application generates a new ``session_id`` for each pending action and saves it in the
application session. Passing it to both calls ties the verified response to that particular action.
This endpoint requires the authenticator to verify its user, for example with a PIN or fingerprint.
A password-plus-key flow that only requires the user to touch the key for the second factor
can omit ``require_user_verification`` on both calls.
A requirement set on the manager or recorded at issuance still applies.

ML-DSA credentials
------------------

PyWARP supports registration and sign-in with ML-DSA-44, ML-DSA-65 and ML-DSA-87
(COSE algorithms ``-48``, ``-49`` and ``-50``). Registration appends the variants supported by the
installed ``cryptography`` backend to ``pubKeyCredParams``, after the classical algorithms.
To prefer ML-DSA when an authenticator supports both, move the desired entries to the front of
that list before sending the options to the browser. OpenSSL builds require OpenSSL 3.5 or newer for ML-DSA.

PyWARP reads the Algorithm Key Pair (AKP) from the attestation object, so registration also works when
the browser's ``getPublicKey()`` returns ``null``. ML-DSA can sign both assertions and packed attestation
statements. A packed attestation certificate can use a different algorithm from the credential it attests.
Credential storage uses the same CBOR representation as other keys. Allow for up to 2,592 bytes of raw public
key data and 4,627 bytes of raw signature data, plus WebAuthn framing and base64url encoding.
See `RFC 9964 §5 <https://www.rfc-editor.org/rfc/rfc9964.html#section-5>`_ and the
`WebAuthn public key accessor <https://www.w3.org/TR/webauthn-3/#sctn-public-key-easy>`_.

Storage backends
----------------

Pass a backend to ``RelyingPartyManager`` as ``credential_storage_backend``.
PyWARP provides ``SQLAlchemyBackend`` and ``DynamoBackend``. To use a different
store, subclass ``pywarp.backends.CredentialStorageBackend`` and implement its
eight abstract methods. Keep account and credential records across sessions.
Give each pending challenge its own record so parallel attempts can finish
independently.

**Accounts and credentials**

* ``get_or_create_user_handle`` returns the account's persistent opaque handle (1 to 64
  bytes). Generate it on first use and reuse it for every credential on that account,
  including during concurrent enrollments.
* ``get_credential_ids_for_user`` lists the account's enrolled credential IDs as
  ``list[bytes]``. Return an empty list for a new account.
* ``add_credential_for_user`` saves a credential's byte ID, CBOR-encoded public
  key (``bytes(credential.public_key)``) and initial integer signature counter.
  Insert atomically and enforce uniqueness of the ID within the account. Another
  account may already hold the same ID.
* ``get_credential_for_user`` looks up both email and credential ID. Rebuild the
  result as ``pywarp.Credential(credential_id, credential_public_key=stored_key)``.
  Raise ``CredentialError`` if the account does not own the credential.

**Pending challenges**

* ``save_challenge`` inserts the ``Challenge`` (value, session binding and
  purpose), the ``expires_at`` timestamp and the ``AccountSnapshot`` together. Save the email, eligible credential IDs, optional user
  handle and user-verification requirement. Reject a collision with an existing
  challenge.
* ``get_challenge_account`` returns the saved snapshot for a matching challenge
  value, binding and purpose. Check expiry on every read.
* ``consume_challenge`` checks the challenge, account and expiry, then consumes
  the challenge in one transaction or conditional write. Only one caller can succeed.
* ``complete_assertion`` consumes the matching authentication challenge and
  advances the still-enrolled credential's counter atomically. Check the account,
  credential ID and public key. Accept two zero counters or a new counter greater
  than the stored one. A failed check must leave both records unchanged.

Raise ``ChallengeError`` for an invalid, expired or consumed challenge.
The base class implements ``get_authentication_account`` by looking up the enrolled
IDs and their user handle. An unknown email returns an empty snapshot without
creating an account. Implement ``replace_credential_for_user`` only if your
application supports key rotation. After the application authorizes replacement,
atomically replace the expected credential with an unused ID on the same account.

For a working implementation, see the
`SQLAlchemy backend <https://github.com/pyauth/pywarp/blob/main/pywarp/sqlalchemy.py>`_.
Its ``purge_expired_challenges()`` method removes abandoned records during
scheduled maintenance. To check a custom backend, use the
`shared backend contract tests <https://github.com/pyauth/pywarp/blob/main/test/backend_contract.py>`_.
The `SQLAlchemy test case <https://github.com/pyauth/pywarp/blob/main/test/test_sqlalchemy_backend.py>`_
shows how to supply a fresh backend for each test.

FastAPI
-------

Install ``pywarp[fastapi]`` to use the FastAPI router and SQLAlchemy storage backend.
``WebAuthnRouter`` accepts a configured relying party and mounts four POST endpoints.
Use application dependencies to identify the browser session and authorize the account
for both enrollment requests. On successful sign-in, the router calls
``on_sign_in(identity, request=request, response=response)`` with the verified ``CredentialIdentity``.

.. code-block:: python

    from pywarp.fastapi import WebAuthnRouter

    app.include_router(
        WebAuthnRouter(rp, session_id=get_session_id, enrollment_email=require_account, on_sign_in=start_login),
        prefix="/webauthn",
    )

* POST ``/webauthn/register/options`` to get creation options for the authorized account.
  Send the browser's ``credential.toJSON()`` to ``/webauthn/register``. Both finish routes return a ``CredentialIdentity`` as JSON.
* POST ``{"email": "user@example.org"}`` to ``/webauthn/authenticate/options`` to get request options.
  Send ``credential.toJSON()`` to ``/webauthn/authenticate``. The sign-in callback receives the account
  bound to the completed ceremony.

The router calls ``on_sign_in`` as a regular synchronous Python function. It can
set a cookie or response header. For a login service that needs ``await`` or its
own dependencies, the application can provide the finish route itself. In this
alternative to mounting the bundled routes, ``get_session_id`` returns the session
ID used at the start. The application's account service checks that the account
can sign in and issues its session cookie.

.. code-block:: python

    from typing import Annotated

    from fastapi import Depends, HTTPException, Response
    from starlette.concurrency import run_in_threadpool

    from pywarp import CredentialIdentity, VerificationError
    from pywarp.fastapi import AuthenticationCredential, CredentialIdentityResponse
    from .accounts import AccountService, get_accounts, get_session_id

    @app.post("/webauthn/authenticate", response_model=CredentialIdentityResponse)
    async def finish_sign_in(
        credential: AuthenticationCredential,
        *,
        response: Response,
        session_id: Annotated[str, Depends(get_session_id)],
        accounts: Annotated[AccountService, Depends(get_accounts)],
    ) -> CredentialIdentity:
        try:
            identity = await run_in_threadpool(
                rp.finish_authentication, credential.model_dump(), session_id=session_id
            )
        except VerificationError as exc:
            raise HTTPException(status_code=400, detail="WebAuthn ceremony failed") from exc
        await accounts.start_session(identity["email"], response=response)
        return identity

The ``examples/fastapi`` app uses SQLite and a signed session cookie. From a checkout,
start it with a trusted localhost TLS certificate and a session signing secret::

    python -m pip install ".[fastapi]" -r examples/fastapi/requirements.txt
    export PYWARP_SESSION_SECRET="$(openssl rand -hex 32)"
    uvicorn --app-dir examples/fastapi app:create_app --factory --port 8443 \
        --ssl-certfile cert.pem --ssl-keyfile key.pem

Open ``https://localhost:8443``, enter an email as your account identifier, and select
**Register**. Follow the prompt to create a credential using a CTAP2/FIDO2 YubiKey with a PIN
or a Mac with Touch ID. Select **Sign in** with the same email and approve the authenticator
prompt. The demo sends the registered credential ID to the browser so security keys can
sign in with a non-discoverable credential. Its SQLite database accepts one credential
per email. After sign-in, the demo records the verified email in its signed session cookie. For deployment, set
``PYWARP_ORIGIN`` to the public HTTPS origin.

Flask integration
-----------------

Install ``pywarp[flask]`` for the WebAuthn blueprint. Pass a relying party
configured with your storage backend. If your app uses Flask-SQLAlchemy, build
``SQLAlchemyBackend`` with the engine from the app's context.

.. code-block:: python

    from flask import session

    from pywarp import RelyingPartyManager
    from pywarp.flask import create_blueprint
    from pywarp.sqlalchemy import SQLAlchemyBackend

    # app and db are the application's Flask and Flask-SQLAlchemy instances.
    with app.app_context():
        backend = SQLAlchemyBackend(db.engine)
    rp = RelyingPartyManager(
        "Example", rp_id="example.org", credential_storage_backend=backend, require_user_verification=True
    )

    def enrollment_email():
        # Set by the application's existing account-authorization flow.
        return session.get("authorized_enrollment_email")

    def login(identity):
        session.clear()
        session["email"] = identity["email"]

    app.register_blueprint(create_blueprint(rp, enrollment_email=enrollment_email, on_sign_in=login))

During database setup, call ``backend.metadata.create_all(db.engine)`` inside an
app context or include the metadata in your migrations. Configure Flask's
``SECRET_KEY`` and serve the app over HTTPS. By default, the blueprint binds
each challenge to a random identifier in the Flask session. To use an existing
session identifier, supply a ``session_id`` callback.

All four routes accept JSON POST requests. Send ``{}`` to
``/webauthn/register/options`` and the browser's ``credential.toJSON()`` to
``/webauthn/register``. Both routes obtain the authorized account from
``enrollment_email()``. To sign in, send ``{"email": "user@example.org"}`` to
``/webauthn/authenticate/options`` and the resulting credential to
``/webauthn/authenticate``. After verification, ``on_sign_in(identity)``
establishes the application's login session. If your application restricts
which accounts may sign in, check that policy in the callback and call
``abort(403)`` to deny access. Both finish routes return the identity as JSON.

WebAuthn verification failures return HTTP 400 with
``{"error": "WebAuthn verification failed"}``. HTTP errors raised inside a
matched route also return a JSON ``error`` message with their status and
headers. Flask handles unmatched URLs and methods according to the app's
routing and error configuration.

Example Flask app
-----------------

The app in ``examples/flask`` lets anyone sign up with an email address and a WebAuthn
credential. It requires authenticator user verification for both registration and sign-in.
The email serves as an account name. The demo creates a unique index on the credential table's email
column so only the first signup succeeds. At login, it supplies the stored credential ID to the browser so both
USB security keys and built-in authenticators such as the one on a Mac can find the credential.

From a source checkout, initialize the database and start a local HTTPS server::

    python -m pip install ".[flask]" "Flask-SQLAlchemy>=3.1.0"
    export PYWARP_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
    flask --app examples/flask/app.py init-db
    flask --app examples/flask/app.py run --cert=adhoc

Visit ``https://localhost:5000`` with a browser that supports WebAuthn JSON methods and accept the development
certificate. Enter your email and select **Register**. Follow the browser prompt to use a
FIDO2 YubiKey with a PIN or a Mac with Touch ID. Then select **Sign in**, enter the same
email and approve the prompt to use the enrolled credential.

For deployment on Unix, install ``gunicorn``, set ``PYWARP_ORIGIN`` to the public HTTPS origin, and configure
``PYWARP_SECRET_KEY`` with a persistent session-signing secret shared by the workers.
For an external database, configure ``PYWARP_DATABASE_URL``, install its driver, then run the same ``init-db`` command.
Serve the app behind an HTTPS reverse proxy with ``gunicorn --chdir examples/flask 'app:create_app()'``.

Building the documentation
--------------------------

From a checkout, install the documentation dependencies and build the HTML site::

    python -m pip install ".[docs]"
    make docs

Django and Django REST Framework
--------------------------------

Install the Django REST Framework adapter with ``pip install "pywarp[django]"``.
It provides ceremony views for projects using Django authentication, CSRF middleware, and
server-side sessions. Configure the relying party with your application's credential storage
backend and mount the views in your URL configuration.

.. code-block:: python

    from django.urls import include, path
    from pywarp import RelyingPartyManager
    from pywarp.django import ceremony_urls
    from .accounts import credential_backend

    rp = RelyingPartyManager("My site", rp_id="login.example.org", credential_storage_backend=credential_backend,
                             require_user_verification=True)
    urlpatterns = [path("webauthn/", include(ceremony_urls(rp)))]

Both registration views read the signed-in user's email from the Django user model's
``EMAIL_FIELD``, which defaults to ``email``. Your application must verify ownership of each
address and enforce uniqueness before enrolling credentials. Django's default user model
allows duplicate email addresses. When an address changes, migrate or revoke its WebAuthn
credential bindings before assigning the old address to another user.

On sign-in, the adapter verifies the credential, looks up the returned email in the same
field, and requires it to identify a single active user. The adapter calls
``django.contrib.auth.login()``, which selects the backend automatically when
``AUTHENTICATION_BACKENDS`` has one entry. If you use multiple backends or need additional
account checks, provide your own authentication finish view. Apply your login policy to
the verified account and pass the chosen backend's dotted path to ``login()`` when needed.

All four endpoints accept JSON POSTs with Django's CSRF token in ``X-CSRFToken``. Send an empty
object to ``register/options``, or an object containing ``email`` to ``authenticate/options``. Submit
the browser's ``credential.toJSON()`` result directly to ``register`` or ``authenticate``. The manager
owns WebAuthn verification and can also be used directly when the application supplies custom
attestation settings, PRF inputs, or a credential allowlist.

The four URL names are ``pywarp-start-registration``, ``pywarp-finish-registration``,
``pywarp-start-authentication`` and ``pywarp-finish-authentication``. Use them with
Django's ``reverse()``. DRF's built-in OpenAPI generator describes the JSON request
and successful HTTP 200 response for each operation. Install ``inflection`` and
``uritemplate`` to run the generator.

To apply a DRF policy to an individual route, mount its view directly. For example,
an application can apply its existing sign-in throttle to the options endpoint::

    from django.urls import path
    from pywarp.django import StartAuthenticationView
    from .accounts import SignInThrottle

    urlpatterns = [
        path(
            "webauthn/authenticate/options",
            StartAuthenticationView.as_view(manager=rp, throttle_classes=[SignInThrottle]),
            name="pywarp-start-authentication",
        ),
    ]

For account-specific enrollment rules, mount both ``StartRegistrationView`` and
``FinishRegistrationView`` with ``manager=rp`` and
``permission_classes=[IsAuthenticated, CanEnrollCredential]``. Implement your application's
``CanEnrollCredential.has_permission()`` to check ``request.user`` on both requests.

Deploying the Django example
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The standalone WSGI app in ``examples/django`` includes a browser interface. Its
``passkeys`` app contains the example's ORM storage backend, models, and migrations.
Run these commands from the repository root on a POSIX host.

.. code-block:: sh

    python -m pip install ".[django]" gunicorn
    cd examples/django
    export DJANGO_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
    export PYWARP_RP_ID=login.example.org
    python manage.py migrate
    gunicorn wsgi:application --bind 127.0.0.1:8000

Persist the secret in your deployment settings and place the service behind HTTPS on your chosen
hostname. Set ``PYWARP_ORIGIN`` if the public HTTPS origin includes a non-default port. Set ``DJANGO_DB``
to a persistent SQLite file path when running in a container.

Enter an unused email and select **Register**. Follow the prompt on a FIDO2 YubiKey with a PIN
or use a Mac with Touch ID. The demo creates the Django user and stores the credential ID and
public key in one transaction. A second registration for that email returns an error.
Select **Sign in** and enter the same email.
The server sends the registered credential IDs to the browser so a roaming security key also
works in a fresh browser session. Each ceremony requests and checks user verification. The email
serves as an account name. Mailbox verification is a separate application policy.

Authors
-------
* Andrey Kislyuk

Links
-----
* `Project home page (GitHub) <https://github.com/pyauth/pywarp>`_
* `Documentation <https://pyauth.github.io/pywarp/>`_
* `Package distribution (PyPI) <https://pypi.org/project/pywarp/>`_
* `Change log <https://github.com/pyauth/pywarp/blob/main/Changes.rst>`_

Bugs
----
Please report bugs, issues, feature requests, etc. on `GitHub <https://github.com/pyauth/pywarp/issues>`_.

License
-------
Copyright 2019-2026, Andrey Kislyuk and PyWARP contributors. Licensed under the terms of the
`Apache License, Version 2.0 <http://www.apache.org/licenses/LICENSE-2.0>`_. Distribution of attribution information,
LICENSE and NOTICE files with source copies of this package and derivative works is **REQUIRED** as specified by the
Apache License.
