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

The `Django <https://github.com/pyauth/pywarp/tree/main/examples/django>`__,
`FastAPI <https://github.com/pyauth/pywarp/tree/main/examples/fastapi>`__, and
`Flask <https://github.com/pyauth/pywarp/tree/main/examples/flask>`__ demos show how to register and sign in
with an email address and a security key or Touch ID.

In addition to reading the `WebAuthn standard <https://www.w3.org/TR/webauthn-3/>`_, we recommend that implementers read
the `OWASP Authentication Cheat Sheet <https://www.owasp.org/index.php/Authentication_Cheat_Sheet>`_ and
`NIST SP 800-63-3: Digital Authentication Guideline <https://pages.nist.gov/800-63-3/>`_ for a high level overview of
authentication best practices.

Installation
------------
::

    pip install pywarp

PyWARP requires Python 3.10 or later.

PyWARP depends on `cryptography <https://github.com/pyca/cryptography>`_, which in turn requires OpenSSL and CFFI. See
the `cryptography installation docs <https://cryptography.io/en/latest/installation/>`_ for more details.

Using PyWARP
------------

The examples below use SQLite and SQLAlchemy 2. Install them with
``python -m pip install pywarp "SQLAlchemy>=2"``. Set the RP ID to the hostname
of the HTTPS page that calls WebAuthn. For a non-default port, include the
page's full HTTPS origin in ``expected_origins``.

.. code-block:: python

    from secrets import token_urlsafe

    from sqlalchemy import create_engine

    from pywarp import RelyingPartyManager, VerificationError
    from pywarp.sqlalchemy import SQLAlchemyBackend

    engine = create_engine("sqlite:///passkeys.sqlite3")
    backend = SQLAlchemyBackend(engine)
    backend.metadata.create_all(engine)
    rp = RelyingPartyManager("Example", rp_id="login.example.org", credential_storage_backend=backend)

    def ceremony_id(session):
        if "webauthn_id" not in session:
            session["webauthn_id"] = token_urlsafe(32)
        return session["webauthn_id"]

Each start or finish handler runs on a separate request. Pass the session identified by
your framework's session cookie. Keep its ceremony ID stable between start and
finish. PyWARP binds the challenge to that session and rejects expired or reused
challenges. On ``VerificationError``, fail the request before changing login state.

The start handler returns JSON options. In the browser, pass those options to
the appropriate function below and POST its result as JSON to the finish handler
with the same session cookie and the framework's CSRF protection.

.. code-block:: javascript

    async function createPasskey(options) {
        const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(options);
        const credential = await navigator.credentials.create({publicKey});
        return credential.toJSON();
    }

    async function usePasskey(options) {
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
            session["signup_email"], session_id=ceremony_id(session), require_user_verification=True
        )

    def complete_signup(credential, *, session):
        return rp.finish_registration(
            credential, expected_email=session["signup_email"], session_id=ceremony_id(session),
            require_user_verification=True,
        )

Activate the reserved account after registration succeeds. PyWARP has already
stored its credential. To sign in with a discoverable passkey, start with the
email entered on the sign-in form.

.. code-block:: python

    def signin_options(email, *, session):
        return rp.start_authentication(email, session_id=ceremony_id(session), require_user_verification=True)

    def complete_signin(credential, *, session):
        return rp.finish_authentication(credential, session_id=ceremony_id(session), require_user_verification=True)

Both finish methods return a ``pywarp.CredentialIdentity`` dictionary. Use
``email`` and the stable ``user_handle`` to identify the account, and
``credential_id`` to identify the enrolled key. The user handle and credential ID
are unpadded base64url strings. ``public_key_algorithm``
is the integer COSE algorithm ID for the credential's public key. PyWARP supplies
the verified account handle even when the authenticator omits ``userHandle`` on
sign-in. Check that the returned account is active before creating its login session.

These sign-in options omit credential IDs, so requesting options does not disclose
the account's enrolled keys. The standalone demos also support non-discoverable security keys
by sending the enrolled IDs to the browser. Doing so before authentication
can reveal whether an email is enrolled.

Enroll an additional key for a signed-in account
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Authorize the account-settings action on **both** requests. Read the account
from the signed-in session. PyWARP includes its enrolled credentials in the
browser's exclusion list and adds the new credential to that account.

.. code-block:: python

    def add_key_options(session):
        return rp.start_registration(session["email"], session_id=ceremony_id(session))

    def complete_add_key(credential, *, session):
        return rp.finish_registration(
            credential, expected_email=session["email"], session_id=ceremony_id(session)
        )

Use a security key after a password or for step-up
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

After verifying a password, use the account whose password passed. For step-up,
use the signed-in account. Pass its email and the server's identifier for the
pending login or action to the start handler. The browser gets the account's
credential IDs so it can find a non-discoverable key.

.. code-block:: python

    def key_check_options(session, *, email, action_id):
        ids = backend.get_credential_ids_for_user(email)
        if not ids:
            raise VerificationError("No security key enrolled for this account")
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
Each attempt has its own binding, so a sign-in assertion from the same browser
session cannot authorize the pending action. This endpoint requires authenticator
user verification, for example with a PIN. A password-plus-key flow accepting
a touch-only second factor can omit ``require_user_verification`` on both calls.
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

Pass a ``CredentialStorageBackend`` instance to ``RelyingPartyManager``.
PyWARP includes SQLAlchemy and DynamoDB implementations. A custom backend
must provide stable opaque user handles, store each account's credentials, and
keep pending challenges. See the
`backend interface <https://github.com/pyauth/pywarp/blob/main/pywarp/backends.py>`_ and the
`SQLAlchemy implementation <https://github.com/pyauth/pywarp/blob/main/pywarp/sqlalchemy.py>`_
for the method contracts.

Implement ``save_challenge(challenge, *, account, expires_at)`` to store the
session binding, ceremony purpose, deadline and complete account snapshot,
including its user-verification requirement. Read that snapshot from
``get_challenge_account``. Enforce expiry and single use at consumption.
``complete_assertion`` must atomically consume the challenge and update the
signature counter for the still-enrolled credential.

With ``SQLAlchemyBackend``, schedule ``backend.purge_expired_challenges()`` as
periodic database maintenance. Reads and completions enforce the deadline
between cleanups.

FastAPI
-------

Install ``pywarp[fastapi]`` to use the FastAPI router and SQLAlchemy storage backend.
``WebAuthnRouter`` accepts a configured relying party and mounts four POST endpoints.
Use application dependencies to identify the browser session and authorize the account
for both enrollment requests. On successful sign-in, the router passes the verified
assertion to the application's synchronous session callback.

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

The ``examples/fastapi`` app uses SQLite and a signed session cookie. From a checkout,
start it with a trusted localhost TLS certificate and a session signing secret::

    python -m pip install ".[fastapi]" -r examples/fastapi/requirements.txt
    export PYWARP_SESSION_SECRET="$(openssl rand -hex 32)"
    uvicorn --app-dir examples/fastapi app:create_app --factory --port 8443 \
        --ssl-certfile cert.pem --ssl-keyfile key.pem

Open ``https://localhost:8443``, enter an email as your account identifier, and select
**Register**. Follow the prompt on a CTAP2/FIDO2 YubiKey with a PIN or use Apple Touch ID
to create a credential. Select **Sign in** with the same email and approve the authenticator
prompt. The demo sends the registered credential ID to the browser so security keys can
sign in with a non-discoverable credential. Its SQLite database accepts one credential
per email. Successful sign-in starts a signed session. For deployment, set
``PYWARP_ORIGIN`` to the public HTTPS origin.

Flask integration
-----------------

Install ``pywarp[flask]`` to use Flask-SQLAlchemy with the WebAuthn blueprint. Initialize the manager with the
application's configured database engine inside a Flask application context. Supply the hostname and HTTPS origin
that the browser will use. The application owns enrollment authorization and the login session.

.. code-block:: python

    from flask import session
    from pywarp import RelyingPartyManager
    from pywarp.flask import FlaskSQLAlchemyBackend, create_blueprint

    # app and db are the application's Flask and Flask-SQLAlchemy instances.
    with app.app_context():
        backend = FlaskSQLAlchemyBackend(db)
        rp = RelyingPartyManager(
            "Example", rp_id="example.org", credential_storage_backend=backend, require_user_verification=True
        )

    def enrollment_email():
        # Set by the application's existing account-authorization flow.
        return session.get("authorized_enrollment_email")

    def login(assertion):
        session.clear()
        session["email"] = assertion["email"]

    app.register_blueprint(create_blueprint(rp, enrollment_email=enrollment_email, on_verified=login))

Create the PyWARP tables during database setup with ``FlaskSQLAlchemyBackend.metadata.create_all(db.engine)`` or include
that metadata in your migrations. Configure Flask's ``SECRET_KEY`` and serve the app over HTTPS. The blueprint binds
challenges to a random identifier stored in the Flask session. Applications with their own session identifiers can
supply a ``session_id`` callback to ``create_blueprint``.

All four routes accept JSON POST requests. Send ``{}`` to ``/webauthn/register/options`` and the browser credential's
``toJSON()`` result to ``/webauthn/register``. Both routes obtain the account from ``enrollment_email``. To sign in,
send ``{"email": "user@example.org"}`` to ``/webauthn/authenticate/options`` and the resulting browser credential to
``/webauthn/authenticate``. The blueprint calls ``on_verified`` after successful verification.

Example Flask app
-----------------

The app in ``examples/flask`` lets anyone sign up with an email address and a security key, then log in using the
same email. The app requires authenticator user verification for both registration and sign-in.
The email serves as an account name. The demo creates a unique index on the credential table's email
column so only the first signup succeeds. At login, it supplies the stored credential ID to the browser so both
USB security keys and platform authenticators such as Touch ID can find the credential.

From a source checkout, initialize the database and start a local HTTPS server::

    python -m pip install ".[flask]"
    export PYWARP_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
    flask --app examples/flask/app.py init-db
    flask --app examples/flask/app.py run --cert=adhoc

Visit ``https://localhost:5000`` with a browser that supports WebAuthn JSON methods and accept the development
certificate. Enter your email and select **Register**. Follow the browser prompt to use a FIDO2 YubiKey with a PIN
or a Mac with Touch ID. Then select **Sign in** with the same email and authenticator.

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
    from .accounts import credential_backend, enrollment_email, sign_in

    rp = RelyingPartyManager("My site", rp_id="login.example.org", credential_storage_backend=credential_backend,
                             require_user_verification=True)
    routes = ceremony_urls(rp, enrollment_email=enrollment_email, on_verified=sign_in)
    urlpatterns = [path("webauthn/", include(routes))]

Implement ``enrollment_email(request)`` to authorize passkey enrollment and return the authenticated
user's unique, verified email. The callback runs on both registration routes. Implement
``sign_in(request, *, assertion)`` to resolve the verified ``assertion["email"]``, check your login
policy and establish a Django login. An application that permits email changes or reuse must migrate
or remove the corresponding WebAuthn account before assigning the address to someone else.

All four endpoints accept JSON POSTs with Django's CSRF token in ``X-CSRFToken``. Send an empty
object to ``register/options``, or an object containing ``email`` to ``authenticate/options``. Submit
the browser's ``credential.toJSON()`` result directly to ``register`` or ``authenticate``. The manager
owns WebAuthn verification and can also be used directly when the application supplies custom
attestation settings, PRF inputs, or a credential allowlist.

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
or use Apple Touch ID. The demo creates the Django user and saves the passkey in one transaction.
A second registration for that email returns an error. Select **Sign in** and enter the same email.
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
