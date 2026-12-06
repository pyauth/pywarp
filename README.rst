PyWARP: Python Web Authentication Relying Party library
=======================================================

**PyWARP** is an implementation of the W3C `WebAuthn <https://www.w3.org/TR/webauthn-3/>`_ standard's Relying Party
component in Python. **PyWARP** lets Python web applications register credentials and sign in users with WebAuthn. The
application is the *relying party* (RP). The WebAuthn standard is used to provide advanced authentication security for
passkey-based, two-factor, and multifactor authentication models through the use of dedicated hardware security keys and
biometric devices such as `Yubico YubiKey <https://www.yubico.com/>`_,
`Google Titan <https://store.google.com/us/product/titan_security_key_kit>`_,
`TPM <https://en.wikipedia.org/wiki/Trusted_Platform_Module>`_, and
`Touch ID <https://en.wikipedia.org/wiki/Touch_ID>`_. PyWARP's design goal is to provide an
`ergonomic <https://github.com/google/mundane/blob/master/DESIGN.md>`_ and intuitive API to guide the implementer with good
defaults and trusted dependencies.

Compared to earlier two-factor standards like HOTP (`RFC 4226 <https://tools.ietf.org/html/rfc4226>`_) and TOTP
(`RFC 6238 <https://tools.ietf.org/html/rfc6238>`_), the `FIDO U2F and FIDO2 passkey <https://en.wikipedia.org/wiki/Passkey>`_
profiles supported by WebAuthn and PyWARP use asymmetric cryptography to avoid sharing secrets, which strengthens your
authentication solution against server-side attacks. Hardware FIDO also sequesters the client secret in a dedicated
single-purpose device or secure enclave, which strengthens your clients against client-side attacks. And by automating the
scoping of credentials to relying party IDs (application origin/domain names), WebAuthn adds protection against phishing attacks.

WebAuthn calls one registration or authentication a `ceremony <https://www.w3.org/TR/webauthn-3/#ceremony>`_.
It includes what the user does, such as touching a security key, and the messages exchanged
by the browser, authenticator and relying party. A `challenge <https://www.w3.org/TR/webauthn-3/#sctn-cryptographic-challenges>`_
is a random byte string sent by the RP to the user's browser for signing as part of the ceremony. The purpose of randomizing the
challenge is to defeat replay attacks. An *application session* lets the site recognize requests from the same browser. It can
begin before sign-in and span several ceremonies.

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
All three demos ask the browser to create a passkey when possible. At sign-in they send the
browser the credential ID registered for that email, so a non-discoverable credential works too.

In addition to reading the `WebAuthn standard <https://www.w3.org/TR/webauthn-3/>`_, we recommend that implementers read
the `OWASP Authentication Cheat Sheet <https://www.owasp.org/index.php/Authentication_Cheat_Sheet>`_ and
`NIST SP 800-63-3: Digital Identity Guidelines <https://pages.nist.gov/800-63-4/>`_ for a high level overview of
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

The following Flask app lets a signed-in user add a passkey to their account and use it the next time
they sign in. It uses SQLite to store credentials and challenges. The example dependencies are
available with ``pip install "pywarp[flask]" "SQLAlchemy>=2"``.

Each operation has two routes. The first returns options for the browser, including a fresh
challenge. The browser asks the authenticator to create a credential or sign the challenge,
then posts ``credential.toJSON()`` to the second route. The Flask session lets PyWARP check
that both requests came from the same browser session.

The example sets ``require_user_verification=True`` for registration and sign-in. Touch ID
and an authenticator PIN can both satisfy this requirement. PyWARP checks the WebAuthn
user verification flag, which records only whether verification succeeded.

.. code-block:: python

    import os
    from secrets import token_urlsafe

    from flask import Flask, abort, request, session
    from sqlalchemy import create_engine

    from pywarp import RelyingPartyManager, VerificationError
    from pywarp.sqlalchemy import SQLAlchemyBackend

    app = Flask(__name__)
    app.secret_key = os.environ["FLASK_SECRET_KEY"]

    engine = create_engine("sqlite:///passkeys.sqlite3")
    backend = SQLAlchemyBackend(engine)
    backend.metadata.create_all(engine)
    rp = RelyingPartyManager(
        "Example", rp_id="example.org", credential_storage_backend=backend,
        require_user_verification=True,
    )

    def session_id():
        return session.setdefault("webauthn_session_id", token_urlsafe(32))

    def signed_in_email():
        # The site's existing login sets this after it verifies the user.
        if "email" not in session:
            abort(401)
        return session["email"]

    @app.post("/webauthn/register/options")
    def start_registration():
        return rp.start_registration(signed_in_email(), session_id=session_id())

    @app.post("/webauthn/register")
    def finish_registration():
        return rp.finish_registration(
            request.get_json(), expected_email=signed_in_email(), session_id=session_id()
        )

    @app.post("/webauthn/authenticate/options")
    def start_authentication():
        email = request.get_json()["email"]
        return rp.start_authentication(email, session_id=session_id())

    @app.post("/webauthn/authenticate")
    def finish_authentication():
        identity = rp.finish_authentication(request.get_json(), session_id=session_id())
        session.clear()
        session["email"] = identity["email"]
        return identity

    @app.errorhandler(VerificationError)
    def verification_failed(error):
        return {"error": "Passkey verification failed."}, 400

Both finish methods return a ``CredentialIdentity`` dictionary. Its ``email`` identifies the
account and its ``credential_id`` identifies the credential. The sign-in route uses the verified
email to establish the Flask login session.

See `Flask integration`_ to add the PyWARP blueprint to your app, or `Example Flask app`_ to run the
complete Flask demo with a basic HTML frontend to call the routes above.

Storage backends
----------------

PyWARP uses an abstract interface to support pluggable storage backends that you can implement to adapt it to your database system.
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

To revoke a lost or retired credential, authorize the account-management action in
your application, then call
``backend.remove_credential_for_user(email, credential_id=credential_id)``
with the authorized account and the raw credential ID in bytes. SQLAlchemy and
DynamoDB implement this operation. They raise ``CredentialError`` if the
credential is absent from that account. Removing the last credential preserves
the account's user handle. Your application controls its existing login sessions.

For a working implementation, see the
`SQLAlchemy backend <https://github.com/pyauth/pywarp/blob/main/pywarp/sqlalchemy.py>`_.
Its ``purge_expired_challenges()`` method removes abandoned records during
scheduled maintenance. To check a custom backend, use the
`shared backend contract tests <https://github.com/pyauth/pywarp/blob/main/test/backend_contract.py>`_.
The `SQLAlchemy test case <https://github.com/pyauth/pywarp/blob/main/test/test_sqlalchemy_backend.py>`_
shows how to supply a fresh backend for each test.

FastAPI
-------

Install ``pywarp[fastapi]`` and mount the four POST routes with ``app.include_router()``.
Use application dependencies to identify the browser session and authorize the account
for both enrollment requests. On successful sign-in, the router calls
``on_sign_in(identity, request=request, response=response)`` with the verified ``CredentialIdentity``.

.. code-block:: python

    from pywarp.fastapi import create_router

    app.include_router(
        create_router(rp, session_id=get_session_id, enrollment_email=require_account, on_sign_in=start_login),
        prefix="/webauthn",
    )

* POST ``/webauthn/register/options`` to get creation options for the authorized account.
  Send the browser's ``credential.toJSON()`` to ``/webauthn/register``. Both finish routes return a ``CredentialIdentity`` as JSON.
* POST ``{"email": "user@example.org"}`` to ``/webauthn/authenticate/options`` to get request options.
  Send ``credential.toJSON()`` to ``/webauthn/authenticate``. The sign-in callback receives the verified credential and account.

The sign-in callback runs synchronously. Applications that need an async login handler can
call ``rp.finish_authentication()`` in their own route and use the returned ``CredentialIdentity``.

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
each challenge to a random identifier in the Flask session.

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
``{"error": "WebAuthn verification failed"}``. Flask handles HTTP errors from the routes
and the application's callbacks using the application's error handlers.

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

Flask example with optional two-factor sign-in
----------------------------------------------

In ``examples/flask_mfa``, register with a username and password. On the signed-in page, select
**Add security key** to enable two-factor sign-in. You can enroll a backup key there too.
At your next sign-in, enter your password and use any enrolled key. Once the password is verified,
the RP sends the browser your enrolled credential IDs in ``allowCredentials``.
The page lists each key by its credential ID. Removing the last key restores password-only sign-in.

Use the Flask dependencies and session secret above. The MFA example uses its own SQLite database::

    flask --app examples/flask_mfa/app.py init-db
    flask --app examples/flask_mfa/app.py run --cert=adhoc

Open ``https://localhost:5000``. To deploy behind HTTPS, set ``PYWARP_ORIGIN`` to the public origin
and run ``gunicorn --chdir examples/flask_mfa 'app:create_app()'``.

Django
------

Install ``pywarp[django]`` to use the four JSON POST routes with Django's default user model,
authentication middleware and sessions. Given the relying party configured above, mount them in
your URL configuration::

    from django.urls import include, path
    from pywarp.django import ceremony_urls

    urlpatterns = [path("webauthn/", include(ceremony_urls(rp)))]

To add a key, the signed-in browser posts to ``register/options``, creates the credential, and
posts it to ``register``. Both views take the account from ``request.user.email``. PyWARP
uses email to identify accounts, so the application must verify each email and keep it unique.
Migrate or revoke enrolled credentials before assigning an old address to someone else.

To verify a credential, POST ``{"email": "user@example.org"}`` to ``authenticate/options``
and the browser's signed response to ``authenticate``. The view returns a ``CredentialIdentity``.
An anonymous browser stays anonymous, and a signed-in browser keeps its current Django user.
Send Django's CSRF token in the ``X-CSRFToken`` header on all four requests.

To establish a login, call ``manager.start_authentication()`` and
``manager.finish_authentication()`` in your own Django views with the same
server-issued session binding. Apply your login policy to the identity returned by the finish call.
Call ``django.contrib.auth.login()`` when your policy allows it. A JSON identity sent back
by a browser is client input and cannot establish a login.

Deploying the Django example
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The standalone signup demo in ``examples/django`` uses Django REST Framework and includes a browser interface. Its
``passkeys`` app contains the example's ORM storage backend, models, and migrations.
Run these commands from the repository root on a POSIX host.

.. code-block:: sh

    python -m pip install ".[django]" "djangorestframework>=3.16,<4" gunicorn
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

ML-DSA credentials
------------------

`Recent security guidance <https://csrc.nist.gov/pubs/ir/8547/final>`_ recommends transitioning digital signature
infrastructure to post-quantum cryptography algorithms. PyWARP follows this guidance by supporting
the `ML-DSA <https://en.wikipedia.org/wiki/ML-DSA>`_ algorithm.
PyWARP supports registration and sign-in with ML-DSA-44, ML-DSA-65 and ML-DSA-87
(COSE algorithms ``-48``, ``-49`` and ``-50``). Registration appends the variants supported by the
installed ``cryptography`` backend to ``pubKeyCredParams``, after the classical algorithms.
To prefer ML-DSA when an authenticator supports both, move the desired entries to the front of
that list before sending the options to the browser. OpenSSL builds require OpenSSL 3.5 or newer for ML-DSA.

End-to-end PQC support depends on ML-DSA support in the user agent (browser) and authenticator platform APIs.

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
