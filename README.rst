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

**PyWARP** lets a Python web application register credentials and sign in users with WebAuthn. The application is the *relying party* (RP).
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
`NIST SP 800-63-3: Digital Identity Guidelines <https://pages.nist.gov/800-63-4/>`_ for a high level overview of
authentication best practices.

Installation
------------

To run the examples on macOS or Linux, start in a terminal with Python 3.11 or later. Install PyWARP and
the Flask demo's dependencies in a virtual environment::

    git clone https://github.com/pyauth/pywarp.git
    cd pywarp
    python -m venv .venv
    . .venv/bin/activate
    python -m pip install ".[flask]" "Flask-SQLAlchemy>=3.1.0"

Using PyWARP
------------

Sign up a new account with Flask and SQLite
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The `Flask app <https://github.com/pyauth/pywarp/blob/main/examples/flask/app.py>`_ lets you register a
credential and use it to sign in. SQLite stores the credentials and pending challenges.
From the repository root, create a session-signing secret, initialize SQLite, and start Flask::

    export PYWARP_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
    flask --app examples/flask/app.py init-db
    flask --app examples/flask/app.py run --cert=adhoc

Open ``https://localhost:5000`` and accept the local development certificate. Enter an unused email,
click **Register**, and follow the prompt on your device or security key. When the page says
**Registered. You can now sign in.**, click **Sign in** with the same email and approve the prompt.
The page reloads and shows **Signed in as** followed by your email.

Here are the relevant parts of the app with the localhost settings filled in. The RP ID is the domain
for which the authenticator creates a credential (here, ``localhost``). The origin includes the scheme,
host and port (here, ``https://localhost:5000``). PyWARP checks the origin in the browser's response.

.. code-block:: python

    import os
    from secrets import token_urlsafe

    from flask import Flask, request, session
    from flask_sqlalchemy import SQLAlchemy

    from pywarp import RelyingPartyManager
    from pywarp.sqlalchemy import SQLAlchemyBackend

    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.environ["PYWARP_SECRET_KEY"],
        SQLALCHEMY_DATABASE_URI="sqlite:///pywarp.sqlite3",
        SESSION_COOKIE_SECURE=True,
    )
    db = SQLAlchemy(app)
    with app.app_context():
        backend = SQLAlchemyBackend(db.engine)
    rp = RelyingPartyManager(
        "PyWARP Flask demo",
        rp_id="localhost",
        expected_origins=["https://localhost:5000"],
        credential_storage_backend=backend,
        require_user_verification=True,
    )

    def browser_session():
        return session.setdefault("browser", token_urlsafe(32))

Each button makes two requests. The first asks PyWARP for options, including a fresh challenge.
The `browser code <https://github.com/pyauth/pywarp/blob/main/examples/flask/templates/index.html>`_
passes those options to the authenticator and sends the result back. Flask's signed session cookie
lets both handlers pass the same ``session_id``. PyWARP checks that the challenge belongs to that
session, is unexpired, and has not already been used.

**Register** creates the account's first credential. The email is an account name in this demo.
Its ``init-db`` command enforces one credential per email in SQLite so two public signups cannot
claim the same account. The linked app also handles invalid input and database conflicts.

.. code-block:: python

    @app.post("/webauthn/register/options")
    def start_registration():
        email = request.get_json()["email"]
        if backend.get_credential_ids_for_user(email):
            return {"error": "This email is already registered."}, 409
        return rp.start_registration(email, session_id=browser_session())

    @app.post("/webauthn/register")
    def finish_registration():
        credential = request.get_json()
        return rp.finish_registration(
            credential, expected_email=credential["email"], session_id=browser_session()
        )

**Sign in** supplies the IDs of the account's credentials so a security key can find the right one.
Only after PyWARP verifies the signed response does Flask record who is signed in.

.. code-block:: python

    @app.post("/webauthn/authenticate/options")
    def start_authentication():
        email = request.get_json()["email"]
        ids = backend.get_credential_ids_for_user(email)
        if not ids:
            return {"error": "This email has no registered credential."}, 404
        return rp.start_authentication(email, credential_ids=ids, session_id=browser_session())

    @app.post("/webauthn/authenticate")
    def finish_authentication():
        identity = rp.finish_authentication(request.get_json(), session_id=browser_session())
        session.clear()
        session["email"] = identity["email"]
        return identity

Both finish methods return a ``CredentialIdentity`` dictionary. Its ``email`` identifies the account
and its ``credential_id`` identifies the key that was just registered or used to sign in.

Add passkeys to an existing application
---------------------------------------

Use a framework helper when your application already has accounts. A user signs in through your
existing login before adding a first passkey in account settings. They can then sign in with that
passkey or add another one. Each helper provides all four routes. `Configure the relying party`_
for your site and give the manager to the helper. The one-key-per-email index belongs only in
the public signup demo.

Flask
~~~~~

Install the Flask extra with ``python -m pip install ".[flask]"`` and register the blueprint on your app.
The blueprint keeps the browser session ID in Flask's signed session.

.. code-block:: python

    from flask import session
    from pywarp.flask import create_blueprint

    def enrollment_email():
        # Our existing login stores the signed-in account's email in the session.
        return session.get("email")

    def login(identity):
        session.clear()
        session["email"] = identity["email"]

    app.register_blueprint(create_blueprint(rp, enrollment_email=enrollment_email, on_sign_in=login))

The blueprint reads the account from ``enrollment_email()`` on both registration requests.
Send ``{}`` to ``/webauthn/register/options``, then the browser's ``credential.toJSON()`` to
``/webauthn/register``. To sign in, send ``{"email": "user@example.org"}`` to
``/webauthn/authenticate/options`` and the signed response to ``/webauthn/authenticate``.
Both finish routes return the verified identity as JSON. If your application restricts which
accounts may sign in, apply that policy in ``login`` before setting the session.

FastAPI
~~~~~~~

**Add a passkey to an existing account**

Mount ``create_router()`` in your FastAPI app. This example uses Starlette's ``SessionMiddleware``.
If your app already uses it, reuse that session. Otherwise, set a signing secret shared by your workers::

    python -m pip install ".[fastapi]" "SQLAlchemy>=2" itsdangerous
    export PYWARP_SESSION_SECRET="$(python -c 'import secrets; print(secrets.token_hex(32))')"

After your password login verifies a user, store their email in ``request.session["email"]``.
The router reads it on both requests to add a passkey. After a successful passkey sign-in,
the router gives your app the verified account so it can set the same session value.

.. code-block:: python

    import os
    from secrets import token_urlsafe

    from fastapi import HTTPException, Request, Response
    from starlette.middleware.sessions import SessionMiddleware

    from pywarp import CredentialIdentity
    from pywarp.fastapi import create_router

    # app is your FastAPI application. rp is configured for its HTTPS origin.
    app.add_middleware(
        SessionMiddleware,
        secret_key=os.environ["PYWARP_SESSION_SECRET"],
        https_only=True,
        same_site="strict",
    )

    def get_session_id(request: Request) -> str:
        return request.session.setdefault("webauthn_session_id", token_urlsafe(32))

    def enrollment_email(request: Request) -> str:
        email = request.session.get("email")
        if not email:
            raise HTTPException(403, "Sign in before adding a passkey.")
        return email

    def sign_in(identity: CredentialIdentity, *, request: Request, response: Response) -> None:
        # Apply the same account checks here as in your password login.
        request.session.clear()
        request.session["email"] = identity["email"]

    app.include_router(
        create_router(
            rp,
            session_id=get_session_id,
            enrollment_email=enrollment_email,
            on_sign_in=sign_in,
        ),
        prefix="/webauthn",
    )

Call ``addPasskey()`` from the **Add passkey** button on the signed-in user's account page.
The browser sends ``credential.toJSON()`` directly. The router gets the email from the signed session.
The `standalone signup demo <Sign up a new account with the FastAPI demo_>`_ takes
``{email, credential: credential.toJSON()}`` because the visitor is creating a new account.

On the sign-in form, call ``signInWithPasskey(email)`` with the email the user entered.
Serve both pages from the HTTPS origin configured on ``rp``.

.. code-block:: javascript

    async function post(path, body) {
      const response = await fetch("/webauthn/" + path, {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify(body)
      });
      if (!response.ok) throw new Error(await response.text());
      return response.json();
    }

    async function addPasskey() {
      const options = await post("register/options", {});
      const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(options);
      const credential = await navigator.credentials.create({publicKey});
      return post("register", credential.toJSON());
    }

    async function signInWithPasskey(email) {
      const options = await post("authenticate/options", {email});
      const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options);
      const credential = await navigator.credentials.get({publicKey});
      return post("authenticate", credential.toJSON());
    }

All three helpers support sign-in with *discoverable credentials*. The authenticator can find these
by the site's domain alone. A *non-discoverable credential* needs your app to supply its credential ID.
The helpers keep those IDs private when someone enters an email on the sign-in form.
To supply the IDs once you know the account, see
`Use a credential for multifactor or step-up authentication`_.

Django
~~~~~~

Install the Django extra with ``python -m pip install ".[django]"``. The four JSON POST routes use
Django's default user model, authentication middleware and sessions. Mount them in your URL configuration::

    from django.urls import include, path
    from pywarp.django import ceremony_urls

    urlpatterns = [path("webauthn/", include(ceremony_urls(rp)))]

To add a key, the signed-in browser posts to ``register/options``, creates the credential, and
posts it to ``register``. Both views take the account from ``request.user.email``. PyWARP
uses email to identify accounts, so the application must verify each email and keep it unique.
Migrate or revoke enrolled credentials before assigning an old address to someone else.

To sign in, POST ``{"email": "user@example.org"}`` to ``authenticate/options`` and the browser's
signed response to ``authenticate``. After verification, the view looks up the Django user by email
and calls ``django.contrib.auth.login()``. Send Django's CSRF token in the ``X-CSRFToken`` header
on all four requests. If your application has its own enrollment or login policy, use the manager
in your own views.

Working with accounts and credentials
-------------------------------------

Show the credentials on an account
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

In the ``CredentialIdentity`` returned by the finish methods, the opaque ``user_handle`` stays the same across an account's credentials, and
``credential_id`` identifies one enrolled credential. The user handle and credential ID
are unpadded base64url strings. ``public_key_algorithm``
is the integer COSE algorithm ID for the credential's public key. PyWARP supplies
the verified account handle even when the authenticator omits ``userHandle`` on
sign-in. Check that the returned account is active before creating its login session.

Authorize the account-settings action on **both** requests. Read the account
from the signed-in session. PyWARP includes its enrolled credentials in the
browser's exclusion list and adds the new credential to that account. The optional
``display_name`` in ``start_registration`` names the **account** in the browser's account
picker. If users give individual credentials nicknames such as "Travel key", store the
nickname in your application alongside the account and credential ID.

Use a credential for multifactor or step-up authentication
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

In multifactor authentication (MFA), the user proves control of two or more distinct factors.
For example, after checking a password, ask the user to sign with an enrolled credential.
Step-up authentication asks an already signed-in user for additional proof before a sensitive
action, such as changing account recovery settings. For a pending login, use the account whose
password you checked. For a sensitive action, use the account in the signed-in session. Send that
account's credential IDs to the browser so the authenticator can also find a non-discoverable credential.

.. code-block:: python

    from secrets import token_urlsafe

    from pywarp import VerificationError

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

Configure the relying party
---------------------------

With SQLite, use SQLAlchemy to create the credential tables during database setup. Configure the
manager with your own site's name, RP ID and origin::

    from sqlalchemy import create_engine
    from pywarp import RelyingPartyManager
    from pywarp.sqlalchemy import SQLAlchemyBackend

    engine = create_engine("sqlite:///passkeys.sqlite3")
    backend = SQLAlchemyBackend(engine)
    backend.metadata.create_all(engine)
    rp = RelyingPartyManager(
        "Example",
        rp_id="example.org",
        expected_origins=["https://login.example.org:8443"],
        credential_storage_backend=backend,
        require_user_verification=True,
    )

The RP ID scopes a credential to a domain.
For a page at ``https://login.example.org:8443``, the RP ID can be ``login.example.org``
or its registrable parent domain ``example.org``. The browser prevents a phishing site on an
unrelated domain from requesting credentials for that RP ID.

PyWARP checks the page's *origin*, which includes the scheme, host and port. By default,
it expects ``https://<rp_id>``. When the page uses a subdomain of the RP ID or a non-default
port, include its full origin in ``expected_origins``.

WebAuthn also defines an `authenticator session <https://www.w3.org/TR/webauthn-3/#authenticator-session>`_.
That is the connection between the browser and the authenticator. Your application manages its own session.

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

Standalone demos and deployment
-------------------------------

Deploy the Flask demo
~~~~~~~~~~~~~~~~~~~~~

For deployment on Unix, install ``gunicorn``, set ``PYWARP_ORIGIN`` to the public HTTPS origin, and configure
``PYWARP_SECRET_KEY`` with a persistent session-signing secret shared by the workers.
For an external database, configure ``PYWARP_DATABASE_URL``, install its driver, then run the same ``init-db`` command.
Serve the app behind an HTTPS reverse proxy with ``gunicorn --chdir examples/flask 'app:create_app()'``.

Sign up a new account with the FastAPI demo
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The `FastAPI demo <https://github.com/pyauth/pywarp/tree/main/examples/fastapi>`__ registers one
credential for a new email. Its sign-in form supplies the enrolled credential ID so a key that needs
its ID can work here too. Returning IDs to someone who enters an email can reveal which accounts have
enrolled.

From the repository root, start the demo with a trusted localhost certificate and its private key::

    python -m pip install ".[fastapi]" -r examples/fastapi/requirements.txt
    export PYWARP_SESSION_SECRET="$(python -c 'import secrets; print(secrets.token_hex(32))')"
    uvicorn --app-dir examples/fastapi app:create_app --factory --port 8443 \
        --ssl-certfile cert.pem --ssl-keyfile key.pem

Open ``https://localhost:8443``, enter an unused email, click **Register** and approve the prompt.
Click **Sign in** with the same email. The demo records the verified account in its signed session.
For deployment, set ``PYWARP_ORIGIN`` to the public HTTPS origin.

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

Installation dependencies
~~~~~~~~~~~~~~~~~~~~~~~~~

PyWARP depends on `cryptography <https://github.com/pyca/cryptography>`_, which in turn requires OpenSSL and CFFI. See
the `cryptography installation docs <https://cryptography.io/en/latest/installation/>`_ for more details.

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
