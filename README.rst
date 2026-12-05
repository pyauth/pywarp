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

To see an example of PyWARP in action, check the ``examples`` directory. Two demos are included: an
`AWS Chalice <https://github.com/aws/chalice>`_ app and a `Flask <https://github.com/pallets/flask>`_ app.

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

Synopsis
--------

.. code-block:: python

    from pywarp import RelyingPartyManager, Credential
    # Using DynamoDB as an example. See "storage backends" below for other databases.
    from pywarp.backends import DynamoBackend

    rp_id = "myapp.example.com"  # This must match the origin domain of your app, as seen by the browser.
    rp = RelyingPartyManager("PyWARP demo", rp_id=rp_id, credential_storage_backend=DynamoBackend())

    # Get options for navigator.credentials.create() - pass these to your frontend when registering a user
    opts = rp.get_registration_options(email=str)

    # Run the protocol in https://www.w3.org/TR/webauthn-3/#sctn-registering-a-new-credential,
    # then call the credential storage backend to store the credential public key.
    rp.register(attestation_object=bytes, client_data_json=bytes, email=bytes)

    # Get options for navigator.credentials.get() - pass these to your frontend when logging in a user
    opts = rp.get_authentication_options(email=str)

    # Run the protocol in https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion,
    # calling the credential storage backend to retrieve the credential public key.
    # If no exception is raised, proceed with user login.
    rp.verify(authenticator_data=bytes, client_data_json=bytes, signature=bytes, user_handle=bytes, raw_id=bytes,
              email=bytes)

See `examples/chalice/app.py <https://github.com/pyauth/pywarp/blob/main/examples/chalice/app.py>`_ and
`examples/chalice/chalicelib/index.html <https://github.com/pyauth/pywarp/blob/main/examples/chalice/chalicelib/index.html>`_
(frontend) for a complete example.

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

Your application is presumably using an application server like uWSGI, a database backend like MySQL, PostgreSQL or
MongoDB, and maybe a framework like Flask or Django to tie them together. PyWARP makes no assumptions about your
database, schema, or model. Instead, it provides an abstract class (``pywarp.backends.CredentialStorageBackend``)
representing an interface for storing and retrieving WebAuthn credential data for your users.

To deploy PyWARP, declare a subclass of ``CredentialStorageBackend``. In your subclass, implement bindings to your
database, then pass an instance of your subclass to ``pywarp.RelyingPartyManager(credential_storage_backend=...)``:

.. code-block:: python

    from pywarp import RelyingPartyManager, Credential
    from pywarp.backends import CredentialStorageBackend

    class MyDBBackend(CredentialStorageBackend):
        def __init__(self, ...):
            self.database_client = ...

        def get_credential_by_email(self, email):
            user_record = self.database_client.get(email)
            return Credential(credential_id=user_record["cred_id"],
                              credential_public_key=user_record["cred_pub_key"])

        def save_credential_for_user(self, email, credential):
            self.database_client.update(email, {"cred_id": credential.credential_id,
                                                "cred_pub_key": bytes(credential.public_key)})

        def save_challenge_for_user(self, email, challenge, type):
            self.database_client.update(email, {type + "challenge": challenge})

        def get_challenge_for_user(self, email, type):
            user_record = self.database_client.get(email)
            return user_record[type + "challenge"]

    my_rp = RelyingPartyManager(credential_storage_backend=MyDBBackend(...), ...)

Pass a ``pywarp.backends.CredentialStorageBackend`` instance to ``RelyingPartyManager``.
The manager issues independent challenges, binds them to the browser session and ceremony,
and sets their expiration. For passwordless login, set ``require_user_verification=True``
on the manager to request and check authenticator user verification for enrollment and sign-in.

A custom backend implements ``_store_challenge`` to insert the challenge, its deadline, and the
account snapshot supplied by ``save_challenge``. Return that snapshot, including its user-verification
requirement, from ``get_challenge_account``. Enforce expiry and single use when consuming the challenge.
For sign-in, ``complete_assertion`` must also check the enrolled key and update its signature counter
in the same transaction. Expired attempts can be removed separately from serving requests.

With ``SQLAlchemyBackend``, schedule ``backend.purge_expired_challenges()`` as periodic
database maintenance. Reads and completions enforce the deadline even between cleanups.
If you created tables using the earlier integration draft, apply this migration before
starting the updated application on SQLite or PostgreSQL::

    ALTER TABLE pywarp_challenge ADD COLUMN require_user_verification BOOLEAN NOT NULL DEFAULT FALSE;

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
  Send the browser's ``credential.toJSON()`` to ``/webauthn/register``.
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

Example: Chalice app
--------------------

The Chalice app example (in the ``examples/chalice`` directory) can be deployed as an
`AWS Lambda <https://aws.amazon.com/lambda/>`_ application when used with conventional AWS account credentials
(configured via ``aws configure`` in the `AWS CLI <https://aws.amazon.com/cli/>`_). This example uses
`DynamoDB <https://aws.amazon.com/dynamodb/>`_ as a storage backend.

To deploy this example, run ``make -C examples/chalice`` after configuring your AWS CLI credentials.

See the `API documentation <https://pyauth.github.io/pywarp/>`_ for more.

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

Install the integration with ``pip install "pywarp[django]"``. Add ``"pywarp.django"`` to
``INSTALLED_APPS`` and apply ``python manage.py migrate``. The ``DjangoBackend`` stores credentials,
opaque user handles, signature counters, and pending challenges in your Django database. It accepts a
database alias (default ``"default"``), which must contain all three tables. Use SQLite or PostgreSQL.
It checks expiry on every challenge operation. Call ``backend.purge_expired_challenges()`` periodically
to reclaim rows from abandoned ceremonies.

When upgrading from the initial integration, run ``migrate`` to add the per-challenge user verification
policy. Existing attempts keep the previous default. Deploy the updated backend on all workers before
issuing challenges that require user verification.

The optional DRF views work with Django authentication, CSRF middleware, and server-side sessions.
Mount the routes in your URL configuration:

.. code-block:: python

    from django.urls import include, path
    from pywarp import RelyingPartyManager
    from pywarp.django.backend import DjangoBackend
    from pywarp.django.views import ceremony_urls
    from .accounts import enrollment_email, sign_in

    rp = RelyingPartyManager("My site", rp_id="login.example.org", credential_storage_backend=DjangoBackend(),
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

The checkout includes a browser interface and WSGI application under ``examples/django``.
From the repository root on a POSIX host:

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
