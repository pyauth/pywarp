Changes for v1.0.2 (2026-12-06)
===============================

-  Add a Flask example with optional security-key MFA (#89)

-  Documentation and release infrastructure improvements

Changes for v1.0.1 (2026-12-05)
===============================

-  Add account-scoped credential removal to storage backends (#85)

Changes for v1.0.0 (2026-12-05)
===============================

-  Add support for ML-DSA to enable the use of post-quantum
   cryptography.
-  Implement the WebAuthn3 standard and add test vectors for it.
-  Begin stable release series. Contains major API changes compared to
   previous releases.
-  Add integrations and examples for Flask, FastAPI, and Django.
-  Add TouchID, Android, and TPM 2.0 attestation support.
-  Add PRF support.
-  Armor against CBOR decoding DoS vectors.
-  Directly accept browser credential JSON for registration and sign-in.
-  Authenticate FIDO metadata against configured signing roots.
-  Build attestation paths against configured trust anchors.

Changes for v0.0.4 (2019-01-02)
===============================

-  Fix release target

Changes for v0.0.3 (2019-01-02)
===============================

-  Add pluggable backends and docs

