# Extra root certificates

Behind a TLS-inspecting proxy such as Zscaler, the public intel sites (CISA, FIRST, GitHub,
NVD) and CrowdStrike are re-signed with the proxy's own root certificate. Connections then
fail with `CERTIFICATE_VERIFY_FAILED`.

To fix this, put that root certificate here in PEM format (`.pem`, `.crt` or `.cer`, for
example `zscaler-root.pem`) and restart:

    docker compose up -d

The backend adds every certificate in this folder to the CAs it trusts, at startup. Files
here are not committed, apart from this README.

To export the certificate:
- **Mac:** Keychain Access → System → find "Zscaler Root CA" → File → Export → PEM.
- **Windows:** certmgr.msc → Trusted Root Certification Authorities → Zscaler Root CA →
  Export → Base-64 encoded X.509 (.cer).
