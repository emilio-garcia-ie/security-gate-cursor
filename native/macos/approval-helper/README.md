# Security Gate macOS approval helper

The helper creates a device-bound P-256 key in the Secure Enclave and produces
one signature only after macOS user-presence authentication. It accepts one JSON
request on standard input and has no network or vendor-execution capability.

Release builds require an admitted Developer ID signature and notarization. An
ad-hoc build is for local compilation and isolated Keychain tests only.
