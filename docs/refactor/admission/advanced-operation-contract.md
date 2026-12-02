# Advanced operation contract, version 3

Status: implemented validation primitives; no vendor adapter is enabled.

## Request

The native macOS helper accepts exactly one JSON request with these fields:

| Field | Meaning |
|---|---|
| `operation` | One of `deepsec_scan`, `shannon_pentest`, `crucible_evaluate`, `llamafirewall_trace`, `lab_start`, or `lab_stop`. |
| `artifact_digest`, `toolchain_digest`, `policy_digest` | SHA-256 identities of the installed artifact, admitted toolchain lock, and accepted project policy. |
| `workspace` | Canonical workspace path. |
| `source_manifest` | The bounded, read-only snapshot paths and SHA-256 content hashes. |
| `capabilities` | Exact capability set required by the operation. Shannon requires both `dynamic` and `external_ai`. |
| `network_destinations` | Disclosed destination identities. Dispatch must independently enforce them. |
| `target`, `provider`, `model`, `limits` | Displayed dynamic-target and external-provider disclosures. |
| `nonce`, `expires_at` | Fresh UUID nonce and ISO timestamp. The Node verifier rejects expiry later than fifteen minutes. |

The helper canonicalizes the request using sorted JSON keys and signs the exact
bytes using `ecdsaSignatureMessageX962SHA256`. Its response contains the bytes,
the fixed-width P-256 X9.63 `r || s` signature, P-256 public point, and SHA-256
identity of that point. The Node verifier explicitly uses the corresponding
IEEE-P1363 verification encoding; it rejects DER signatures rather than trying
multiple encodings.

## Verification and consumption

1. The Node core validates every request field before opening the helper.
2. It verifies the helper response against the installed helper public-key hash.
3. It compares parsed signed bytes with the requested binding exactly.
4. It validates expiration and the ECDSA signature.
5. Future dispatch code must atomically record the nonce before starting a job.
6. A reused nonce, changed source hash, different target/provider/model, or a
   mismatched helper identity blocks dispatch and yields `blocked/unknown`.

The legacy workspace receipt is historical evidence only. It cannot authorize a
supported vendor operation.

## Current boundary

`packages/core/src/macos-approval.mjs` provides request and signature
validation. `native/macos/approval-helper/main.swift` provides local signing.
Neither module starts DeepSec, Shannon, Crucible, Docker, LlamaFirewall, or any
network request. Vendor dispatch remains blocked until toolchain admission,
immutable workers, authorization consumption, and real integration tests pass.

`packages/core/src/vendor-contract.mjs` additionally validates a future worker
request. It has no free-form command, environment, mount, or host-network
field. Workers must name an immutable Linux/ARM64 OCI digest with a read-only
root and capability drop. Network disclosure is limited to the internal
`model-gateway` plus `target-forwarder` for target-testing operations; an
adapter cannot smuggle a public destination through workspace configuration.
