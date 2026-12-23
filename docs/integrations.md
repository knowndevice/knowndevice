# Integration matrix

## Rotation on one device

| Integration | Tested version | Scope and limits |
| --- | --- | --- |
| MQTT broker | Eclipse Mosquitto 2.0.23 | TLS 1.2 or newer with a client certificate; MQTT 3.1.1 CONNECT with a clean session and without a password, which MQTT 5 brokers accept too |
| HTTPS server | Go test server only | GET with a client certificate, one expected status, no redirects |
| Smallstep step-ca | 0.31.0 | `/rekey` over mutual TLS with the current certificate; an expired certificate is refused |
| Another authority | Test commands with OpenSSL and Go | A program that reads a certificate request and prints a chain |
| systemd | 255 in an Ubuntu 24.04 container | Units in [`packaging/systemd`](../packaging/systemd) |
| File system | ext4 images, overlay file system of the containers | No test on a named storage device |
| Keys | PEM files with ECDSA; RSA and Ed25519 in unit tests | No TPM, no PKCS#11 |

An untested broker, server or authority may work. `knowndevice check` shows it for
an endpoint without changing anything.

## Reference lab, frozen

These entries belong to the [reference lab](reference/reference-lab.md). They use
local alpha SDK contracts and one selected stack, and establish no support for
another CA, broker, application or hardware.

| Integration | Version / scope | Status and limits |
| --- | --- | --- |
| Linux file store | ECDSA P-256, PKCS#8, two software slots | Implemented; privileged administrators can copy keys; no hardware erasure claim |
| SQLite | modernc.org/sqlite 1.64.0, schema 1 or fresh 2, WAL/FULL | Implemented; lock/revision/fence; unknown versions refused; no migration tool |
| Smallstep step-ca | 0.31.0, digest-pinned | Actual /sign and passive revoke; no raw issuance lookup; unknown needs evidence or intervention |
| Eclipse Mosquitto | 2.0.23, digest-pinned | mTLS, generational ACL, synced replacement and whole-broker restart |
| MQTT / responder | eclipse/paho.golang 0.24.0, MQTT 5 | External bound nonce; explicit ACL denial for a valid old certificate |
| Reference application | Independent worker | Old session retained until candidate verification and durable activation; control independently observes it |
| Recovery | Unique scoped mTLS signer, current fixture registry | Separate from operational credentials; revoked/retired entitlement denies recovery |
| Reviewed V2 credential/trust profiles | Internal generated HTTP lab, exact TLS peer enforcement | Opt-in fresh version-2 state; distinct Application status/observation, no backlog transfer or shared-deployment claim |
| JSON-RPC process adapter | knowndevice-process/0.1-alpha.1 | Local initialized stdio implementation, exact negotiation and scoped signing; no OS isolation |
| Go adapter tooling | Local alpha generator and public conformance | Working fixture/reference wrapper through public imports; local replace, controlled fixtures and real service evidence have separate scopes |

Image digests and mounts are in [Compose](../lab/compose.yaml). Requests, status,
authorization and limits are in [adapters](../adapters/README.md) and
[RFC 0004](decisions/0004-first-device-path.md).
The [alpha SDK](reference/alpha-sdk.md) and [adapter tooling](reference/adapter-tooling.md)
describe the delivered local extension path. The SDK is not published.

Expired previous certificates require verified server TLS and a protected
remote certificate alert during negative access observation. This uses the
pinned Go/TLS profile; an unfamiliar alert/version, timeout or network failure
stays unknown. Local expiry is insufficient. CA revoke, broker denial and
live-session termination are separate observations.
