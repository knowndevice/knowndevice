# Reference lab

The reference lab is the first implementation of this project. It is frozen: it
gets security fixes and dependency updates, and no new capability. The reasons are
in [RFC 0007](../decisions/0007-standalone-rotation.md). To rotate a certificate
on your own device, use the [rotation guide](../rotation.md) instead.

A server controls how the lab replaces a device's credentials. Each set of
credentials is a generation. Before issuing, registering, activating or
withdrawing credentials, the controller records what it intends to do. After a
restart, it checks that record against what happened. The controller can commit
a generation only after a successful TLS handshake, a successful external check
and confirmation from the running application. The control service, the
application endpoint and the responder exist only as lab code, so the controller
cannot be used without them.

Explicit [v1alpha2 profiles](credential-profiles.md) add reviewed
reference/stable-CN validation, role trust snapshots and a fresh generated-data
HTTP enforcer/application lab. The stable subject uses exact authenticated
peer leaf/SPKI reservations. The [alpha SDK](alpha-sdk.md) exposes the same strict
Go contracts; [RFC 0006](../decisions/0006-alpha-sdk-process-adapters.md) defines
the negotiated stdio adapter path on a separate fresh, pinned process composition.

## Run the reference path

Install Go 1.27.5, Python 3.11+, Bash, Make, a C compiler for the race tests
and Docker with Compose. No hosted account is required. The first build downloads pinned Go dependencies; the lab
downloads digest-pinned images.

```sh
make check
bin/kd-reference seed --dir .work/reference
export KNOWNDEVICE_LAB_USER="$(id -u):$(id -g)"
docker compose -f lab/compose.yaml up -d
docker compose -f lab/compose.yaml run --rm checks
docker compose -f lab/compose.yaml down
```

The default lab architecture is `arm64`. On an amd64 Docker host set
`KNOWNDEVICE_LAB_ARCH=amd64` before Compose. `KNOWNDEVICE_LAB_USER` runs the
containers as your user, which Docker Engine on Linux needs to accept the
seeded files; leave it unset with rootless Docker.
Rootless Docker is not tested. Seed requires a new directory and
generates unique private demo material. Follow the
[quickstart](../quickstart.md) for manual enrollment, rotation, interruption,
recovery and retained evidence.

`make demo` still runs deterministic fixtures with `scope: in-memory-model`.
They remain separate from device evidence.

## Delivered scope

| Capability | Development status |
| --- | --- |
| Cobra CLI, strict JSON/YAML, bounded digest-bound plans | Implemented |
| SQLite WAL/FULL journal, version refusal, writer lock, revision fencing | Implemented |
| Two ECDSA software signer slots, synced pointer, retirement tombstones | Implemented |
| `step-ca` 0.31.0 issuance/revoke and unknown-result reconciliation | Implemented in the reference profile |
| Mosquitto 2.0.23 mTLS, generational ACL, external MQTT 5 probe | Implemented in the reference profile |
| Independent application activation and server-observed confirmation | Implemented in the reference profile |
| Separate device recovery signer and current entitlement checks | Implemented in the reference profile |
| Linux amd64/arm64 binaries | Built by `make build`; runtime evidence names its architecture |
| Explicit reference/stable credential policies, fresh V2 and role trust | Implemented internally; named local scope and limits in the profile reference |
| Importable alpha Go SDK and bounded negotiated process adapters | Local development implementation; local replace proves importability, without publication or stable guarantees |
| Go adapter generator and public conformance suite | Local alpha tooling for the selected fixture/reference backend; [creation and limits](adapter-tooling.md) |

An ACL denial or activation failure stops commit and preserves the previous
authorized generation. Uncertain issuance stays `unknown` without another CA
request. Explicit import of recovered public evidence is bounded and validated.

## Boundaries

The lab control service holds the CA provisioner and broker privileges; the
device receives neither. Recovery has its own signer and no MQTT permissions.
A revoked or retired registry entry cannot recover.

To withdraw broker access, the lab replaces the access control list (ACL), syncs
it to disk and restarts the broker. This disconnects **all lab clients**. Before
revoking or deleting the previous key, the controller checks the new application
again and verifies that the old credentials cannot reconnect. Revocation by the
certificate authority alone does not prove that the broker has withdrawn access.

A privileged administrator can copy software keys. This profile assumes the
system clock is trustworthy. It detects clock rollback by comparing the time
with a lower limit saved on disk. It cannot provide trusted time or prevent disk
rollback. If the CA request has an unknown outcome and the certificate chain has
not been recovered, an operator must intervene. Keep the journal and key slots
together. If the write-ahead log (WAL) is present but its shared-memory file is
missing, an operator must intervene. The project provides no backup or migration
utility. An unfinished plan past its deadline also requires intervention; this
alpha has no in-place reauthorization or cancellation. It preserves the recorded
generation and refuses further effects or a replacement recovery plan.

The application and responder are trusted processes. Their observations cover
the configured MQTT path, not every consumer, OS isolation or hardware
attestation. Container SIGKILL and filesystem faults remain distinct from power
cuts on named hardware.
