# Threat model

This is a design baseline, not a completed security audit. Revisit it when
an adapter, recovery path, storage format, or deployment profile changes.

## Rotation on one device

`knowndevice rotate` runs on the device, usually as root, and has no server side.

| Threat / failure | Response | Remaining limitation |
| --- | --- | --- |
| Interruption at any point | Every step is synced before the next one; the next run continues or returns | Storage that acknowledges writes it has not made can still lose them |
| The authority issues a certificate for somebody else or from another issuer | Subject, alternative names, chain, usage and expiry are compared before the pair is stored | An authority that is itself compromised can issue a matching certificate |
| The endpoint refuses the new certificate | The application keeps the old pair | A connection tests whether the endpoint accepts the certificate. The health command must check access to topics or paths |
| An endpoint that accepts everybody | `check`, `adopt` and every switch also try a connection without a certificate. Acceptance without a certificate cannot verify a pair. If the endpoint also refuses the current pair in the same run, the program can switch to the new pair but cannot verify the rotation. An answer does not count if the endpoint never requested the certificate | A change between rotations goes unnoticed until the next rotation |
| A directory or link of another user on the way to the pair that `adopt` copies | Every directory must belong to root, the current user or the owner of the file, every link to root or the current user | The owner of the file decides what it contains. A FUSE file system can invent owners if the administrator lets root enter it |
| Another local user changes the configuration, a root certificate or a command | Every component of these paths must be writable only by root or the user of the run | Files that a command reads by itself, and a script passed to an interpreter, are not checked |
| A part of the managed directory belongs to another user or can be written by one | `adopt`, `run` and `status` stop before they read a pair or remove a file | A process with the identity of the owner can change everything |
| Another local user reads the key | Private directories and files; an optional group sees only the current pair and the last one before it that is known to work | Root, the group and the application can copy the key |
| A stolen current key | None on the device: its owner can also obtain new certificates | Revoke it at the authority and enroll the device again |
| A wrong device clock | The endpoint decides whether an apparently expired pair still works. The application gets no new pair without an answer. The run stops if the clock is more than one hour before the current certificate's validity period. After an unusable certificate, the program waits a quarter of the renewal period, at most one day, before requesting another | A clock that stops delays rotation until it shows the correct time again |
| A reload that brings the device down again and again | At most six counted reloads for one rotation, ways back included, and two more only toward the pair that works. At most one rotation in a quarter of the renewal period or one day, even if a wrong clock makes every new certificate look due | Each of them can interrupt the application |
| Rotations that look successful although the application stops working | The last pair that is known to work stays on disk until a rotation is verified, and the report names it | A person has to notice the report and adopt that pair again; it works only until it expires |
| A full disk | The record of a switch and the links for it and its way back are written before it; the way back needs no space, and the next run recognizes one that could not be recorded | No rotation until there is space |
| A failed read | The run ends without a change, and the next one decides | While the confirmed pair or the state cannot be read, every run fails and reports it |
| Hostile text from the authority, the endpoint or a command | Answers are limited in size, control characters are removed, command output is not stored | Command output goes to standard error, so to the system journal |

The certificate of the old pair stays valid until it expires. Rotation is not
revocation.

## Reference lab: assets and trust boundaries

Protect operational and recovery private keys, identity/ownership bindings,
CA and platform authorization, active-generation pointers, journal integrity,
and the freshness of verification. Public fingerprints and device IDs can
still be sensitive deployment metadata.

Boundaries separate application/controller, controller/key store,
device/authority, device/platform, extension process/host, fleet/operator,
and diagnostic client/framework. The device administrator, CA operator,
and authorized extension code have substantial trust. A software file
key store cannot protect keys from a fully privileged device attacker.

| Threat / failure | Required response | Remaining limitation |
| --- | --- | --- |
| Loss of power during transition | Durable intent and reconcile both journal and slots | Actual media guarantees need power-cut tests |
| Lost CA/platform response | Query or idempotent retry under declared capability | Some authorities cannot establish exactly-once effects |
| TLS succeeds but ACL/application fails | No commit; preserve last usable authorized generation | Probe covers only configured application scope |
| Replay of a successful probe | Nonce, generation, endpoint, deadline and retained-message checks | A compromised authorized responder can lie |
| Stolen software key / cloned disk | Report software protection; enforce registry revocation | Without another trusted signal, clones can look legitimate |
| Revoked device uses recovery | Fresh server entitlement check before issuance | Offline devices cannot observe every new revocation |
| Recovery credential expires or is lost | Preflight and explicit operator intervention | No recovery guarantee without remaining trust |
| Clock rollback / stale snapshot | Trusted-time assessment and fencing/preconditions | Disk rollback resistance may require hardware |
| Malicious or compromised plugin | Trusted pinned artifact, scoped brokered operations, size/time limits | A normal subprocess is not an OS sandbox |
| Traversal / symlink in adapter artifact | Resolve in owned directory; reject symlink escape; verify size/digest | OS isolation remains separate |
| Compromised fleet coordinator | Local scope and plan verification; signed bounded commands | Coordinator and policy-update trust need later RFC |
| Secret leakage in logs/receipts/MCP | Metadata allowlist and explicit redaction tests | Debug output from third-party code needs review |
| Device forges its own activation ACK | Control queries the independent application via mTLS | The reference application remains trusted code |
| Failed candidate activation closes the old session | Verify/persist candidate before replacing the old application session | Demo ACL updates intentionally restart all broker clients |
| Operational signer attempts recovery | Require the exact separately pinned recovery certificate for that mode | Compromise of the trusted registry/control service is outside device isolation |
| Denial of service / fleet return burst | Backoff, jitter, resource limits, bounded flash writes | Endpoint limits and real throughput vary |

## Invariants

Never disable TLS certificate validation to recover. Never automatically
roll back to expired, revoked, retired, or compromised material. Never
destroy the last authorized usable generation before the new generation
is verified and actually active. A local receipt cannot grant remote
authority. A client agent cannot approve its own fleet mutation.

Use established cryptographic primitives and protocols. Verify CSR/cert
bindings and identity constraints. Do not accept a MAC address or serial
number as authentication. Attestation needs a separate verifier, freshness,
and policy; using a TPM signer is not itself attestation.

The implemented reference profile is defined in
[RFC 0004](../decisions/0004-first-device-path.md). It uses a current fixture
registry, server-side generation reservation, software signer slots and a
trusted-system-clock assumption with a durable floor. A restored disk snapshot
or privileged key copy is not prevented. The shared-memory WAL refusal needs
operator intervention; no backup/migration tool is provided.

The step-ca common logger excludes OTT fields; the JSON logger is unsuitable.
The lab verifies log/report redaction independently of receipt field limits.
Existing MQTT sessions are terminated by a whole-broker restart, then current
application health and old reconnect denial are separately observed.

## Review evidence before 1.0

Review recovery scope, key custody, CA and broker revocation effects,
clock assumptions, slot/journal crash consistency, extension permissions,
MCP aliases/profiles, redaction, dependency provenance, and upgrade rollback.
Record tested hardware, filesystem, firmware, broker, CA, and adapter
versions. Publish findings and fixes at an appropriate level after any
private vulnerability disclosure is complete.

## Explicit profile-aware scope

The fresh V2 HTTP lab implements [RFC 0005](../decisions/0005-credential-profiles.md).
A stable subject is an identity label; exact TLS leaf/SPKI, original CSR,
reservation, plan and namespace determine access. Wrong-role leaves, stale
revisions, changed public trust content and missing capabilities fail closed.
A separate Application-role durable status and a fresh post-switch observation
are required; staged success cannot grant activation CAS.

Role snapshots bind the selected service/issuer roots, peer/caller identities,
artifacts and limits. The named CA backend deliberately shares its issuer PKI
through a separate explicit HTTPS SAN/serverAuth policy, never a root fallback.
Recovery has no operational/application/withdrawal permission. Unknown issuance
consumes its one-send budget; recovery/import cannot release that generation.

The full conservative interval governs validity and deadlines. Restart needs
fresh assessment/challenges; historic evidence grants no live health. Connection
identity is separate from any durable application state. The local policy has
no backlog transfer and allows whole-service removal of unbound sockets.
Timeout, absent traffic, TLS uncertainty and CA revocation remain insufficient
withdrawal evidence. Hardware, trusted time, disk rollback protection, shared
withdrawal and independent application deployment still need their own evidence.

## Process extension scope

[RFC 0006](../decisions/0006-alpha-sdk-process-adapters.md) adds trusted selected
stdio adapters. Pin bounded executable bytes, stage a private immutable copy,
negotiate exact schema/version/capability/permission/snapshot scope, and reject
uninitialized, duplicate, unsolicited, malformed or oversized messages. Only an
active parent call may grant bounded signer callbacks; revoke the temporary
grant on completion/cancel. Never serialize the signer-bearing Credential.

Timeout/cancel/crash/lost responses preserve unknown effects and exact intent;
transport never blindly retries a mutation. Error correlation must prove full
scope and the permitted code/kind/outcome combination before a status can mean
not-started. Raw child stderr is not forwarded. Local rooted artifact checks
restrict host accesses but do not restrict bind mounts or direct child syscalls.
The process is trusted operator-selected code, without an OS isolation claim.
