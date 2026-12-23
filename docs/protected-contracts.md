# Protected contracts

There is no stable 1.0 contract. Changes to the surfaces below require code, tests,
examples and compatibility notes together.

## Rotation on one device

[RFC 0007](decisions/0007-standalone-rotation.md) defines them:

- `current` moves to a new pair only after the endpoint has accepted it. Without an
  answer it can at most move back to the confirmed pair.
- `current` always holds a matching key and certificate, and changes with one
  rename.
- The device saves the new key before sending the certificate request. Before each
  switch, it records the reload counts for the switch and the return, and creates
  the link for the return. It records the intent to switch back before doing so. If
  the disk is full, it can skip that record only if it already counted the return
  when it counted the switch.
- The last pair that is known to work stays on disk until a rotation is verified.
- One lost connection to the endpoint or one failed read does not change the result
  of a rotation.
- A managed directory in which another user can change something is not used.
- The device clock alone never replaces a working pair.
- A missing confirmation is reported and never described as success.
- A run that needs a person ends with a non-zero exit code.
- No private key appears in reports, messages or `state.json`.
- The paths in the managed directory, the exit codes and the configuration version.

## Reference lab, frozen

These alpha surfaces change only for a security fix:

- Brand Known Device, CLI knowndevice, explicit namespaces knowndevice/v1alpha1 and v1alpha2.
- CamelCase JSON; logical identity, credential generation, execution outcome,
  checkpoint and device health are distinct.
- `in-memory-model` for fixtures and `reference-device-path` for real transitions.
- Bounded plans with immutable operation ID, expected/target generation, mode,
  slot, configuration digest, deadline and digest.
- Durable intent before effects; stage → register → verify → activate → commit
  → broker withdrawal → CA revoke → key destruction.
- Failed probe/activation preserves the previous authorized generation.
- Signer/handle APIs; no private keys or CA tokens in journal, receipts or logs.
- Scope-bound adapter requests; unknown remote outcomes require reconciliation.
- Independent application observation; a client receipt grants no authority.
- SQLite schema 1, revision/fence/lock; slot binding/manifest version 1, pointer
  and retirement tombstones; unknown versions are refused.

New trust mechanisms, storage migration and stable-contract changes require an
RFC. [RFC 0004](decisions/0004-first-device-path.md) defines the first internal
profile. The module path is
`github.com/knowndevice/knowndevice`; no module version is published yet,
so the SDK is not published.

[RFC 0005](decisions/0005-credential-profiles.md) defines the implemented opt-in internal
profile/trust/composition contract. It preserves v1alpha1 behavior/digests and
requires fresh version-2 state, immutable public trust snapshots, exact peer
credential binding, durable Application activation/revision plus new observation,
conservative time intervals and verified withdrawal before destruction. Stable
CN never supplies generation authority; implicit migration remains refused.

[RFC 0006](decisions/0006-alpha-sdk-process-adapters.md) exposes the same strict
types as public alpha Go contracts, with internal aliases, and defines the
negotiated stdio extension. Exact artifact/schema/capability/profile/scope/limit
agreement precedes effects. Temporary signer grants contain no key bytes or
key lifecycle authority. Cancellation/session loss cannot undo remote effects,
delete durable intent or authorize issuance replay. Known absence is accepted
only from a matching authoritative status; contradictory/unbound results are
unknown. The process composition uses fresh state and grants no OS isolation.
