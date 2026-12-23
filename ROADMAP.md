# Roadmap

Updated 23 December 2026.

## Direction

Known Device replaces the TLS client key and certificate of one Linux device
without losing a working pair. That is the whole scope until somebody outside the
project uses it.

The earlier roadmap led to a framework in four milestones: a controller with a
server side, credential profiles, an SDK, and adapters written by other people. It
assumed two engineers, named hardware, a pilot operator and an outside adapter
author. None of them exists. Nobody outside the project could use the result
either, because a first rotation needed services that exist only in the lab. An
audit in December 2026 ended that plan;
[RFC 0007](docs/decisions/0007-standalone-rotation.md) describes the new one. The
[earlier roadmap](https://github.com/knowndevice/knowndevice/blob/31f9f0d/ROADMAP.md)
stays available in the history.

## 0.1.0: rotation on one device

| Requirement | State |
| --- | --- |
| `check` for MQTT and HTTPS endpoints | Done |
| `rotate adopt`, `rotate run` and `rotate status`, with step-ca or a command as the authority | Done |
| Interruption after every change on disk, killed processes, power cut on ext4 images | Done, in CI on amd64 and arm64 |
| Lab with real step-ca, Mosquitto and systemd | Done, in CI on amd64 and arm64 |
| [Guide](docs/rotation.md), example configuration and systemd units | Done |
| Private vulnerability reporting confirmed with a report from a second account | Open, [#4](https://github.com/knowndevice/knowndevice/issues/4) |
| Signed binaries with provenance and SBOM | Workflow exists and has never run for a tag; publication is the maintainer's decision, [#33](https://github.com/knowndevice/knowndevice/issues/33) |

There is no date. The two open points do not need new code.

## After 0.1.0

Work on new features starts only after somebody outside the project has used this
program to rotate a certificate on a device of their own. Until then, the project
fixes problems, collects evidence and looks for operators. A failure report can lead
to a fix, but not to a new feature. The needs of the first operators decide what
comes first. Candidates, in no particular order:

- A power-cut test on a named device.
- Keys in a TPM.
- EST as the authority.
- More than one endpoint.
- Packages for Linux distributions.

A certificate rotation that failed on your devices is worth reporting even if you
do not want to use this program. Please
[describe it](https://github.com/knowndevice/knowndevice/issues/new?template=rotation.yml).

## Decision points

| Date | Question | If the answer is no |
| --- | --- | --- |
| 31 January 2027 | Has anybody outside the project tried `check` or `rotate`, or described a failed rotation of their own? | New work stops. Security fixes continue. |
| 31 March 2027 | Have two independent operators rotated a certificate on their own devices, and does at least one of them keep the timer running? | The repository is archived with a note that says why. |

Stars, downloads and tests by the maintainer do not count as an answer. The answer
is written here on both dates.

## Frozen

The [reference lab](docs/reference/reference-lab.md) with its controller,
credential profiles, SDK, process adapters, adapter generator and conformance suite
gets security fixes and dependency updates. It gets no new capability and no
stable version. Its CI stays on as long as the code is here.

The milestones 0.2.0, 0.9.0 and 1.0.0 are withdrawn, together with the website,
MCP diagnostics, scoped broker withdrawal, fleet coordination and the platform
adapters.
