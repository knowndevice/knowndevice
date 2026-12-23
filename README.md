# Known Device

Known Device replaces the TLS client key and certificate of a Linux device without
losing a working pair. It is made for gateways that log in to an MQTT broker or an
HTTPS server with a certificate from your own authority.

A script that overwrites the two files and restarts the application can leave a key
and a certificate that do not match, a certificate that the broker refuses, or an
application that keeps using the old certificate until it expires.
`knowndevice rotate` works in another order:

1. It gets a new certificate and stores it beside the old one.
2. It logs in to the real broker or server with the new pair.
3. It switches key and certificate together, reloads the application and checks
   that it works.
4. If the application fails, it restores the old pair if that pair still works.

If a run is killed, the next one continues. A systemd timer starts the program, and
[step-ca](https://smallstep.com/docs/step-ca/) or a command of your own issues the
certificates. There is no server component.

**Status: `0.0.0-dev`, unreleased.** It is tested with real step-ca, Mosquitto and
systemd in containers. Nobody outside the project has used it on their own devices
yet.

## Try it

`check` shows whether your broker accepts a certificate. It changes nothing, and it
is useful before the restart in a rotation script that you already have. With Go
1.27.5:

```sh
git clone https://github.com/knowndevice/knowndevice
cd knowndevice
go build -trimpath -o knowndevice ./cmd/knowndevice
./knowndevice check --mqtt broker.example:8883 --roots roots.pem \
  --cert client.crt --key client.key
```

The [rotation guide](docs/rotation.md) continues with the configuration, the first
rotation, the systemd timer, and what to do when a run needs you. It also lists
what was tested and the limits.

## Has a rotation failed on your devices?

Please [describe it](https://github.com/knowndevice/knowndevice/issues/new?template=rotation.yml),
even if you do not plan to use this program. The project continues only if
operators need it; the [roadmap](ROADMAP.md#decision-points) names the dates and
conditions.

## What is here

| Part | State |
| --- | --- |
| `knowndevice check` and `knowndevice rotate` | Unreleased, developed |
| [systemd units](packaging/systemd) | Unreleased, developed |
| [Reference lab](docs/reference/reference-lab.md): controller with a server side, credential profiles, SDK, process adapters, generator | Frozen; security fixes and dependency updates only |

## Documentation

- [Rotation guide](docs/rotation.md) and [CLI reference](docs/reference/cli.md)
- [Design of the rotation](docs/decisions/0007-standalone-rotation.md) and
  [threat model](docs/security/threat-model.md)
- [Integrations](docs/integrations.md) and [compatibility](docs/compatibility.md)
- [Development](docs/development.md) and [roadmap](ROADMAP.md)

Read [CONTRIBUTING](CONTRIBUTING.md), [GOVERNANCE](GOVERNANCE.md),
[SECURITY](SECURITY.md) and [CODE_OF_CONDUCT](CODE_OF_CONDUCT.md) before you
contribute. Known Device uses [Apache-2.0](LICENSE); dependency notices are in
[NOTICE](NOTICE).
