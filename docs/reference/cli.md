# CLI reference

Version: 0.0.0-dev. JSON reports use stdout; messages and errors use stderr.

## Rotation on one device

### `knowndevice check`

Test one key and certificate against a real endpoint.

The command connects with the certificate and waits for the answer of the MQTT
broker or HTTPS server, because a finished TLS handshake does not prove that the
certificate was accepted. It connects once more without a certificate to show that
the endpoint asks for one. With --current-cert it also tells a refused certificate
from an endpoint that accepts nothing. No state is kept and no file is changed.

```text
      --cert string           PEM certificate, followed by its intermediates
      --client-id string      MQTT client identifier; do not use the one of a running client
      --current-cert string   PEM certificate that works today
      --current-key string    PEM private key that works today
      --expect-status int     HTTP status that proves acceptance (default 200)
      --https string          HTTPS URL that needs a client certificate
      --issuer-roots string   PEM authorities that the certificate has to chain to
      --key string            PEM private key
      --mqtt string           MQTT broker with TLS as host:port
      --roots string          PEM authorities of the server certificate, or "system"
      --server-name string    Name in the server certificate, if it is not the host
      --timeout duration      Time limit for one connection (default 10s)

```

### `knowndevice rotate adopt`

Copy a working pair into the managed directory.

The endpoint must accept the pair and refuse a client without a certificate.
Afterwards the application has to read current/cert.pem and current/key.pem in that
directory. Repeat the command after an interruption or a manual enrollment.

```text
      --cert string     PEM certificate that works today, followed by its intermediates
      --config string   Rotation configuration path
      --key string      PEM private key that works today

```

### `knowndevice rotate run`

Rotate the pair if it is due, or continue an interrupted rotation.

Start this command from a timer. It prints one line of JSON and ends with a
non-zero code whenever a person has to act.

```text
      --config string   Rotation configuration path
      --now             Rotate before the pair is due, or allow a new series of attempts

```

### `knowndevice rotate status`

Describe the pair and what a person has to do.

```text
      --config string   Rotation configuration path

```

Exit codes: 0 done or nothing to do; 2 wrong usage or configuration; 3 a person has
to act; 4 local storage or output failure; 5 the certificate has expired.

## Other commands

### `knowndevice reference`

Print the CLI reference from this command tree.

```text
  -h, --help   help for reference

```

### `knowndevice version`

Print the build version.

```text

```

## Reference lab, frozen

Device commands select explicit v1alpha1 reference or v1alpha2 credential profiles;
fixtures report their separate in-memory scope.

### `knowndevice apply`

Apply the exact authorized plan through real adapters.

```text
      --config string   Device profile path (default "device.json")
      --plan string     Exact plan JSON path

```

### `knowndevice doctor`

Check local trust and recovery prerequisites.

```text
      --config string   Device profile path (default "device.json")

```

### `knowndevice init`

Initialize a private journal and two-slot store.

```text
      --config string   Device profile path (default "device.json")

```

### `knowndevice plan`

Print a side-effect-free bounded transition plan.

```text
      --config string   Device profile path (default "device.json")
      --mode string     enroll, rotate or recover (default "rotate")

```

### `knowndevice probe`

Probe the active generation against the external responder.

V2 requires the retained original plan for that exact active credential and its
remaining authorization lifetime. During a pending rotation, the previous active
plan is no longer retained; probe exits 3 with an explicit unavailability reason
and unknown device health. This limitation applies to HTTP and process adapters.

```text
      --config string   Device profile path (default "device.json")

```

### `knowndevice reconcile`

Resume the persisted operation through status lookups.

```text
      --certificate string   Explicit recovered public certificate chain for an unknown issuance
      --config string        Device profile path (default "device.json")

```

### `knowndevice recover`

Check separate device recovery authorization.

```text
      --config string   Device profile path (default "device.json")
      --preflight       Read current server entitlement without issuance

```

### `knowndevice simulate`

Run a deterministic in-memory fixture.

```text
      --scenario string   Fixture: rotation, acl-denied, clock-untrusted, revoked, missing-recovery (default "rotation")

```

### `knowndevice status`

Read persisted metadata without a device health claim.

```text
      --config string   Device profile path (default "device.json")

```

### `knowndevice validate`

Validate strict JSON/YAML configuration.

```text
      --config string   Device profile path (default "device.json")

```

Exit codes: 0 completed; 2 input/usage error; 3 transition blocked or unknown;
4 local storage/output failure. A fixture passing does not establish device or
hardware success.
