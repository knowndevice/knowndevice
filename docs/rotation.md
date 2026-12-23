# Rotate the certificate of one TLS client

`knowndevice rotate` replaces the private key and certificate of one TLS client on a
Linux device, for example a gateway that connects to an MQTT broker. The broker must
accept the new pair before the application gets it. The key and certificate change
together. If the application fails after the switch, the program restores the old
pair if it still works. If a run is killed, the next run continues it.

This is an unreleased development version that nobody outside the project has used
yet. [What was tested](#what-was-tested) and the [limits](#limits) are at the end.

## What you need

- A Linux device with an application that reads its key and certificate from PEM
  files. ECDSA, RSA and Ed25519 keys work.
- An MQTT broker with TLS, or an HTTPS URL, that refuses clients without a valid
  certificate. An HTTPS server has to ask for the certificate during the TLS
  handshake, not only after it has read the request.
- [step-ca](https://smallstep.com/docs/step-ca/), or any authority that a command
  on the device can ask for a certificate.

The new certificate has the same subject and the same alternative names, so broker
rules that use them keep working.

There is no release to download. Build the program with Go 1.27.5 and copy it to
the device:

```sh
git clone https://github.com/knowndevice/knowndevice
cd knowndevice
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o knowndevice ./cmd/knowndevice
```

## Check a pair

`check` connects with one pair and waits for the answer of the broker or server. It
changes nothing.

```sh
knowndevice check --mqtt broker.example:8883 --roots /etc/knowndevice/roots.pem \
  --cert /etc/app/client.crt --key /etc/app/client.key
```

A finished TLS handshake is not enough. In TLS 1.3 the server can refuse a
certificate after the handshake, so the command waits for the MQTT CONNACK or the
HTTP status. It also connects without a certificate, because an endpoint that
accepts everybody proves nothing.

You can use `check` in your own rotation script, between receiving a certificate and
restarting the application. Also pass the current working pair, so that `check` can
tell a refused certificate from a broker that is down:

```sh
knowndevice check --mqtt broker.example:8883 --roots /etc/knowndevice/roots.pem \
  --cert new.crt --key new.key --current-cert client.crt --current-key client.key
```

| Verdict | Meaning |
| --- | --- |
| `accepted` | The endpoint accepts the pair and refuses a client without a certificate. |
| `refused` | The endpoint accepts the current pair and refuses this one. |
| `endpoint-unavailable` | The endpoint accepts neither pair. |
| `not-accepted` | The endpoint did not accept the pair. Without a current pair the reason stays open. |
| `inconclusive` | The endpoint also accepts a client without a certificate, did not ask for one, or gave no clear answer about this pair. |
| `unusable-pair` | Key and certificate do not belong together. |

The exit code is 0 only if every listed check passes. If you supply the current
pair, the new certificate must also have the same identity and expire later than the
current certificate.

## Configure a rotation

Write `/etc/knowndevice/gateway.yaml`:

```yaml
apiVersion: knowndevice/rotation-v1alpha1
directory: /var/lib/knowndevice/gateway
group: app
roots: /etc/knowndevice/roots.pem
issuer:
  stepCA: https://ca.example:9000
endpoint:
  mqtt: broker.example:8883
reload: [/usr/bin/systemctl, restart, app]
health: [/usr/local/bin/app-healthy]
```

| Field | Meaning |
| --- | --- |
| `directory` | Managed directory. It may hold nothing else. Do not change owners or permissions inside it; use `group`. |
| `group` | Group that may read the current pair, by name or number. Without it only the user of `rotate run` can. |
| `roots` | Trusted root certificates in PEM format for the client certificate, step-ca and the endpoint, or `system`. |
| `issuer` | Either `stepCA` with a URL or `command` with a program and its arguments. |
| `endpoint` | Either `mqtt` with `host:port` or `https` with a URL. Optional: `roots` if the server certificate has another authority, `serverName`, `expectStatus` for HTTPS (default 200), and `clientId` for MQTT. |
| `reload` | Command that makes the application read the pair again. |
| `health` | Command that succeeds only while the application works. |
| `renewBefore` | Time before expiry at which a rotation is due, for example `240h`. Default: a third of the lifetime. |
| `timeout` | Limit for each connection and command. Default `60s`. |

At least one of `reload` and `health` is required. Without `reload` the application
has to notice by itself that `current` has changed. Commands are lists of arguments
and run without a shell. Only root or the user running `rotate run` may have write
access to the configuration, root certificates, programs and every directory in
their paths. The program rejects files created with umask 002.

If you set `clientId`, do not use the identifier of the running application. The
broker would disconnect it.

## Start

1. Copy the working pair into the managed directory. The endpoint has to accept it.

   ```sh
   knowndevice rotate adopt --config /etc/knowndevice/gateway.yaml \
     --cert /etc/app/client.crt --key /etc/app/client.key
   ```

   To change `group` later, repeat this step with the two files in `current/`.

2. Point the application at `/var/lib/knowndevice/gateway/current/cert.pem` and
   `/var/lib/knowndevice/gateway/current/key.pem`, then restart it.

3. Rotate once while you can still reach the device. This rehearses the authority,
   the endpoint, the reload and the health command.

   ```sh
   knowndevice rotate run --now --config /etc/knowndevice/gateway.yaml
   ```

   Delete the original copy of the key only after the report shows both
   `"result":"rotated"` and `"verified":true`.

4. Install the [systemd units](../packaging/systemd) and
   [an alert](#get-an-alert). Test the alert before you start the timer.

   ```sh
   cp packaging/systemd/knowndevice-rotate@.* /etc/systemd/system/
   systemctl daemon-reload
   systemctl enable --now knowndevice-rotate@gateway.timer
   ```

The timer runs every hour. Most runs find nothing to do and write nothing. For
certificates that live less than a day, choose an interval below a twelfth of the
lifetime.

Without systemd, start `rotate run` from cron or another scheduler. Two runs at the
same time are safe; the second one ends with an error.

## Get an alert

A run that needs you exits with a non-zero code. With systemd, another unit can send
an alert. This one calls a web address. Save it as
`/etc/systemd/system/alert@.service`:

```ini
[Unit]
Description=Tell a person that %i failed

[Service]
Type=oneshot
ExecStart=/usr/bin/curl --fail --silent --show-error --max-time 30 --data-urlencode "text=%H: %i failed" https://alerts.example/hook
```

Attach it to the rotation:

```sh
mkdir -p /etc/systemd/system/knowndevice-rotate@.service.d
printf '[Unit]\nOnFailure=alert@%%n.service\n' > /etc/systemd/system/knowndevice-rotate@.service.d/alert.conf
systemctl daemon-reload
```

To test the alert, start a run without a configuration. It fails and changes
nothing. After you receive the alert, clear the unit's failed state.

```sh
systemctl start knowndevice-rotate@alert-test.service
systemctl reset-failed knowndevice-rotate@alert-test.service
```

Also watch the expiry date from outside the device, for example on the broker. A
device that is offline cannot report anything.

## Reload and health commands

Both commands get `KNOWNDEVICE_CERT` and `KNOWNDEVICE_KEY` with the paths of the
current pair and `KNOWNDEVICE_SERIAL` with the serial number of its certificate.

`reload` must report success only if it told the application to read the pair again.
For a service with `Type=simple`, `systemctl restart` succeeds even if the program
stops a moment later. Such a service needs a health command. After the reload, the
run waits until a process opens the new key file. Without a health command this is
the only sign that the application uses the new pair.

If your application needs another format, let the reload command build it from the
two PEM files. Such a command opens the key itself, so add a health command.

`health` is repeated once a second until it succeeds or `timeout` ends. It has to show
two things:

- The application works. A running process is a weak sign. Let the application do some
  real work, or look for its session on the broker.
- The application uses the new pair. After `systemctl restart`, the old process is
  gone, so you do not need to check for its old session. An application that reloads
  the pair while running can keep its old session open for days, even after the
  certificate expires. If the application or the broker shows the serial number of
  the certificate in that session, compare it with `KNOWNDEVICE_SERIAL`. If neither
  does, restart the application.

Do not compare the time of `current` with the start of the process. The link is created
before the switch, so an old process can look new.

The lab has an example. [Its client](../lab/rotation/app-start) starts with the real path
of the pair, which then shows in the command line of the process.
[Its health command](../lab/rotation/app-healthy) looks for that path, sends a message to
the client and waits until the client has printed it.

Do not let either command reboot the device or stop the unit that runs `rotate run`.

## Other authorities

With `issuer.command`, the program gets a PEM certificate request on standard input
and prints the PEM certificate, followed by its intermediates, on standard output.
The current pair is available through the variables above, for example to log in to
the authority.

The program uses the same key until it receives a certificate, so an issuer command
can recognize a request that is waiting for approval. If the certificate is not
available yet, the command must exit with an error; the next run requests it again.

## When a run needs you

`rotate run` prints one line of JSON and ends with a non-zero code every time a
person has to act. `rotate status` shows the same without changing anything.

| Exit code | Meaning |
| --- | --- |
| 0 | Rotated, or nothing to do. |
| 2 | Wrong usage or configuration, or no adopted pair. |
| 3 | A person has to act, or another run is active. |
| 4 | The state cannot be read or written, for example on a full disk. |
| 5 | The certificate has expired. |

| `problems` contains | What happened | What to do |
| --- | --- | --- |
| `no new certificate` | The authority did not answer or refused. | Correct the authority. Every run asks again. |
| `the new certificate could not be stored` | The disk is full or damaged. | Correct it, then run with `--now`. Otherwise the next request follows within a day. |
| `the issued certificate is not usable` | Other identity, unknown authority or no later expiry. | Correct the authority or `roots`. |
| `accepts the current certificate but not the new one` | The application was not touched. | Let the broker trust the issuing authority, then run with `--now`. |
| `accepts neither certificate` | The endpoint is probably down. | If the endpoint comes back, no action is needed. Each run checks again. If the report says that the endpoint refuses certificates, fix the authorities it trusts, then run with `--now`. Repeat the command if the first run reports `switched back`. |
| `both certificates have expired` | The device was off for too long, or its clock is wrong. The endpoint refuses both pairs. | Check the clock. If it is correct, the next run requests another certificate. If the last request was less than a day ago, a later run makes the request instead. If the authority refuses, enroll the device again and repeat `rotate adopt`. |
| `the server certificate and the device clock disagree` | One of the two is wrong. | Correct the clock or renew the server certificate. |
| `also accepts a client without a certificate` | The endpoint accepts everybody, so its answer proves nothing. | Let it require a certificate again, or name another endpoint. |
| `switched back` | The reload or the health command failed with the new pair. The application has the old one again. | Correct the application, then run with `--now`. Otherwise the same pair is tried again later. |
| `an earlier run was interrupted` | A run was killed, for example by a power cut, and could not write a reason. | If the next attempt succeeds, no action is needed. |
| `there is no way back` | The reload or health command failed with the new pair. The old pair no longer works, so the new pair stays in place. | Fix the application. |
| `the application was not reloaded` | The pair changed, but this rotation had already used up its reloads. | Restart the application, then fix the cause. |
| `no further attempt before the certificate expires` | Six reloads were spent on this rotation. | Correct the cause, then run with `--now`. |
| `it is not certain that the application works` | The new pair is in place, but the program could not verify the rotation. The preceding text identifies the missing confirmation. | Check the application. If it works, fix the check that failed to confirm it and run with `--now`. If it does not work, [return to the last working pair](#return-to-the-last-working-pair). |
| `the new pair is damaged` | The files changed after the switch to the new pair. | Check the storage of the device, then run with `--now` or repeat `rotate adopt`. |
| `is due again already` | A new certificate looks due at once. Runs wait up to a day before they replace it again. | Correct the clock, or let the authority grant a longer validity. |
| `no rotation has been completed yet` | The pair was adopted and never rotated. | Run with `--now` while you can still reach the device. |
| `current is missing or points to a pair` | An adoption was interrupted, or the link was changed by hand. | Repeat `rotate adopt`. |
| `the group in the configuration` | `group` was changed after the adoption. | Repeat `rotate adopt` with the two files in `current/`. |
| `the device clock shows` | The clock is before the start of the certificate. | Correct the clock. |
| `check the timer` | A rotation is due or unfinished, and no run takes care of it. | Start the timer. |
| `expired on` | step-ca does not renew an expired certificate. | Enroll the device again and repeat `rotate adopt`. |

If the current certificate no longer works while a new one is stored, the next run
uses the new one without a pause, as soon as the endpoint accepts it. Without an
answer of the endpoint the application never gets a new pair.

The program refuses a managed directory in which a file `belongs to another user`,
`is writable by other users` or `is a symbolic link`. Give everything in it back to
the user of `rotate run`, and find out who changed it.

## Return to the last working pair

The last pair that is known to work stays on disk until a rotation is verified. When
a report says that it is not certain whether the application works, it also names the
directory of that pair, for example `/var/lib/knowndevice/gateway/generations/4`. To
use it again, adopt it and restart the application:

```sh
knowndevice rotate adopt --config /etc/knowndevice/gateway.yaml \
  --cert /var/lib/knowndevice/gateway/generations/4/cert.pem \
  --key /var/lib/knowndevice/gateway/generations/4/key.pem
systemctl restart app
```

This works until the certificate of that pair expires. Correct the cause and run with
`--now` before that day.

## Containers

Mount the managed directory into the container, not `current` and not single files.
A mount of `current` keeps showing the pair that was current when the container
started. Set `group` to the numeric group of the process in the container.

## Stop using it

Disable the timer and point the application at copies of the two files in
`current/`. Nothing outside the managed directory has changed.

## What was tested

- The tests interrupt a rotation, a return to the old pair and an adoption after
  every change on disk. They let every single connection and every single read fail.
  They also kill real processes and repeat every interruption on ext4 images that
  contain only data that reached the disk. A longer test starts from the states that
  an interrupted run leaves behind and gives the next run every sequence of answers
  of the endpoint, the authority and the commands. In one part of it the endpoint
  accepts or refuses, in the other it accepts or does not respond.
- `scripts/rotation_lab.py` uses step-ca 0.31.0, Mosquitto 2.0.23 and two Ubuntu
  24.04 containers with systemd. An unmodified `mosquitto_sub` goes through rotations
  by the timer, a certificate that the broker refuses, a reload that does not restart
  it, a new pair that it cannot use, two unproven rotations with a return by hand,
  and a gateway that is killed during the reload. It gets every message that the
  broker confirmed to the sender; the killed gateway may lose one.

CI runs both on Linux amd64 and arm64, with a random sample of the longer test.
HTTPS endpoints, RSA keys and Ed25519 keys are covered by the tests, not by the lab.

## Limits

- No power cut on real hardware has been tested, and no file system except ext4 and
  the overlay file system of the containers.
- SELinux and AppArmor have not been tested. The application needs access to the
  managed directory.
- If several brokers answer at the same address, they have to judge certificates in the
  same way. A run takes the answer of one for the answer of all.
- Root on the device can read the key. Keys in a TPM are not supported.
- The old certificate stays valid until it expires. It is not revoked.
- The configuration and the reports are alpha formats and can change between
  versions.

The reasons for this design are in [RFC 0007](decisions/0007-standalone-rotation.md).
All options are in the [CLI reference](reference/cli.md).
