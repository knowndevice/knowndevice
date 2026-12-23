# RFC 0007: Standalone key and certificate rotation

Status: accepted for an alpha implementation, 22 December 2026. It changes the
product direction. The reference controller of [RFC 0004](0004-first-device-path.md),
the profiles of [RFC 0005](0005-credential-profiles.md) and the SDK of
[RFC 0006](0006-alpha-sdk-process-adapters.md) stay in the repository. They get
security fixes and dependency updates, and no new capability.

## Problem

An operator with a Linux gateway, their own certificate authority and their own
broker cannot use the reference controller. Its first rotation needs a control
service, an application endpoint and an MQTT responder that exist only as lab
code.

The tools such an operator uses today replace files in place. With step CLI
0.30.2, `step ca rekey --force` that fails while writing the key leaves the new
certificate beside the old key, and the next renewal fails because the pair does
not match. `step ca renew --exec CMD` overwrites the certificate before `CMD`
runs and keeps no copy when it fails. The other common failure is silent: the
files are renewed, the service keeps the old certificate in memory and stops on
the day that certificate expires.

## Commands

| Command | Behavior |
| --- | --- |
| `check` | Tests one key and certificate against a real endpoint. Keeps no state and changes nothing. |
| `rotate adopt` | Copies a working pair into a managed directory after the endpoint has accepted it. |
| `rotate run` | Performs at most one rotation. Meant for a systemd timer. `--now` starts one before it is due. |
| `rotate status` | Reads the state and says whether a person has to act. |

There is no server component, plan document or approval step. A run continues
from the state on disk.

The device identity stays the same: the new certificate must have the current
subject and subject alternative names, so broker rules that use the common name
keep working. Old and new certificate are both valid until the old one expires.

## Rules

1. The application moves to a new pair only after the endpoint has accepted that pair,
   in the same run or before the unfinished switch that the run continues. Without an
   answer the application gets no new pair, even if its certificate has expired. If the
   endpoint also accepts a client without a certificate, its answer alone cannot confirm
   that it checked the new certificate. If it refuses the current pair in the same run,
   it does check certificates. The program then uses the new pair but reports the
   rotation as unverified.
2. Nothing is left to protect once the endpoint accepts the new pair and refuses
   the current one, or once the current certificate has expired and the endpoint
   does not accept it. A stored pair is then used as soon as the endpoint accepts it,
   without a pause and without a way back, even if the device clock says that it has
   expired as well. The reload ends a session that is still open with the old
   certificate; the application could not have opened another one. The last answer in
   a run counts, also if the endpoint falls silent after it.
3. The application gets the old pair back after a failed reload, after a health
   command that passed before the switch and fails after it, and if a run finds an
   unfinished switch to a pair that is damaged or that the endpoint refuses by now.
   A missing confirmation is reported and changes nothing.
4. Every reload is counted on disk before it runs. A switch counts as two reloads
   because it reserves one reload to switch back. The link needed to switch back is also
   created before the switch, so a disk that fills up later cannot prevent the return.
   At most six reloads are used to replace one certificate. Two additional reloads are
   allowed in two cases only: to switch away from a pair that no longer works, and to
   return to a working pair if the return was interrupted or no reload was reserved for
   it. An operator can start a new series with `--now`.
5. The accepted pair is kept after switching back. The next attempt asks the
   endpoint about it again.
6. The last pair that is known to work stays on disk until a rotation is verified. A
   verified rotation shows that a pair works, and so does an operator who adopts it.
   The report of an unverified rotation names the directory of that pair.
7. A run that needs a person ends with a non-zero exit code every time.
8. One lost connection changes nothing. A pair that the endpoint does not accept gets a
   second chance. It counts as refused only after two refusals, and only if the endpoint
   accepts the other pair. A client without a certificate is judged in the same way. If
   the endpoint never asks for the certificate, it has neither accepted nor refused it.
   This includes closing the connection before asking because the endpoint is overloaded
   or cannot prove its own identity. No response, HTTP 408, 429 or 5xx, and MQTT CONNACK
   3 also give no information about the certificate.
9. A failed read ends the run without a change. It says nothing about the file, so
   the next run decides.
10. After a rotation, the next one waits a quarter of the renewal period, at most one
    day, even if it is due. A wrong clock, or an authority that grants no longer
    validity, would otherwise restart the application with every run. Two certificates for
    the same rotation are requested at the same distance, because the second one may be as
    useless as the first. `--now` ends both waits.

## Order of a rotation

1. Take the lock and check the owners in the managed directory. Finish an
   interrupted switch, forward or back.
2. Stop if the certificate is not due. The default is one third of its lifetime
   before expiry. This path writes nothing.
3. Create a key of the same type and format. Sync the file and its directory.
4. Wait one second before sending the certificate signing request (CSR). Certificates
   use whole seconds, so a certificate issued in the same second as the current one
   would not expire later. Send the CSR to step-ca `/rekey` over mutual TLS with the
   current pair, or pass it to an operator command on standard input and read the
   certificate chain from standard output.
5. Check the result: it matches the new key, chains to the configured roots, has
   the same identity and expires later than the current certificate. Store it.
6. Connect to the endpoint with the current pair, with the new pair and without a
   certificate, which the endpoint has to refuse. If a connection fails, connect with
   the other pair to tell a refused certificate from an unavailable endpoint, and
   then try once more.
7. Run the health command until it passes or the time limit ends, so a failure
   that existed before the switch is not blamed on the new pair.
8. Create a symbolic link for the switch and one for its way back, then count the
   switch in the state. Switch key and certificate together by renaming the first link
   to `current`. If the run ends here, `current` shows the unfinished switch.
9. Run the reload command, if there is one, and wait until a process opens the new
   key. Only an open after the rename counts. Run the health command until it passes
   or the time limit ends.
10. If the rotation succeeds, record the new generation as confirmed. To switch back,
    first record the intent to do so. Then rename the second link to `current` and
    reload again.

Every run may repeat steps 4 to 6, and it obtains at most one certificate. After
switching back, or after a certificate that fails step 5, the next attempt waits as long
as rule 10 says.

A pair that the endpoint refuses, or a key for which no certificate arrives, is tried
again by every run for a quarter of the renewal period and then replaced. In the last
quarter before expiry it is kept, because it may become the last one. If the endpoint
refuses both pairs, the new one has expired and the current one no longer works, the new
one is replaced without that patience. `--now` immediately replaces a refused new pair,
even if the endpoint also refuses the current one. If the application has already
switched to the refused pair, `--now` first restores the old pair, and the next `--now`
replaces the refused one. A key without a certificate is kept, because the authority may
be waiting for an approval of exactly that request. A replaced pair stays on disk until
its successor is complete.

No step takes longer than `timeout`, and a run has at most 40 of them.

A verified rotation requires the endpoint to accept the new pair, a process to open the
new key after the switch, and the health command to pass if configured. If confirmation
is missing and no rule requires a switch back, the new pair stays in place. `run` and
`status` report what is missing.

## Files

```text
/var/lib/knowndevice/NAME/
  current -> generations/2       the application reads current/cert.pem and current/key.pem
  current.new, current.back      the links for a switch and its way back
  generations/1/                 last pair before it that is known to work
  generations/2/{key.pem,cert.pem}
  state.json                     confirmed generation, attempt, last problem
  lock
```

`current` is replaced with `rename(2)`, so a reader sees the old directory or the
new one, never a half-written pair. A process that opens the two files on
different sides of the switch can still read two generations; the reload after
the switch makes it read both again.

Everything in the managed directory has to belong to root or to the owner of that
directory. Nobody else may write there, and there may be no other links. Another
user could otherwise exchange a pair between its check and the switch. `adopt`,
`run` and `status` check this first and stop without a change.

An optional group may read the pair. It gets search access to the directories
above it and cannot read the state or the lock. A new pair becomes readable for the
group immediately before the switch. A run with another `group` than the one that can read the
current pair changes nothing and asks for a new `adopt`, because the application
could lose both pairs. `adopt` refuses a directory that holds anything else.

## After an interruption

| Found on disk | Next run |
| --- | --- |
| Attempt without a key | Create the key. |
| Key, no certificate | Request a certificate again using the same key. The authority may already have issued an unused certificate. It expires on its own. |
| Pair not switched | Check it again, then switch. |
| Link on the new pair, which is damaged | Switch back. |
| Link on the new pair, not confirmed | Ask the endpoint again. If it accepts the new pair, count another reload, then confirm or switch back. At the reload limit, switch back if an earlier switch failed and a reload is still available for the return. Otherwise, keep the new pair without reloading and report that outcome. If the endpoint accepts only the old pair, switch back. If it accepts neither, wait for the next run, or switch back with `--now`. |
| The same, but both certificates have expired | If the endpoint answers and refuses both, switch back, because only a new attempt asks for another certificate. |
| Intent to switch back, or a full disk that prevented its record while the link for the way back is used up | Finish it. If the endpoint accepts only the new pair, go forward instead. If the old certificate has expired and no answer comes, wait for the next run. |
| Confirmed, old files left | Remove everything except the confirmed pair and the last one before it that is known to work. |
| Link on a generation that the state does not know | Stop. `adopt` was interrupted or the link was changed by hand; repeat `adopt`. |

The device clock alone never removes a working pair. If the clock says that the
current certificate has expired, the endpoint decides. If it does not answer, or if its own
certificate looks expired as well, the clock may be wrong and the run waits. A clock more
than one hour before the start of the current certificate stops the run with an error.
Waiting times that start in the future are ignored.

A signal is an interruption like any other. The command installs no handler, so
stopping the unit cannot turn a cancelled step into a failed one.

## Trust boundaries

- The configuration names commands that run with the privileges of `run`, often
  root. The configuration, the executables and the root certificates, including
  every directory and symbolic link on their paths, must be writable only by root
  or that user. Commands are argument lists without a shell. A script passed as an
  argument to an interpreter is not covered by this check.
- `adopt` often runs as root and reads a key from the directory of an application.
  Every directory on that path must belong to root, the current user or the owner of the
  file, and every link to root or the current user. Otherwise the application could make
  root copy the key of somebody else. A FUSE file system can invent owners. Root enters
  one of another user only if the administrator allows it with `user_allow_other`
  ([manual](https://man7.org/linux/man-pages/man8/mount.fuse3.8.html)); do not adopt a pair
  from such a place.
- Every command and network step has a time limit. A command that exceeds it is
  killed with its process group.
- Whoever holds the current key can obtain a new certificate, as with step CLI.
- The endpoint receives a TLS client handshake and an MQTT CONNECT, or an HTTPS
  GET. No password or token is sent. `check`, `adopt` and `run` also connect without
  a certificate, because the answer of an endpoint that accepts this proves nothing.
- Reports contain public certificate data and error text from TLS, HTTP and the
  system. Output of commands goes to standard error and is not stored.

The key read is observed with inotify. It proves that some process opened the new
key after the switch, because the rename and the open arrive in one queue. It does
not name the process or prove a new session. That is the job of the health command. A
reload command that reads the key itself, for example to build another format, makes
the observation worthless.

## Alternatives

| Alternative | Result |
| --- | --- |
| Continue the reference controller toward 0.2 | Needs hardware, a pilot and an outside author before anyone can use it. No operator has asked for its withdrawal evidence. Frozen. |
| Verifier only, beside the operator's own script | Smallest and safest to try. An operator may need it once, and it does not fix the replacement itself. Included as `check`. |
| Contribute to step CLI | Would help its users directly, and only them. The write order is still worth a proposal upstream. |
| certmonger, Vault Agent, thin-edge.io, fioconfig | certmonger and Vault Agent run commands after saving; no endpoint check or switch back was found in their documentation. thin-edge.io checks before replacing, for Cumulocity. fioconfig resumes a rotation, for FoundriesFactory. |
| Archive the project now | Honest while there are no users. Deferred to the dated decision points in the [roadmap](../../ROADMAP.md). |

## Not included

Broker access rules, revocation of the old certificate, a built-in way back after the
certificate has expired (an operator command may offer one; otherwise enroll again and
`adopt`), TPM keys, an EST client, an SDK, more than one endpoint, and control of
several devices.

## Review

Ten read-only reviews on 22 and 23 December 2026 shaped this design. Each found faults
that the tests of that moment did not contain.

1. The draft: a false "not healthy" answer switched back a good pair until the old
   one expired, and a crash while switching back looked like a switch that had not
   started.
2. The finished code, ten faults. A wrong clock could cost a working pair, a pair
   that the endpoint had refused could be reported as verified, one lost connection
   counted as a refusal, a changed `group` or a full disk could block the way back,
   and `adopt` followed links of other users.
3. The corrected code, six faults. In the worst one, a failed reload brought back a
   pair that the endpoint no longer accepted, because only its expiry date was
   checked.
4. The whole tool, seven faults. A part of the managed directory could belong to
   another user, two unproven rotations in a row removed the last working pair, a
   failed read after a switch restarted a working application, an endpoint that
   never asked for the certificate counted as accepting it, a full disk allowed ten
   reloads instead of six, a process that read the key before the switch confirmed
   the rotation, and a wrong clock restarted the application with every run.
5. The corrections of the fourth review, five faults. An adoption lost the last
   working pair after one failed read, an outage made a refused pair count as working
   again, an interruption could use up the reserved way back, a ninth reload was
   possible, and the health example in the guide accepted a session from the second
   before the switch.
6. Those corrections, five faults. A disk without a free inode prevented the way back,
   a wrong clock could hide a stored pair that the endpoint had begun to accept, an
   endpoint that stopped asking for certificates in the middle of a run let a new pair
   pass, a seventh reload was possible although the endpoint accepted the current pair
   again, and the health example compared the start of the process with the creation of
   the link, not with its rename.
7. Those corrections, four faults. Two answers "out of service" about the current pair
   counted as its refusal, so a failed reload had no way back. A run without an answer
   forgot an unfinished way back. With a wrong clock, a switch could end in a state that
   no later run left. An authority that issued useless certificates got a request with
   every run once the current certificate had expired.
8. Only privileges and keys, four faults. `adopt` followed links of the owner of a key to
   places that only root can reach, and it opened the file before the check. Creating the
   managed directory in a place like `/tmp` could change the permissions of somebody else's
   directory. The fourth is the limit of FUSE that is named above.
9. The corrections of the seventh review, four faults. If an endpoint closed the
   connection before seeing a certificate, the program treated that as a refusal.
   `--now` could not switch back when the endpoint refused both the new pair and the old
   one. If the disk filled up as the process was killed, the next run lost track of an
   unfinished switch back. A certificate that arrived but could not be stored was
   requested again with every run. A test for the third fault found another problem. At
   the reload limit, a run kept a pair after two failed attempts to switch to it. After
   a kill, the next run could also report an outdated reason or no reason at all for
   switching back or waiting.
10. Only the corrections of the ninth review, three faults. Each needs a kill at one
    certain moment. A run left the last reload unused although the old pair worked. If
    the disk filled up twice, the run lost track of an unfinished switch back. When a
    certificate arrived late, the program requested another one an hour later.

The first version could also move the application to a stored pair without an answer
of the endpoint once the current certificate had expired. That gained at most the
time until the next run, and with a wrong clock it could take a working device
offline, so it was removed.

The tests and the lab now cover all these faults except the limit of FUSE. Many of them
can also come up in the random tests.

After the sixth review a test was added that does not depend on chance. It interrupts
six scenarios at every step. They cover a rotation, a switch back, refusal of a pair,
replacement of that pair, the last switch back allowed by the limit and a switch after
that. For each state left by an interruption, the test runs through every possible
sequence of responses from the endpoint, the authority and the commands. The next run
starts immediately, after the current certificate expires or after both certificates
expire. In one part of the test, the endpoint accepts or refuses the pair. In the other,
it accepts the pair or does not respond. Other tests, most of them random, cover
mixtures of the three, several runs in a row, full disks and failed reads. All
sequences, about 2.5 million, take half an hour on two processor cores; CI runs 4,440 of
them, chosen at random. The test rules missed faults found in the seventh and ninth
reviews, so they were rewritten twice. The tenth review added the sixth scenario.

The reviews used the files and tests of this repository. No outside security audit has
taken place.

## Acceptance

- Unit tests cover each refusal: wrong key, wrong identity, untrusted chain, no
  later expiry, refused by the endpoint, endpoint unavailable, open to everybody or
  not asking for a certificate, failed reload, failed health, key never read or read
  too early, managed directory open to another user.
- A process killed at every step, also at the same step several times in a row and
  while switching back or adopting, continues on the next run. After every kill
  `current` holds a matching pair.
- Every single lost connection and every single failed read leaves the result of a
  run unchanged.
- An endpoint that goes away or changes its answers at any single connection does not
  leave the application on a pair that it refuses.
- Random sequences of failures, lost connections, failed reads, full disks, kills,
  clock changes and expiry keep the rules above, also with an endpoint that answers
  every question by chance. So does every sequence of answers in the run after an
  interruption, within the limits that the review section names.
- The same steps on an ext4 image copied at the moment of the interruption, which
  drops data that was never synced.
- A lab with real step-ca, Mosquitto and systemd rotates a running client, keeps the
  old pair when the broker refuses the new one, switches back when the client is not
  restarted or cannot use the new pair, returns by hand to the last working pair
  after two unproven rotations, and finishes a rotation after the gateway was killed
  during the reload. Every message that the broker confirmed to the sender has to
  arrive; the killed gateway may lose the one that it was handling.

A power cut on named hardware stays unverified until someone runs it.

To reverse this decision, point the application at ordinary copies of the files
in `current/` and remove the timer. Nothing outside the managed directory changes.
