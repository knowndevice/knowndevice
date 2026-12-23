#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Rotate real certificates in disposable containers.

One step-ca, one Mosquitto broker and two gateways with systemd and a packaged
MQTT client. A sender outside the gateways publishes numbered messages the whole
time, so a client that loses its access is noticed. A separate container repeats
the power-cut test on ext4 images.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
CONFIG = "/etc/knowndevice/gateway.yaml"
MANAGED = "/var/lib/knowndevice/gateway"
STEP = "--provisioner lab --provisioner-password-file /home/step/secrets/password --ca-url https://localhost:9000 --root /home/step/certs/root_ca.crt --force"
CLIENT = "-h broker -p 8883 --cafile /pki/roots.pem --cert /pki/sender.crt --key /pki/sender.key"
BROKER = """listener 8883
cafile /pki/roots.pem
certfile /pki/broker.crt
keyfile /pki/broker.key
require_certificate true
use_identity_as_username true
log_dest stdout
"""


class LabError(Exception):
    pass


def run(*command, data=None, check=True, timeout=120, env=None):
    result = subprocess.run(command, input=data, capture_output=True, timeout=timeout, cwd=ROOT, env=env)
    if check and result.returncode:
        message = (result.stderr or result.stdout).decode(errors="replace").strip()[-1500:]
        raise LabError(f"{' '.join(command)[:300]} exited {result.returncode}: {message}")
    return result


def wait(what, condition, seconds, pause=0.5):
    end = time.monotonic() + seconds
    while not (value := condition()):
        if time.monotonic() > end:
            raise LabError(f"{what} did not happen within {seconds} s")
        time.sleep(pause)
    return value


def need(condition, message):
    if not condition:
        raise LabError(message)


class Machine:
    def __init__(self, lab, name, image, *options, command=()):
        self.name = f"{lab.prefix}-{name}"
        lab.machines.append(self)
        run("docker", "create", "--name", self.name, "--hostname", name, "--network", lab.prefix, "--network-alias", name, *options, image, *command)

    def start(self):
        run("docker", "start", self.name)

    def sh(self, script, data=None, check=True, timeout=60):
        flags = ["-i"] if data is not None else []
        return run("docker", "exec", *flags, self.name, "sh", "-c", script, data=data, check=check, timeout=timeout)

    def text(self, script):
        return self.sh(script).stdout.decode().strip()

    def write(self, path, data, mode="644"):
        self.sh(f'umask 077; cat > "{path}" && chmod {mode} "{path}"', data=data)


class Gateway(Machine):
    def boot(self):
        self.start()
        wait(f"boot of {self.name}", lambda: self.sh("systemctl is-system-running", check=False).stdout.strip() in (b"running", b"degraded"), 60)

    def command(self, arguments, expect):
        # A transient unit has the environment of the timer's unit, not of a shell.
        result = self.sh(f"systemd-run --quiet --wait --pipe --collect /usr/local/bin/knowndevice {arguments}", check=False, timeout=180)
        report = json.loads(result.stdout) if result.stdout.strip() else {}
        need(result.returncode == expect, f"knowndevice {arguments} exited {result.returncode} instead of {expect}: {result.stderr.decode()[-1500:]}")
        return report

    def rotate(self, expect=0):
        return self.command(f"rotate run --now --config {CONFIG}", expect)

    def status(self):
        result = self.sh(f"knowndevice rotate status --config {CONFIG}", check=False)
        return result.returncode, json.loads(result.stdout) if result.stdout.strip() else {}

    def begin(self, lab, lifetime):
        """Issue a first pair, adopt it, start the application and rehearse a rotation."""
        self.boot()
        self.write("/usr/local/bin/knowndevice", lab.binary, "755")
        self.write("/etc/knowndevice/roots.pem", lab.roots)
        certificate, key = lab.issue("gateway", lifetime)
        self.write("/root/first.crt", certificate)
        self.write("/root/first.key", key, "600")
        need(self.command(f"check --mqtt broker:8883 --roots /etc/knowndevice/roots.pem --cert /root/first.crt --key /root/first.key", 0)["verdict"] == "accepted", "the first pair is not accepted")
        adopted = self.command(f"rotate adopt --config {CONFIG} --cert /root/first.crt --key /root/first.key", 0)
        self.sh("systemctl enable --quiet --now app")
        report = self.rotate()
        need(report["result"] == "rotated" and report["verified"] and report["generation"] == 2, f"rehearsal: {report}")
        need(report["serial"] != adopted["serial"], "the serial did not change")
        return adopted

    def link(self):
        return self.text(f"readlink {MANAGED}/current")

    def process(self):
        return self.text("systemctl show --property MainPID --value app")

    def ticks(self):
        return [int(line.split()[1]) for line in self.text("grep '^lab/tick ' /var/log/app.log || true").splitlines()]

    def received(self):
        """Wait for a message that the sender publishes from now on."""
        before = max(self.ticks(), default=0)
        wait(f"a new message at {self.name}", lambda: max(self.ticks(), default=0) > before + 5, 30)


class Lab:
    def __init__(self, out):
        self.id = f"{datetime.now(timezone.utc):%Y%m%dt%H%M%Sz}-{os.getpid()}"
        self.prefix = f"kd-rotation-{self.id}"
        self.out = out or ROOT / ".work" / f"rotation-lab-{self.id}"
        self.logs = self.out / "logs"
        self.logs.mkdir(parents=True)
        self.machines = []
        self.failed = False
        self.output = threading.Lock()

    def record(self, line):
        with self.output, (self.out / "summary.txt").open("a") as summary:
            print(line, flush=True)
            print(line, file=summary)

    @contextmanager
    def step(self, name):
        start = time.monotonic()
        try:
            yield
        except BaseException as error:
            self.failed = True
            self.record(f"FAIL {name} ({time.monotonic() - start:.0f} s): {error}")
            raise
        self.record(f"PASS {name} ({time.monotonic() - start:.0f} s)")

    def prepare(self):
        architecture = run("docker", "info", "--format", "{{.Architecture}}").stdout.decode().strip()
        self.arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}[architecture]
        compose = (ROOT / "lab/compose.yaml").read_text()
        self.images = {name: re.search(rf"{name}:\S+@sha256:[0-9a-f]{{64}}", compose).group() for name in ("smallstep/step-ca", "eclipse-mosquitto")}
        self.base = re.search(r"^FROM (\S+@sha256:[0-9a-f]{64})$", (ROOT / "lab/rotation/Dockerfile").read_text(), re.M).group(1)
        self.record(f"started {datetime.now(timezone.utc):%Y-%m-%dT%H:%M:%SZ}, linux/{self.arch}, kernel {run('docker', 'info', '--format', '{{.KernelVersion}}').stdout.decode().strip()}, load {os.getloadavg()[0]:.1f}")
        for image in (*self.images.values(), self.base):
            self.record(f"image {image}")

    def build(self):
        env = dict(os.environ, CGO_ENABLED="0", GOOS="linux", GOARCH=self.arch, GOTOOLCHAIN=f"go{(ROOT / '.go-version').read_text().strip()}")
        env.setdefault("GOCACHE", str(ROOT / ".cache/go-build"))
        env.setdefault("GOMODCACHE", str(ROOT / ".cache/go-mod"))
        run("go", "build", "-trimpath", "-o", str(self.out / "knowndevice"), "./cmd/knowndevice", env=env, timeout=600)
        run("go", "test", "-c", "-trimpath", "-o", str(self.out / "rotation.test"), "./internal/rotation", env=env, timeout=600)
        self.binary = (self.out / "knowndevice").read_bytes()

    def image(self):
        self.gateway = f"{self.prefix}-gateway"
        run("docker", "build", "--quiet", "--platform", f"linux/{self.arch}", "--tag", self.gateway, "--file", "lab/rotation/Dockerfile", ".", timeout=600)

    def power_cut(self):
        with self.step("power cut at every step, ext4, and the tests that need root"):
            tests = {"TestPowerCutAtEveryStep", "TestWatchOpenSeesAnotherProcess", "TestAReaderBeforeTheSwitchConfirmsNothing", "TestKilledProcessIsContinuedByTheNextOne", "TestAdoptionFollowsNobodyElse", "TestASourceThatChangesDuringItsCheck", "TestOnlyTrustedPathsAreUsed", "TestNobodyElseMayChangeTheManagedDirectory"}
            # The container has nodes only for the loop devices that existed when it started,
            # and all of them can be in use.
            nodes = "for n in $(seq 0 255); do [ -e /dev/loop$n ] || mknod /dev/loop$n b 7 $n; done"
            script = f"{nodes} && cat > /tmp/rotation.test && chmod 755 /tmp/rotation.test && cd /tmp && ./rotation.test -test.v -test.count 1 -test.timeout 10m -test.run '^({'|'.join(tests)})$'"
            result = run("docker", "run", "--rm", "--interactive", "--name", f"{self.prefix}-power-cut", "--network", "none", "--privileged", "--tmpfs", "/tmp:rw,exec,size=512m", "--tmpfs", "/work:rw,size=256m", "--env", "KNOWNDEVICE_POWER_CUT_DIR=/work", self.base, "sh", "-c", script, data=(self.out / "rotation.test").read_bytes(), check=False, timeout=660)
            output = result.stdout.decode() + result.stderr.decode()
            (self.logs / "power-cut.log").write_text(output)
            passed = set(re.findall(r"^--- PASS: (\S+)", output, re.M))
            need(result.returncode == 0 and passed == tests, f"see {self.logs}/power-cut.log")

    def issue(self, name, lifetime):
        file = f"/tmp/{name}-{threading.get_ident()}"
        self.ca.sh(f"step ca certificate {name} {file}.crt {file}.key --san {name} --not-after {lifetime} {STEP}")
        return self.ca.sh(f"cat {file}.crt").stdout, self.ca.sh(f"cat {file}.key").stdout

    def services(self):
        run("docker", "network", "create", self.prefix)
        self.ca = Machine(self, "step-ca", self.images["smallstep/step-ca"], *(value for name, setting in {"NAME": "lab", "DNS_NAMES": "step-ca,localhost", "PROVISIONER_NAME": "lab", "PASSWORD": "lab-only"}.items() for value in ("--env", f"DOCKER_STEPCA_INIT_{name}={setting}")))
        self.ca.start()
        healthy = lambda: self.ca.sh("step ca health --ca-url https://localhost:9000 --root /home/step/certs/root_ca.crt", check=False).returncode == 0
        wait("step-ca", healthy, 60)
        settings = json.loads(self.ca.sh("cat /home/step/config/ca.json").stdout)
        settings["authority"]["backdate"] = "5s"
        settings["authority"]["provisioners"][0]["claims"] = {"minTLSCertDuration": "10s", "maxTLSCertDuration": "48h", "defaultTLSCertDuration": "24h"}
        self.ca.write("/home/step/config/ca.json", json.dumps(settings).encode(), "600")
        run("docker", "restart", self.ca.name)
        wait("step-ca", healthy, 60)
        self.roots = self.ca.sh("cat /home/step/certs/root_ca.crt").stdout

        pki = {"roots.pem": self.roots}
        for name in ("broker", "sender"):
            pki[f"{name}.crt"], pki[f"{name}.key"] = self.issue(name, "24h")
        self.broker = Machine(self, "broker", self.images["eclipse-mosquitto"], "--tmpfs", "/pki", command=("sh", "-c", "until [ -e /pki/ready ]; do sleep 0.1; done; exec mosquitto -c /pki/mosquitto.conf"))
        self.sender = Machine(self, "sender", self.images["eclipse-mosquitto"], "--tmpfs", "/pki", command=("sh", "-c", f"until [ -e /pki/ready ]; do sleep 0.1; done; i=0; while [ ! -e /pki/stop ]; do i=$((i+1)); echo $i; sleep 0.2; done | mosquitto_pub {CLIENT} -d -l -q 1 -t lab/tick"))
        for machine in (self.broker, self.sender):
            machine.start()
            for name, data in {**pki, "mosquitto.conf": BROKER.encode(), "ready": b""}.items():
                machine.write(f"/pki/{name}", data)
            if machine is self.broker:
                wait("the broker", lambda: self.sender_ready(), 30)

    def sender_ready(self):
        return b"running" in run("docker", "logs", self.broker.name, check=False).stdout

    def new_gateway(self, name):
        return Gateway(self, name, self.gateway, "--privileged", "--cgroupns", "private", "--tmpfs", "/run", "--tmpfs", "/run/lock")

    def unattended(self):
        """Certificates of 30 seconds and nobody who looks after them."""
        gateway = self.new_gateway("unattended")
        with self.step("adoption and first rotation of a running client"):
            first = gateway.begin(self, "30s")
        with self.step("three rotations by the systemd timer"):
            gateway.sh("systemctl enable --quiet --now knowndevice-rotate@gateway.timer")
            wait("the third rotation by the timer", lambda: gateway.status()[1].get("generation", 0) >= 5, 240, 2)
            code, report = gateway.status()
            need(code == 0 and report["verified"], f"status {code}: {report}")
            need(datetime.fromisoformat(first["notAfter"]) < datetime.now(timezone.utc), "the first certificate is still valid")
            need(gateway.sh("test -e /var/log/alerts", check=False).returncode != 0, "a successful run raised an alert")
            gateway.received()
        return gateway

    def faults(self):
        gateway = self.new_gateway("faults")
        with self.step("adoption and first rotation of a second client"):
            gateway.begin(self, "1h")
        with self.step("a certificate that the broker refuses never reaches the client"):
            gateway.sh("openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj '/CN=Other CA' -keyout /etc/issuer/ca.key -out /etc/issuer/ca.crt 2> /dev/null && cat /etc/issuer/ca.crt >> /etc/knowndevice/roots.pem")
            gateway.sh(f"cp {CONFIG} /root/gateway.yaml && sed -i 's|stepCA: .*|command: [/usr/local/bin/wrong-issuer]|' {CONFIG}")
            link, process = gateway.link(), gateway.process()
            report = gateway.rotate(expect=3)
            need("accepts the current certificate but not the new one" in " ".join(report["problems"]), f"report {report}")
            need((link, process) == (gateway.link(), gateway.process()), "the client was touched")
            pair = f"{MANAGED}/generations/{report['attempt']['generation']}"
            verdict = gateway.command(f"check --mqtt broker:8883 --roots /etc/knowndevice/roots.pem --cert {pair}/cert.pem --key {pair}/key.pem --current-cert {MANAGED}/current/cert.pem --current-key {MANAGED}/current/key.pem", 3)
            need(verdict["verdict"] == "refused", f"check {verdict}")
            gateway.received()
            gateway.sh(f"cp /root/gateway.yaml {CONFIG}")
            report = gateway.rotate()
            need(report["result"] == "rotated" and report["verified"], f"after the correction: {report}")
        with self.step("a client that is not restarted counts as a failure"):
            gateway.sh(f"sed -i 's|^reload: .*|reload: [/usr/bin/true]|' {CONFIG}")
            link, process = gateway.link(), gateway.process()
            report = gateway.rotate(expect=3)
            need("switched back: no process opened the new key after the switch; the health command fails" in " ".join(report["problems"]) and (link, process) == (gateway.link(), gateway.process()), f"report {report}")
            gateway.sh(f"cp /root/gateway.yaml {CONFIG}")
            report = gateway.rotate()
            need(report["result"] == "rotated" and report["verified"], f"after the correction: {report}")
        with self.step("a client that cannot use the new pair gets the old one back"):
            gateway.sh(f"cp {MANAGED}/current/cert.pem /etc/app-accepts-only && chmod 644 /etc/app-accepts-only")
            link = gateway.link()
            report = gateway.rotate(expect=3)
            need("switched back: the health command fails" in " ".join(report["problems"]) and gateway.link() == link, f"report {report}")
            gateway.received()
            gateway.sh("systemctl start knowndevice-rotate@gateway.timer")
            wait("two alerts from the timer", lambda: int(gateway.text("cat /var/log/alerts 2> /dev/null | wc -l")) >= 2, 40)
            gateway.sh("systemctl stop knowndevice-rotate@gateway.timer && rm /etc/app-accepts-only")
            wait("the last run of the timer", lambda: gateway.sh("systemctl is-active knowndevice-rotate@gateway.service", check=False).returncode != 0, 60)
            report = gateway.rotate()
            need(report["result"] == "rotated" and report["verified"], f"after the correction: {report}")
        with self.step("after two unproven rotations a person can return to the last working pair"):
            gateway.sh(f"cp {MANAGED}/current/cert.pem /etc/app-accepts-only && chmod 644 /etc/app-accepts-only && sed -i 's|^health: .*|health: [/usr/bin/false]|' {CONFIG}")
            for _ in range(2):
                report = gateway.rotate(expect=3)
                need(report["result"] == "rotated" and not report["verified"], f"report {report}")
            need(gateway.sh("systemctl is-active app", check=False).returncode != 0, "the client works with a pair that it must not accept")
            kept = re.search(r"the last pair that is known to work is in (\S+) and valid until", " ".join(report["problems"])).group(1)
            gateway.command(f"rotate adopt --config {CONFIG} --cert {kept}/cert.pem --key {kept}/key.pem", 0)
            gateway.sh("systemctl reset-failed app; systemctl restart app")
            gateway.received()
            gateway.sh(f"rm /etc/app-accepts-only && cp /root/gateway.yaml {CONFIG}")
            report = gateway.rotate()
            need(report["result"] == "rotated" and report["verified"], f"after the correction: {report}")
        with self.step("a gateway that is killed during the reload finishes after the boot"):
            generation = gateway.status()[1]["generation"]
            gateway.sh(f"systemctl enable --quiet knowndevice-rotate@gateway.timer && sed -i 's|^reload: .*|reload: [/bin/sh, -c, \"sleep 5; systemctl restart app\"]|' {CONFIG}")
            gateway.sh(f"systemd-run --quiet --no-block --collect /usr/local/bin/knowndevice rotate run --now --config {CONFIG}")
            wait("the reload", lambda: (gateway.status()[1].get("attempt") or {}).get("reloads") == 2, 60, 0.2)
            run("docker", "kill", gateway.name)
            gateway.boot()
            wait("the end of the interrupted rotation", lambda: gateway.status()[1].get("generation") == generation + 1, 60, 1)
            code, report = gateway.status()
            need(code == 0 and report["verified"], f"status {code}: {report}")
            gateway.received()
        return gateway

    def compare(self, gateways):
        with self.step("every message that the broker confirmed has arrived"):
            # The sender ends when the broker has confirmed its last message.
            self.sender.sh("touch /pki/stop")
            need(run("docker", "wait", self.sender.name).stdout.strip() == b"0", "the sender failed")
            log = run("docker", "logs", self.sender.name).stdout
            confirmed = {int(number) for number in re.findall(rb"received PUBACK \(Mid: (\d+), RC:0\)", log)}
            sent = {int(number) for number in re.findall(rb"sending PUBLISH \(d0, q1, r0, m(\d+),", log)}
            need(confirmed and confirmed == sent == set(range(1, max(sent) + 1)), f"{len(sent)} messages sent, {len(confirmed)} confirmed")
            for gateway in gateways:
                wait(f"the last message at {gateway.name}", lambda: max(confirmed) in gateway.ticks(), 30)
                ticks = gateway.ticks()
                missing = sorted(number for number in confirmed if number > ticks[0] and number not in ticks)
                self.record(f"  {gateway.name}: {len(set(ticks))} of the {max(confirmed) - ticks[0] + 1} messages that were confirmed since its first one, missing {missing or 'none'}")
                # The packaged client confirms a message before it writes it, so the
                # killed gateway can lose the one that is in progress.
                need(len(missing) <= (1 if gateway.name.endswith("faults") else 0), f"{gateway.name} lost {missing}")

    def collect(self):
        for machine in self.machines:
            name = machine.name.removeprefix(self.prefix + "-")
            result = run("docker", "logs", machine.name, check=False)
            # step-ca logs the one-time tokens of the first certificates.
            (self.logs / f"{name}.log").write_bytes(re.sub(rb"ott=\S+", b"ott=removed", result.stdout + result.stderr))
            if isinstance(machine, Gateway):
                (self.logs / f"{name}-journal.log").write_bytes(machine.sh("journalctl --no-pager --output short-iso", check=False).stdout)
        with self.step("logs without private keys"):
            found = [file.name for file in sorted(self.logs.iterdir()) if b"PRIVATE KEY" in file.read_bytes()]
            need(not found, f"private keys in {found}")

    def remove(self):
        for machine in self.machines:
            run("docker", "rm", "--force", "--volumes", machine.name, check=False)
        run("docker", "rm", "--force", f"{self.prefix}-power-cut", check=False)
        run("docker", "network", "rm", self.prefix, check=False)
        run("docker", "rmi", "--force", f"{self.prefix}-gateway", check=False)

    def play(self):
        self.prepare()
        with ThreadPoolExecutor() as pool:
            with self.step("builds"):
                for task in [pool.submit(self.build), pool.submit(self.image)]:
                    task.result()
            power_cut = pool.submit(self.power_cut)
            with self.step("step-ca, Mosquitto and a sender"):
                self.services()
            gateways = [pool.submit(self.unattended), pool.submit(self.faults)]
            self.compare([gateway.result() for gateway in gateways])
            power_cut.result()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--execute", action="store_true", help="start the containers; one of them is privileged")
    parser.add_argument("--keep", action="store_true", help="leave the containers for a closer look")
    parser.add_argument("--out", type=Path, help="new directory for the summary and logs (default: .work/rotation-lab-<id>)")
    options = parser.parse_args()
    if not options.execute:
        parser.error("nothing was started; pass --execute")
    lab = Lab(options.out)
    try:
        lab.play()
    except (LabError, subprocess.TimeoutExpired, OSError) as error:
        if not lab.failed:
            lab.record(f"FAIL {error}")
        lab.failed = True
    finally:
        try:
            lab.collect()
        except (LabError, subprocess.TimeoutExpired):
            pass
        if options.keep:
            print(f"The containers {lab.prefix}-* are still running.")
        else:
            lab.remove()
    print(f"Rotation lab {'failed' if lab.failed else 'passed'}; summary and logs: {lab.out}")
    return 1 if lab.failed else 0


if __name__ == "__main__":
    sys.exit(main())
