# SPDX-License-Identifier: Apache-2.0
# A gateway as an operator would have it: systemd and a packaged MQTT client.
FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
RUN echo 'Acquire::Retries "5";' > /etc/apt/apt.conf.d/80-retries \
 && apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends systemd systemd-sysv dbus mosquitto-clients openssl \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --user-group app \
 && mkdir -p /etc/knowndevice /etc/issuer /var/lib/knowndevice
# It scans the disks of the host, which can delay the boot by most of a minute.
RUN systemctl mask e2scrub_reap.service
COPY lab/rotation/app.service lab/rotation/alert@.service packaging/systemd/ /etc/systemd/system/
COPY lab/rotation/short-timer.conf /etc/systemd/system/knowndevice-rotate@gateway.timer.d/lab.conf
COPY lab/rotation/alert.conf /etc/systemd/system/knowndevice-rotate@gateway.service.d/lab.conf
COPY --chmod=755 lab/rotation/app-start lab/rotation/app-healthy lab/rotation/wrong-issuer /usr/local/bin/
COPY lab/rotation/gateway.yaml /etc/knowndevice/gateway.yaml
CMD ["/sbin/init"]
