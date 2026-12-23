// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/knowndevice/knowndevice/internal/testpki"
)

// gateway is a directory with one client pair, a broker and a certificate
// authority that answers like step-ca.
type gateway struct {
	t           *testing.T
	dir         string
	ca          *testpki.CA
	broker      string
	issuer      string
	outOfOrder  atomic.Bool
	config      string
	certificate string
	key         string
}

func newGateway(t *testing.T, expiry time.Time) *gateway {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	g := &gateway{t: t, dir: dir, ca: testpki.New(t, "device CA")}
	g.broker = testpki.Broker(t, g.ca.Server(t), func(*x509.Certificate) int { return 0 })
	server := httptest.NewUnstartedServer(http.HandlerFunc(g.rekey))
	server.TLS = g.ca.Server(t)
	server.StartTLS()
	t.Cleanup(server.Close)
	g.issuer = server.URL
	certificate, key := g.ca.Pair(t, "gateway", time.Now().Add(-time.Hour), expiry)
	g.certificate, g.key = g.file("client.crt", certificate), g.file("client.pem", key)
	roots := g.file("roots.pem", g.ca.PEM)
	g.config = g.file("rotate.yaml", fmt.Appendf(nil, `apiVersion: knowndevice/rotation-v1alpha1
directory: %s/managed
roots: %s
issuer: {stepCA: "%s"}
endpoint: {mqtt: "%s"}
reload: [/bin/sh, -c, "cat $KNOWNDEVICE_KEY > /dev/null"]
health: [/bin/sh, -c, "test -s $KNOWNDEVICE_CERT"]
timeout: 10s
`, dir, roots, g.issuer, g.broker))
	return g
}

func (g *gateway) file(name string, data []byte) string {
	g.t.Helper()
	path := filepath.Join(g.dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		g.t.Fatal(err)
	}
	return path
}

func (g *gateway) rekey(w http.ResponseWriter, r *http.Request) {
	var body struct {
		CSR string `json:"csr"`
	}
	if g.outOfOrder.Load() || json.NewDecoder(r.Body).Decode(&body) != nil {
		http.Error(w, `{"message":"out of order"}`, http.StatusServiceUnavailable)
		return
	}
	block, _ := pem.Decode([]byte(body.CSR))
	request, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		http.Error(w, `{"message":"unreadable request"}`, http.StatusBadRequest)
		return
	}
	now := time.Now()
	certificate := g.ca.Sign(g.t, &x509.Certificate{RawSubject: r.TLS.PeerCertificates[0].RawSubject, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour)}, request.PublicKey)
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]string{"crt": string(certificate), "ca": string(g.ca.PEM)})
}

type answer struct {
	Verdict    string   `json:"verdict"`
	Result     string   `json:"result"`
	Generation int      `json:"generation"`
	Verified   bool     `json:"verified"`
	Problems   []string `json:"problems"`
}

// command runs the CLI and returns its report and standard output.
func (g *gateway) command(code int, arguments ...string) (answer, string) {
	g.t.Helper()
	var stdout, stderr bytes.Buffer
	if got := run(arguments, &stdout, &stderr); got != code {
		g.t.Fatalf("%v: code %d instead of %d\n%s%s", arguments, got, code, stdout.String(), stderr.String())
	}
	var report answer
	if stdout.Len() > 0 {
		if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
			g.t.Fatalf("%v: %v\n%s", arguments, err, stdout.String())
		}
	}
	if strings.Contains(stdout.String()+stderr.String(), "PRIVATE KEY") {
		g.t.Fatalf("%v printed a private key", arguments)
	}
	return report, stdout.String()
}

func TestRotationThroughTheCLI(t *testing.T) {
	g := newGateway(t, time.Now().Add(12*time.Hour))
	check := []string{"check", "--mqtt", g.broker, "--roots", filepath.Join(g.dir, "roots.pem"), "--cert", g.certificate, "--key", g.key}
	if report, _ := g.command(0, check...); report.Verdict != "accepted" {
		t.Fatalf("check: %+v", report)
	}
	other := testpki.New(t, "other CA")
	certificate, key := other.Pair(t, "gateway", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	foreign := []string{"check", "--mqtt", g.broker, "--roots", filepath.Join(g.dir, "roots.pem"), "--cert", g.file("other.crt", certificate), "--key", g.file("other.pem", key), "--current-cert", g.certificate, "--current-key", g.key}
	if report, _ := g.command(3, foreign...); report.Verdict != "refused" {
		t.Fatalf("check of a foreign certificate: %+v", report)
	}

	config := []string{"--config", g.config}
	rotate := func(code int, name string, arguments ...string) (answer, string) {
		t.Helper()
		return g.command(code, append(append([]string{"rotate", name}, config...), arguments...)...)
	}
	if _, output := rotate(2, "run"); output != "" {
		t.Fatalf("run without an adoption printed %s", output)
	}
	if report, _ := rotate(0, "adopt", "--cert", g.certificate, "--key", g.key); report.Result != "adopted" || report.Verified {
		t.Fatalf("adopt: %+v", report)
	}
	if report, _ := rotate(3, "status"); len(report.Problems) != 1 || !strings.Contains(report.Problems[0], "no rotation has been completed yet") {
		t.Fatalf("status after the adoption: %+v", report)
	}
	// Only Linux can show that a process opened the new key.
	verified, code := true, 0
	if runtime.GOOS != "linux" {
		verified, code = false, 3
	}
	report, output := rotate(code, "run", "--now")
	if report.Result != "rotated" || report.Generation != 2 || report.Verified != verified || strings.Count(output, "\n") != 1 {
		t.Fatalf("run: %s", output)
	}
	if report, _ := rotate(code, "run"); report.Result != "idle" || report.Generation != 2 {
		t.Fatalf("run that is not due: %+v", report)
	}
	if report, _ := rotate(code, "status"); report.Generation != 2 || report.Result != "" || (len(report.Problems) == 0) != verified {
		t.Fatalf("status: %+v", report)
	}
	g.outOfOrder.Store(true)
	if report, _ := rotate(3, "run", "--now"); report.Result != "not-rotated" || report.Generation != 2 || !strings.Contains(report.Problems[0], "status 503") {
		t.Fatalf("run without an issuer: %+v", report)
	}

	var stderr bytes.Buffer
	if code := run(append([]string{"rotate", "run"}, config...), brokenWriter{}, &stderr); code != 4 {
		t.Fatalf("lost report: code %d", code)
	}
	if code := run(check, brokenWriter{}, &stderr); code != 4 {
		t.Fatalf("lost check: code %d", code)
	}
	g.file("managed/state.json", []byte("{"))
	if _, output := rotate(4, "run"); output != "" {
		t.Fatalf("run with a damaged state printed %s", output)
	}
}

func TestExpiredCertificateHasItsOwnExitCode(t *testing.T) {
	expiry := time.Now().Add(3 * time.Second)
	g := newGateway(t, expiry)
	g.command(0, "rotate", "adopt", "--config", g.config, "--cert", g.certificate, "--key", g.key)
	time.Sleep(time.Until(expiry))
	if report, _ := g.command(5, "rotate", "status", "--config", g.config); !strings.Contains(strings.Join(report.Problems, " "), "expired on") {
		t.Fatalf("status: %+v", report)
	}
}

func TestRotationMisuse(t *testing.T) {
	g := newGateway(t, time.Now().Add(time.Hour))
	unknown := g.file("unknown.yaml", []byte("apiVersion: knowndevice/rotation-v1alpha1\nreloads: []\n"))
	pair := []string{"check", "--roots", "system", "--cert", g.certificate, "--key", g.key}
	for name, arguments := range map[string][]string{
		"no subcommand":          {"rotate"},
		"unknown subcommand":     {"rotate", "now"},
		"no configuration":       {"rotate", "run"},
		"missing configuration":  {"rotate", "run", "--config", filepath.Join(g.dir, "missing.yaml")},
		"unknown field":          {"rotate", "status", "--config", unknown},
		"adoption without a key": {"rotate", "adopt", "--config", g.config, "--cert", g.certificate},
		"extra argument":         {"rotate", "run", "--config", g.config, "extra"},
		"no endpoint":            pair,
		"two endpoints":          append(append([]string{}, pair...), "--mqtt", g.broker, "--https", "https://127.0.0.1"),
		"no port":                append(append([]string{}, pair...), "--mqtt", "127.0.0.1"),
		"half a current pair":    append(append([]string{}, pair...), "--mqtt", g.broker, "--current-cert", g.certificate),
		"missing roots":          {"check", "--mqtt", g.broker, "--roots", filepath.Join(g.dir, "missing.pem"), "--cert", g.certificate, "--key", g.key},
		"missing certificate":    {"check", "--mqtt", g.broker, "--roots", "system", "--cert", filepath.Join(g.dir, "missing.crt"), "--key", g.key},
	} {
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(arguments, &stdout, &stderr); code != 2 || stdout.Len() != 0 || stderr.Len() == 0 {
				t.Fatalf("code %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
			}
		})
	}
	if code := run([]string{"rotate", "run", "--help"}, io.Discard, io.Discard); code != 0 {
		t.Fatalf("help: code %d", code)
	}
}

func TestReferenceMatchesTheCommands(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"reference"}, &stdout, &stderr); code != 0 {
		t.Fatalf("code %d: %s", code, stderr.String())
	}
	published, err := os.ReadFile("../../docs/reference/cli.md")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(published, stdout.Bytes()) {
		t.Fatal("docs/reference/cli.md is out of date; write the output of knowndevice reference to it")
	}
}
