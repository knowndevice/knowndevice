// SPDX-License-Identifier: Apache-2.0

package rotation

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/knowndevice/knowndevice/internal/endpoint"
	"github.com/knowndevice/knowndevice/internal/testpki"
)

func limit(t *testing.T, d time.Duration) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

func shell(script string) []string { return []string{"/bin/sh", "-c", script} }

func TestCommandsGetInputAndEnvironment(t *testing.T) {
	var messages bytes.Buffer
	output, err := command(limit(t, 10*time.Second), shell(`read line; echo "$line $NAME"; echo note >&2`), []string{"NAME=value"}, []byte("input\n"), &messages)
	if err != nil || string(output) != "input value\n" || messages.String() != "note\n" {
		t.Fatalf("output %q, messages %q, %v", output, messages.String(), err)
	}
	messages.Reset()
	output, err = command(limit(t, 10*time.Second), shell(`echo out; exit 3`), nil, nil, &messages)
	if err == nil || !strings.Contains(err.Error(), "exit status 3") || output != nil || messages.String() != "out\n" {
		t.Fatalf("output %q, messages %q, %v", output, messages.String(), err)
	}
	if _, err := command(limit(t, 10*time.Second), shell(`head -c 300000 /dev/zero`), nil, []byte{}, &messages); err == nil || !strings.Contains(err.Error(), "printed more than") {
		t.Fatalf("unlimited output: %v", err)
	}
}

func TestCommandsEndWithTheirChildren(t *testing.T) {
	file := filepath.Join(t.TempDir(), "pid")
	start := time.Now()
	_, err := command(limit(t, time.Second), shell(`sleep 60 & echo $! > `+file+`; wait`), nil, nil, new(bytes.Buffer))
	if err == nil || !strings.Contains(err.Error(), "did not finish in time") || time.Since(start) > 20*time.Second {
		t.Fatalf("after %s: %v", time.Since(start), err)
	}
	data, err := os.ReadFile(file)
	must(t, err)
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	must(t, err)
	for end := time.Now().Add(10 * time.Second); syscall.Kill(pid, 0) == nil; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the child survived the time limit")
		}
	}
	// A daemon that keeps the output open must not hold up the run.
	start = time.Now()
	output, err := command(limit(t, 30*time.Second), shell(`sleep 20 & echo done`), nil, []byte{}, new(bytes.Buffer))
	if err != nil || string(output) != "done\n" || time.Since(start) > 15*time.Second {
		t.Fatalf("after %s: %q, %v", time.Since(start), output, err)
	}
}

func TestStepCAClient(t *testing.T) {
	ca, other := testpki.New(t, "CA"), testpki.New(t, "other")
	now := time.Now()
	chain, key := ca.Pair(t, "gateway", now.Add(-time.Hour), now.Add(time.Hour))
	current, err := parsePair(chain, key)
	must(t, err)
	_, fresh, err := current.newKey()
	must(t, err)
	csr, err := current.request(fresh)
	must(t, err)
	var answer func(http.ResponseWriter, *http.Request)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { answer(w, r) }))
	server.TLS = ca.Server(t)
	server.StartTLS()
	defer server.Close()

	issue := func(fields func(certificate string) map[string]any) func(http.ResponseWriter, *http.Request) {
		return func(w http.ResponseWriter, r *http.Request) {
			var body struct {
				CSR string `json:"csr"`
			}
			if r.Method != http.MethodPost || r.URL.Path != "/rekey" || json.NewDecoder(r.Body).Decode(&body) != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			block, _ := pem.Decode([]byte(body.CSR))
			request, err := x509.ParseCertificateRequest(block.Bytes)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			peer := r.TLS.PeerCertificates[0]
			certificate := ca.Sign(t, &x509.Certificate{RawSubject: peer.RawSubject, NotBefore: now, NotAfter: now.Add(2 * time.Hour)}, request.PublicKey)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(fields(string(certificate)))
		}
	}
	for name, fields := range map[string]func(string) map[string]any{
		"with chain": func(c string) map[string]any {
			return map[string]any{"crt": c, "ca": string(ca.PEM), "certChain": []string{c, string(ca.PEM)}}
		},
		"without chain": func(c string) map[string]any { return map[string]any{"crt": c, "ca": string(ca.PEM)} },
	} {
		answer = issue(fields)
		result, err := stepCA(limit(t, 10*time.Second), server.URL+"/", ca.Roots, current, csr)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if strings.Count(string(result), "BEGIN CERTIFICATE") != 2 {
			t.Fatalf("%s:\n%s", name, result)
		}
	}
	refuse := func(status int, body string) func(http.ResponseWriter, *http.Request) {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status); _, _ = w.Write([]byte(body)) }
	}
	for name, test := range map[string]struct {
		answer  func(http.ResponseWriter, *http.Request)
		problem string
	}{
		"refusal":        {refuse(401, `{"status":401,"message":"The request\u001b[31m lacked necessary authorization"}`), "status 401: The request [31m lacked necessary authorization"},
		"empty refusal":  {refuse(500, ``), "status 500: no reason given"},
		"long refusal":   {refuse(500, `{"message":"`+strings.Repeat("a", 5000)+`"}`), strings.Repeat("a", 200) + "..."},
		"not JSON":       {refuse(201, `<html>`), "unreadable answer"},
		"redirect":       {func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/other", http.StatusFound) }, "status 302"},
		"endless answer": {refuse(201, `{"crt":"`+strings.Repeat("a", 2*maxOutput)+`"}`), "unreadable answer"},
	} {
		answer = test.answer
		if _, err := stepCA(limit(t, 10*time.Second), server.URL, ca.Roots, current, csr); err == nil || !strings.Contains(err.Error(), test.problem) || len(err.Error()) > 400 {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := stepCA(limit(t, 10*time.Second), server.URL, other.Roots, current, csr); err == nil || strings.Contains(err.Error(), "https://") {
		t.Errorf("unknown server: %v", err)
	}
}

func TestCheckVerdicts(t *testing.T) {
	ca, other := testpki.New(t, "CA"), testpki.New(t, "other")
	now := time.Now()
	dir := testpki.Dir(t)
	write := func(name string, certificate, key []byte) (string, string) {
		cert, private := filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".pem")
		must(t, os.WriteFile(cert, certificate, 0o600))
		must(t, os.WriteFile(private, key, 0o600))
		return cert, private
	}
	pair := func(name, subject string, ca *testpki.CA, end time.Time) (string, string) {
		certificate, key := ca.Pair(t, subject, now.Add(-time.Hour), end)
		return write(name, certificate, key)
	}
	currentCert, currentKey := pair("current", "gateway", ca, now.Add(time.Hour))
	goodCert, goodKey := pair("good", "gateway", ca, now.Add(2*time.Hour))
	foreignCert, foreignKey := pair("foreign", "gateway", other, now.Add(2*time.Hour))
	renamedCert, renamedKey := pair("renamed", "other", ca, now.Add(2*time.Hour))
	expiredCert, expiredKey := pair("expired", "gateway", ca, now.Add(-time.Minute))

	strict := testpki.Broker(t, ca.Server(t), func(*x509.Certificate) int { return 0 })
	lax := ca.Server(t)
	lax.ClientAuth = tls.RequestClientCert
	open := testpki.Broker(t, lax, func(*x509.Certificate) int { return 0 })
	mute := ca.Server(t)
	mute.ClientAuth = tls.NoClientCert
	unasking := testpki.Broker(t, mute, func(*x509.Certificate) int { return 0 })
	// Every other connection reaches a backend that does not ask for a certificate.
	mixed, backends := ca.Server(t), atomic.Int32{}
	mixed.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		if backends.Add(1)%2 == 1 {
			return mute, nil
		}
		return nil, nil
	}
	balanced := testpki.Broker(t, mixed, func(*x509.Certificate) int { return 0 })
	full := testpki.Broker(t, ca.Server(t), func(*x509.Certificate) int { return 3 })
	var connections atomic.Int32
	restarted := testpki.Broker(t, ca.Server(t), func(*x509.Certificate) int {
		if connections.Add(1) == 1 {
			return -1
		}
		return 0
	})
	var early atomic.Int32
	late := testpki.Broker(t, ca.Server(t), func(*x509.Certificate) int {
		if early.Add(1) <= 4 {
			return 3
		}
		return 0
	})
	var anonymous atomic.Int32
	unsteady := testpki.Broker(t, lax, func(client *x509.Certificate) int {
		if client == nil && anonymous.Add(1) == 1 {
			return -1
		}
		return 0
	})

	for name, test := range map[string]struct {
		address, cert, key, verdict string
		current                     bool
		failed                      []string
	}{
		"good":                         {strict, goodCert, goodKey, "accepted", true, nil},
		"good without current":         {strict, goodCert, goodKey, "accepted", false, nil},
		"first connection lost":        {restarted, goodCert, goodKey, "accepted", true, nil},
		"refused":                      {strict, foreignCert, foreignKey, "refused", true, []string{"certificate chains to the issuer roots", "endpoint accepts the certificate"}},
		"not accepted":                 {strict, foreignCert, foreignKey, "not-accepted", false, []string{"certificate chains to the issuer roots", "endpoint accepts the certificate"}},
		"endpoint out of order":        {full, goodCert, goodKey, "endpoint-unavailable", true, []string{"endpoint accepts the certificate", "endpoint accepts the current certificate"}},
		"available too late":           {late, goodCert, goodKey, "inconclusive", true, []string{"endpoint accepts the certificate"}},
		"open endpoint":                {open, goodCert, goodKey, "inconclusive", true, []string{"endpoint needs a certificate"}},
		"open and unsteady":            {unsteady, goodCert, goodKey, "inconclusive", false, []string{"endpoint needs a certificate"}},
		"endpoint without question":    {unasking, goodCert, goodKey, "inconclusive", true, []string{"endpoint accepts the certificate", "endpoint accepts the current certificate"}},
		"one backend without question": {balanced, foreignCert, foreignKey, "inconclusive", false, []string{"certificate chains to the issuer roots", "endpoint accepts the certificate"}},
		"other identity":               {strict, renamedCert, renamedKey, "accepted", true, []string{"certificate can replace the current one"}},
		"expired":                      {strict, expiredCert, expiredKey, "refused", true, []string{"certificate is valid now", "certificate can replace the current one", "endpoint accepts the certificate"}},
		"key of another pair":          {strict, goodCert, currentKey, "unusable-pair", true, []string{"key matches certificate"}},
	} {
		t.Run(name, func(t *testing.T) {
			o := CheckOptions{Target: endpoint.Target{MQTT: test.address, Roots: ca.Roots, Timeout: 5 * time.Second}, Cert: test.cert, Key: test.key, IssuerRoots: ca.Roots}
			if test.current {
				o.CurrentCert, o.CurrentKey = currentCert, currentKey
			}
			report, err := Check(context.Background(), o)
			var failed []string
			for _, item := range report.Checks {
				if !item.Pass {
					failed = append(failed, item.Name)
				}
			}
			if report.Verdict != test.verdict || strings.Join(failed, "|") != strings.Join(test.failed, "|") || (err == nil) != (len(test.failed) == 0) {
				t.Fatalf("%+v, %v", report, err)
			}
			if report.Subject == "" || report.Serial == "" || report.NotAfter.IsZero() {
				t.Fatalf("incomplete report %+v", report)
			}
		})
	}
	if _, err := Check(context.Background(), CheckOptions{Cert: filepath.Join(dir, "missing"), Key: goodKey}); err == nil {
		t.Fatal("missing file accepted")
	}
	if _, err := Check(context.Background(), CheckOptions{Cert: goodKey, Key: goodKey}); err == nil {
		t.Fatal("key file accepted as a certificate")
	}
}
