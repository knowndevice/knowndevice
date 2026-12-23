// SPDX-License-Identifier: Apache-2.0

package endpoint_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/knowndevice/knowndevice/internal/endpoint"
	"github.com/knowndevice/knowndevice/internal/testpki"
)

func client(t *testing.T, ca *testpki.CA, name string) *tls.Certificate {
	t.Helper()
	certificate, key := ca.Pair(t, name, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	pair, err := tls.X509KeyPair(certificate, key)
	if err != nil {
		t.Fatal(err)
	}
	return &pair
}

func expect(t *testing.T, target endpoint.Target, certificate *tls.Certificate, want string) {
	t.Helper()
	err := target.Try(context.Background(), certificate)
	if want == "" {
		if err != nil {
			t.Fatalf("refused: %v", err)
		}
		return
	}
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("result %v, want an error containing %q", err, want)
	}
}

func TestMQTTAcceptanceNeedsAConnack(t *testing.T) {
	ca, other := testpki.New(t, "device CA"), testpki.New(t, "other CA")
	codes := map[string]int{"gateway": 0, "unknown-user": 5, "wrong-id": 2, "strange": 9, "dropped": -1}
	address := testpki.Broker(t, ca.Server(t), func(c *x509.Certificate) int { return codes[c.Subject.CommonName] })
	target := endpoint.Target{MQTT: address, Roots: ca.Roots, Timeout: 5 * time.Second}

	expect(t, target, client(t, ca, "gateway"), "")
	expect(t, target, client(t, ca, "unknown-user"), "MQTT CONNACK 5: not authorized")
	expect(t, target, client(t, ca, "wrong-id"), "MQTT CONNACK 2: client identifier rejected")
	expect(t, target, client(t, ca, "strange"), "MQTT CONNACK 9: unknown reason")
	expect(t, target, client(t, ca, "dropped"), "the endpoint closed the connection")
	// The server judges both of these only after the client has finished its
	// TLS 1.3 handshake.
	expect(t, target, client(t, other, "gateway"), "no MQTT CONNACK")
	expect(t, target, nil, "no MQTT CONNACK")

	target.Roots = other.Roots
	expect(t, target, client(t, ca, "gateway"), "TLS handshake")
	target.Roots, target.ServerName = ca.Roots, "broker.example"
	expect(t, target, client(t, ca, "gateway"), "TLS handshake")
}

func TestUnusableEndpointsAreNotAcceptance(t *testing.T) {
	ca := testpki.New(t, "device CA")
	listen := func() net.Listener {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { listener.Close() })
		return listener
	}
	silent, absent, closing := listen(), listen(), listen()
	absent.Close()
	go func() {
		for {
			conn, err := closing.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	config := ca.Server(t)
	refusing := httptest.NewUnstartedServer(http.NotFoundHandler())
	refusing.TLS = config
	refusing.StartTLS()
	defer refusing.Close()
	broker := testpki.Broker(t, config, func(*x509.Certificate) int { return 0 })
	foreign := testpki.New(t, "other CA")
	other := client(t, foreign, "gateway")
	busy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	busy.TLS = ca.Server(t)
	busy.TLS.ClientAuth = tls.RequireAnyClientCert
	busy.StartTLS()
	defer busy.Close()
	unavailable := testpki.Broker(t, busy.TLS, func(*x509.Certificate) int { return 3 })
	quiet := make(chan struct{})
	defer close(quiet)
	serve := func(minimum, maximum uint16, answer func()) net.Listener {
		listener := listen()
		config := ca.Server(t)
		config.MinVersion, config.MaxVersion, config.ClientAuth = minimum, maximum, tls.RequireAnyClientCert
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				go func() {
					_ = tls.Server(conn, config).Handshake()
					answer()
					conn.Close()
				}()
			}
		}()
		return listener
	}
	leaving := serve(tls.VersionTLS12, tls.VersionTLS13, func() {})
	falling := serve(tls.VersionTLS12, tls.VersionTLS13, func() { <-quiet })
	outdated := serve(tls.VersionTLS10, tls.VersionTLS11, func() {})
	for _, test := range []struct {
		name, mqtt, https string
		roots             *x509.CertPool
		server            string
		judges            bool
	}{
		{"silent", silent.Addr().String(), silent.Addr().String(), ca.Roots, "", false},
		{"absent", absent.Addr().String(), absent.Addr().String(), ca.Roots, "", false},
		{"untrusted", broker, refusing.Listener.Addr().String(), foreign.Roots, "", false},
		{"misnamed", broker, refusing.Listener.Addr().String(), ca.Roots, "broker.example", false},
		{"out of service", unavailable, busy.Listener.Addr().String(), ca.Roots, "", false},
		{"closing", closing.Addr().String(), closing.Addr().String(), ca.Roots, "", false},
		{"closing after the certificate", leaving.Addr().String(), leaving.Addr().String(), ca.Roots, "", true},
		{"silent after the certificate", falling.Addr().String(), falling.Addr().String(), ca.Roots, "", false},
		{"older", outdated.Addr().String(), outdated.Addr().String(), ca.Roots, "", false},
		{"refusing", broker, refusing.Listener.Addr().String(), ca.Roots, "", true},
	} {
		limit := 5 * time.Second
		if strings.HasPrefix(test.name, "silent") {
			limit = 200 * time.Millisecond
		}
		for _, target := range []endpoint.Target{
			{MQTT: test.mqtt, Roots: test.roots, ServerName: test.server, Timeout: limit},
			{HTTPS: "https://" + test.https, Roots: test.roots, ServerName: test.server, ExpectStatus: 200, Timeout: limit},
		} {
			start := time.Now()
			err := target.Try(context.Background(), other)
			if err == nil || errors.Is(err, endpoint.ErrNotJudged) == test.judges {
				t.Errorf("%s, %s: %v", test.name, target, err)
			}
			if time.Since(start) > 4*time.Second {
				t.Errorf("%s, %s: the timeout did not limit the attempt", test.name, target)
			}
		}
	}
}

func TestHTTPSAcceptanceNeedsTheExpectedStatus(t *testing.T) {
	ca := testpki.New(t, "device CA")
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/redirect":
			http.Redirect(w, r, "/status", http.StatusFound)
		case len(r.TLS.PeerCertificates) == 0:
			w.WriteHeader(http.StatusUnauthorized)
		case r.TLS.PeerCertificates[0].Subject.CommonName != "gateway":
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	server.TLS = ca.Server(t)
	server.TLS.ClientAuth = tls.VerifyClientCertIfGiven
	server.StartTLS()
	defer server.Close()
	target := endpoint.Target{HTTPS: server.URL + "/status", Roots: ca.Roots, ExpectStatus: 200, Timeout: 5 * time.Second}

	expect(t, target, client(t, ca, "gateway"), "")
	expect(t, target, client(t, ca, "other"), "HTTP status 403 instead of 200")
	expect(t, target, nil, "HTTP status 401 instead of 200")
	target.HTTPS = server.URL + "/redirect"
	expect(t, target, client(t, ca, "gateway"), "HTTP status 302 instead of 200")
}

func TestABusyServerDoesNotJudge(t *testing.T) {
	ca := testpki.New(t, "device CA")
	for status, judges := range map[int]bool{400: true, 401: true, 403: true, 404: true, 408: false, 429: false, 500: false, 502: false, 503: false, 504: false} {
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
		server.TLS = ca.Server(t)
		server.TLS.ClientAuth = tls.RequireAnyClientCert
		server.StartTLS()
		target := endpoint.Target{HTTPS: server.URL, Roots: ca.Roots, ExpectStatus: 200, Timeout: 5 * time.Second}
		if err := target.Try(context.Background(), client(t, ca, "gateway")); err == nil || errors.Is(err, endpoint.ErrNotJudged) == judges {
			t.Errorf("%d: %v", status, err)
		}
		server.Close()
	}
}

func TestAnAcceptanceNeedsAPresentedCertificate(t *testing.T) {
	ca := testpki.New(t, "device CA")
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		for auth, want := range map[tls.ClientAuthType]error{tls.NoClientCert: endpoint.ErrNotAsked, tls.RequestClientCert: nil} {
			config := ca.Server(t)
			config.MaxVersion, config.ClientAuth = version, auth
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			server.TLS = config
			server.StartTLS()
			defer server.Close()
			for _, target := range []endpoint.Target{
				{MQTT: testpki.Broker(t, config, func(*x509.Certificate) int { return 0 }), Roots: ca.Roots, Timeout: 5 * time.Second},
				{HTTPS: server.URL, Roots: ca.Roots, ExpectStatus: 200, Timeout: 5 * time.Second},
			} {
				if err := target.Try(context.Background(), client(t, ca, "gateway")); !errors.Is(err, want) {
					t.Errorf("%s, %s, %s: %v", tls.VersionName(version), auth, target, err)
				}
				expect(t, target, nil, "")
			}
		}
	}
}

func TestInvalidServerTimeIsNoAnswer(t *testing.T) {
	const disagree = "the server certificate and the device clock disagree"
	ca := testpki.New(t, "device CA")
	key := testpki.Key(t)
	for name, start := range map[string]time.Duration{"expired": -48 * time.Hour, "not yet valid": 24 * time.Hour} {
		config := ca.Server(t)
		block, _ := pem.Decode(ca.Sign(t, &x509.Certificate{IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, NotBefore: time.Now().Add(start), NotAfter: time.Now().Add(start + 24*time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, key.Public()))
		config.Certificates = []tls.Certificate{{Certificate: [][]byte{block.Bytes}, PrivateKey: key}}
		server := httptest.NewUnstartedServer(http.NotFoundHandler())
		server.TLS = config
		server.StartTLS()
		defer server.Close()
		for _, target := range []endpoint.Target{
			{MQTT: testpki.Broker(t, config, func(*x509.Certificate) int { return 0 }), Roots: ca.Roots, Timeout: 5 * time.Second},
			{HTTPS: server.URL, Roots: ca.Roots, ExpectStatus: 404, Timeout: 5 * time.Second},
		} {
			if err := target.Try(context.Background(), client(t, ca, "gateway")); !errors.Is(err, endpoint.ErrNotJudged) || !strings.Contains(err.Error(), disagree) {
				t.Errorf("%s, %s: %v", name, target, err)
			}
		}
	}
	// Another fault of the server has nothing to do with the clock.
	target := endpoint.Target{MQTT: testpki.Broker(t, ca.Server(t), func(*x509.Certificate) int { return 0 }), Roots: testpki.New(t, "other CA").Roots, Timeout: 5 * time.Second}
	if err := target.Try(context.Background(), client(t, ca, "gateway")); err == nil || strings.Contains(err.Error(), disagree) {
		t.Errorf("unknown server: %v", err)
	}
}

func TestTargetValidation(t *testing.T) {
	valid := []endpoint.Target{
		{MQTT: "broker.example:8883", ClientID: "gateway-1", Timeout: time.Second},
		{MQTT: "[2001:db8::1]:8883", Timeout: time.Second},
		{HTTPS: "https://api.example/status?full=1", ExpectStatus: 204, Timeout: time.Second},
	}
	for _, target := range valid {
		if err := target.Validate(); err != nil {
			t.Errorf("%v refused: %v", target, err)
		}
	}
	for name, target := range map[string]endpoint.Target{
		"none":              {Timeout: time.Second},
		"both":              {MQTT: "a:1", HTTPS: "https://a", ExpectStatus: 200, Timeout: time.Second},
		"no timeout":        {MQTT: "a:1"},
		"no port":           {MQTT: "broker.example", Timeout: time.Second},
		"no host":           {MQTT: ":8883", Timeout: time.Second},
		"port zero":         {MQTT: "a:0", Timeout: time.Second},
		"named port":        {MQTT: "a:mqtts", Timeout: time.Second},
		"mqtt status":       {MQTT: "a:1", ExpectStatus: 200, Timeout: time.Second},
		"plain http":        {HTTPS: "http://a", ExpectStatus: 200, Timeout: time.Second},
		"password in URL":   {HTTPS: "https://u:p@a", ExpectStatus: 200, Timeout: time.Second},
		"no status":         {HTTPS: "https://a", Timeout: time.Second},
		"https client name": {HTTPS: "https://a", ExpectStatus: 200, ClientID: "x", Timeout: time.Second},
	} {
		if target.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
