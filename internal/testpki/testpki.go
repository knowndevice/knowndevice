// SPDX-License-Identifier: Apache-2.0

// Package testpki provides a small certificate authority and an MQTT broker
// stub on real TLS sockets for tests.
package testpki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Dir returns a new directory that the program trusts: its path has no symbolic link, and
// nobody else can write there. With umask 002, the group could write to t.TempDir.
func Dir(t testing.TB) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err == nil {
		err = os.Chmod(dir, 0o755)
	}
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

type CA struct {
	Certificate *x509.Certificate
	Key         *ecdsa.PrivateKey
	Roots       *x509.CertPool
	PEM         []byte
}

func Key(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func New(t testing.TB, name string) *CA {
	t.Helper()
	key := Key(t)
	now := time.Now()
	template := &x509.Certificate{SerialNumber: serial(t), Subject: pkix.Name{CommonName: name}, NotBefore: now.AddDate(-10, 0, 0), NotAfter: now.AddDate(20, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(certificate)
	return &CA{Certificate: certificate, Key: key, Roots: roots, PEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func serial(t testing.TB) *big.Int {
	t.Helper()
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// Sign returns the PEM certificate. An empty serial number and key usage get defaults.
func (c *CA) Sign(t testing.TB, template *x509.Certificate, public crypto.PublicKey) []byte {
	t.Helper()
	template.SerialNumber = serial(t)
	template.BasicConstraintsValid = true
	if template.KeyUsage == 0 {
		template.KeyUsage = x509.KeyUsageDigitalSignature
	}
	if template.ExtKeyUsage == nil {
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, c.Certificate, public, c.Key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// Pair returns a client certificate and its PKCS#8 key.
func (c *CA) Pair(t testing.TB, name string, notBefore, notAfter time.Time) (certificate, key []byte) {
	t.Helper()
	k := Key(t)
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return c.Sign(t, &x509.Certificate{Subject: pkix.Name{CommonName: name}, NotBefore: notBefore, NotAfter: notAfter}, k.Public()), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// Server returns a TLS configuration for 127.0.0.1 that trusts this authority
// for client certificates.
func (c *CA) Server(t testing.TB) *tls.Config {
	t.Helper()
	key := Key(t)
	now := time.Now()
	certificate := c.Sign(t, &x509.Certificate{Subject: pkix.Name{CommonName: "server"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, key.Public())
	block, _ := pem.Decode(certificate)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{block.Bytes}, PrivateKey: key}}, ClientCAs: c.Roots, ClientAuth: tls.RequireAndVerifyClientCert}
}

// Broker answers every MQTT CONNECT with the code that judge returns for the
// client certificate, which is nil when the client sent none. A negative code
// closes the connection without an answer.
func Broker(t testing.TB, config *tls.Config, judge func(*x509.Certificate) int) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				conn := tls.Server(raw, config)
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				var header [2]byte
				if _, err := io.ReadFull(conn, header[:]); err != nil || header[0] != 0x10 || header[1] > 127 {
					return
				}
				body := make([]byte, header[1])
				if _, err := io.ReadFull(conn, body); err != nil {
					return
				}
				var client *x509.Certificate
				if peers := conn.ConnectionState().PeerCertificates; len(peers) > 0 {
					client = peers[0]
				}
				code := judge(client)
				if code < 0 {
					return
				}
				_, _ = conn.Write([]byte{0x20, 2, 0, byte(code)})
				_, _ = io.Copy(io.Discard, conn)
			}()
		}
	}()
	return listener.Addr().String()
}
