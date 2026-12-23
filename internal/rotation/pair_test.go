// SPDX-License-Identifier: Apache-2.0

package rotation

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"net/url"
	"testing"
	"time"

	"github.com/knowndevice/knowndevice/internal/testpki"
)

func block(kind string, der []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
}

func TestNewKeyHasTheTypeAndFormatOfTheCurrentOne(t *testing.T) {
	ca := testpki.New(t, "CA")
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	must(t, err)
	r, err := rsa.GenerateKey(rand.Reader, 2048)
	must(t, err)
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	pkcs8 := func(key any) []byte {
		der, err := x509.MarshalPKCS8PrivateKey(key)
		return block("PRIVATE KEY", der, err)
	}
	sec1, sec1Err := x509.MarshalECPrivateKey(p384)
	parameters := block("EC PARAMETERS", []byte{6, 5, 43, 129, 4, 0, 34}, nil)
	for name, test := range map[string]struct {
		key  crypto.Signer
		pem  []byte
		kind string
	}{
		"EC, SEC 1":   {p384, append(parameters, block("EC PRIVATE KEY", sec1, sec1Err)...), "EC PRIVATE KEY"},
		"EC, PKCS 8":  {p384, pkcs8(p384), "PRIVATE KEY"},
		"RSA, PKCS 1": {r, block("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(r), nil), "RSA PRIVATE KEY"},
		"RSA, PKCS 8": {r, pkcs8(r), "PRIVATE KEY"},
		"Ed25519":     {ed, pkcs8(ed), "PRIVATE KEY"},
	} {
		t.Run(name, func(t *testing.T) {
			now := time.Now()
			chain := ca.Sign(t, &x509.Certificate{Subject: pkix.Name{CommonName: "gateway"}, NotBefore: now, NotAfter: now.Add(time.Hour)}, test.key.Public())
			current, err := parsePair(chain, test.pem)
			must(t, err)
			data, created, err := current.newKey()
			must(t, err)
			first, rest := pem.Decode(data)
			if first == nil || first.Type != test.kind || len(rest) != 0 {
				t.Fatalf("format of the new key: %+v", first)
			}
			parsed, err := parseKey(data)
			must(t, err)
			if !parsed.Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(created.Public()) {
				t.Fatal("the written key is not the created one")
			}
			switch old := test.key.(type) {
			case *ecdsa.PrivateKey:
				if created.(*ecdsa.PrivateKey).Curve != old.Curve || created.(*ecdsa.PrivateKey).Equal(old) {
					t.Fatal("wrong curve or the same key")
				}
			case *rsa.PrivateKey:
				if created.(*rsa.PrivateKey).N.BitLen() != old.N.BitLen() {
					t.Fatal("wrong size")
				}
			case ed25519.PrivateKey:
				if created.(ed25519.PrivateKey).Equal(old) {
					t.Fatal("the same key")
				}
			}
			csr, err := current.request(created)
			must(t, err)
			decoded, _ := pem.Decode(csr)
			request, err := x509.ParseCertificateRequest(decoded.Bytes)
			must(t, err)
			must(t, request.CheckSignature())
			renewed := ca.Sign(t, &x509.Certificate{RawSubject: request.RawSubject, NotBefore: now, NotAfter: now.Add(2 * time.Hour)}, request.PublicKey)
			p, err := parsePair(renewed, data)
			must(t, err)
			must(t, p.replaces(current))
		})
	}
}

func TestPrivateKeyInTheChainFileIsDropped(t *testing.T) {
	ca := testpki.New(t, "CA")
	chain, key := ca.Pair(t, "gateway", time.Now(), time.Now().Add(time.Hour))
	combined := append(append([]byte("comment\n"), key...), append(chain, ca.PEM...)...)
	p, err := parsePair(combined, key)
	must(t, err)
	if bytes.Contains(p.chainPEM, []byte("PRIVATE")) || !bytes.Equal(p.chainPEM, append(chain, ca.PEM...)) {
		t.Fatalf("chain file:\n%s", p.chainPEM)
	}
	_, other := ca.Pair(t, "gateway", time.Now(), time.Now().Add(time.Hour))
	if _, err := parsePair(chain, other); err == nil {
		t.Fatal("a key of another certificate was accepted")
	}
}

func TestIdentityComparison(t *testing.T) {
	ca, key := testpki.New(t, "CA"), testpki.Key(t)
	id, err := url.Parse("urn:device:1")
	must(t, err)
	name := func(tag int, values ...string) []byte {
		var sequence pkix.RDNSequence
		for i, value := range values {
			kind := asn1.ObjectIdentifier{2, 5, 4, []int{3, 10}[i]}
			sequence = append(sequence, []pkix.AttributeTypeAndValue{{Type: kind, Value: asn1.RawValue{Tag: tag, Bytes: []byte(value)}}})
		}
		der, err := asn1.Marshal(sequence)
		must(t, err)
		return der
	}
	certificate := func(template x509.Certificate) *x509.Certificate {
		template.NotBefore, template.NotAfter = time.Now(), time.Now().Add(time.Hour)
		decoded, _ := pem.Decode(ca.Sign(t, &template, key.Public()))
		parsed, err := x509.ParseCertificate(decoded.Bytes)
		must(t, err)
		return parsed
	}
	current := certificate(x509.Certificate{RawSubject: name(asn1.TagPrintableString, "gateway", "Example"), DNSNames: []string{"a", "b"}, URIs: []*url.URL{id}})
	for text, test := range map[string]struct {
		template x509.Certificate
		same     bool
	}{
		"other string type":   {x509.Certificate{RawSubject: name(asn1.TagUTF8String, "gateway", "Example"), DNSNames: []string{"a", "b"}, URIs: []*url.URL{id}}, true},
		"other order of SANs": {x509.Certificate{RawSubject: name(asn1.TagPrintableString, "gateway", "Example"), DNSNames: []string{"b", "a"}, URIs: []*url.URL{id}}, true},
		"missing SAN":         {x509.Certificate{RawSubject: name(asn1.TagPrintableString, "gateway", "Example"), DNSNames: []string{"a", "b"}}, false},
		"more SANs":           {x509.Certificate{RawSubject: name(asn1.TagPrintableString, "gateway", "Example"), DNSNames: []string{"a", "b", "c"}, URIs: []*url.URL{id}}, false},
		"shorter subject":     {x509.Certificate{RawSubject: name(asn1.TagPrintableString, "gateway"), DNSNames: []string{"a", "b"}, URIs: []*url.URL{id}}, false},
		"other organization":  {x509.Certificate{RawSubject: name(asn1.TagPrintableString, "gateway", "Other"), DNSNames: []string{"a", "b"}, URIs: []*url.URL{id}}, false},
	} {
		if err := sameIdentity(certificate(test.template), current); (err == nil) != test.same {
			t.Errorf("%s: %v", text, err)
		}
	}
	unnamed := certificate(x509.Certificate{DNSNames: []string{"a"}, URIs: []*url.URL{id}})
	if identity(current) != "CN=gateway,O=Example" && identity(current) != "O=Example,CN=gateway" || identity(unnamed) != "a, urn:device:1" {
		t.Errorf("names in reports: %q, %q", identity(current), identity(unnamed))
	}
}
