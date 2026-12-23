// SPDX-License-Identifier: Apache-2.0

package rotation

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

var sanOID = asn1.ObjectIdentifier{2, 5, 29, 17}

// pair is a private key and a certificate chain that belong together.
type pair struct {
	tls      tls.Certificate
	leaf     *x509.Certificate
	chainPEM []byte
	keyPEM   []byte
}

// certificate returns nil for no pair, which means a client without a certificate.
func (p *pair) certificate() *tls.Certificate {
	if p == nil {
		return nil
	}
	return &p.tls
}

func parsePair(chainPEM, keyPEM []byte) (*pair, error) {
	certificate, err := tls.X509KeyPair(chainPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return nil, err
	}
	// Keep only the certificates. Whatever else came with them, possibly a
	// private key, must not reach a file that is treated as public.
	chainPEM = nil
	for _, der := range certificate.Certificate {
		chainPEM = append(chainPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	return &pair{tls: certificate, leaf: leaf, chainPEM: chainPEM, keyPEM: keyPEM}, nil
}

// verify checks issuer and usage at a time inside the certificate's own validity.
// Its age against the device clock is a separate decision of the caller.
func (p *pair) verify(roots *x509.CertPool, now time.Time) error {
	if now.Before(p.leaf.NotBefore) {
		now = p.leaf.NotBefore
	}
	if now.After(p.leaf.NotAfter) {
		now = p.leaf.NotAfter
	}
	intermediates := x509.NewCertPool()
	for _, der := range p.tls.Certificate[1:] {
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			return err
		}
		intermediates.AddCert(certificate)
	}
	_, err := p.leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	return err
}

// replaces checks that p can take over from current.
func (p *pair) replaces(current *pair) error {
	if err := sameIdentity(p.leaf, current.leaf); err != nil {
		return err
	}
	if !p.leaf.NotAfter.After(current.leaf.NotAfter) {
		return fmt.Errorf("the new certificate expires on %s, not later than the current one", stamp(p.leaf.NotAfter))
	}
	return nil
}

func sameIdentity(a, b *x509.Certificate) error {
	// Compare parsed names, because authorities may choose another string type.
	if fmt.Sprint(a.Subject.Names) != fmt.Sprint(b.Subject.Names) {
		return fmt.Errorf("the new certificate has the subject %q instead of %q", a.Subject, b.Subject)
	}
	x, errX := alternativeNames(a)
	y, errY := alternativeNames(b)
	if errX != nil || errY != nil || !slices.EqualFunc(x, y, bytes.Equal) {
		return errors.New("the new certificate has other subject alternative names")
	}
	return nil
}

func alternativeNames(c *x509.Certificate) ([][]byte, error) {
	var names [][]byte
	for _, extension := range c.Extensions {
		if !extension.Id.Equal(sanOID) {
			continue
		}
		var values []asn1.RawValue
		if rest, err := asn1.Unmarshal(extension.Value, &values); err != nil || len(rest) != 0 {
			return nil, errors.New("unreadable subject alternative names")
		}
		for _, value := range values {
			names = append(names, value.FullBytes)
		}
	}
	slices.SortFunc(names, bytes.Compare)
	return names, nil
}

// identity names the certificate in reports.
func identity(c *x509.Certificate) string {
	if name := c.Subject.String(); name != "" {
		return name
	}
	names := append(slices.Clone(c.DNSNames), c.EmailAddresses...)
	for _, u := range c.URIs {
		names = append(names, u.String())
	}
	return strings.Join(names, ", ")
}

// newKey creates a key of the same type and file format, so that an application
// that can read the current key can read the new one.
func (p *pair) newKey() ([]byte, crypto.Signer, error) {
	var key crypto.Signer
	var err error
	switch current := p.tls.PrivateKey.(type) {
	case *ecdsa.PrivateKey:
		key, err = ecdsa.GenerateKey(current.Curve, rand.Reader)
	case *rsa.PrivateKey:
		key, err = rsa.GenerateKey(rand.Reader, current.N.BitLen())
	case ed25519.PrivateKey:
		_, key, err = ed25519.GenerateKey(rand.Reader)
	default:
		err = fmt.Errorf("unsupported key type %T", current)
	}
	if err != nil {
		return nil, nil, err
	}
	kind, der := keyFormat(p.keyPEM), []byte(nil)
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		if kind == "EC PRIVATE KEY" {
			der, err = x509.MarshalECPrivateKey(k)
		}
	case *rsa.PrivateKey:
		if kind == "RSA PRIVATE KEY" {
			der = x509.MarshalPKCS1PrivateKey(k)
		}
	}
	if der == nil && err == nil {
		kind = "PRIVATE KEY"
		der, err = x509.MarshalPKCS8PrivateKey(key)
	}
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), key, nil
}

func keyFormat(data []byte) string {
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		if strings.HasSuffix(block.Type, "PRIVATE KEY") {
			return block.Type
		}
	}
	return ""
}

func parseKey(data []byte) (crypto.Signer, error) {
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		if !strings.HasSuffix(block.Type, "PRIVATE KEY") {
			continue
		}
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			if ec, ecErr := x509.ParseECPrivateKey(block.Bytes); ecErr == nil {
				return ec, nil
			}
			if r, rsaErr := x509.ParsePKCS1PrivateKey(block.Bytes); rsaErr == nil {
				return r, nil
			}
			return nil, errors.New("unreadable private key")
		}
		if signer, ok := key.(crypto.Signer); ok {
			return signer, nil
		}
	}
	return nil, errors.New("no private key")
}

// request asks for the identity of p with another key.
func (p *pair) request(key crypto.Signer) ([]byte, error) {
	template := &x509.CertificateRequest{RawSubject: p.leaf.RawSubject}
	for _, extension := range p.leaf.Extensions {
		if extension.Id.Equal(sanOID) {
			template.ExtraExtensions = []pkix.Extension{extension}
		}
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }
