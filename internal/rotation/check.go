// SPDX-License-Identifier: Apache-2.0

package rotation

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/knowndevice/knowndevice/internal/endpoint"
)

// CheckOptions selects one pair and, optionally, the pair that it should replace.
type CheckOptions struct {
	Target                  endpoint.Target
	Cert, Key               string
	CurrentCert, CurrentKey string
	IssuerRoots             *x509.CertPool // nil skips the chain
}

type CheckItem struct {
	Name   string `json:"name"`
	Pass   bool   `json:"pass"`
	Detail string `json:"detail,omitempty"`
}

type CheckReport struct {
	APIVersion string      `json:"apiVersion"`
	Endpoint   string      `json:"endpoint"`
	Subject    string      `json:"subject"`
	Serial     string      `json:"serial"`
	NotAfter   time.Time   `json:"notAfter"`
	Verdict    string      `json:"verdict"`
	Checks     []CheckItem `json:"checks"`
}

// Check asks the endpoint about a pair without storing or changing anything.
func Check(ctx context.Context, o CheckOptions) (CheckReport, error) {
	chain, key, err := readFiles(o.Cert, o.Key)
	if err != nil {
		return CheckReport{}, err
	}
	block, _ := pem.Decode(chain)
	if block == nil || block.Type != "CERTIFICATE" {
		return CheckReport{}, fmt.Errorf("%s does not start with a PEM certificate", o.Cert)
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return CheckReport{}, fmt.Errorf("%s: %w", o.Cert, err)
	}
	var current *pair
	if o.CurrentCert != "" {
		if current, err = readPair(o.CurrentCert, o.CurrentKey); err != nil {
			return CheckReport{}, fmt.Errorf("current pair: %w", err)
		}
	}
	report := CheckReport{APIVersion: "knowndevice/check-v1alpha1", Endpoint: o.Target.String(), Subject: identity(leaf), Serial: fmt.Sprintf("%X", leaf.SerialNumber), NotAfter: leaf.NotAfter.UTC()}
	failed := false
	item := func(name string, err error) bool {
		entry := CheckItem{Name: name, Pass: err == nil}
		if err != nil {
			entry.Detail, failed = err.Error(), true
		}
		report.Checks = append(report.Checks, entry)
		return err == nil
	}
	now := time.Now()
	var validity error
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		validity = fmt.Errorf("valid from %s to %s", stamp(leaf.NotBefore), stamp(leaf.NotAfter))
	}
	p, err := parsePair(chain, key)
	complete := item("key matches certificate", err)
	item("certificate is valid now", validity)
	if complete && o.IssuerRoots != nil {
		item("certificate chains to the issuer roots", p.verify(o.IssuerRoots, now))
	}
	if complete && current != nil {
		item("certificate can replace the current one", p.replaces(current))
	}
	try := func(certificate *tls.Certificate) error { return o.Target.Try(ctx, certificate) }
	answer, works, needed := silent, false, false
	if complete {
		answer, _, err = judge(try, p, current)
		item("endpoint accepts the certificate", err)
	}
	if current != nil {
		_, _, err := judge(try, current, p)
		works = item("endpoint accepts the current certificate", err)
	}
	if answer == accepted {
		// Without this an endpoint that ignores certificates would pass.
		v, _, err := judge(try, nil, p)
		switch v {
		case accepted:
			err = errors.New("it also accepts a client without one, so its answer proves nothing")
		case refused:
			err = nil
		}
		needed = item("endpoint needs a certificate", err)
	}
	switch {
	case !complete:
		report.Verdict = "unusable-pair"
	case needed:
		report.Verdict = "accepted"
	case answer == refused:
		report.Verdict = "refused"
	case answer > refused, works: // or it became available too late
		report.Verdict = "inconclusive"
	case current != nil:
		report.Verdict = "endpoint-unavailable"
	default:
		report.Verdict = "not-accepted"
	}
	if failed {
		return report, fmt.Errorf("%w: %s", ErrCheck, report.Verdict)
	}
	return report, nil
}

// ErrCheck reports that at least one check did not pass.
var ErrCheck = errors.New("the check did not pass")

func readPair(certPath, keyPath string) (*pair, error) {
	chain, key, err := readFiles(certPath, keyPath)
	if err != nil {
		return nil, err
	}
	return parsePair(chain, key)
}

func readFiles(certPath, keyPath string) (chain, key []byte, err error) {
	if chain, err = os.ReadFile(certPath); err == nil {
		key, err = os.ReadFile(keyPath)
	}
	return chain, key, err
}
