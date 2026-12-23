// SPDX-License-Identifier: Apache-2.0

package rotation

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/knowndevice/knowndevice/internal/endpoint"
)

// stepCA asks step-ca to rekey the current certificate. The authority copies the
// identity from the certificate of the TLS connection and takes only the public
// key from the CSR, so repeating a request with the same key is harmless.
func stepCA(ctx context.Context, address string, roots *x509.CertPool, current *pair, csr []byte) ([]byte, error) {
	config := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12, GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		return &current.tls, nil
	}}
	body, err := json.Marshal(map[string]string{"csr": string(csr)})
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(address, "/")+"/rekey", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: config, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		var wrapped *url.Error
		if errors.As(err, &wrapped) {
			err = wrapped.Err
		}
		return nil, fmt.Errorf("step-ca: %s", endpoint.Printable(err.Error()))
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, maxOutput))
	if err != nil {
		return nil, fmt.Errorf("step-ca: %w", err)
	}
	if response.StatusCode != http.StatusCreated && response.StatusCode != http.StatusOK {
		var problem struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(data, &problem)
		return nil, fmt.Errorf("step-ca answered with status %d: %s", response.StatusCode, endpoint.Printable(problem.Message))
	}
	var result struct {
		Certificate string   `json:"crt"`
		CA          string   `json:"ca"`
		Chain       []string `json:"certChain"`
	}
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, fmt.Errorf("step-ca: unreadable answer: %w", err)
	}
	if len(result.Chain) == 0 {
		result.Chain = []string{result.Certificate, result.CA}
	}
	return []byte(strings.Join(result.Chain, "\n")), nil
}
