// SPDX-License-Identifier: Apache-2.0

// Package endpoint asks a real MQTT or HTTPS endpoint whether it accepts one
// client certificate.
package endpoint

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"
)

// ErrNotJudged matches every error that says nothing about the client certificate: the
// endpoint cannot be reached, is out of service, does not answer in time, does not prove its
// identity or did not ask for the certificate.
var ErrNotJudged = errors.New("the certificate was not judged")

type notJudged string

func (e notJudged) Error() string        { return string(e) }
func (e notJudged) Is(target error) bool { return target == ErrNotJudged }

// ErrNotAsked reports an acceptance by an endpoint that never saw the certificate.
var ErrNotAsked error = notJudged("the endpoint did not ask for a certificate")

// Target is one endpoint. Exactly one of MQTT and HTTPS is set.
type Target struct {
	MQTT         string         // host:port
	HTTPS        string         // URL
	Roots        *x509.CertPool // authorities of the server certificate
	ServerName   string         // overrides the host name in the server certificate
	ClientID     string         // MQTT client identifier; the broker assigns one when empty
	ExpectStatus int            // HTTP status that proves acceptance
	Timeout      time.Duration
}

func (t Target) Validate() error {
	if (t.MQTT == "") == (t.HTTPS == "") {
		return errors.New("set exactly one of mqtt and https")
	}
	if t.Timeout <= 0 {
		return errors.New("a positive timeout is required")
	}
	if t.MQTT != "" {
		host, port, err := net.SplitHostPort(t.MQTT)
		if err != nil || host == "" {
			return fmt.Errorf("mqtt address %q is not host:port", t.MQTT)
		}
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return fmt.Errorf("mqtt address %q has no valid port", t.MQTT)
		}
		if len(t.ClientID) > 1024 {
			return errors.New("the MQTT client identifier is too long")
		}
		if t.ExpectStatus != 0 {
			return errors.New("an expected status applies only to https")
		}
		return nil
	}
	u, err := url.Parse(t.HTTPS)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return errors.New("https needs a URL such as https://host/path without credentials")
	}
	if t.ExpectStatus < 200 || t.ExpectStatus > 599 {
		return errors.New("https needs the status that proves acceptance, for example 200")
	}
	if t.ClientID != "" {
		return errors.New("a client identifier applies only to mqtt")
	}
	return nil
}

func (t Target) String() string {
	if t.MQTT != "" {
		return "mqtt " + t.MQTT
	}
	return t.HTTPS
}

// Try returns nil only when the endpoint answered with an acceptance after a
// handshake with certificate, or without one when certificate is nil. A TLS 1.3
// handshake can finish before the server has judged the certificate, so a
// finished handshake alone is not an answer. The server asks for the certificate only
// after it has proved its own identity. If it does not get that far, for example
// because it is overloaded, it has not judged anything.
func (t Target) Try(ctx context.Context, certificate *tls.Certificate) error {
	ctx, cancel := context.WithTimeout(ctx, t.Timeout)
	defer cancel()
	presented := certificate
	if presented == nil {
		presented = &tls.Certificate{}
	}
	var asked atomic.Bool
	config := &tls.Config{RootCAs: t.Roots, ServerName: t.ServerName, MinVersion: tls.VersionTLS12}
	config.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		asked.Store(true)
		// Even when the server's list of authorities does not match, as OpenSSL clients
		// do. The server has to judge it.
		return presented, nil
	}
	try := t.tryHTTPS
	if t.MQTT != "" {
		try = t.tryMQTT
	}
	err := try(ctx, config)
	switch {
	case asked.Load(), err == nil && certificate == nil:
		return err
	case err == nil:
		return ErrNotAsked
	}
	return notJudged(err.Error())
}

const serverUnavailable = 3

var connackReasons = map[byte]string{
	1:                 "protocol version not supported",
	2:                 "client identifier rejected",
	serverUnavailable: "server unavailable",
	4:                 "bad user name or password",
	5:                 "not authorized",
}

func (t Target) tryMQTT(ctx context.Context, config *tls.Config) error {
	if config.ServerName == "" {
		config.ServerName, _, _ = net.SplitHostPort(t.MQTT)
	}
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", t.MQTT)
	if err != nil {
		return fmt.Errorf("connect: %w", explained(err))
	}
	conn := tls.Client(raw, config)
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if err := conn.HandshakeContext(ctx); err != nil {
		return fmt.Errorf("TLS handshake: %w", explained(err))
	}
	_, writeErr := conn.Write(connectPacket(t.ClientID))
	var reply [4]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		if writeErr != nil {
			err = writeErr
		}
		return fmt.Errorf("no MQTT CONNACK: %w", explained(err))
	}
	if reply[0] != 0x20 || reply[1] != 2 {
		return errors.New("the endpoint did not answer with an MQTT 3.1.1 CONNACK")
	}
	if code := reply[3]; code != 0 {
		reason := connackReasons[code]
		if reason == "" {
			reason = "unknown reason"
		}
		text := fmt.Sprintf("MQTT CONNACK %d: %s", code, reason)
		if code == serverUnavailable {
			return notJudged(text)
		}
		return errors.New(text)
	}
	_, _ = conn.Write([]byte{0xe0, 0})
	return nil
}

// explained marks the errors whose meaning is not obvious from their text. That
// text can contain names from a certificate that nobody has verified.
func explained(err error) error {
	text := Printable(err.Error())
	var invalid x509.CertificateInvalidError
	var limit net.Error
	switch {
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		return errors.New("the server certificate and the device clock disagree: " + text)
	case errors.As(err, &limit) && limit.Timeout():
		return notJudged(text)
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE):
		return fmt.Errorf("the endpoint closed the connection (%s)", text)
	}
	return errors.New(text)
}

// Printable limits text from another system before it enters a report or a log.
func Printable(text string) string {
	text = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return ' '
	}, text)
	if runes := []rune(text); len(runes) > 300 {
		text = string(runes[:300]) + "..."
	}
	if text == "" {
		return "no reason given"
	}
	return text
}

// connectPacket builds an MQTT 3.1.1 CONNECT with a clean session. Version 5
// brokers accept it as well.
func connectPacket(clientID string) []byte {
	body := []byte{0, 4, 'M', 'Q', 'T', 'T', 4, 2, 0, 30, byte(len(clientID) >> 8), byte(len(clientID))}
	body = append(body, clientID...)
	packet := []byte{0x10}
	for n := len(body); ; {
		digit := byte(n % 128)
		if n /= 128; n > 0 {
			digit |= 128
		}
		packet = append(packet, digit)
		if n == 0 {
			return append(packet, body...)
		}
	}
}

// busy reports whether a status tells about the server and not about the client.
func busy(status int) bool {
	return status >= http.StatusInternalServerError || status == http.StatusRequestTimeout || status == http.StatusTooManyRequests
}

func (t Target) tryHTTPS(ctx context.Context, config *tls.Config) error {
	transport := &http.Transport{TLSClientConfig: config, DisableKeepAlives: true, MaxResponseHeaderBytes: 64 << 10}
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, t.HTTPS, nil)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		var wrapped *url.Error
		if errors.As(err, &wrapped) {
			err = wrapped.Err
		}
		return fmt.Errorf("HTTPS GET: %w", explained(err))
	}
	response.Body.Close()
	if response.StatusCode != t.ExpectStatus {
		text := fmt.Sprintf("HTTP status %d instead of %d", response.StatusCode, t.ExpectStatus)
		if busy(response.StatusCode) {
			return notJudged(text)
		}
		return errors.New(text)
	}
	return nil
}
