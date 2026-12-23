// SPDX-License-Identifier: Apache-2.0

package rotation

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/knowndevice/knowndevice/internal/endpoint"
	"github.com/knowndevice/knowndevice/internal/testpki"
)

const (
	day      = 24 * time.Hour
	lifetime = 90 * day
)

// crashed is the panic that stands for the end of the process.
type crashed string

// world is a device with real files. Clock, issuer, endpoint and application are
// simulated and can fail in every way that a rotation has to survive.
type world struct {
	t    testing.TB
	r    *Rotator
	ca   *testpki.CA
	real time.Time     // the true time, which issuer and endpoint use
	skew time.Duration // error of the device clock

	issuerDown   bool
	approvals    int                          // requests with one key before the issuer answers with a certificate
	lateIssue    bool                         // the issuer also accepts an expired certificate
	spoil        func(*x509.Certificate)      // changes what the issuer signs
	signer       *testpki.CA                  // another authority behind the issuer
	endpointDown bool                         // nobody can connect
	lost         int                          // number of the connection that gets lost
	anybody      bool                         // the endpoint accepts a client without a certificate
	optional     bool                         // and still judges a certificate that it gets
	unasked      bool                         // or does not even ask for one
	serverTime   time.Duration                // validity of the endpoint's own certificate before and after the true time
	refuses      func(*x509.Certificate) bool // the endpoint does not trust the certificate
	breaks       func(*x509.Certificate) bool // the application stops when it loads the certificate
	deaf         bool                         // a reload succeeds without an effect
	clumsy       bool                         // a reload has an effect but reports a failure
	mute         bool                         // a reload reports success although the application stops
	sick         bool                         // the health command fails whatever happens
	attentive    bool                         // the application notices a new link without a reload
	turnAt       int                          // number of the connection at which the endpoint changes
	turn         func()
	room         int // files and links that still fit on the disk; negative without a limit
	unread       int // number of the read that fails

	app         *pair // what the running application uses
	online      bool  // it has an open session
	unnoticed   bool  // it has not worked since a reload that reported success
	opened      bool
	crash       func(step string) bool
	observe     func(step string)
	steps       []string
	attempts    int // connections to the endpoint
	reads       int
	reloads     int
	stepsBefore int // number of steps before the failed read
	issued      int
	requests    map[string]int // number of requests for each public key
}

func newWorld(t testing.TB) *world {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return newWorldIn(t, filepath.Join(root, "devices", "gateway"))
}

func newWorldIn(t testing.TB, dir string) *world {
	t.Helper()
	w := &world{t: t, ca: testpki.New(t, "device CA"), real: time.Now().Truncate(time.Second), requests: map[string]int{}, serverTime: 200 * day, room: -1}
	c := &Config{Directory: dir, Timeout: 1, roots: w.ca.Roots, gid: -1}
	w.r = &Rotator{config: c, store: openStore(c.Directory, c.gid), messages: io.Discard, interval: time.Hour}
	w.r.now = func() time.Time { return w.real.Add(w.skew) }
	w.r.sleep = func(d time.Duration) { w.real = w.real.Add(d) }
	w.r.store.step = w.step
	w.r.store.sync, w.r.store.read, w.r.store.symlink = w.sync, w.read, w.symlink
	w.r.try, w.r.issue, w.r.reload, w.r.health = w.try, w.issue, w.reload, w.health
	w.r.watch = func(string, string) (func(time.Duration) bool, error) {
		w.opened = false
		return func(limit time.Duration) bool {
			if limit > 0 {
				w.step("key awaited")
			}
			return w.opened
		}, nil
	}
	return w
}

// sync fails for a file that no longer fits on the disk.
func (w *world) sync(f *os.File) error {
	info, err := f.Stat()
	if err != nil || info.IsDir() || w.room < 0 {
		return err
	}
	if w.room == 0 {
		return syscall.ENOSPC
	}
	w.room--
	return nil
}

// symlink fails without a free inode. A rename does not need one.
func (w *world) symlink(target, path string) error {
	if w.room == 0 {
		return &os.LinkError{Op: "symlink", Old: target, New: path, Err: syscall.ENOSPC}
	} else if w.room > 0 {
		w.room--
	}
	return os.Symlink(target, path)
}

// read fails once, as a storage device with a passing fault does.
func (w *world) read(path string) ([]byte, error) {
	if w.reads++; w.reads == w.unread {
		w.stepsBefore = len(w.steps)
		return nil, &fs.PathError{Op: "read", Path: path, Err: syscall.EIO}
	}
	return os.ReadFile(path)
}

func (w *world) step(name string) {
	w.steps = append(w.steps, name)
	if name == "link renamed" && w.attentive && !w.deaf {
		w.start()
	}
	if w.observe != nil {
		w.observe(name)
	}
	if w.crash != nil && w.crash(name) {
		panic(crashed(name))
	}
}

// survive reports whether act ended without a simulated crash.
func (w *world) survive(act func()) (finished bool) {
	defer func() {
		if problem := recover(); problem != nil {
			if _, ok := problem.(crashed); !ok {
				panic(problem)
			}
		}
	}()
	act()
	return true
}

func (w *world) accepts(c *x509.Certificate) bool { return !w.endpointDown && w.trusts(c) }

func (w *world) trusts(c *x509.Certificate) bool {
	return w.anybody && !w.optional || !w.real.Before(c.NotBefore) && w.real.Before(c.NotAfter) && (w.refuses == nil || !w.refuses(c))
}

// number returns the serial number of a certificate, and nothing without one.
func number(t testing.TB, certificate *tls.Certificate) string {
	if certificate == nil {
		return ""
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return serial(&pair{leaf: leaf})
}

func (w *world) try(certificate *tls.Certificate) error {
	defer w.step("endpoint answered")
	if w.attempts++; w.attempts == w.turnAt {
		w.turn()
	}
	if w.endpointDown {
		return fmt.Errorf("connect: %w: connection refused", endpoint.ErrNotJudged)
	} else if w.attempts == w.lost {
		return errors.New("connection reset by peer")
	}
	if w.skew.Abs() >= w.serverTime {
		return fmt.Errorf("%w: the server certificate and the device clock disagree", endpoint.ErrNotJudged)
	}
	if certificate == nil && !w.anybody {
		return errors.New("certificate required")
	} else if certificate == nil {
		return nil
	} else if w.anybody && w.unasked {
		return endpoint.ErrNotAsked
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		w.t.Fatal(err)
	}
	if !w.accepts(leaf) {
		return errors.New("remote error: bad certificate")
	}
	return nil
}

// lose lets the numbered connection from now on fail.
func (w *world) lose(number int) { w.lost = w.attempts + number }

func (w *world) issue(_ context.Context, current *pair, csr []byte) ([]byte, error) {
	w.step("issuer asked")
	block, _ := pem.Decode(csr)
	request, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || request.CheckSignature() != nil {
		w.t.Fatal("unusable CSR")
	}
	w.requests[string(request.RawSubjectPublicKeyInfo)]++
	if w.issuerDown {
		return nil, errors.New("issuer unavailable")
	}
	if w.requests[string(request.RawSubjectPublicKeyInfo)] < w.approvals {
		return nil, errors.New("waiting for an approval")
	}
	if !w.lateIssue && !w.real.Before(current.leaf.NotAfter) {
		return nil, errors.New("the client certificate has expired")
	}
	template := &x509.Certificate{RawSubject: request.RawSubject, DNSNames: request.DNSNames, URIs: request.URIs, NotBefore: w.real.Add(-time.Minute), NotAfter: w.real.Add(lifetime)}
	if w.spoil != nil {
		w.spoil(template)
	}
	signer := w.ca
	if w.signer != nil {
		signer = w.signer
	}
	chain := signer.Sign(w.t, template, request.PublicKey)
	w.issued++
	w.step("issuer answered")
	return chain, nil
}

func (w *world) reload(_ context.Context, p *pair) error {
	w.step("reload started")
	w.reloads++
	defer w.step("reload finished")
	if w.deaf {
		return nil
	}
	w.start()
	if w.app == nil && w.mute {
		w.unnoticed = true
		return nil
	} else if w.app == nil {
		return errors.New("the application did not start")
	}
	if serial(w.app) != serial(p) {
		w.t.Fatal("the application loaded another pair than the one the run reported")
	}
	if w.clumsy {
		return errors.New("did not finish in time")
	}
	return nil
}

// start lets the application read the pair, as at boot.
func (w *world) start() {
	w.app, w.opened = w.current(), true
	if w.breaks != nil && w.breaks(w.app.leaf) {
		w.app = nil
	}
	w.online, w.unnoticed = false, w.unnoticed && w.app == nil
	w.working()
}

func (w *world) health(context.Context, *pair) error {
	defer w.step("health answered")
	if w.sick || !w.working() {
		return errors.New("unhealthy")
	}
	return nil
}

// working reports whether the application is connected. A session that is open ends
// only with a restart or an outage of the endpoint, not with the certificate.
func (w *world) working() bool {
	w.online = w.app != nil && !w.endpointDown && (w.online || w.accepts(w.app.leaf))
	return w.online
}

// current returns the pair that current points to. It is never half-written.
func (w *world) current() *pair {
	w.t.Helper()
	p, err := readPair(w.r.store.path("current", certName), w.r.store.path("current", keyName))
	if err != nil {
		w.t.Fatalf("current does not hold a usable pair: %v", err)
	}
	return p
}

func (w *world) state() *state {
	w.t.Helper()
	s, _, err := w.r.store.load()
	if err != nil {
		w.t.Fatal(err)
	}
	return s
}

// pair writes a new working pair to files outside the managed directory.
func (w *world) pair(name string) (certificate, key string) {
	w.t.Helper()
	chain, keyPEM := w.ca.Pair(w.t, name, w.real.Add(-time.Minute), w.real.Add(lifetime))
	dir := w.t.TempDir()
	certificate, key = filepath.Join(dir, "client.crt"), filepath.Join(dir, "client.pem")
	for path, data := range map[string][]byte{certificate: chain, key: keyPEM} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			w.t.Fatal(err)
		}
	}
	return certificate, key
}

// adopt manages a new working pair and lets the application use it.
func (w *world) adopt() {
	w.t.Helper()
	report, err := w.r.Adopt(w.pair("gateway"))
	if err != nil || report.Result != "adopted" || report.Verified {
		w.t.Fatalf("adoption: %+v, %v", report, err)
	}
	w.start()
}

// adopted returns a device that has completed its first rotation and whose
// certificate is due for the next one.
func adopted(t testing.TB) *world {
	t.Helper()
	w := newWorld(t)
	w.prepareRotation()
	return w
}

func (w *world) prepareRotation() {
	t := w.t
	t.Helper()
	w.adopt()
	if report, err := w.r.Run(true); err != nil || report.Result != "rotated" {
		t.Fatalf("first rotation: %+v, %v", report, err)
	}
	w.real = w.real.Add(lifetime * 7 / 10)
	w.steps, w.reloads, w.issued = nil, 0, 0
}

// snapshot describes every file with its content, permissions and change time.
func (w *world) snapshot() map[string]string {
	w.t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(w.r.store.dir, func(path string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		entry := fmt.Sprint(info.Mode(), info.ModTime().UnixNano())
		if info.Mode().IsRegular() {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			entry += string(data)
		}
		files[path] = entry
		return nil
	})
	if err != nil {
		w.t.Fatal(err)
	}
	return files
}

func named(name string) func(*x509.Certificate) {
	return func(c *x509.Certificate) { c.RawSubject, c.Subject = nil, pkix.Name{CommonName: name} }
}
