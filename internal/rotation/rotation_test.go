// SPDX-License-Identifier: Apache-2.0

package rotation

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/knowndevice/knowndevice/internal/testpki"
)

func TestRotationReplacesThePairAndKeepsThePreviousOne(t *testing.T) {
	w := newWorld(t)
	w.adopt()
	first := serial(w.app)
	// Until a rotation has been seen to work, every run asks for a person.
	if report, err := w.r.Run(false); report.Result != "idle" || !errors.Is(err, ErrAttention) {
		t.Fatalf("run before the rehearsal: %+v, %v", report, err)
	}
	report, err := w.r.Run(true)
	if err != nil || report.Result != "rotated" || !report.Verified || len(report.Problems) != 0 {
		t.Fatalf("rehearsal: %+v, %v", report, err)
	}
	if serial(w.app) == first || serial(w.app) != report.Serial || !w.working() {
		t.Fatal("the application does not use the new pair")
	}
	if s := w.state(); s.Confirmed != 2 || s.Previous != 1 {
		t.Fatalf("state %+v", s)
	}
	if p, err := w.r.store.pair(1); err != nil || serial(p) != first {
		t.Fatalf("the previous pair is gone: %v", err)
	}

	before := w.snapshot()
	for range 3 {
		if report, err := w.r.Run(false); err != nil || report.Result != "idle" {
			t.Fatalf("run without work: %+v, %v", report, err)
		}
	}
	if _, err := w.r.Status(); err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(before, w.snapshot()) {
		t.Fatal("a run without work changed files")
	}

	w.real = report.Due
	if report, err = w.r.Run(false); err != nil || report.Result != "rotated" || report.Generation != 3 {
		t.Fatalf("due rotation: %+v, %v", report, err)
	}
	if found, err := w.r.store.generations(); err != nil || !slices.Equal(found, []uint64{2, 3}) {
		t.Fatalf("generations %v, %v", found, err)
	}
	if w.reloads != 2 || w.issued != 2 {
		t.Fatalf("%d reloads and %d certificates for two rotations", w.reloads, w.issued)
	}
}

func TestGroupReadsOnlyTheCurrentPair(t *testing.T) {
	w := newWorld(t)
	w.r.store.gid = os.Getgid()
	modes := func(paths ...string) (found []fs.FileMode) {
		for _, path := range paths {
			info, err := os.Stat(w.r.store.path(path))
			if err != nil {
				t.Fatal(err)
			}
			found = append(found, info.Mode().Perm())
		}
		return found
	}
	w.adopt()
	shared := []fs.FileMode{0o710, 0o710, 0o750, 0o640, 0o640, 0o600}
	if found := modes("", "generations", "generations/1", "generations/1/key.pem", "generations/1/cert.pem", "state.json"); !slices.Equal(found, shared) {
		t.Fatalf("modes after adoption: %o", found)
	}
	w.refuses = func(c *x509.Certificate) bool { return serial(&pair{leaf: c}) != serial(w.app) }
	if _, err := w.r.Run(true); !errors.Is(err, ErrAttention) {
		t.Fatal(err)
	}
	if found := modes("generations/2", "generations/2/key.pem", "generations/2/cert.pem"); !slices.Equal(found, []fs.FileMode{0o700, 0o600, 0o600}) {
		t.Fatalf("modes before the switch: %o", found)
	}
	w.refuses = nil
	if _, err := w.r.Run(false); err != nil {
		t.Fatal(err)
	}
	if found := modes("", "generations", "generations/2", "generations/2/key.pem", "generations/2/cert.pem", "state.json"); !slices.Equal(found, shared) {
		t.Fatalf("modes after the switch: %o", found)
	}
}

// newest refuses or breaks everything except the pair that works at the moment.
func newest(w *world) func(*x509.Certificate) bool {
	known := serial(w.app)
	return func(c *x509.Certificate) bool { return serial(&pair{leaf: c}) != known }
}

func TestAnUnprovenPairNeverBecomesCurrent(t *testing.T) {
	foreign := testpki.New(t, "another CA")
	for name, test := range map[string]struct {
		fault   func(*world)
		problem string
		paused  bool
	}{
		"issuer unavailable": {func(w *world) { w.issuerDown = true }, "no new certificate: issuer unavailable", false},
		"other subject":      {func(w *world) { w.spoil = named("other") }, `subject "CN=other" instead of "CN=gateway"`, true},
		"other names":        {func(w *world) { w.spoil = func(c *x509.Certificate) { c.DNSNames = []string{"other"} } }, "other subject alternative names", true},
		"no later expiry":    {func(w *world) { w.spoil = func(c *x509.Certificate) { c.NotAfter = w.app.leaf.NotAfter } }, "not later than the current one", true},
		"not for clients": {func(w *world) {
			w.spoil = func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} }
		}, "incompatible key usage", true},
		"unknown issuer":       {func(w *world) { w.signer = foreign }, "certificate signed by unknown authority", true},
		"refused by endpoint":  {func(w *world) { w.refuses = newest(w) }, "accepts the current certificate but not the new one: remote error", false},
		"endpoint unavailable": {func(w *world) { w.endpointDown = true }, "accepts neither certificate; it may be unavailable: connect", false},
	} {
		t.Run(name, func(t *testing.T) {
			w := adopted(t)
			working := serial(w.app)
			test.fault(w)
			report, err := w.r.Run(false)
			if !errors.Is(err, ErrAttention) || report.Result != "not-rotated" || !strings.Contains(join(report.Problems), test.problem) {
				t.Fatalf("report %+v, %v", report, err)
			}
			if serial(w.current()) != working || w.reloads != 0 {
				t.Fatal("the application was touched")
			}
			if test.paused != strings.Contains(join(report.Problems), "next attempt after") {
				t.Fatalf("pause: %v", report.Problems)
			}
			if _, err := w.r.Status(); !errors.Is(err, ErrAttention) {
				t.Fatalf("status hides the problem: %v", err)
			}
			w.issuerDown, w.endpointDown, w.spoil, w.signer, w.refuses = false, false, nil, nil, nil
			if test.paused {
				if report, _ := w.r.Run(false); report.Result != "not-rotated" || w.issued != 1 {
					t.Fatalf("no pause: %+v", report)
				}
				w.real = w.real.Add(day)
			}
			if report, err := w.r.Run(false); err != nil || report.Result != "rotated" {
				t.Fatalf("after the fault: %+v, %v", report, err)
			}
		})
	}
}

func TestRepeatedRequestsKeepTheKeyUntilItIsStale(t *testing.T) {
	w := adopted(t)
	w.issuerDown = true
	patience := lifetime / 3 / 4
	for range 5 {
		_, _ = w.r.Run(false)
		w.real = w.real.Add(patience / 6)
	}
	if len(w.requests) != 2 { // one from the first rotation
		t.Fatalf("%d keys within the waiting time", len(w.requests)-1)
	}
	w.real = w.real.Add(patience)
	_, _ = w.r.Run(false)
	if len(w.requests) != 3 {
		t.Fatalf("%d keys after the waiting time", len(w.requests)-1)
	}
}

func TestRefusedCandidateIsReplacedLaterOrOnRequest(t *testing.T) {
	w := adopted(t)
	w.refuses = newest(w)
	for range 5 {
		_, _ = w.r.Run(false)
		w.real = w.real.Add(time.Hour)
	}
	if w.issued != 1 {
		t.Fatalf("%d certificates for one refused candidate", w.issued)
	}
	if _, _ = w.r.Run(true); w.issued != 2 {
		t.Fatalf("a requested run left %d certificates", w.issued)
	}
	w.real = w.real.Add(lifetime/3/4 + time.Minute)
	if _, _ = w.r.Run(false); w.issued != 3 {
		t.Fatalf("%d certificates after the waiting time", w.issued)
	}
	// Shortly before the expiry the candidate stays, because it may be the last one.
	w.real = w.app.leaf.NotAfter.Add(-time.Hour)
	if _, _ = w.r.Run(false); w.issued != 3 {
		t.Fatalf("%d certificates shortly before the expiry", w.issued)
	}
}

func TestFailuresThatSwitchBack(t *testing.T) {
	for name, fault := range map[string]func(*world){
		"reload fails":                        func(w *world) { w.breaks = newest(w) },
		"reload fails without health command": func(w *world) { w.breaks, w.r.health = newest(w), nil },
		"health fails after the switch": func(w *world) {
			known := serial(w.app)
			w.r.reload = nil
			w.r.health = func(context.Context, *pair) error {
				if serial(w.current()) != known {
					return errors.New("unhealthy")
				}
				return nil
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := adopted(t)
			working := serial(w.app)
			fault(w)
			for cycle := 1; cycle <= 3; cycle++ {
				report, err := w.r.Run(false)
				if !errors.Is(err, ErrAttention) || !strings.Contains(join(report.Problems), "switched back: ") {
					t.Fatalf("cycle %d: %+v, %v", cycle, report, err)
				}
				if serial(w.current()) != working || !w.working() || w.state().Attempt.Reloads != 2*cycle {
					t.Fatalf("cycle %d did not restore the pair: %+v", cycle, w.state().Attempt)
				}
				switches := w.state().Attempt.Reloads
				if report, err := w.r.Run(false); !errors.Is(err, ErrAttention) || w.state().Attempt.Reloads != switches {
					t.Fatalf("no pause after cycle %d: %+v, %v", cycle, report, err)
				}
				w.real = w.real.Add(day)
			}
			report, err := w.r.Run(false)
			if !errors.Is(err, ErrAttention) || !strings.Contains(join(report.Problems), "no further attempt before the certificate expires") || w.state().Attempt.Reloads != reloadLimit {
				t.Fatalf("no limit: %+v, %v", report, err)
			}
			if w.issued != 1 {
				t.Fatalf("%d certificates for one candidate", w.issued)
			}
			// A person can allow a new series.
			if _, err := w.r.Run(true); !errors.Is(err, ErrAttention) || w.state().Attempt.Reloads != 2 {
				t.Fatalf("no new series: %+v, %v", w.state().Attempt, err)
			}
			// An expired pair is worth nothing, so the stored one takes over and stays.
			w.real = w.current().leaf.NotAfter
			report, err = w.r.Run(false)
			if !errors.Is(err, ErrAttention) || report.Result != "rotated" || report.Verified || serial(w.current()) == working {
				t.Fatalf("after the expiry: %+v, %v", report, err)
			}
		})
	}
}

func TestResumedSwitchAsksTheEndpointAgain(t *testing.T) {
	interrupted := func() *world {
		w := adopted(t)
		w.r.health = nil
		w.crash = func(step string) bool { return step == "link durable" }
		w.survive(func() { _, _ = w.r.Run(false) })
		w.crash = nil
		return w
	}
	w := interrupted()
	working := serial(w.app)
	w.refuses = newest(w)
	if report, err := w.r.Run(false); !errors.Is(err, ErrAttention) || serial(w.current()) != working || !strings.Contains(join(report.Problems), "switched back: the endpoint accepts the current certificate but not the new one") {
		t.Fatalf("a pair that is refused now: %+v, %v", report, err)
	}
	w = interrupted()
	w.endpointDown = true
	if report, err := w.r.Run(false); !errors.Is(err, ErrAttention) || w.reloads != 0 || !strings.Contains(join(report.Problems), "may be unavailable") {
		t.Fatalf("no endpoint: %+v, %v", report, err)
	}
	w.endpointDown = false
	if report, err := w.r.Run(false); err != nil || report.Result != "rotated" {
		t.Fatalf("endpoint is back: %+v, %v", report, err)
	}
	w = interrupted()
	must(t, os.WriteFile(w.r.store.generation(3, certName), nil, 0o600))
	if report, err := w.r.Run(false); !errors.Is(err, ErrAttention) || !strings.Contains(join(report.Problems), "switched back: ") || !w.working() {
		t.Fatalf("damaged new pair: %+v, %v", report, err)
	}
}

func TestMissingConfirmationKeepsTheNewPair(t *testing.T) {
	for name, test := range map[string]struct {
		fault   func(*world)
		problem string
	}{
		"application ignores the reload": {func(w *world) { w.deaf, w.r.health = true, nil }, "no process opened the new key after the switch"},
		"unhealthy before and after":     {func(w *world) { w.sick = true }, "the health command fails: unhealthy"},
		"key cannot be observed": {func(w *world) {
			w.r.health = nil
			w.r.watch = func(string, string) (func(time.Duration) bool, error) { return nil, errors.New("no inotify") }
		}, "whether a process opened the new key could not be observed"},
	} {
		t.Run(name, func(t *testing.T) {
			w := adopted(t)
			working := serial(w.app)
			test.fault(w)
			report, err := w.r.Run(false)
			if !errors.Is(err, ErrAttention) || report.Result != "rotated" || report.Verified || !strings.Contains(join(report.Problems), test.problem) {
				t.Fatalf("report %+v, %v", report, err)
			}
			if serial(w.current()) == working || w.reloads != 1 {
				t.Fatal("the new pair was not kept")
			}
			// The warning stays until a rotation is seen to work.
			if _, err := w.r.Run(false); !errors.Is(err, ErrAttention) {
				t.Fatalf("the next run hides the warning: %v", err)
			}
			w.deaf, w.sick, w.r.health = false, false, w.health
			w.r.watch = func(string, string) (func(time.Duration) bool, error) {
				return func(time.Duration) bool { return true }, nil
			}
			w.start()
			if report, err := w.r.Run(true); err != nil || !report.Verified {
				t.Fatalf("the warning cannot be cleared: %+v, %v", report, err)
			}
		})
	}
}

func TestWithoutAReloadTheApplicationHasToNotice(t *testing.T) {
	for _, attentive := range []bool{true, false} {
		w := adopted(t)
		w.r.reload, w.attentive = nil, attentive
		report, err := w.r.Run(false)
		// The old session stays healthy, so the health command cannot tell.
		if report.Result != "rotated" || report.Verified != attentive || (err == nil) != attentive {
			t.Fatalf("attentive %t: %+v, %v", attentive, report, err)
		}
		if !attentive && !strings.Contains(join(report.Problems), "no process opened the new key") {
			t.Fatalf("problems %v", report.Problems)
		}
	}
}

// only matches the certificate that the application uses now.
func only(p *pair) func(*x509.Certificate) bool {
	number := serial(p)
	return func(c *x509.Certificate) bool { return serial(&pair{leaf: c}) == number }
}

func TestThereIsNoWayBackToARefusedPair(t *testing.T) {
	for name, fault := range map[string]func(*world){
		"failed reload": func(w *world) { w.clumsy = true },
		"failed health": func(w *world) {
			old := serial(w.app)
			w.r.health = func(context.Context, *pair) error {
				if serial(w.app) != old {
					return errors.New("not yet")
				}
				return nil
			}
		},
	} {
		w := adopted(t)
		old := serial(w.app)
		w.refuses = only(w.app) // its session stays open
		fault(w)
		report, err := w.r.Run(false)
		if !errors.Is(err, ErrAttention) || report.Result != "rotated" || report.Verified || serial(w.app) == old || !w.working() || !strings.Contains(join(report.Problems), "there is no way back") {
			t.Fatalf("%s: %+v, %v, working %t", name, report, err, w.working())
		}
	}
}

func TestAPauseEndsWhenOnlyTheStoredPairWorks(t *testing.T) {
	for _, switches := range []int{1, reloadLimit / 2} {
		w := adopted(t)
		w.breaks = newest(w)
		for range switches {
			run(w)
			w.real = w.real.Add(25 * time.Hour)
		}
		s := w.state()
		if exhausted(s.Attempt) != (switches > 1) || w.reloads != 2*switches {
			t.Fatalf("%d reloads, %+v", w.reloads, s.Attempt)
		}
		if run(w); switches == 1 {
			s = w.state() // the pause starts again
		}
		w.breaks, w.refuses = nil, only(w.app)
		w.real = w.real.Add(time.Hour)
		if report, err := w.r.Run(false); err != nil || report.Result != "rotated" || !w.working() {
			t.Fatalf("after %d switches: %+v, %v", s.Attempt.Reloads, report, err)
		}
	}
}

func TestAnOpenEndpointStaysADoubtAfterACrash(t *testing.T) {
	w := adopted(t)
	w.refuses, w.anybody, w.optional = only(w.app), true, true
	w.crash = func(step string) bool { return step == "reload started" }
	w.survive(func() { run(w) })
	w.crash = nil
	if report, err := w.r.Run(false); !errors.Is(err, ErrAttention) || report.Result != "rotated" || report.Verified || !strings.Contains(join(report.Problems), acceptsAll) {
		t.Fatalf("report %+v, %v", report, err)
	}
}

func TestAPendingRequestSurvivesTheExpiry(t *testing.T) {
	w := adopted(t)
	w.refuses = newest(w)
	run(w)
	refused, err := w.r.store.pair(3)
	must(t, err)
	w.refuses, w.approvals, w.lateIssue = only(refused), 6, true
	_, _ = w.r.Run(true)
	keys := len(w.requests)
	w.real = w.current().leaf.NotAfter
	for range 5 {
		run(w)
		w.real = w.real.Add(time.Hour)
	}
	if s := w.state(); s.Attempt != nil || s.Confirmed != 4 || len(w.requests) != keys || !w.working() {
		t.Fatalf("%d more keys, %+v", len(w.requests)-keys, s)
	}
}

func TestAnInterruptedReturnGoesForwardIfOnlyTheNewPairWorks(t *testing.T) {
	w := adopted(t)
	w.crash = func(step string) bool { return step == "link durable" }
	w.survive(func() { run(w) })
	w.refuses = newest(w)
	w.crash = func(step string) bool { return step == "state.json durable" }
	w.survive(func() { run(w) })
	w.crash, w.refuses, w.real = nil, nil, w.app.leaf.NotAfter
	if s := w.state(); !s.Attempt.Returning {
		t.Fatalf("attempt %+v", s.Attempt)
	}
	if report, err := w.r.Run(false); err != nil || report.Generation != 3 || !w.working() {
		t.Fatalf("report %+v, %v", report, err)
	}
}

func TestReportsAfterInterruptions(t *testing.T) {
	says := func(w *world, act func() (Report, error), text string) {
		t.Helper()
		if report, err := act(); !errors.Is(err, ErrAttention) || !strings.Contains(join(report.Problems), text) {
			t.Errorf("no %q in %+v, %v", text, report, err)
		}
	}
	w := adopted(t)
	w.breaks = newest(w)
	for range 2 {
		run(w)
		w.real = w.real.Add(25 * time.Hour)
	}
	w.crash = crashAtSecond("reload started")
	w.survive(func() { run(w) })
	w.crash = func(step string) bool { return step == "reload started" }
	for range 2 {
		w.survive(func() { run(w) })
	}
	w.crash = nil
	says(w, func() (Report, error) { return w.r.Run(false) }, "the application was not reloaded with the previous pair")

	w = adopted(t)
	w.crash = func(step string) bool { return step == "state.json durable" && w.state().Attempt.Reserved }
	for range reloadLimit {
		w.survive(func() { run(w) })
	}
	w.crash = nil
	says(w, func() (Report, error) { return w.r.Run(false) }, "too many runs have ended during a switch; no further attempt")

	w = adopted(t)
	w.issuerDown = true
	run(w)
	says(w, w.r.Status, "no new certificate")
	w.issuerDown = false
	w.crash = func(step string) bool { return step == "reload started" }
	w.survive(func() { run(w) })
	if report, err := w.r.Status(); err != nil || report.Verified {
		t.Errorf("status during a switch: %+v, %v", report, err)
	}
}

func TestAnEndpointWithoutClientCertificatesProvesNothing(t *testing.T) {
	w := adopted(t)
	working := serial(w.app)
	w.anybody = true
	report, err := w.r.Run(false)
	if !errors.Is(err, ErrAttention) || serial(w.current()) != working || !strings.Contains(join(report.Problems), "also accepts a client without a certificate") {
		t.Fatalf("report %+v, %v", report, err)
	}
	for lost := 1; lost <= 4; lost++ {
		w.lose(lost)
		if _, err := w.r.Adopt(w.pair("gateway")); err == nil || !strings.Contains(err.Error(), acceptsAll) {
			t.Fatalf("adoption with the lost connection %d: %v", lost, err)
		}
	}
	w.anybody, w.lost = false, 0
	if report, err := w.r.Run(false); err != nil || report.Result != "rotated" {
		t.Fatalf("report %+v, %v", report, err)
	}
}

func TestReplacedCandidateStaysUntilItsSuccessorArrives(t *testing.T) {
	for _, skew := range []time.Duration{0, 100 * day} { // the stored pair looks expired as well
		w := adopted(t)
		w.refuses = newest(w)
		run(w)
		w.issuerDown = true
		for range 2 {
			if _, err := w.r.Run(true); !errors.Is(err, ErrAttention) || len(w.requests) != 3 {
				t.Fatalf("%d keys, %v", len(w.requests)-1, err)
			}
		}
		w.real, w.refuses, w.skew = w.current().leaf.NotAfter, nil, skew
		if report, _ := w.r.Run(false); report.Result != "rotated" || report.Generation != 3 || !report.Verified || !w.working() {
			t.Fatalf("the stored pair was not used: %+v", report)
		}
	}

	// The current pair has expired, and the endpoint refuses the stored one. A person can
	// still ask for another certificate.
	w := adopted(t)
	w.refuses = newest(w)
	run(w)
	stored, err := w.r.store.pair(3)
	must(t, err)
	w.real, w.refuses, w.lateIssue = w.current().leaf.NotAfter, only(stored), true
	if run(w); w.issued != 1 {
		t.Fatalf("%d certificates without a request by a person", w.issued)
	}
	if report, err := w.r.Run(true); err != nil || report.Generation != 4 || !w.working() {
		t.Fatalf("the refused pair was not replaced: %+v, %v", report, err)
	}

	w = adopted(t)
	w.refuses = newest(w)
	run(w)
	if _, _ = w.r.Run(true); w.issued != 2 {
		t.Fatalf("%d certificates", w.issued)
	}
	if found, err := w.r.store.generations(); err != nil || !slices.Equal(found, []uint64{1, 2, 3, 4}) {
		t.Fatalf("generations %v, %v", found, err)
	}
	_, _ = w.r.Run(false)
	if found, err := w.r.store.generations(); err != nil || !slices.Equal(found, []uint64{1, 2, 4}) {
		t.Fatalf("the replaced candidate was not removed: %v, %v", found, err)
	}
}

func TestChangedGroupStopsARun(t *testing.T) {
	w := adopted(t)
	w.r.store.gid = os.Getgid()
	before := w.snapshot()
	for _, act := range []func() (Report, error){func() (Report, error) { return w.r.Run(true) }, w.r.Status} {
		if report, err := act(); !errors.Is(err, ErrAttention) || !strings.Contains(join(report.Problems), "the group in the configuration") {
			t.Fatalf("report %+v, %v", report, err)
		}
	}
	if !maps.Equal(before, w.snapshot()) {
		t.Fatal("files were changed")
	}
	if _, err := w.r.Adopt(w.r.store.path("current", certName), w.r.store.path("current", keyName)); err != nil {
		t.Fatal(err)
	}
	if report, err := w.r.Run(true); err != nil || report.Result != "rotated" {
		t.Fatalf("after the adoption: %+v, %v", report, err)
	}
	w.r.store.gid = -1
	if _, err := w.r.Run(true); !errors.Is(err, ErrAttention) {
		t.Fatalf("removed group: %v", err)
	}
}

func TestAFullDiskNeverTakesTheApplicationOffline(t *testing.T) {
	for _, broken := range []bool{false, true} {
		for room := range 12 {
			w := adopted(t)
			if broken {
				w.breaks = newest(w)
			}
			w.room = room
			old := serial(w.app)
			_, err := w.r.Run(false)
			if !w.working() || serial(w.app) != serial(w.current()) {
				t.Fatalf("room for %d files, broken %t: application offline, %v", room, broken, err)
			}
			if serial(w.app) != old {
				w.refuses = func(c *x509.Certificate) bool { return fmt.Sprintf("%X", c.SerialNumber) == old }
			}
			w.room = 0
			reloads, issued := w.reloads, w.issued
			for range 5 {
				w.real = w.real.Add(time.Hour)
				run(w)
			}
			if !w.working() || w.reloads > reloads+1 || w.issued != issued {
				t.Fatalf("room for %d files, broken %t: working %t, %d more reloads, %d more certificates", room, broken, w.working(), w.reloads-reloads, w.issued-issued)
			}
			w.room, w.breaks = -1, nil
			// The first run may have to finish a way back.
			for range 2 {
				w.real = w.real.Add(2 * day)
				run(w)
			}
			if s := w.state(); s.Attempt != nil || s.Unverified != "" || s.Confirmed < 3 || !w.working() {
				t.Fatalf("room for %d files, broken %t: %+v", room, broken, s)
			}
			for _, name := range []string{newLink, backLink} {
				if _, err := os.Lstat(w.r.store.path(name)); !errors.Is(err, fs.ErrNotExist) {
					t.Fatalf("room for %d files, broken %t: %s is left: %v", room, broken, name, err)
				}
			}
		}
	}
}

// The stored pair takes over as soon as the endpoint accepts it, but never before. That
// holds as well if a wrong clock lets both pairs look expired.
func TestAnExpiredPairWaitsForTheEndpoint(t *testing.T) {
	for _, switched := range []bool{false, true} {
		for _, skew := range []time.Duration{0, 100 * day} {
			w := adopted(t)
			if w.endpointDown = !switched; switched {
				w.crash = func(step string) bool { return step == "link durable" }
			}
			w.survive(func() { run(w) })
			link, err := w.r.store.current()
			must(t, err)
			w.crash, w.endpointDown, w.lateIssue, w.real, w.skew = nil, true, true, w.r.expiry(t), skew
			for range 3 {
				report, err := w.r.Run(false)
				if now, _ := w.r.store.current(); !errors.Is(err, ErrExpired) || now != link || w.reloads != 0 || !strings.Contains(join(report.Problems), "may be unavailable") {
					t.Fatalf("switched %t, skew %s, without an answer: %+v, %v", switched, skew, report, err)
				}
				w.real = w.real.Add(time.Hour)
			}
			w.endpointDown = false
			if report, err := w.r.Run(false); (err == nil) != (skew == 0) || !report.Verified || report.Generation != 3 || !w.working() || w.issued != 1 {
				t.Fatalf("switched %t, skew %s: %+v, %v", switched, skew, report, err)
			}
		}
	}
}

// The way back is recorded and the link has moved, but now only the new pair works,
// and it looks expired.
func TestAnInterruptedReturnWithAWrongClock(t *testing.T) {
	w := adopted(t)
	w.breaks = newest(w)
	moves := 0
	w.crash = func(step string) bool {
		if step == "link durable" {
			moves++
		}
		return moves == 2
	}
	w.survive(func() { run(w) })
	w.crash, w.breaks, w.refuses, w.skew = nil, nil, only(w.current()), 100*day
	if link, err := w.r.store.current(); err != nil || link != 2 || !w.state().Attempt.Returning {
		t.Fatalf("current is %d, attempt %+v, %v", link, w.state().Attempt, err)
	}
	if report, err := w.r.Run(false); !errors.Is(err, ErrExpired) || report.Generation != 3 || !report.Verified || !w.working() || w.issued != 1 {
		t.Fatalf("report %+v, %v", report, err)
	}
}

func TestExpiredPairWithoutACandidate(t *testing.T) {
	w := adopted(t)
	w.issuerDown = true
	_, _ = w.r.Run(false)
	w.real = w.current().leaf.NotAfter.Add(day)
	w.issuerDown = false
	report, err := w.r.Run(false)
	if !errors.Is(err, ErrExpired) || !strings.Contains(join(report.Problems), "enroll the device again") {
		t.Fatalf("report %+v, %v", report, err)
	}
	w.lateIssue = true
	if report, err := w.r.Run(false); err != nil || report.Result != "rotated" || !w.working() {
		t.Fatalf("an issuer that helps after the expiry was not used: %+v, %v", report, err)
	}
}

func TestExpiredCandidateDoesNotBlockTheIssuer(t *testing.T) {
	for _, switched := range []bool{false, true} {
		w := adopted(t)
		if w.endpointDown = !switched; switched {
			w.crash = func(step string) bool { return step == "link durable" }
		}
		w.survive(func() { run(w) })
		w.crash, w.real = nil, w.real.Add(2*lifetime)
		w.endpointDown, w.lateIssue = false, true
		if switched {
			if report, err := w.r.Run(false); !errors.Is(err, ErrExpired) || !strings.Contains(join(report.Problems), "switched back: "+expiredBoth) {
				t.Fatalf("report %+v, %v", report, err)
			}
		}
		if report, err := w.r.Run(false); err != nil || report.Result != "rotated" || !w.working() {
			t.Fatalf("switched %t: %+v, %v", switched, report, err)
		}
	}
}

func TestWrongClockKeepsAWorkingPair(t *testing.T) {
	t.Run("far ahead", func(t *testing.T) {
		w := adopted(t)
		w.refuses = newest(w)
		w.skew = 10 * lifetime
		working := serial(w.app)
		report, err := w.r.Run(false)
		if !errors.Is(err, ErrExpired) || serial(w.current()) != working || w.reloads != 0 {
			t.Fatalf("the clock alone removed a working pair: %+v, %v", report, err)
		}
		w.skew, w.refuses = 0, nil
		if report, err := w.r.Run(false); err != nil || report.Result != "rotated" {
			t.Fatalf("after the correction: %+v, %v", report, err)
		}
	})
	t.Run("beyond the certificate of the endpoint", func(t *testing.T) {
		w := adopted(t)
		w.breaks = newest(w)
		run(w)
		working := serial(w.app)
		// The old pair looks expired, the stored one does not.
		w.skew, w.serverTime = 60*day, 50*day
		for range 3 {
			w.real = w.real.Add(day)
			if report, err := w.r.Run(true); !errors.Is(err, ErrExpired) || serial(w.current()) != working || w.reloads != 2 || !strings.Contains(join(report.Problems), "the server certificate and the device clock disagree") {
				t.Fatalf("report %+v, %v, %d reloads", report, err, w.reloads)
			}
		}
	})
	t.Run("without the endpoint", func(t *testing.T) {
		for name, prepare := range map[string]func(*world){
			"new pair":        func(*world) {},
			"unasked pair":    func(w *world) { w.endpointDown = true; run(w) },
			"refused pair":    func(w *world) { w.refuses = newest(w); run(w) },
			"pending request": func(w *world) { w.issuerDown = true; run(w) },
			"replaced pair": func(w *world) {
				w.refuses = newest(w)
				run(w)
				w.issuerDown = true
				_, _ = w.r.Run(true)
			},
		} {
			w := adopted(t)
			working := serial(w.app)
			prepare(w)
			w.skew, w.endpointDown = 60*day, true
			for range 3 {
				w.real = w.real.Add(time.Hour)
				if _, err := w.r.Run(false); !errors.Is(err, ErrExpired) || serial(w.current()) != working || w.reloads != 0 {
					t.Fatalf("%s: %v, %d reloads", name, err, w.reloads)
				}
			}
			w.skew, w.endpointDown, w.issuerDown, w.refuses = 0, false, false, nil
			if report, err := w.r.Run(false); err != nil || report.Result != "rotated" {
				t.Fatalf("%s: %+v, %v", name, report, err)
			}
		}
	})
	t.Run("during the way back from a refused pair", func(t *testing.T) {
		w := adopted(t)
		working := serial(w.app)
		w.crash = func(step string) bool { return step == "link durable" }
		w.survive(func() { run(w) })
		w.refuses = newest(w)
		w.crash = func(step string) bool { return step == "state.json durable" }
		w.survive(func() { run(w) })
		w.crash, w.skew, w.endpointDown = nil, 60*day, true
		if s := w.state(); !s.Attempt.Returning || serial(w.current()) == working {
			t.Fatalf("attempt %+v", s.Attempt)
		}
		if run(w); w.reloads != 0 {
			t.Fatal("a reload without an answer")
		}
		w.endpointDown = false
		if run(w); serial(w.current()) != working || !w.working() {
			t.Fatal("the refused pair stayed current")
		}
	})
	t.Run("never set", func(t *testing.T) {
		w := adopted(t)
		w.skew = -40 * 365 * day
		before := w.snapshot()
		report, err := w.r.Run(true)
		if !errors.Is(err, ErrAttention) || !strings.Contains(join(report.Problems), "correct the clock") || !maps.Equal(before, w.snapshot()) {
			t.Fatalf("report %+v, %v", report, err)
		}
	})
	t.Run("pause from the future", func(t *testing.T) {
		w := adopted(t)
		w.breaks = newest(w)
		w.skew = 20 * day
		_, _ = w.r.Run(false)
		w.skew, w.breaks = 0, nil
		if report, err := w.r.Run(false); err != nil || report.Result != "rotated" {
			t.Fatalf("report %+v, %v", report, err)
		}
	})
}

func TestShortLivedAndMisconfiguredWindows(t *testing.T) {
	w := newWorld(t)
	p := func(lifetime time.Duration) *pair {
		return &pair{leaf: &x509.Certificate{NotBefore: w.real, NotAfter: w.real.Add(lifetime)}}
	}
	for _, test := range []struct{ setting, lifetime, window, pause time.Duration }{
		{0, 24 * time.Hour, 8 * time.Hour, 2 * time.Hour},
		{0, 90 * day, 30 * day, day},
		{10 * day, 90 * day, 10 * day, day},
		{365 * day, 90 * day, 60 * day, day},
	} {
		w.r.config.RenewBefore = Duration(test.setting)
		if window, pause := w.r.window(p(test.lifetime)), w.r.pause(p(test.lifetime)); window != test.window || pause != test.pause {
			t.Errorf("setting %s, lifetime %s: window %s, pause %s", test.setting, test.lifetime, window, pause)
		}
	}
}

func TestStatusNoticesAMissingTimer(t *testing.T) {
	w := adopted(t)
	w.real = w.current().leaf.NotAfter.Add(-lifetime / 3)
	if _, err := w.r.Status(); err != nil {
		t.Fatalf("due since a moment: %v", err)
	}
	w.real = w.real.Add(day + time.Hour)
	if report, err := w.r.Status(); !errors.Is(err, ErrAttention) || !strings.Contains(join(report.Problems), "check the timer") {
		t.Fatalf("report %+v, %v", report, err)
	}
	w.crash = func(step string) bool { return step == "issuer asked" }
	w.survive(func() { _, _ = w.r.Run(false) })
	w.crash = nil
	w.real = w.real.Add(day + time.Hour)
	if report, err := w.r.Status(); !errors.Is(err, ErrAttention) || !strings.Contains(join(report.Problems), "has not finished; check the timer") {
		t.Fatalf("report %+v, %v", report, err)
	}
}

func TestOnlyOneRunAtATime(t *testing.T) {
	w := adopted(t)
	release, err := w.r.store.lock()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.r.Run(false); !errors.Is(err, ErrBusy) {
		t.Fatalf("second run: %v", err)
	}
	if _, err := w.r.Adopt(w.pair("gateway")); !errors.Is(err, ErrBusy) {
		t.Fatalf("adoption during a run: %v", err)
	}
	if _, err := w.r.Status(); errors.Is(err, ErrBusy) {
		t.Fatal("status needs the lock")
	}
	release()
	if _, err := w.r.Run(false); err != nil {
		t.Fatal(err)
	}
}

func TestAdoptionRefusesWhatCannotRotate(t *testing.T) {
	for name, test := range map[string]struct {
		fault   func(*world)
		problem string
	}{
		"refused by the endpoint": {func(w *world) { w.refuses = func(*x509.Certificate) bool { return true } }, "does not accept this certificate"},
		"endpoint without client certificates": {func(w *world) {
			w.r.try = func(*tls.Certificate) error { return nil }
		}, "also accepts a client without a certificate"},
		"unknown issuer":   {func(w *world) { w.r.config.roots = testpki.New(t, "other").Roots }, "does not chain to the configured roots"},
		"expired":          {func(w *world) { w.skew = 2 * lifetime }, "the certificate has expired"},
		"used directory":   {func(w *world) { mustWrite(t, w.r.store.dir, "server.conf") }, "must be used for nothing else"},
		"unsafe directory": {func(w *world) { mustWrite(t, w.r.store.dir, "lock"); must(t, os.Chmod(w.r.store.dir, 0o777)) }, "writable by other users"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			certificate, key := w.pair("gateway")
			test.fault(w)
			if _, err := w.r.Adopt(certificate, key); err == nil || !strings.Contains(err.Error(), test.problem) {
				t.Fatalf("adoption: %v", err)
			}
			if _, err := os.Lstat(w.r.store.path("current")); !errors.Is(err, fs.ErrNotExist) {
				t.Fatal("the refused adoption left a current pair")
			}
		})
	}
}

func TestAdoptionFollowsNobodyElse(t *testing.T) {
	w := newWorld(t)
	certificate, key := w.pair("gateway")
	dir := filepath.Dir(key)
	directory := func(name string, mode os.FileMode, owner int) string {
		path := filepath.Join(dir, name)
		must(t, os.Mkdir(path, 0o755))
		must(t, os.Chmod(path, mode))
		must(t, os.Chown(path, owner, -1))
		return path
	}
	link := func(dir string, owner int) string {
		path := filepath.Join(dir, "link")
		must(t, os.Symlink(key, path))
		must(t, os.Lchown(path, owner, -1))
		return path
	}
	pipe := filepath.Join(dir, "pipe")
	must(t, syscall.Mkfifo(pipe, 0o600))
	refused := map[string]string{
		pipe: "is not a regular file",
		dir:  "is not a regular file",
		link(directory("open", 0o777, os.Geteuid()), os.Geteuid()): "is writable by other users",
	}
	copied := ""
	if os.Geteuid() == 0 {
		foreign := directory("foreign", 0o755, 12345)
		refused[link(foreign, 12345)] = "belongs to another user"
		// The key belongs to the same user, who cannot reach it.
		hidden := filepath.Join(directory("hidden", 0o700, 0), "client.pem")
		must(t, os.Link(key, filepath.Join(dir, "spare")))
		must(t, os.WriteFile(hidden, nil, 0o600))
		must(t, os.Chown(hidden, 12345, -1))
		tempting := filepath.Join(foreign, "tempting")
		must(t, os.Symlink(hidden, tempting))
		must(t, os.Lchown(tempting, 12345, -1))
		refused[tempting] = "belongs to another user"
		// Linux itself may refuse to follow this one.
		refused[link(directory("shared", 0o777|os.ModeSticky, 0), 12345)] = ""
		data, err := os.ReadFile(key)
		must(t, err)
		copied = filepath.Join(foreign, "client.pem")
		must(t, os.WriteFile(copied, data, 0o600))
		must(t, os.Chown(copied, 12345, -1))
	}
	for path, problem := range refused {
		if _, err := w.r.Adopt(certificate, path); err == nil || !strings.Contains(err.Error(), problem) {
			t.Errorf("%s: %v", path, err)
		}
	}
	t.Chdir(dir)
	for _, path := range []string{filepath.Base(key), link(dir, os.Geteuid()), copied} {
		if path == "" {
			continue
		}
		if _, err := w.r.Adopt(filepath.Base(certificate), path); err != nil {
			t.Errorf("%s: %v", path, err)
		}
	}
}

// The owner of the source directory exchanges the key for a link while root checks it.
func TestASourceThatChangesDuringItsCheck(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	root := t.TempDir()
	hidden, source := filepath.Join(root, "hidden"), filepath.Join(root, "source")
	for dir, mode := range map[string]os.FileMode{hidden: 0o700, source: 0o755} {
		must(t, os.Mkdir(dir, mode))
	}
	must(t, os.Chown(source, 12345, -1))
	for _, dir := range []string{hidden, source} {
		must(t, os.WriteFile(filepath.Join(dir, "key"), []byte(filepath.Base(dir)), 0o600))
		must(t, os.Chown(filepath.Join(dir, "key"), 12345, -1))
	}
	path, own, link := filepath.Join(source, "client.key"), filepath.Join(source, "own"), filepath.Join(source, "link")
	exchange := func() {
		must(t, os.Link(filepath.Join(source, "key"), own))
		must(t, os.Rename(own, path))
		must(t, os.Symlink(filepath.Join(hidden, "key"), link))
		must(t, os.Lchown(link, 12345, -1))
		must(t, os.Rename(link, path))
	}
	exchange()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 20000 {
			exchange()
		}
	}()
	read := 0
	for running := true; running; {
		select {
		case <-done:
			running = false
		default:
		}
		if data, err := readSource(path); err == nil {
			if read++; string(data) != "source" {
				t.Fatalf("read %q after %d correct files", data, read)
			}
		}
	}
	if read == 0 {
		t.Fatal("the file was never read")
	}
}

func TestCreatingTheDirectoryFollowsNoLink(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	must(t, err)
	victim := filepath.Join(t.TempDir(), "victim")
	must(t, os.WriteFile(victim, nil, 0o600))
	w := newWorldIn(t, filepath.Join(root, "a", "b", "gateway"))
	w.observe = func(step string) {
		if step == "directory created" {
			must(t, os.Symlink(victim, filepath.Join(root, "a", "b")))
		}
	}
	_, err = w.r.Adopt(w.pair("gateway"))
	info, statErr := os.Stat(victim)
	must(t, statErr)
	if !errors.Is(err, fs.ErrExist) || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %04o of a file outside, %v", info.Mode().Perm(), err)
	}
}

func TestRunNeedsAnAdoptedDirectory(t *testing.T) {
	w := newWorld(t)
	if _, err := w.r.Run(false); !errors.Is(err, ErrNotAdopted) {
		t.Fatalf("missing directory: %v", err)
	}
	if _, err := w.r.Status(); !errors.Is(err, ErrNotAdopted) {
		t.Fatalf("status without a directory: %v", err)
	}
	w = adopted(t)
	for name, damage := range map[string]func(){
		"link removed": func() { must(t, os.Remove(w.r.store.path("current"))) },
		"unknown pair": func() { must(t, w.r.store.point(99)) },
	} {
		damage()
		if report, err := w.r.Run(true); !errors.Is(err, ErrAttention) || !strings.Contains(join(report.Problems), "repeat rotate adopt") {
			t.Fatalf("%s: %+v, %v", name, report, err)
		}
	}
	w.adopt()
	if _, err := w.r.Run(true); err != nil {
		t.Fatal(err)
	}
	must(t, os.WriteFile(w.r.store.path("state.json"), []byte(`{"schemaVersion":2}`), 0o600))
	if _, err := w.r.Run(true); !errors.Is(err, ErrStorage) || !strings.Contains(err.Error(), "repeat rotate adopt") {
		t.Fatalf("unknown state: %v", err)
	}
	w.adopt()
	must(t, os.WriteFile(w.r.store.generation(w.state().Confirmed, certName), nil, 0o600))
	if _, err := w.r.Run(true); !errors.Is(err, ErrStorage) || !strings.Contains(err.Error(), "repeat rotate adopt") {
		t.Fatalf("damaged pair: %v", err)
	}
	w.adopt()
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func mustWrite(t testing.TB, dir, name string) {
	t.Helper()
	must(t, os.MkdirAll(dir, 0o755))
	must(t, os.WriteFile(fmt.Sprintf("%s/%s", dir, name), nil, 0o600))
}

func TestGuideNamesRealProblems(t *testing.T) {
	guide, err := os.ReadFile("../../docs/rotation.md")
	must(t, err)
	_, table, found := strings.Cut(string(guide), "| `problems` contains |")
	if !found {
		t.Fatal("the guide has no table of problems")
	}
	source := ""
	for _, pattern := range []string{"*.go", "../endpoint/*.go"} {
		files, err := filepath.Glob(pattern)
		must(t, err)
		for _, file := range files {
			if !strings.HasSuffix(file, "_test.go") {
				data, err := os.ReadFile(file)
				must(t, err)
				source += string(data)
			}
		}
	}
	rows := 0
	for _, line := range strings.Split(table, "\n")[2:] {
		if !strings.HasPrefix(line, "| `") {
			break
		}
		rows++
		if text := strings.Split(line, "`")[1]; !strings.Contains(source, text) {
			t.Errorf("no problem contains %q", text)
		}
	}
	if rows < 10 {
		t.Errorf("only %d rows were read", rows)
	}
}
