// SPDX-License-Identifier: Apache-2.0

package rotation

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/knowndevice/knowndevice/internal/endpoint"
)

// situations are the states and answers in which a run decides something.
func situations() map[string]func(*world) {
	refusedBefore := func(w *world) {
		w.refuses = newest(w)
		run(w)
		w.refuses = nil
	}
	replaced := func(w *world) {
		refusedBefore(w)
		w.refuses, w.issuerDown = newest(w), true
		_, _ = w.r.Run(true)
		w.refuses = nil
	}
	interrupted := func(w *world) {
		w.crash = func(step string) bool { return step == "link durable" }
		w.survive(func() { run(w) })
		w.crash = nil
	}
	expire := func(w *world) { w.real = w.app.leaf.NotAfter }
	away := func(w *world) { w.real, w.lateIssue = w.real.Add(2*lifetime), true }
	return map[string]func(*world){
		"new pair":                              func(*world) {},
		"refused pair":                          func(w *world) { w.refuses = newest(w) },
		"endpoint for everybody":                func(w *world) { w.anybody = true },
		"stored pair":                           refusedBefore,
		"stored pair after expiry":              func(w *world) { refusedBefore(w); expire(w) },
		"replaced pair after expiry":            func(w *world) { replaced(w); expire(w) },
		"replaced pair and a clock far ahead":   func(w *world) { replaced(w); expire(w); w.skew = 100 * day },
		"replaced pair that is accepted by now": replaced,
		"refused pair that is replaced": func(w *world) {
			w.refuses = newest(w)
			run(w)
			w.real = w.real.Add(lifetime/3/4 + time.Minute)
		},
		"stored pair after a long absence":        func(w *world) { refusedBefore(w); away(w) },
		"stored pair and a clock far ahead":       func(w *world) { refusedBefore(w); expire(w); w.skew = 100 * day },
		"unfinished switch":                       interrupted,
		"unfinished switch, then expiry":          func(w *world) { interrupted(w); expire(w) },
		"unfinished switch and a long absence":    func(w *world) { interrupted(w); away(w) },
		"unfinished switch and a clock far ahead": func(w *world) { interrupted(w); expire(w); w.skew = 100 * day },
		"unfinished switch to a refused pair": func(w *world) {
			interrupted(w)
			w.refuses = newest(w)
		},
		"unfinished way back after expiry": func(w *world) {
			interrupted(w)
			w.refuses = newest(w)
			w.crash = func(step string) bool { return step == "state.json durable" }
			w.survive(func() { run(w) })
			w.crash, w.refuses = nil, nil
			expire(w)
		},
		"new pair breaks the application": func(w *world) { w.breaks = newest(w) },
		"no way back": func(w *world) {
			w.refuses, w.clumsy = only(w.app), true
		},
		"no way back from a stored pair": func(w *world) {
			refusedBefore(w)
			w.refuses, w.clumsy = only(w.app), true
		},
		"pause with a wrong clock": func(w *world) {
			w.skew, w.spoil = 60*day, named("other")
			run(w)
		},
		"refused pair and a wrong clock": func(w *world) {
			w.skew, w.refuses = 60*day, newest(w)
		},
		"clock beyond the certificate of the endpoint": func(w *world) {
			w.breaks = newest(w)
			run(w)
			w.breaks, w.skew, w.serverTime = nil, 60*day, 50*day
		},
		"unfinished switch and a clock beyond the certificate of the endpoint": func(w *world) {
			interrupted(w)
			w.skew, w.serverTime = 100*day, 50*day
		},
	}
}

func TestALostConnectionChangesNothing(t *testing.T) {
	for name, prepare := range situations() {
		t.Run(name, func(t *testing.T) {
			result := func(lost int) (string, int) {
				w := adopted(t)
				prepare(w)
				w.attempts, w.reloads, w.issued = 0, 0, 0
				if lost > 0 {
					w.lose(lost)
				}
				report, err := w.r.Run(false)
				return fmt.Sprintf("%s, generation %d, verified %t, %d problems, expired %t, %d reloads, %d certificates, working %t", report.Result, report.Generation, report.Verified, len(report.Problems), errors.Is(err, ErrExpired), w.reloads, w.issued, w.working()), w.attempts
			}
			expected, attempts := result(0)
			t.Logf("%d connections: %s", attempts, expected)
			for lost := 1; lost <= attempts; lost++ {
				if got, _ := result(lost); got != expected {
					t.Errorf("connection %d of %d:\n%s, but without a loss\n%s", lost, attempts, got, expected)
				}
			}
		})
	}
}

// The endpoint can go away or change its mind between two questions of a run. The
// application must not end on a pair that the endpoint refuses, and later runs have to
// come to a pair that works.
func TestAnEndpointThatChangesDuringARun(t *testing.T) {
	changes := map[string]func(w *world, current *pair) func(){
		"goes away":               func(w *world, _ *pair) func() { return func() { w.endpointDown = true } },
		"refuses the current one": func(w *world, p *pair) func() { return func() { w.refuses = only(p) } },
		"refuses the new one": func(w *world, p *pair) func() {
			return func() { w.refuses = func(c *x509.Certificate) bool { return serial(&pair{leaf: c}) != serial(p) } }
		},
	}
	for name, prepare := range situations() {
		for change, turn := range changes {
			t.Run(name+", "+change, func(t *testing.T) {
				for number := 1; ; number++ {
					w := adopted(t)
					old := w.app
					prepare(w)
					w.steps, w.reloads, w.attempts, w.turnAt, w.turn = nil, 0, 0, number, turn(w, old)
					report, err := w.r.Run(false)
					if w.attempts < number {
						return
					}
					if change == "goes away" && slices.Contains(w.steps, "link renamed") && !w.trusts(w.current().leaf) {
						t.Errorf("connection %d: the run ended with a pair that the endpoint refuses: %+v, %v", number, report, err)
					}
					w.endpointDown, w.skew, w.breaks, w.spoil = false, 0, nil, nil
					if !w.real.Before(old.leaf.NotAfter) {
						w.refuses = nil // otherwise nothing could work
					}
					if err != nil {
						w.start() // by somebody who has read the report
					}
					for range 4 {
						w.real = w.real.Add(25 * time.Hour)
						run(w)
					}
					if !w.working() || !w.trusts(w.current().leaf) || w.reloads > reloadLimit {
						t.Errorf("connection %d: working %t after %d reloads, first run %+v, state %+v", number, w.working(), w.reloads, report, w.state())
					}
				}
			})
		}
	}
}

// If the endpoint goes away after a switch, its last answer about the old pair decides
// about the way back, and not the device clock or an earlier answer.
func TestTheLastAnswerCounts(t *testing.T) {
	outage := func(w *world) {
		w.observe = func(step string) { w.endpointDown = w.endpointDown || step == "reload started" }
	}
	w := adopted(t)
	working := serial(w.app)
	w.skew = 60 * day // the pair that works looks expired
	outage(w)
	if report, err := w.r.Run(false); err == nil || report.Result != "not-rotated" || serial(w.current()) != working {
		t.Errorf("a wrong clock: %+v, %v", report, err)
	}

	w = adopted(t)
	working = serial(w.app)
	w.refuses = newest(w)
	run(w)
	stored, err := w.r.store.pair(3)
	must(t, err)
	w.attempts, w.refuses = 0, only(w.app)
	w.turnAt, w.turn = 4, func() { w.refuses = only(stored) }
	outage(w)
	if report, err := w.r.Run(true); err == nil || report.Result != "not-rotated" || serial(w.current()) != working || w.issued != 2 {
		t.Errorf("another opinion: %+v, %v", report, err)
	}

	w = adopted(t)
	working = serial(w.app)
	w.refuses = only(w.app)
	outage(w)
	if report, err := w.r.Run(false); err == nil || report.Result != "rotated" || report.Verified || serial(w.current()) == working {
		t.Errorf("a refused pair: %+v, %v", report, err)
	}
}

// A read that fails once must end the run at that point, and the next runs have to come
// to the same result.
func TestAFailedReadChangesNothing(t *testing.T) {
	for name, prepare := range situations() {
		t.Run(name, func(t *testing.T) {
			result := func(failed int) (string, int) {
				w := adopted(t)
				prepare(w)
				w.reads, w.reloads, w.issued, w.steps, w.unread = 0, 0, 0, nil, failed
				_, err := w.r.Run(false)
				reads := w.reads
				if failed > 0 {
					if len(w.steps) != w.stepsBefore {
						t.Errorf("read %d failed, and the run went on with %v: %v", failed, w.steps[w.stepsBefore:], err)
					}
					w.unread = 0
					run(w)
				}
				run(w) // after a long absence, a way back comes first
				s := w.state()
				return fmt.Sprintf("generation %d, unverified %q, unfinished %t, %d reloads, %d certificates, working %t", s.Confirmed, s.Unverified, s.Attempt != nil, w.reloads, w.issued, w.working()), reads
			}
			expected, reads := result(0)
			t.Logf("%d reads: %s", reads, expected)
			for failed := 1; failed <= reads; failed++ {
				if got, _ := result(failed); got != expected {
					t.Errorf("read %d of %d:\n%s, but without a failure\n%s", failed, reads, got, expected)
				}
			}
		})
	}
}

func TestAnAdoptionStopsAtAFailedRead(t *testing.T) {
	w := adopted(t)
	working := serial(w.app)
	w.sick = true
	run(w)
	before := w.snapshot()
	certificate, key := w.r.store.path("current", certName), w.r.store.path("current", keyName)
	for failed := 1; ; failed++ {
		w.reads, w.unread = 0, failed
		_, err := w.r.Adopt(certificate, key)
		if w.reads < failed {
			must(t, err)
			break
		}
		if !errors.Is(err, ErrStorage) || !maps.Equal(before, w.snapshot()) {
			t.Fatalf("read %d failed, and the adoption went on: %v", failed, err)
		}
	}
	w.unread = 0
	if p, err := w.r.store.pair(w.state().Previous); err != nil || serial(p) != working {
		t.Fatalf("the last pair that is known to work is gone: %v", err)
	}
}

func TestADamagedPairIsNotUsed(t *testing.T) {
	for _, expired := range []bool{false, true} {
		w := adopted(t)
		old := serial(w.app)
		w.crash = func(step string) bool { return step == "link durable" }
		w.survive(func() { run(w) })
		w.crash = nil
		must(t, os.WriteFile(w.r.store.generation(3, certName), []byte("damaged"), 0o600))
		if expired {
			w.real = w.app.leaf.NotAfter
		}
		report, err := w.r.Run(false)
		if err == nil || report.Result != "not-rotated" || !strings.Contains(join(report.Problems), "switched back: the new pair is damaged") {
			t.Fatalf("expired %t: %+v, %v", expired, report, err)
		}
		if serial(w.current()) != old || serial(w.app) != old || w.reloads != 1 || w.working() == expired {
			t.Fatalf("expired %t: %d reloads, working %t", expired, w.reloads, w.working())
		}
	}
}

func TestNobodyElseMayChangeTheManagedDirectory(t *testing.T) {
	tests := map[string]struct {
		change  func(*store) error
		problem string
	}{
		"writable generations": {func(s *store) error { return os.Chmod(s.path("generations"), 0o770) }, "generations is writable by other users"},
		"writable generation":  {func(s *store) error { return os.Chmod(s.generation(2), 0o702) }, "2 is writable by other users"},
		"writable key":         {func(s *store) error { return os.Chmod(s.generation(2, keyName), 0o660) }, "key.pem is writable by other users"},
		"writable state":       {func(s *store) error { return os.Chmod(s.path("state.json"), 0o622) }, "state.json is writable by other users"},
		"shared generations":   {func(s *store) error { return os.Chmod(s.path("generations"), 0o777|os.ModeSticky) }, "generations has the sticky bit"},
		"linked generation": {func(s *store) error {
			must(t, os.Rename(s.generation(2), filepath.Join(filepath.Dir(s.dir), "elsewhere")))
			return os.Symlink("../../elsewhere", s.generation(2))
		}, "2 is a symbolic link"},
		"link with a known name": {func(s *store) error { return os.Symlink("2", s.path("generations", "current")) }, "current is a symbolic link"},
	}
	if os.Geteuid() == 0 {
		for name, path := range map[string][]string{"generations": {"generations"}, "generation": {"generations", "2"}, "key": {"generations", "2", keyName}, "state": {"state.json"}, "link": {"current"}} {
			tests["foreign "+name] = struct {
				change  func(*store) error
				problem string
			}{func(s *store) error { return os.Lchown(s.path(path...), 12345, -1) }, path[len(path)-1] + " belongs to another user"}
		}
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			w := adopted(t)
			certificate, key := w.pair("gateway")
			must(t, test.change(w.r.store))
			before := w.snapshot()
			for action, act := range map[string]func() (Report, error){
				"run":      func() (Report, error) { return w.r.Run(true) },
				"adoption": func() (Report, error) { return w.r.Adopt(certificate, key) },
				"status":   w.r.Status,
			} {
				if _, err := act(); err == nil || errors.Is(err, ErrStorage) || errors.Is(err, ErrAttention) || !strings.Contains(err.Error(), test.problem) {
					t.Errorf("%s: %v", action, err)
				}
			}
			if !maps.Equal(before, w.snapshot()) || w.reloads != 0 {
				t.Error("something was changed")
			}
		})
	}
}

func TestTheLastWorkingPairSurvivesUnprovenRotations(t *testing.T) {
	w := adopted(t)
	working, kept := serial(w.app), w.r.store.generation(2)
	// The health command is broken, and the reload succeeds although the application
	// stops with every new pair.
	w.sick, w.mute, w.breaks = true, true, newest(w)
	run(w)
	w.sick = false
	for range 3 {
		report, err := w.r.Run(true)
		if !errors.Is(err, ErrAttention) || report.Result != "rotated" || report.Verified || w.working() || !strings.Contains(join(report.Problems), "the last pair that is known to work is in "+kept+" and valid until ") {
			t.Fatalf("report %+v, %v", report, err)
		}
	}
	if _, err := w.r.Adopt(filepath.Join(kept, certName), filepath.Join(kept, keyName)); err != nil {
		t.Fatal(err)
	}
	if w.start(); serial(w.app) != working || !w.working() {
		t.Fatal("the way back by hand does not work")
	}
	if p, err := w.r.store.pair(w.state().Previous); err != nil || serial(p) != working {
		t.Fatalf("the adoption keeps an unproven pair instead of the working one: %v", err)
	}
	w.breaks = nil
	if report, err := w.r.Run(true); err != nil || !report.Verified || !w.working() {
		t.Fatalf("report %+v, %v", report, err)
	}
}

func TestAnEndpointThatDoesNotAskProvesNothing(t *testing.T) {
	w := adopted(t)
	working := serial(w.app)
	w.anybody, w.unasked = true, true
	report, err := w.r.Run(false)
	if !errors.Is(err, ErrAttention) || serial(w.current()) != working || w.reloads != 0 || !strings.Contains(join(report.Problems), acceptsAll) {
		t.Fatalf("report %+v, %v", report, err)
	}
	if _, err := w.r.Adopt(w.pair("gateway")); err == nil || !strings.Contains(err.Error(), acceptsAll) {
		t.Fatalf("adoption: %v", err)
	}
	// It has not refused the current pair, so that one stays even if it looks expired.
	w.skew = 60 * day
	if _, err := w.r.Run(false); !errors.Is(err, ErrExpired) || serial(w.current()) != working || w.reloads != 0 {
		t.Fatalf("wrong clock: %v, %d reloads", err, w.reloads)
	}
}

// With a clock that is far ahead, a new certificate looks expired as soon as it arrives.
func TestAWrongClockDoesNotAskForCertificatesForever(t *testing.T) {
	w := adopted(t)
	w.skew, w.refuses = lifetime+10*day, func(*x509.Certificate) bool { return true }
	for range 5 {
		run(w)
		w.real = w.real.Add(time.Hour)
	}
	if w.issued != 1 {
		t.Fatalf("%d certificates", w.issued)
	}
	if report, err := w.r.Run(true); err == nil || w.issued != 2 {
		t.Fatalf("a person did not get another certificate: %+v, %v", report, err)
	}
	w.refuses = nil
	if report, _ := w.r.Run(false); report.Result != "rotated" || !w.working() {
		t.Fatalf("the endpoint accepts the stored pair: %+v", report)
	}
}

// A broker that gets other authorities refuses all old certificates. The program cannot tell
// that from a broker that is out of order, but a person can.
func TestAPersonCanReplaceAPairThatIsRefusedWithTheCurrentOne(t *testing.T) {
	w := adopted(t)
	w.refuses = newest(w)
	run(w)
	candidate, err := w.r.store.pair(w.state().Attempt.Generation)
	must(t, err)
	current, stored := only(w.current()), only(candidate)
	w.refuses = func(c *x509.Certificate) bool { return current(c) || stored(c) }
	if run(w); w.issued != 1 {
		t.Fatalf("%d certificates without a request by a person", w.issued)
	}
	if report, _ := w.r.Run(true); report.Result != "rotated" || w.issued != 2 || !w.working() {
		t.Fatalf("%+v after %d certificates", report, w.issued)
	}
}

// The endpoint has just accepted the stored pair, so its refusal of both may pass.
func TestARefusalOfBothPairsCostsNoCertificate(t *testing.T) {
	w := adopted(t)
	w.refuses = newest(w)
	run(w)
	w.real = w.real.Add(lifetime/3/4 + time.Minute)
	w.refuses = only(w.app)
	w.turnAt, w.turn = w.attempts+4, func() { w.refuses = func(*x509.Certificate) bool { return true } }
	if run(w); w.issued != 1 || w.attempts < w.turnAt {
		t.Fatalf("%d certificates after %d connections", w.issued, w.attempts)
	}
	w.refuses = only(w.app)
	if report, _ := w.r.Run(false); report.Result != "rotated" || w.issued != 1 || !w.working() {
		t.Fatalf("the endpoint accepts the stored pair again: %+v", report)
	}
}

// The endpoint accepts both pairs, but gives no answer about the current one while the new
// one turns out to be unusable.
func TestNoAnswerIsNoReasonToKeepABrokenPair(t *testing.T) {
	w := adopted(t)
	w.breaks = newest(w)
	old, failed := serial(w.app), false
	try, reload := w.r.try, w.r.reload
	w.r.reload = func(ctx context.Context, p *pair) error {
		err := reload(ctx, p)
		failed = failed || err != nil
		return err
	}
	w.r.try = func(certificate *tls.Certificate) error {
		if failed && number(t, certificate) == old {
			return fmt.Errorf("%w: HTTP status 503", endpoint.ErrNotJudged)
		}
		return try(certificate)
	}
	if run(w); !w.working() || serial(w.app) != old {
		t.Fatalf("the application is offline: %+v", w.state())
	}
}

// The last way back is interrupted before its reload. In the next run the clock is wrong
// and the endpoint does not answer.
func TestAWayBackIsNotForgotten(t *testing.T) {
	for name, prepare := range map[string]func(*world){
		"reserved": func(w *world) {
			w.breaks = newest(w)
			for range reloadLimit/2 - 1 {
				run(w)
				w.real = w.real.Add(25 * time.Hour)
			}
		},
		"beyond the limit": func(w *world) {
			refusesNew, refusesOld := newest(w), only(w.app)
			reloaded := func(step string) bool { return step == "reload finished" }
			w.breaks, w.crash = refusesNew, reloaded
			w.survive(func() { run(w) })
			w.crash = nil
			for range 2 {
				run(w)
				w.real = w.real.Add(25 * time.Hour)
			}
			w.breaks, w.refuses, w.crash = nil, refusesOld, reloaded
			w.survive(func() { run(w) })
			w.refuses, w.online = refusesNew, false
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := adopted(t)
			prepare(w)
			w.crash = func(step string) bool { return step == "link durable" && w.state().Attempt.Returning }
			if w.survive(func() { run(w) }) || w.working() {
				t.Fatal("the way back was not interrupted")
			}
			w.crash, w.skew, w.endpointDown = nil, lifetime, true
			run(w)
			w.skew, w.endpointDown = 0, false
			if run(w); !w.working() || !strings.HasPrefix(w.state().Attempt.Problem, switchedBack) {
				t.Fatalf("working %t: %+v", w.working(), w.state().Attempt)
			}
		})
	}
}

// A clock that was far ahead during the switch must not lead to a dead end later.
func TestAnAbsenceAfterASwitchWithAWrongClock(t *testing.T) {
	w := adopted(t)
	w.skew, w.lateIssue = lifetime+10*day, true
	w.crash = func(step string) bool { return step == "link durable" }
	if w.survive(func() { run(w) }) {
		t.Fatal("the switch was not interrupted")
	}
	w.crash, w.skew, w.real = nil, 0, w.real.Add(lifetime+11*day)
	for range 3 {
		run(w)
		w.real = w.real.Add(25 * time.Hour)
	}
	if !w.accepts(w.current().leaf) || serial(w.app) != serial(w.current()) {
		t.Fatalf("no working pair after %d certificates: %+v", w.issued, w.state().Attempt)
	}
}

// The authority issues certificates that are of no use, and the current pair has expired.
func TestUselessCertificatesAreNotRequestedInEveryRun(t *testing.T) {
	w := adopted(t)
	w.spoil = func(c *x509.Certificate) { c.RawSubject = nil }
	w.real, w.lateIssue = w.current().leaf.NotAfter, true
	for range 48 {
		run(w)
		w.real = w.real.Add(time.Hour)
	}
	if w.issued != 2 {
		t.Fatalf("%d certificates in two days", w.issued)
	}
	if _, _ = w.r.Run(true); w.issued != 3 {
		t.Fatal("a person has to wait as well")
	}
}

// Both stored pairs expire in the middle of a run, and then the endpoint stops asking
// for certificates. It refused the current pair before, but it never saw the last one.
func TestAPairThatTheEndpointNeverSawIsNotUsed(t *testing.T) {
	w := adopted(t)
	working := serial(w.app)
	w.refuses = newest(w)
	run(w)
	stored, err := w.r.store.pair(3)
	must(t, err)
	w.refuses, w.lateIssue, w.attempts = only(w.app), true, 0
	w.turnAt, w.turn = 4, func() { w.real = stored.leaf.NotAfter }
	w.observe = func(step string) {
		if step == "issuer answered" {
			w.anybody, w.unasked = true, true
		}
	}
	report, err := w.r.Run(false)
	if err == nil || report.Result != "not-rotated" || w.issued != 2 || w.reloads != 0 || serial(w.current()) != working || !strings.Contains(join(report.Problems), acceptsAll) {
		t.Fatalf("%d certificates, %d reloads, %+v, %v", w.issued, w.reloads, report, err)
	}
}

// Only a worthless current pair lifts the limit. The endpoint may accept that pair again
// while the run asks about the new one, even if the new one is accepted as well.
func TestTheLimitCountsAgainForAPairThatWorksAgain(t *testing.T) {
	for _, both := range []bool{false, true} {
		w := adopted(t)
		working := serial(w.app)
		w.breaks = newest(w)
		for range reloadLimit / 2 {
			run(w)
			w.real = w.real.Add(25 * time.Hour)
		}
		stored, err := w.r.store.pair(3)
		must(t, err)
		w.real = w.real.Add(8 * day) // the refused pair may be replaced
		w.breaks, w.refuses, w.attempts = nil, only(w.app), 0
		w.turnAt, w.turn = 4, func() {
			if w.refuses = only(stored); both {
				w.refuses, w.lost = nil, 4
			}
		}
		report, err := w.r.Run(false)
		if err == nil || report.Result != "not-rotated" || w.attempts < 6 || w.reloads != reloadLimit || !w.working() || serial(w.app) != working {
			t.Errorf("both %t: %d connections, %d reloads, %+v, %v", both, w.attempts, w.reloads, report, err)
		}
	}
}

func TestAnEndpointThatRefusesOnlyTheCurrentPair(t *testing.T) {
	w := adopted(t)
	old := w.app
	w.refuses = newest(w)
	run(w)
	w.anybody, w.optional, w.refuses = true, true, only(old)
	report, err := w.r.Run(false)
	if !errors.Is(err, ErrAttention) || report.Result != "rotated" || report.Verified || !strings.Contains(join(report.Problems), acceptsAll) || serial(w.app) == serial(old) || !w.working() {
		t.Fatalf("report %+v, %v", report, err)
	}
}

func TestReloadsStayLimitedOnAFullDisk(t *testing.T) {
	for room := range 10 {
		w := adopted(t)
		w.breaks = newest(w)
		for range 20 {
			w.room = room
			run(w)
			w.real = w.real.Add(25 * time.Hour)
		}
		if w.reloads > reloadLimit || !w.working() {
			t.Errorf("room for %d files: %d reloads, working %t", room, w.reloads, w.working())
		}
	}
}

// A switch that cannot start for lack of space spends no reloads.
func TestAFullDiskBeforeASwitchCostsNothing(t *testing.T) {
	w := adopted(t)
	w.endpointDown = true
	run(w)
	w.endpointDown = false
	for range reloadLimit {
		w.room = 1
		run(w)
	}
	w.room = -1
	if run(w); w.state().Confirmed != 3 || w.state().Attempt != nil || !w.working() {
		t.Fatalf("not finished after %d reloads: %+v", w.reloads, w.state())
	}
}

func TestCrashesWithoutAWayBackAreLimited(t *testing.T) {
	for _, failed := range []int{0, reloadLimit/2 - 1} {
		crashesWithoutAWayBack(t, failed)
	}
}

func crashesWithoutAWayBack(t *testing.T, failed int) {
	t.Helper()
	w := adopted(t)
	refusesOld := only(w.app)
	w.breaks = newest(w)
	for range failed {
		run(w)
		w.real = w.real.Add(25 * time.Hour)
	}
	w.breaks, w.refuses = nil, refusesOld
	starts := w.reloads
	w.crash = func(step string) bool {
		if step == "reload started" {
			starts++
		}
		return step == "reload started"
	}
	for range 20 {
		if w.survive(func() { run(w) }); !w.accepts(w.current().leaf) {
			t.Fatalf("after %d failed switches: current is a pair that the endpoint refuses", failed)
		}
	}
	report, err := w.r.Status()
	if starts > reloadLimit+2 || !errors.Is(err, ErrAttention) || report.Generation != 3 || !strings.Contains(join(report.Problems), "the application was not reloaded again") {
		t.Fatalf("after %d failed switches: %d reloads, %+v, %v", failed, starts, report, err)
	}
}

func TestACertificateThatIsDueAgainAtOnce(t *testing.T) {
	w := adopted(t)
	w.skew = 65 * day
	for range 72 {
		w.real = w.real.Add(time.Hour)
		if report, err := w.r.Run(false); !errors.Is(err, ErrAttention) || len(report.Problems) != 1 || !strings.Contains(report.Problems[0], "is due again already") {
			t.Fatalf("report %+v, %v", report, err)
		}
	}
	if w.reloads != 3 {
		t.Fatalf("%d reloads in three days", w.reloads)
	}
	if report, err := w.r.Run(true); report.Result != "rotated" {
		t.Fatalf("a person cannot rotate: %+v, %v", report, err)
	}
	w.skew = 0
	if report, err := w.r.Run(false); err != nil || report.Result != "idle" {
		t.Fatalf("after the correction of the clock: %+v, %v", report, err)
	}

	// A rotation that a wrong clock has dated to the future must not delay the next one.
	w = adopted(t)
	w.skew = 150 * day
	run(w)
	w.skew, w.real = 0, w.app.leaf.NotAfter.Add(-lifetime/3)
	if report, err := w.r.Run(false); err != nil || report.Result != "rotated" || w.reloads != 2 {
		t.Fatalf("after a clock far ahead: %+v, %v, %d reloads", report, err, w.reloads)
	}

	// The time of an adoption says nothing about the age of the certificate.
	w = newWorld(t)
	w.skew = 65 * day
	w.adopt()
	if report, _ := w.r.Run(false); report.Result != "rotated" {
		t.Fatalf("an adopted pair that is due: %+v", report)
	}
}

// The process dies after a switch, and then the endpoint gets other authorities.
func TestAPersonCanLeaveASwitchThatIsRefusedWithTheCurrentPair(t *testing.T) {
	w := adopted(t)
	w.crash = func(step string) bool { return step == "link durable" }
	w.survive(func() { run(w) })
	w.crash = nil
	candidate, err := w.r.store.pair(w.state().Attempt.Generation)
	must(t, err)
	old, stored := only(w.app), only(candidate)
	w.refuses = func(c *x509.Certificate) bool { return old(c) || stored(c) }
	if run(w); serial(w.current()) != serial(candidate) {
		t.Fatal("the endpoint may be out of order, so only a person can decide")
	}
	for range 2 {
		_, _ = w.r.Run(true)
	}
	if s := w.state(); s.Attempt != nil || w.issued != 2 || !w.accepts(w.current().leaf) || !w.working() {
		t.Fatalf("%d certificates, %+v", w.issued, s)
	}
}

// A full disk hides from the next run how far the last one got before it was killed.
func TestAFullDiskAndACrash(t *testing.T) {
	for tries := 1; tries <= reloadLimit/2; tries++ {
		for room := range 12 {
			for point := 1; ; point++ {
				w := adopted(t)
				w.breaks = newest(w)
				for range tries - 1 {
					run(w)
					w.real = w.real.Add(25 * time.Hour)
				}
				w.steps, w.room, w.crash = nil, room, at(point)
				finished := w.survive(func() { run(w) })
				last := w.steps[len(w.steps)-1]
				w.room, w.crash = -1, nil
				w.real = w.real.Add(time.Hour)
				if run(w); !w.working() || serial(w.app) != serial(w.current()) {
					t.Errorf("way back %d, room for %d files, ended after %q: the application does not use the current pair: %+v", tries, room, last, w.state())
				}
				if a := w.state().Attempt; a != nil && a.Problem == "" && !exhausted(a) {
					t.Errorf("way back %d, room for %d files, ended after %q: no reason: %+v", tries, room, last, a)
				}
				if finished {
					break
				}
			}
		}
	}
}

// A run that has to wait names what it has found, or says that an earlier run was killed.
func TestAWaitingRunNamesTheReason(t *testing.T) {
	for name, test := range map[string]struct {
		reason  string
		prepare func(*world)
	}{
		"switch away from a refused pair": {interrupted, func(w *world) {
			refusesOld := only(w.app)
			w.breaks = newest(w)
			run(w)
			w.breaks, w.refuses = nil, refusesOld
			w.crash = func(step string) bool { return step == "state.json durable" }
			w.survive(func() { run(w) })
			w.refuses = nil
		}},
		"certificate that arrived late": {refusesNew, func(w *world) {
			w.refuses, w.issuerDown = newest(w), true
			run(w)
			w.real, w.issuerDown, w.endpointDown = w.real.Add(w.r.window(w.current())/4-time.Hour), false, true
			run(w)
			w.real, w.endpointDown = w.real.Add(2*time.Hour), false
		}},
	} {
		t.Run(name, func(t *testing.T) {
			w := adopted(t)
			test.prepare(w)
			w.crash, w.steps = nil, nil
			run(w)
			if a := w.state().Attempt; a == nil || !strings.HasPrefix(a.Problem, test.reason) || slices.Contains(w.steps, "issuer asked") || slices.Contains(w.steps, "link renamed") {
				t.Fatalf("%+v after %v", a, w.steps)
			}
		})
	}
}

// After an unrecorded way back the disk is still full, and for one run the endpoint
// accepts only the new pair.
func TestAWayBackIsNotForgottenOnAFullDisk(t *testing.T) {
	for room := 0; ; room++ {
		w := adopted(t)
		working, refusesOld := serial(w.app), only(w.app)
		w.breaks = newest(w)
		for range reloadLimit/2 - 1 {
			run(w)
			w.real = w.real.Add(25 * time.Hour)
		}
		links := 0
		w.crash = func(step string) bool {
			if step == "link durable" {
				links++
			}
			if step == "reload started" {
				w.room = 0
			}
			return links == 2
		}
		if w.survive(func() { run(w) }) || w.working() {
			t.Fatal("the way back was not interrupted")
		}
		w.crash, w.room, w.refuses = nil, room, refusesOld
		if run(w); serial(w.current()) != working {
			break // enough room for the switch
		}
		w.room, w.refuses = -1, nil
		if run(w); !w.working() || serial(w.app) != working {
			t.Errorf("room for %d files: the application does not use the current pair: %+v", room, w.state().Attempt)
		}
	}
}

// Both pairs are accepted again after a run that was killed when its last switch had
// stopped the application. One reload is left, and it has to go to the pair that works.
func TestTheLastReloadGoesToThePairThatWorks(t *testing.T) {
	w := adopted(t)
	working, refusesOld := serial(w.app), only(w.app)
	w.r.health = nil
	w.breaks = newest(w)
	for range reloadLimit / 2 {
		run(w)
		w.real = w.real.Add(25 * time.Hour)
	}
	w.refuses = refusesOld
	w.crash = func(step string) bool { return step == "reload finished" }
	if w.survive(func() { run(w) }) || w.working() {
		t.Fatal("the switch was not interrupted")
	}
	w.crash, w.refuses = nil, nil
	if run(w); !w.working() || serial(w.app) != working || w.reloads != reloadLimit+2 {
		t.Fatalf("working %t after %d reloads: %+v", w.working(), w.reloads, w.state())
	}
}

// A certificate that took long to arrive is refused, and the run that received it was
// killed before it could say so.
func TestALateCertificateAndAKill(t *testing.T) {
	w := adopted(t)
	w.refuses, w.issuerDown = newest(w), true
	run(w)
	w.real, w.issuerDown = w.real.Add(w.r.window(w.current())/4-time.Hour), false
	answered := false
	w.crash = func(step string) bool {
		answered = answered || step == "issuer answered"
		return answered && step == "endpoint answered"
	}
	if w.survive(func() { run(w) }) {
		t.Fatal("the run was not interrupted")
	}
	w.crash = nil
	for range 23 {
		w.real = w.real.Add(time.Hour)
		run(w)
	}
	if w.issued != 1 {
		t.Fatalf("%d certificates in a day", w.issued)
	}
}

// Only the file of the certificate cannot be written, for example on a bad block.
func TestACertificateThatCannotBeStored(t *testing.T) {
	w := adopted(t)
	w.r.store.sync = func(f *os.File) error {
		if filepath.Base(f.Name()) == certName+".new" {
			return syscall.EIO
		}
		return f.Sync()
	}
	for range 48 {
		if report, err := w.r.Run(false); err == nil {
			t.Fatalf("nobody learns about it: %+v", report)
		}
		w.real = w.real.Add(time.Hour)
	}
	if w.issued != 2 {
		t.Fatalf("%d certificates in two days", w.issued)
	}
	w.r.store.sync = w.sync
	if report, err := w.r.Run(true); err != nil || report.Result != "rotated" || !w.working() {
		t.Fatalf("%+v, %v", report, err)
	}
}

func TestAnEndpointThatSaysNothingAboutTheNewPair(t *testing.T) {
	w := adopted(t)
	current := serial(w.app)
	w.r.try = func(certificate *tls.Certificate) error {
		if number(t, certificate) != current {
			return endpoint.ErrNotJudged
		}
		return nil
	}
	if report, err := w.r.Run(false); err == nil || !strings.Contains(join(report.Problems), "accepts the current certificate but not the new one") || w.reloads != 0 {
		t.Fatalf("%+v, %v", report, err)
	}
}
