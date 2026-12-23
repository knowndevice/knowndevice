// SPDX-License-Identifier: Apache-2.0

package rotation

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// at crashes when the numbered step of a run is reached, counted from one.
func at(number int) func(string) bool {
	return func(string) bool {
		number--
		return number == 0
	}
}

// crashPoints runs scenario once and returns how many steps it has.
func crashPoints(t *testing.T, prepare func(*testing.T) *world, act func(*world)) int {
	t.Helper()
	w := prepare(t)
	w.steps = nil
	act(w)
	if len(w.steps) < 10 {
		t.Fatalf("only %d steps: %v", len(w.steps), w.steps)
	}
	return len(w.steps)
}

func run(w *world) { _, _ = w.r.Run(false) }

func TestCrashAtEveryStepOfARotation(t *testing.T) {
	points := crashPoints(t, func(t *testing.T) *world { return adopted(t) }, run)
	for point := 1; point <= points; point++ {
		for _, powerCut := range []bool{false, true} {
			w := adopted(t)
			w.crash = at(point)
			if w.survive(func() { run(w) }) {
				t.Fatalf("step %d was not reached", point)
			}
			w.crash = nil
			step := w.steps[len(w.steps)-1]
			w.current()
			if powerCut {
				w.start()
			}
			if !w.working() {
				t.Fatalf("%q left the application offline", step)
			}
			report, err := w.r.Run(false)
			if err != nil || !report.Verified || report.Generation != 3 || serial(w.app) != report.Serial {
				t.Fatalf("%q was not repaired by the next run: %+v, %v", step, report, err)
			}
			if w.reloads > 2 || w.issued > 2 || len(w.requests) != 2 {
				t.Fatalf("%q: %d reloads, %d certificates, %d keys", step, w.reloads, w.issued, len(w.requests)-1)
			}
			if found, _ := w.r.store.generations(); !slices.Equal(found, []uint64{2, 3}) {
				t.Fatalf("%q left generations %v", step, found)
			}
		}
	}
}

func TestCrashAtEveryStepOfAWayBack(t *testing.T) {
	prepare := func(t *testing.T) *world {
		w := adopted(t)
		w.breaks = newest(w)
		return w
	}
	points := crashPoints(t, prepare, run)
	for point := 1; point <= points; point++ {
		w := prepare(t)
		working := serial(w.app)
		w.crash = at(point)
		w.survive(func() { run(w) })
		w.crash = nil
		step := w.steps[len(w.steps)-1]
		w.current()
		// Another run may be needed when the crash came before the switch back.
		for range 2 {
			run(w)
		}
		if serial(w.current()) != working || !w.working() {
			t.Fatalf("%q: the working pair was not restored", step)
		}
		if a := w.state().Attempt; a == nil || a.Returning || a.Problem == "" || a.Reloads > 4 {
			t.Fatalf("%q: attempt %+v", step, a)
		}
	}
}

func TestCrashAtEveryStepOfAnAdoption(t *testing.T) {
	for name, prepare := range map[string]func(*testing.T) *world{
		"first": func(t *testing.T) *world { return newWorld(t) },
		"over an unfinished rotation": func(t *testing.T) *world {
			w := adopted(t)
			w.crash = func(step string) bool { return step == "link durable" }
			w.survive(func() { run(w) })
			w.crash = nil
			return w
		},
	} {
		t.Run(name, func(t *testing.T) {
			adopt := func(w *world, certificate, key string) (Report, error) { return w.r.Adopt(certificate, key) }
			points := crashPoints(t, prepare, func(w *world) {
				if _, err := adopt(w, "", ""); err == nil {
					t.Fatal("adoption of a missing file")
				}
				certificate, key := w.pair("gateway")
				if _, err := adopt(w, certificate, key); err != nil {
					t.Fatal(err)
				}
			})
			for point := 1; point <= points; point++ {
				w := prepare(t)
				certificate, key := w.pair("gateway")
				w.crash = at(point)
				if w.survive(func() { _, _ = adopt(w, certificate, key) }) {
					t.Fatalf("step %d was not reached", point)
				}
				w.crash = nil
				step := w.steps[len(w.steps)-1]
				if name != "first" {
					w.start()
					if !w.working() {
						t.Fatalf("%q left the application offline", step)
					}
				}
				if _, err := w.r.Run(false); err == nil && name == "first" {
					t.Fatalf("%q: a run accepted an unfinished adoption", step)
				}
				if report, err := adopt(w, certificate, key); err != nil || report.Attempt != nil {
					t.Fatalf("%q: the adoption cannot be repeated: %+v, %v", step, report, err)
				}
				w.start()
				if report, err := w.r.Run(true); err != nil || !report.Verified {
					t.Fatalf("%q: first rotation: %+v, %v", step, report, err)
				}
			}
		})
	}
}

// crashAtSecond crashes when the named step is reached for the second time.
func crashAtSecond(name string) func(string) bool {
	seen := 0
	return func(step string) bool {
		if step == name {
			seen++
		}
		return seen == 2
	}
}

func TestInterruptedWayBackIsFinishedFirst(t *testing.T) {
	w := adopted(t)
	working := serial(w.app)
	w.breaks = newest(w)
	w.crash = crashAtSecond("link renamed")
	w.survive(func() { run(w) })
	w.crash = nil
	if w.reloads != 1 || w.working() {
		t.Fatalf("%d reloads before the crash", w.reloads)
	}
	run(w)
	if w.reloads != 2 || !w.working() || serial(w.app) != working {
		t.Fatalf("%d reloads: the next run tried the bad pair again", w.reloads)
	}
}

func TestInterruptedSwitchRemembersTheHealthBefore(t *testing.T) {
	w := adopted(t)
	working := serial(w.app)
	w.r.reload = nil
	w.r.health = func(context.Context, *pair) error {
		if serial(w.current()) != working {
			return errors.New("unhealthy")
		}
		return nil
	}
	w.crash = func(step string) bool { return step == "link durable" }
	w.survive(func() { run(w) })
	w.crash = nil
	if serial(w.current()) == working {
		t.Fatal("no switch before the crash")
	}
	if run(w); serial(w.current()) != working {
		t.Fatal("the failure after the switch was not noticed")
	}
}

func TestTheLastReloadIsKeptForTheWayBack(t *testing.T) {
	for _, forced := range []bool{false, true} {
		for _, interrupted := range []bool{false, true} {
			theLastReload(t, forced, interrupted)
		}
	}
}

func theLastReload(t *testing.T, forced, interrupted bool) {
	t.Helper()
	w := adopted(t)
	working := serial(w.app)
	w.breaks = newest(w)
	w.crash = func(step string) bool { return step == "reload finished" }
	if forced { // a new series in the middle of a switch
		w.survive(func() { run(w) })
		w.reloads = 0
		w.survive(func() { _, _ = w.r.Run(true) })
	}
	for w.reloads < reloadLimit-1 {
		w.survive(func() { run(w) })
	}
	if interrupted { // with the intent on disk and the link still on the new pair
		w.crash = crashAtSecond("state.json durable")
		w.survive(func() { run(w) })
		if link, err := w.r.store.current(); err != nil || !w.state().Attempt.Returning || link != 3 {
			t.Fatalf("no intent: %+v, current is %d, %v", w.state().Attempt, link, err)
		}
	}
	w.crash = nil
	if w.working() {
		t.Fatal("the bad pair works")
	}
	if run(w); w.reloads != reloadLimit || !w.working() || serial(w.app) != working {
		t.Fatalf("forced %t, interrupted %t: %d reloads, working %t", forced, interrupted, w.reloads, w.working())
	}
}

// An interrupted way back has used up its reservation, so the next one is counted again.
func TestAReservationServesOnce(t *testing.T) {
	w := adopted(t)
	refusesOld := only(w.app)
	w.breaks = newest(w)
	for range reloadLimit/2 - 1 {
		run(w)
		w.real = w.real.Add(25 * time.Hour)
	}
	w.crash = crashAtSecond("reload finished")
	if w.survive(func() { run(w) }) {
		t.Fatal("the way back was not interrupted")
	}
	w.crash, w.refuses = nil, refusesOld
	w.observe = func(step string) {
		if step == "reload started" {
			w.refuses = nil
		}
	}
	run(w)
	if a := w.state().Attempt; w.reloads != reloadLimit+2 || a.Reloads != w.reloads || !w.working() {
		t.Fatalf("%d reloads, working %t, %+v", w.reloads, w.working(), a)
	}
}

// As long as the link has not moved, an interrupted way back has cost nothing.
func TestInterruptionsBeforeAWayBackCostNothing(t *testing.T) {
	w := adopted(t)
	working := serial(w.app)
	w.breaks = newest(w)
	w.crash = func(step string) bool {
		return step == "state.json durable" && w.state().Attempt.Returning
	}
	for range 2 * reloadLimit {
		if w.survive(func() { run(w) }) {
			t.Fatal("the run was not interrupted")
		}
	}
	w.crash = nil
	if run(w); w.reloads != 2 || !w.working() || serial(w.app) != working {
		t.Fatalf("%d reloads, working %t, %+v", w.reloads, w.working(), w.state().Attempt)
	}
}

// Beyond the limit, two more reloads may bring the application to the only pair that
// works. After that, a person has to restart it.
func TestASwitchBeyondTheLimit(t *testing.T) {
	for _, test := range []struct {
		step          string
		interruptions int
		reloads       int // beyond the limit
	}{
		{"", 0, 1}, {"reload finished", 1, 2}, {"reload finished", 2, 2},
		// The first write in such a run counts the reload. The link has not moved yet.
		{"state.json durable", 1, 1}, {"state.json durable", 2, 0},
	} {
		w := adopted(t)
		w.breaks = newest(w)
		for range reloadLimit / 2 {
			run(w)
			w.real = w.real.Add(25 * time.Hour)
		}
		w.breaks, w.refuses = nil, only(w.app)
		w.crash = func(step string) bool { return step == test.step }
		for range test.interruptions {
			w.survive(func() { run(w) })
		}
		w.crash = nil
		report, err := w.r.Run(false)
		reloaded := test.interruptions < 2
		if report.Result != "rotated" || report.Generation != 3 || report.Verified != reloaded || (err == nil) != reloaded || w.reloads != reloadLimit+test.reloads {
			t.Fatalf("%+v: %d reloads, %+v, %v", test, w.reloads, report, err)
		}
		if !reloaded && !strings.Contains(join(report.Problems), "the application was not reloaded again, "+tooMany) {
			t.Fatalf("%+v: %v", test, report.Problems)
		}
	}
}

// Nothing is reserved for the way back from a switch beyond the limit.
func TestAWayBackBeyondTheLimitIsCounted(t *testing.T) {
	w := adopted(t)
	working, refusesNew, refusesOld := serial(w.app), newest(w), only(w.app)
	w.breaks = refusesNew
	for range reloadLimit / 2 {
		run(w)
		w.real = w.real.Add(25 * time.Hour)
	}
	w.breaks = nil
	for _, step := range []string{"reload finished", "link durable", "link durable", "link durable", "link durable"} {
		w.refuses, w.crash = refusesOld, func(name string) bool { return name == step }
		w.survive(func() { run(w) })
		w.refuses, w.crash = refusesNew, nil
		if report, err := w.r.Run(false); !errors.Is(err, ErrAttention) || serial(w.current()) != working {
			t.Fatalf("report %+v, %v", report, err)
		}
	}
	if w.reloads != reloadLimit+2 {
		t.Fatalf("%d reloads", w.reloads)
	}
}

// A fault that ends the run at the same step every time must not restart the
// application forever.
func TestRepeatedCrashesAreLimited(t *testing.T) {
	for _, withHealth := range []bool{true, false} {
		for name, breaks := range map[string]bool{"good pair": false, "bad pair": true} {
			w := adopted(t)
			run(w)
			steps := slices.Clone(w.steps)
			slices.Sort(steps)
			for _, step := range slices.Compact(steps) {
				t.Run(fmt.Sprintf("%s, health %t, %s", name, withHealth, step), func(t *testing.T) {
					w := adopted(t)
					if !withHealth {
						w.r.health = nil
					}
					if breaks {
						w.breaks = newest(w)
					}
					for range 20 {
						w.crash = func(name string) bool { return name == step }
						w.survive(func() { run(w) })
						w.current()
						w.real = w.real.Add(time.Hour)
					}
					// Beyond the limit, only an interrupted way back is repeated.
					if limit := reloadLimit; w.reloads > limit+2 || w.reloads > limit && !breaks {
						t.Fatalf("%d reloads", w.reloads)
					}
					w.crash, w.breaks = nil, nil
					// One run may only finish the way back; the next one waits for a day.
					for range 3 {
						run(w)
						w.real = w.real.Add(day)
					}
					if s := w.state(); s.Attempt != nil && !exhausted(s.Attempt) {
						t.Fatalf("runs without a crash do not finish: %+v", s.Attempt)
					}
					w.start()
					if !w.working() {
						t.Fatal("the application is offline")
					}
				})
			}
		}
	}
}

func TestCrashesBeforeTheExpiryDoNotLoseTheStoredPair(t *testing.T) {
	w := adopted(t)
	run(w)
	points := len(w.steps)
	for point := 1; point <= points; point++ {
		w := adopted(t)
		w.crash = at(point)
		w.survive(func() { run(w) })
		w.crash = nil
		step := w.steps[len(w.steps)-1]
		stored, err := w.r.store.pair(3)
		complete := err == nil
		// The device comes back when its certificate has expired. The endpoint does not
		// answer at first, and the authority never does.
		w.real, w.endpointDown, w.issuerDown = w.r.expiry(t).Add(time.Hour), true, true
		w.start()
		before := serial(w.current())
		if _, err = w.r.Run(false); serial(w.current()) != before {
			t.Fatalf("%q: a move without an answer: %v", step, err)
		}
		w.endpointDown = false
		_, err = w.r.Run(false)
		if complete != (serial(w.current()) == serialOf(stored)) || complete != w.working() || complete != (err == nil) {
			t.Fatalf("%q: stored pair complete %t, but current holds %s, working %t: %v", step, complete, serial(w.current()), w.working(), err)
		}
	}
}

func serialOf(p *pair) string {
	if p == nil {
		return "none"
	}
	return serial(p)
}

func (r *Rotator) expiry(t *testing.T) time.Time {
	t.Helper()
	p, err := r.store.pair(2)
	if err != nil {
		t.Fatal(err)
	}
	return p.leaf.NotAfter
}
