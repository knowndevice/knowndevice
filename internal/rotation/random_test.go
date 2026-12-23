// SPDX-License-Identifier: Apache-2.0

package rotation

import (
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"
)

// TestRandomSequences mixes faults, crashes, wrong clocks, long absences and
// people. KNOWNDEVICE_ROTATION_SEQUENCES selects a longer campaign.
func TestRandomSequences(t *testing.T) {
	campaign(t, func(t *testing.T, seed uint64) { newSequence(t, seed).play(80) })
}

func campaign(t *testing.T, play func(t *testing.T, seed uint64)) {
	sequences := 60
	if value := os.Getenv("KNOWNDEVICE_ROTATION_SEQUENCES"); value != "" {
		var err error
		if sequences, err = strconv.Atoi(value); err != nil {
			t.Fatal(err)
		}
	}
	for seed := range sequences {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			play(t, uint64(seed))
		})
	}
}

// slowSteps counts the steps that can take as long as the configured time limit.
func slowSteps(steps []string) (slow int) {
	for _, step := range steps {
		if slices.Contains([]string{"endpoint answered", "issuer asked", "reload started", "key awaited", "health answered"}, step) {
			slow++
		}
	}
	return slow
}

type sequence struct {
	*world
	random   *rand.Rand
	history  []string
	switched bool // the link was on the new pair when the run started
	adopting bool
	hostile  bool   // the endpoint changes its mind and runs are interrupted all the time
	turned   bool   // the endpoint has changed during the present run
	calm     bool   // no more faults
	broken   bool   // an adoption was interrupted and has to be repeated
	untidy   bool   // a crash may have left files for the next run to remove
	reloads  int    // since the last confirmation or request by a person
	proven   string // serial number of the last pair that is known to work
}

// stepLimit is the number that the systemd unit multiplies with the time limit.
const stepLimit = 40

func newSequence(t *testing.T, seed uint64) *sequence {
	q := &sequence{world: newWorld(t), random: rand.New(rand.NewPCG(seed, 1)), hostile: seed%4 == 3}
	switch q.random.IntN(4) {
	case 0:
		q.r.health = nil
		q.note("no health command")
	case 1:
		q.r.reload, q.attentive = nil, true
		q.note("no reload command")
	}
	q.adopt()
	q.proven = serial(q.app)
	q.note("adopted")
	q.observe = q.rules
	return q
}

func (q *sequence) note(format string, arguments ...any) {
	q.history = append(q.history, fmt.Sprintf(format, arguments...))
}

func (q *sequence) fail(format string, arguments ...any) {
	q.t.Helper()
	for _, line := range q.history[max(0, len(q.history)-30):] {
		q.t.Log(line)
	}
	q.t.Log("steps:", q.steps)
	q.t.Fatalf("FAILED "+format, arguments...)
}

func (q *sequence) one(in int) bool { return q.random.IntN(in) == 0 }

// protects is what Rotator.usable has to find out. Without a preference of the
// endpoint, the device clock decides.
func (q *sequence) protects(p, other *pair) bool {
	if q.accepts(p.leaf) || !q.endpointDown && q.skew.Abs() >= q.serverTime {
		return true
	}
	return (other == nil || !q.accepts(other.leaf)) && q.r.now().Before(p.leaf.NotAfter)
}

// rules checks at each move of the link and at each reload whether it was allowed.
func (q *sequence) rules(step string) {
	if q.adopting || step != "link renamed" && step != "reload started" {
		return
	}
	q.r.store.read = os.ReadFile
	defer func() { q.r.store.read = q.read }()
	s, link, current, err := q.r.load()
	if err != nil {
		q.fail("%s: %v", step, err)
	}
	var candidate *pair
	returning := false
	if a := s.Attempt; a != nil {
		candidate, _ = q.r.store.pair(a.Generation)
		returning = a.Returning
	}
	if step == "reload started" {
		q.reloads++
		if limit := reloadLimit; q.reloads > limit+2 || q.reloads > limit && !returning && !q.turned && q.protects(current, candidate) {
			q.fail("%d reloads for one certificate", q.reloads)
		}
	}
	// After a change, the run may know less than this test.
	if q.turned || s.Attempt == nil || link != s.Attempt.Generation {
		return
	}
	if candidate == nil {
		q.fail("%s with an unusable pair", step)
	}
	if !q.accepts(candidate.leaf) {
		q.fail("%s with a pair that the endpoint does not accept", step)
	}
	if q.anybody && !q.switched && q.accepts(current.leaf) {
		q.fail("%s although the endpoint accepts everybody", step)
	}
}

func (q *sequence) play(length int) {
	for range length {
		if q.hostile {
			q.world.real = q.world.real.Add([]time.Duration{time.Hour, 25 * time.Hour}[q.random.IntN(2)])
			q.hostility()
			if q.one(40) {
				q.person()
			} else {
				q.run(q.one(20), !q.one(3))
			}
			continue
		}
		q.world.real = q.world.real.Add([]time.Duration{time.Hour, time.Hour, 6 * time.Hour, day, 3 * day, 12 * day}[q.random.IntN(6)])
		if q.one(60) {
			q.world.real = q.world.real.Add(lifetime)
			q.note("switched off for %s", lifetime)
		}
		q.faults()
		switch {
		case q.one(25):
			q.person()
		case q.one(20):
			q.start()
			q.note("application restarted")
		default:
			q.run(q.one(10), q.one(3))
		}
	}
	q.recover()
}

func (q *sequence) faults() {
	if !q.one(3) {
		return
	}
	q.issuerDown, q.endpointDown, q.deaf, q.sick = q.one(4), q.one(4), q.one(6), q.one(6)
	q.lateIssue, q.anybody, q.clumsy, q.mute, q.approvals = q.one(3), q.one(10), q.one(8), q.one(8), 0
	q.optional = q.one(2)
	q.unasked = !q.optional && q.one(2)
	if q.one(5) {
		q.approvals = 3
	}
	q.room = -1
	if q.one(8) {
		q.room = q.random.IntN(12)
	}
	q.spoil, q.refuses, q.breaks, q.skew = nil, nil, nil, 0
	now := q.world.real.Add(-2 * time.Minute)
	young := func(c *x509.Certificate) bool { return c.NotBefore.After(now) }
	old := func(c *x509.Certificate) bool { return !c.NotBefore.After(now) }
	text := ""
	if q.one(6) {
		q.spoil, text = named("other"), text+" wrong-identity"
	}
	if q.one(5) {
		q.refuses, text = young, text+" new-certificates-refused"
	} else if q.one(8) {
		q.refuses, text = old, text+" old-certificates-refused"
	}
	if q.one(5) {
		q.breaks, text = young, text+" new-certificates-break"
	}
	if q.one(6) {
		q.skew = []time.Duration{20 * day, 65 * day, 3650 * day, -14600 * day}[q.random.IntN(4)]
	}
	q.note("faults: issuer-down=%t endpoint-down=%t open=%t optional=%t unasked=%t deaf=%t clumsy=%t mute=%t sick=%t late=%t approvals=%d room=%d skew=%s%s", q.issuerDown, q.endpointDown, q.anybody, q.optional, q.unasked, q.deaf, q.clumsy, q.mute, q.sick, q.lateIssue, q.approvals, q.room, q.skew, text)
	q.working() // an outage ends the session
}

// hostility makes long series of switches and ways back likely.
func (q *sequence) hostility() {
	s, _, err := q.r.store.load()
	if err != nil {
		return
	}
	p, err := q.r.store.pair(s.Confirmed)
	if err != nil {
		q.fail("the confirmed pair: %v", err)
	}
	others := func(c *x509.Certificate) bool { return serial(&pair{leaf: c}) != serial(p) }
	minds := []func(*x509.Certificate) bool{nil, only(p), others}
	mind, next := q.random.IntN(3), q.random.IntN(4)
	q.refuses, q.endpointDown, q.breaks = minds[mind], q.one(6), minds[2*q.random.IntN(2)]
	q.mute, q.clumsy, q.room = q.one(8), q.one(8), -1
	if q.one(8) {
		q.room = q.random.IntN(8)
	}
	if q.turnAt = 0; q.one(2) {
		q.turnAt = q.attempts + 1 + q.random.IntN(12)
	}
	q.turn = func() {
		q.turned = true
		if q.endpointDown = next == 3; !q.endpointDown {
			q.refuses = minds[next]
		}
	}
	q.note("hostile: refuses %d, then %d at connection %d; breaks=%t down=%t mute=%t clumsy=%t room=%d", mind, next, q.turnAt-q.attempts, q.breaks != nil, q.endpointDown, q.mute, q.clumsy, q.room)
	q.working()
}

// person adopts a new pair, possibly interrupted.
func (q *sequence) person() {
	certificate, key := q.pair("gateway")
	before, _, _ := q.r.store.load()
	q.adopting = true
	if q.one(3) {
		q.crash = at(1 + q.random.IntN(40))
	}
	if !q.calm && q.one(6) {
		q.unread = q.reads + 1 + q.random.IntN(3)
	}
	var err error
	finished := q.survive(func() { _, err = q.r.Adopt(certificate, key) })
	q.crash, q.unread, q.adopting, q.untidy = nil, 0, false, q.untidy || !finished || err != nil
	q.note("adoption: finished=%t error=%v", finished, err)
	after, link, loadErr := q.r.store.load()
	if q.broken = loadErr != nil || q.r.stoppedByLink(link); !q.broken && (before == nil || after.Confirmed != before.Confirmed) {
		q.reloads = 0
	}
	if finished && err == nil {
		if q.broken {
			q.fail("the adoption reports success but is incomplete")
		}
		q.start()
	}
	if q.current(); !q.broken {
		q.keepsAWorkingPair()
	}
}

func (r *Rotator) stoppedByLink(link uint64) bool {
	s, _, err := r.store.load()
	return err != nil || link != s.Confirmed && (s.Attempt == nil || link != s.Attempt.Generation)
}

func (q *sequence) run(force, interrupted bool) {
	before, link, current, err := q.r.load()
	if err != nil {
		q.fail("before a run: %v", err)
	}
	q.switched = link != before.Confirmed
	worked := q.working() && (serial(q.app) == serial(current) || serial(q.app) == serial(q.world.current()))
	quiet := !force && before.Attempt == nil && q.r.now().Before(q.r.due(current))
	var files map[string]string
	if quiet {
		files = q.snapshot()
	}
	if force {
		q.reloads = 0
	}
	if interrupted {
		q.crash = at(1 + q.random.IntN(40))
	}
	q.steps, q.lost, q.turned = nil, 0, false
	if !q.calm && q.one(5) {
		q.lose(1 + q.random.IntN(8))
	}
	if !q.calm && q.one(8) {
		q.unread = q.reads + 1 + q.random.IntN(16)
	}
	var report Report
	finished := q.survive(func() { report, err = q.r.Run(force) })
	unreadable := q.unread > 0 && q.reads >= q.unread
	q.crash, q.unread = nil, 0
	q.keepsAWorkingPair()
	q.world.current()
	// A run that must not touch anything does not remove files either.
	untidy := q.untidy
	full := finished && errors.Is(err, ErrStorage)
	q.untidy = !finished || full || untidy && q.r.stopped(before, link, current) != ""
	if !finished {
		q.note("%s run(force=%t) crashed at %q", stamp(q.world.real), force, q.steps[len(q.steps)-1])
		if s := q.state(); s.Confirmed != before.Confirmed {
			q.reloads = 0
		}
		if q.one(2) {
			q.start()
			q.note("power cut")
		}
		return
	}
	q.note("%s run(force=%t): %s, %v", stamp(q.world.real), force, report.Result, err)
	after, now, _, loadErr := q.r.load()
	if loadErr != nil {
		q.fail("after a run: %v", loadErr)
	}
	if after.Confirmed != before.Confirmed {
		q.reloads = 0
	}
	if full && q.room != 0 && !unreadable {
		q.fail("%v on a healthy disk with free space", err)
	}
	if !full && (err == nil) != (len(report.Problems) == 0) {
		q.fail("result %v with the problems %v", err, report.Problems)
	}
	// Without a health command, a program that reads the key and then stops looks well.
	fooled := q.mute && q.r.health == nil
	if report.Result == "rotated" && report.Verified && !q.turned && (q.anybody || !fooled && (!q.working() || serial(q.app) != report.Serial)) {
		q.fail("a rotation is verified although the application does not work with the new pair")
	}
	if slow := slowSteps(q.steps); slow > stepLimit {
		q.fail("%d steps with a time limit", slow)
	}
	if quiet && !untidy && (report.Result != "idle" && !full || !maps.Equal(files, q.snapshot())) {
		q.fail("a run without work changed files")
	}
	// Without a reload command, only a health command that worked before can tell
	// that the new pair breaks the application.
	blind := (q.r.reload == nil || q.mute) && (q.r.health == nil || q.sick)
	if worked && !blind && !q.turned && !q.working() && q.useful(current, q.world.current()) {
		q.fail("the run took the application offline")
	}
	if age := q.r.now().Sub(before.ConfirmedAt); report.Result == "rotated" && !force && before.Attempt == nil && !before.Adopted && age >= 0 && age < q.r.pause(current) {
		q.fail("two rotations within %s", age)
	}
	if a := after.Attempt; a != nil && exhausted(a) && err == nil {
		q.fail("nobody learns that there are no further attempts")
	}
	if q.broken {
		if after.Confirmed != before.Confirmed || now != link {
			q.fail("a run continued after an unfinished adoption")
		}
		return
	}
	calm := !full && q.room < 0 && !q.turned && !q.endpointDown && !q.anybody && q.skew.Abs() < q.serverTime
	if a := after.Attempt; calm && a != nil && !q.trusts(q.world.current().leaf) && q.r.stopped(after, now, current) == "" {
		for _, n := range []uint64{a.Generation, a.Fallback} {
			if stored, err := q.r.store.pair(n); err == nil && q.trusts(stored.leaf) {
				q.fail("the endpoint accepts only the stored pair %d, but it is not used", n)
			}
		}
	}
	if found, _ := q.r.store.generations(); !q.untidy && len(found) > 4 {
		q.fail("%d generations on disk", len(found))
	}
}

// keepsAWorkingPair checks that the last pair that is known to work is still there.
func (q *sequence) keepsAWorkingPair() {
	s, _, current, err := q.r.load()
	if err != nil {
		q.fail("after a run: %v", err)
	}
	if s.Unverified == "" {
		q.proven = serial(current)
	} else if p, err := q.r.store.pair(s.Previous); err != nil || serial(p) != q.proven {
		q.fail("the last pair that is known to work is gone: %v", err)
	}
}

// useful reports whether the application could work with one of the pairs.
func (q *sequence) useful(pairs ...*pair) bool {
	return slices.ContainsFunc(pairs, func(p *pair) bool {
		return q.accepts(p.leaf) && (q.breaks == nil || !q.breaks(p.leaf))
	})
}

// recover removes every fault. Within the time that an old certificate may still
// be valid, the device has to work again or to name what a person has to do.
func (q *sequence) recover() {
	q.issuerDown, q.endpointDown, q.anybody, q.deaf, q.clumsy, q.mute, q.sick, q.lateIssue, q.room, q.calm = false, false, false, false, false, false, false, true, -1, true
	q.spoil, q.refuses, q.breaks, q.skew, q.turnAt = nil, nil, nil, 0, 0
	q.note("all faults removed")
	for q.broken {
		q.person()
	}
	if q.unnoticed && q.r.health == nil {
		q.start()
		q.note("somebody restarts the application, because the program cannot know that it stopped")
	}
	for range 70 {
		q.run(false, false)
		if s := q.state(); s.Attempt == nil || exhausted(s.Attempt) {
			break
		}
		q.world.real = q.world.real.Add(13 * time.Hour)
	}
	if s := q.state(); s.Adopted || s.Unverified != "" || s.Attempt != nil && exhausted(s.Attempt) {
		q.run(true, false)
		for range q.approvals {
			q.run(false, false)
		}
	}
	if s := q.state(); s.Adopted || s.Unverified != "" || s.Attempt != nil || !q.working() || serial(q.app) != serial(q.world.current()) {
		q.fail("the device did not recover: working %t, %+v", q.working(), s)
	}
}
