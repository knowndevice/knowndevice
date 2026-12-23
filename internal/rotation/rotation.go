// SPDX-License-Identifier: Apache-2.0

package rotation

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"time"

	"github.com/knowndevice/knowndevice/internal/endpoint"
)

// reloadLimit bounds the reloads that are spent on replacing one pair, so that a
// fault which returns with every attempt cannot restart the application forever. After
// that, two more may only bring the application to the pair that works.
const reloadLimit = 6

const (
	refusesNew  = "the endpoint accepts the current certificate but not the new one"
	refusesBoth = "the endpoint accepts neither certificate; it may be unavailable"
	expiredBoth = "both certificates have expired by the device clock and the endpoint accepts neither"
	acceptsAll  = "the endpoint also accepts a client without a certificate, so it cannot show whether a new certificate works"
	tooMany     = "because the limit of reloads for one rotation is reached"
	notReloaded = "the application was not reloaded again, " + tooMany

	switchedBack = "switched back: "
	interrupted  = "an earlier run was interrupted"
)

var (
	ErrAttention = errors.New("the rotation needs attention")
	ErrExpired   = errors.New("the certificate has expired")

	// errRecorded ends a run whose reason is already in the state.
	errRecorded = errors.New("recorded")
)

// Rotator performs rotations in one managed directory. Its methods take no
// context: a run is stopped by ending the process, which every step survives,
// while a cancelled step could pass for a failed one.
type Rotator struct {
	config   *Config
	store    *store
	messages io.Writer

	now      func() time.Time
	sleep    func(time.Duration)
	interval time.Duration // between two health checks
	try      func(*tls.Certificate) error
	issue    func(context.Context, *pair, []byte) ([]byte, error)
	reload   func(context.Context, *pair) error // nil without a command
	health   func(context.Context, *pair) error // nil without a command
	watch    func(key, link string) (func(time.Duration) bool, error)
}

// New prepares a rotator. Progress and the output of commands go to messages.
func New(c *Config, messages io.Writer) *Rotator {
	r := &Rotator{config: c, store: openStore(c.Directory, c.gid), messages: messages, now: time.Now, sleep: time.Sleep, interval: time.Second, watch: watchOpen}
	r.try = func(certificate *tls.Certificate) error { return c.target.Try(context.Background(), certificate) }
	r.issue = func(ctx context.Context, current *pair, csr []byte) ([]byte, error) {
		if c.Issuer.StepCA != "" {
			return stepCA(ctx, c.Issuer.StepCA, c.roots, current, csr)
		}
		return command(ctx, c.Issuer.Command, r.environment(current), csr, messages)
	}
	run := func(argv []string) func(context.Context, *pair) error {
		if len(argv) == 0 {
			return nil
		}
		return func(ctx context.Context, p *pair) error {
			_, err := command(ctx, argv, r.environment(p), nil, messages)
			return err
		}
	}
	r.reload, r.health = run(c.Reload), run(c.Health)
	return r
}

func (r *Rotator) environment(p *pair) []string {
	return []string{
		"KNOWNDEVICE_CERT=" + r.store.path("current", certName),
		"KNOWNDEVICE_KEY=" + r.store.path("current", keyName),
		"KNOWNDEVICE_SERIAL=" + serial(p),
	}
}

func serial(p *pair) string { return fmt.Sprintf("%X", p.leaf.SerialNumber) }

func (r *Rotator) say(format string, arguments ...any) {
	fmt.Fprintf(r.messages, format+"\n", arguments...)
}

func (r *Rotator) limited() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), time.Duration(r.config.Timeout))
}

// window is the time before expiry in which a rotation is due. A third of the
// lifetime always passes first, so a wrong setting cannot make every run rotate.
func (r *Rotator) window(p *pair) time.Duration {
	lifetime := p.leaf.NotAfter.Sub(p.leaf.NotBefore)
	window := time.Duration(r.config.RenewBefore)
	if window == 0 {
		window = lifetime / 3
	}
	return min(window, lifetime/3*2)
}

func (r *Rotator) due(p *pair) time.Time { return p.leaf.NotAfter.Add(-r.window(p)) }

// pause is the time until the next attempt after a switch back or an unusable
// certificate.
func (r *Rotator) pause(p *pair) time.Duration { return min(r.window(p)/4, 24*time.Hour) }

// resting reports until when a pause lasts. One that starts in the future comes from
// a wrong clock.
func (r *Rotator) resting(since time.Time, current *pair) (time.Time, bool) {
	until := since.Add(r.pause(current))
	return until, !since.IsZero() && !r.now().Before(since) && r.now().Before(until)
}

// opens returns the time from which a run starts a rotation. With a wrong clock, or
// an authority that grants no longer validity, a pair is due again at once. Without a
// pause after each rotation, every run would then restart the application.
func (r *Rotator) opens(s *state, current *pair) time.Time {
	due, rested := r.due(current), s.ConfirmedAt.Add(r.pause(current))
	if s.Adopted || s.ConfirmedAt.After(r.now()) || rested.Before(due) {
		return due
	}
	return rested
}

// exhausted reports whether a switch and its way back would exceed the limit.
func exhausted(a *attempt) bool { return a.Reloads+2 > reloadLimit }

// stale reports whether a key that got no certificate, or a certificate that the
// endpoint refuses, has had enough time. Shortly before the current certificate
// expires the answer is no, because the candidate may become the last one.
func (r *Rotator) stale(a *attempt, current *pair) bool {
	patience := r.window(current) / 4
	return r.now().Sub(a.Started) >= patience && r.now().Add(patience).Before(current.leaf.NotAfter)
}

func (r *Rotator) expired(p *pair) bool { return !r.now().Before(p.leaf.NotAfter) }

// verdict is what the endpoint says about a pair.
type verdict int

const (
	silent  verdict = iota // it has not judged the pair, or accepts nothing and has not judged the other one
	neither                // it refuses this pair and the other one
	refused                // it accepts only the other pair
	open                   // it accepts everybody
	accepted
)

// judge asks the endpoint about p; nil stands for a client without a certificate.
// Any connection can get lost, so both pairs get a second chance, and only two refusals
// count. The second result tells whether the endpoint has accepted the other pair
// meanwhile.
func judge(try func(*tls.Certificate) error, p, other *pair) (v verdict, preferred bool, problem error) {
	refusals, others := 0, 0
	ask := func(p *pair, count *int) error {
		err := try(p.certificate())
		if err != nil && !errors.Is(err, endpoint.ErrNotJudged) {
			*count++
		}
		return err
	}
	for range 2 {
		if problem = ask(p, &refusals); problem == nil {
			return accepted, preferred, nil
		} else if errors.Is(problem, endpoint.ErrNotAsked) {
			return open, preferred, problem
		}
		preferred = preferred || other != nil && ask(other, &others) == nil
	}
	switch {
	case refusals < 2:
		v = silent
	case preferred:
		v = refused
	case other == nil || others == 2:
		v = neither
	}
	return v, preferred, problem
}

// ask returns what the endpoint says about a new pair and what is doubtful about the
// answer. Only accepted allows a switch.
func (r *Rotator) ask(a *attempt, candidate, current *pair) (verdict, string) {
	v, preferred, err := judge(r.try, candidate, current)
	if preferred {
		a.answer = accepted
	}
	if v == accepted && a.answer == silent {
		// Now a refusal of the current pair can be told from an endpoint that is down.
		r.inquire(a, current, candidate)
	}
	anybody := open
	if v == accepted {
		if anybody, _, err = judge(r.try, nil, candidate); anybody < refused {
			v, preferred = anybody, false
		}
	}
	switch {
	case v == refused, v == silent && preferred:
		return v, fmt.Sprintf("%s: %v", refusesNew, err)
	case v == neither && r.expired(candidate) && r.expired(current):
		return v, fmt.Sprintf("%s: %v", expiredBoth, err)
	case v < refused:
		return v, fmt.Sprintf("%s: %v", refusesBoth, err)
	case anybody == refused:
		return v, ""
	case a.answer == refused:
		// It refuses the current pair, so it does look at certificates.
		return v, acceptsAll
	}
	return open, acceptsAll
}

// inquire records what the endpoint says about the confirmed pair. Without a verdict, its
// last answer in this run still holds. The result tells whether it has accepted the other
// pair meanwhile.
func (r *Rotator) inquire(a *attempt, current, other *pair) bool {
	v, preferred, _ := judge(r.try, current, other)
	switch v {
	case open, accepted:
		a.answer = accepted
	case refused:
		a.answer = refused
	}
	return preferred
}

// usable reports whether the confirmed pair is worth protecting. Without an answer of
// the endpoint, the device clock decides.
func (r *Rotator) usable(a *attempt, current *pair) bool {
	return a.answer == accepted || a.answer == silent && !r.expired(current)
}

// lost reports whether only another certificate helps: the endpoint refuses both pairs, the
// new one has expired and the confirmed one is not worth protecting. One clock alone does
// not prove that.
func (r *Rotator) lost(a *attempt, v verdict, candidate, current *pair) bool {
	return v == neither && r.expired(candidate) && !r.usable(a, current)
}

// load returns the state, the generation that current points to and the
// confirmed pair.
func (r *Rotator) load() (*state, uint64, *pair, error) {
	s, link, err := r.store.load()
	if err != nil {
		return nil, 0, nil, err
	}
	p, err := r.store.pair(s.Confirmed)
	if errors.Is(err, ErrStorage) {
		return nil, 0, nil, err
	} else if err != nil {
		return nil, 0, nil, fmt.Errorf("%w: the confirmed pair: %w", errDamaged, err)
	}
	return s, link, p, nil
}

// Status describes the state on disk without changing anything.
func (r *Rotator) Status() (Report, error) {
	if err := r.store.untouched(); err != nil {
		return Report{}, err
	}
	s, link, current, err := r.load()
	if err != nil {
		return Report{}, err
	}
	report := r.assess(s, link, current)
	return report, report.err()
}

// Run performs at most one rotation. With force it starts one that is not due,
// or gives an unsuccessful one a new series of switches.
func (r *Rotator) Run(force bool) (Report, error) {
	release, err := r.store.lock()
	if err != nil {
		return Report{}, err
	}
	defer release()
	s, link, current, err := r.load()
	if err != nil {
		return Report{}, err
	}
	before := s.Confirmed
	if r.stopped(s, link, current) == "" {
		if err := r.store.clean(s, link); err != nil {
			return Report{}, err
		}
		if err := r.rotate(s, link, current, force); err != nil && !errors.Is(err, errRecorded) {
			return Report{}, err
		}
		if s, link, current, err = r.load(); err != nil {
			return Report{}, err
		}
	}
	report := r.assess(s, link, current)
	switch {
	case s.Confirmed != before:
		report.Result = "rotated"
	case s.Attempt != nil:
		report.Result = "not-rotated"
	default:
		report.Result = "idle"
	}
	return report, report.err()
}

func (r *Rotator) rotate(s *state, link uint64, current *pair, force bool) error {
	if s.Attempt == nil {
		if !force && r.now().Before(r.opens(s, current)) {
			return nil
		}
		if err := r.start(s); err != nil {
			return err
		}
	} else if force {
		s.Attempt.Reloads, s.Attempt.Paused, s.Attempt.Issued = 0, time.Time{}, time.Time{}
		if link == s.Attempt.Generation {
			s.Attempt.Reloads, s.Attempt.Reserved = 1, true
		}
	}
	a := s.Attempt
	n, stored, err := r.stored(a, current)
	if err != nil {
		return err
	}
	works := r.inquire(a, current, stored)
	switch {
	case a.Returning && r.usable(a, current):
		if !strings.HasPrefix(a.Problem, switchedBack) {
			a.Problem = switchedBack + interrupted
		}
		return r.back(s, link, current)
	case link == a.Generation:
		return r.resume(s, current, force)
	case works && !r.usable(a, current):
		a.Generation, a.Fallback = n, 0
	}
	candidate, doubt, err := r.prepare(s, current, force)
	if err != nil {
		return err
	}
	a.HealthBefore = r.health != nil && r.healthy(current) == nil
	if err := r.store.share(a.Generation); err != nil {
		return err
	}
	if a.Returning {
		// Until now the missing backLink may have been the only trace of it.
		if err := r.store.save(s); err != nil {
			return err
		}
	}
	a.Problem = ""
	// The way back is prepared and counted in advance, because a full disk could prevent
	// that later. At the limit, only a switch away from a worthless pair gets here.
	if err := r.store.link(newLink, a.Generation); err != nil {
		return err
	}
	if err := r.store.link(backLink, s.Confirmed); err != nil {
		return err
	}
	reload := true
	if a.Reserved = !exhausted(a); a.Reserved {
		a.Reloads += 2
	} else {
		reload = a.spend(reloadLimit + 2)
	}
	if err := r.store.save(s); err != nil {
		return err
	}
	seen := r.observe(a.Generation, r.store.path("current"))
	if err := r.store.point(a.Generation); err != nil {
		seen(0)
		return err
	}
	r.say("switched to generation %d, certificate %s", a.Generation, serial(candidate))
	return r.activate(s, current, candidate, doubt, reload, seen)
}

// resume continues after a run that ended between a switch and its result. The
// endpoint may have changed its mind since then.
func (r *Rotator) resume(s *state, current *pair, force bool) error {
	a := s.Attempt
	candidate, err := r.store.pair(a.Generation)
	if errors.Is(err, ErrStorage) {
		return err
	}
	if err != nil {
		a.Problem = fmt.Sprintf("%sthe new pair is damaged: %v", switchedBack, err)
		return r.back(s, a.Generation, current)
	}
	v, doubt := r.ask(a, candidate, current)
	switch {
	case v == refused || force && v == neither || r.lost(a, v, candidate, current):
		// If both are refused, only a later run asks for another certificate.
		a.Problem = switchedBack + doubt
		return r.back(s, a.Generation, current)
	case v < refused:
		return r.fail(s, "%s", doubt)
	}
	reload := a.spend(reloadLimit) || !r.usable(a, current) && a.spend(reloadLimit+2)
	// After a failed switch, a reload that is left belongs to the pair that worked.
	left := a.Reserved || a.Reloads < reloadLimit+2
	if failed := !a.Paused.IsZero(); !reload && failed && left && r.usable(a, current) {
		a.Problem = switchedBack + notReloaded
		return r.back(s, a.Generation, current)
	}
	if err := r.store.save(s); err != nil {
		return err
	}
	return r.activate(s, current, candidate, doubt, reload, r.observe(a.Generation, ""))
}

// start begins an attempt, or continues one with a new key. The reloads so far
// stay counted, because they belong to the pair that is being replaced. A complete
// candidate stays on disk until its successor is complete.
func (r *Rotator) start(s *state) error {
	n, err := r.store.next(s)
	if err != nil {
		return err
	}
	if s.Attempt == nil {
		s.Attempt = &attempt{}
	} else if _, err := r.store.pair(s.Attempt.Generation); err == nil {
		s.Attempt.Fallback = s.Attempt.Generation
	} else if errors.Is(err, ErrStorage) {
		return err
	}
	s.Attempt.Generation, s.Attempt.Started = n, r.now().UTC()
	if err := r.store.save(s); err != nil {
		return err
	}
	return r.store.clean(s, s.Confirmed)
}

// fail records why this run stops before a switch.
func (r *Rotator) fail(s *state, format string, arguments ...any) error {
	a := s.Attempt
	a.Problem = fmt.Sprintf(format, arguments...)
	if now := r.now().UTC(); a.Started.After(now) {
		a.Started = now
	}
	if err := r.store.save(s); err != nil {
		return err
	}
	return errRecorded
}

// wait ends a run that leaves the next attempt to a later one. The reason is in the
// state, unless a killed run could not write one.
func (r *Rotator) wait(s *state) error {
	if a := s.Attempt; a.Problem == "" && !exhausted(a) {
		return r.fail(s, interrupted)
	}
	return errRecorded
}

// prepare returns a pair that may become current, and what is doubtful about it. It
// obtains at most one certificate in a run.
func (r *Rotator) prepare(s *state, current *pair, force bool) (*pair, string, error) {
	a := s.Attempt
	held := func() bool {
		_, rest := r.resting(a.Paused, current)
		return (rest || exhausted(a)) && r.usable(a, current)
	}
	if held() {
		return nil, "", r.wait(s)
	}
	for {
		candidate, fresh, err := r.candidate(s, current)
		if err != nil {
			return nil, "", err
		}
		v, problem := r.ask(a, candidate, current)
		if held() { // The endpoint accepts the current pair again.
			return nil, "", r.wait(s)
		} else if v == accepted {
			r.say("the endpoint accepts the new certificate")
			return candidate, problem, nil
		}
		judged := v == refused || v == neither
		replace := force && judged || v == refused && r.stale(a, current) || r.lost(a, v, candidate, current)
		if fresh || !replace {
			return nil, "", r.fail(s, "%s", problem)
		}
		r.say("the new certificate has to be replaced: %s", problem)
		a.Problem = problem
		if err := r.start(s); err != nil {
			return nil, "", err
		}
	}
}

// stored returns the newest complete pair of the attempt and its generation. As long
// as a successor has no certificate, this is the pair that it replaces. Whether it has
// expired is left to the endpoint.
func (r *Rotator) stored(a *attempt, current *pair) (uint64, *pair, error) {
	for _, n := range []uint64{a.Generation, a.Fallback} {
		p, err := r.store.pair(n)
		if errors.Is(err, ErrStorage) {
			return 0, nil, err
		} else if err == nil && r.fits(p, current) == nil {
			return n, p, nil
		}
	}
	return 0, nil, nil
}

// candidate returns the stored candidate or obtains one. The second result tells
// whether the certificate arrived in this run.
func (r *Rotator) candidate(s *state, current *pair) (*pair, bool, error) {
	p, err := r.store.pair(s.Attempt.Generation)
	if errors.Is(err, ErrStorage) {
		return nil, false, err
	} else if err == nil {
		if err = r.fits(p, current); err == nil {
			return p, false, nil
		}
	}
	if missing := errors.Is(err, fs.ErrNotExist); !missing || r.stale(s.Attempt, current) {
		if !missing {
			r.say("the stored candidate is unusable: %v", err)
		}
		if err := r.start(s); err != nil {
			return nil, false, err
		}
	}
	p, err = r.obtain(s, current)
	return p, true, err
}

// fits checks everything about a new pair that does not need the endpoint. Its
// expiry against the device clock is left to the endpoint.
func (r *Rotator) fits(p, current *pair) error {
	if err := p.verify(r.config.roots, r.now()); err != nil {
		return err
	}
	return p.replaces(current)
}

// obtain asks the issuer for a certificate. The key is on disk before the
// request and stays the same until a certificate arrives, because an issuer that
// waits for an approval has to recognize the repeated request. A certificate that is of no
// use, for example because of a wrong clock, does not lead to the next request at once.
func (r *Rotator) obtain(s *state, current *pair) (*pair, error) {
	if _, rest := r.resting(s.Attempt.Issued, current); rest {
		return nil, r.wait(s)
	}
	keyPEM, key, err := r.store.key(s.Attempt.Generation)
	if errors.Is(err, ErrStorage) {
		return nil, err
	} else if err != nil {
		if keyPEM, key, err = current.newKey(); err != nil {
			return nil, err
		}
		if err := r.store.saveKey(s.Attempt.Generation, keyPEM); err != nil {
			return nil, err
		}
	}
	csr, err := current.request(key)
	if err != nil {
		return nil, err
	}
	// Without this write, a full disk would cost a certificate with every run.
	if err := r.store.save(s); err != nil {
		return nil, err
	}
	// Certificates count whole seconds. One that is issued in the same second as the
	// current one would not expire later.
	r.sleep(time.Second)
	ctx, cancel := r.limited()
	defer cancel()
	chain, err := r.issue(ctx, current, csr)
	if err != nil {
		return nil, r.fail(s, "no new certificate: %v", err)
	}
	s.Attempt.Issued = r.now().UTC()
	candidate, err := parsePair(chain, keyPEM)
	if err == nil {
		err = r.fits(candidate, current)
	}
	if err != nil {
		s.Attempt.Paused = s.Attempt.Issued
		return nil, r.fail(s, "the issued certificate is not usable: %v", err)
	}
	if err := r.store.saveChain(s.Attempt.Generation, candidate.chainPEM); err != nil {
		return nil, r.fail(s, "the new certificate could not be stored: %v", err)
	}
	s.Attempt.Fallback = 0
	if err := r.store.save(s); err != nil {
		return nil, err
	}
	r.say("received certificate %s, valid until %s", serial(candidate), stamp(candidate.leaf.NotAfter))
	return candidate, nil
}

// observe starts to watch the key of generation n, before link moves to it or, with
// an empty link, afterwards. The returned function waits at most as long as its
// argument says until a process opens the key, ends the watch and returns what
// remains doubtful.
func (r *Rotator) observe(n uint64, link string) func(time.Duration) string {
	opened, err := r.watch(r.store.generation(n, keyName), link)
	return func(limit time.Duration) string {
		if err != nil {
			return fmt.Sprintf("whether a process opened the new key could not be observed: %v", err)
		}
		if !opened(limit) {
			return "no process opened the new key after the switch"
		}
		return ""
	}
}

// activate makes the application use the candidate that current points to. Then
// it keeps the candidate or switches back.
func (r *Rotator) activate(s *state, current, candidate *pair, doubt string, reload bool, seen func(time.Duration) string) error {
	a := s.Attempt
	var problems []string
	add := func(problem string) {
		if problem != "" {
			problems = append(problems, problem)
		}
	}
	add(doubt)
	blame := false // the new pair broke what worked before
	if reload {
		limit := time.Duration(r.config.Timeout)
		if r.reload != nil {
			ctx, cancel := r.limited()
			err := r.reload(ctx, candidate)
			cancel()
			if err != nil {
				add(fmt.Sprintf("the reload failed: %v", err))
				blame, limit = true, 0
			}
		}
		if unseen := seen(limit); !blame {
			add(unseen)
		}
	} else {
		seen(0)
		add(notReloaded)
	}
	if r.health != nil && !blame {
		if err := r.healthy(candidate); err != nil {
			add(fmt.Sprintf("the health command fails: %v", err))
			blame = a.HealthBefore
		}
	}
	if blame {
		if r.inquire(a, current, candidate); r.usable(a, current) {
			a.Problem = switchedBack + join(problems)
			return r.back(s, a.Generation, current)
		}
		add("there is no way back, because the old certificate no longer works")
	}
	// Only a pair that is known to work replaces the last one that was.
	if s.Unverified == "" {
		s.Previous = s.Confirmed
	}
	s.Confirmed, s.ConfirmedAt, s.Adopted, s.Unverified, s.Attempt = a.Generation, r.now().UTC(), false, join(problems), nil
	if err := r.store.save(s); err != nil {
		return err
	}
	r.say("generation %d is confirmed", s.Confirmed)
	return r.store.clean(s, s.Confirmed)
}

// healthy repeats the health command until it passes or the time limit is over.
func (r *Rotator) healthy(p *pair) error {
	ctx, cancel := r.limited()
	defer cancel()
	var problem error
	for {
		err := r.health(ctx, p)
		if err == nil {
			return nil
		}
		// The last command is cut off by the time limit and says less than the
		// one before it.
		if problem == nil || ctx.Err() == nil {
			problem = err
		}
		select {
		case <-ctx.Done():
			return problem
		case <-time.After(r.interval):
		}
	}
}

// back returns to the confirmed pair. The reload that the switch has reserved is still
// there as long as link has not moved, and then the way back is taken even if its
// intent cannot be written. Every other reload has to be counted first.
func (r *Rotator) back(s *state, link uint64, current *pair) error {
	a := s.Attempt
	reserved := a.Reserved && link == a.Generation
	reload := reserved || a.spend(reloadLimit+2)
	a.Returning = true
	if err := r.store.save(s); err != nil && !reserved {
		return err
	}
	if link != s.Confirmed {
		if err := r.store.point(s.Confirmed); err != nil {
			return err
		}
	}
	problem := a.Problem
	if r.reload != nil && !reload {
		problem += "; the application was not reloaded with the previous pair, " + tooMany + "; restart it"
	} else if r.reload != nil {
		ctx, cancel := r.limited()
		err := r.reload(ctx, current)
		cancel()
		if err != nil {
			problem += fmt.Sprintf("; the reload with the previous pair failed as well: %v", err)
		}
	}
	if r.health != nil {
		if err := r.healthy(current); err != nil {
			problem += fmt.Sprintf("; the health command also fails with the previous pair: %v", err)
		}
	}
	a.Returning, a.Reserved, a.Paused = false, false, r.now().UTC()
	return r.fail(s, "%s", problem)
}
