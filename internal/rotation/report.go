// SPDX-License-Identifier: Apache-2.0

package rotation

import (
	"fmt"
	"strings"
	"time"
)

// Report describes the managed pair. Every entry in Problems needs a person.
type Report struct {
	APIVersion string    `json:"apiVersion"`
	Directory  string    `json:"directory"`
	Result     string    `json:"result,omitempty"`
	Generation uint64    `json:"generation"`
	Subject    string    `json:"subject"`
	Serial     string    `json:"serial"`
	NotAfter   time.Time `json:"notAfter"`
	Due        time.Time `json:"due"`
	Verified   bool      `json:"verified"`
	Problems   []string  `json:"problems"`
	Attempt    *attempt  `json:"attempt,omitempty"`

	expired bool
}

func (r Report) err() error {
	switch {
	case r.expired:
		return fmt.Errorf("%w: %s", ErrExpired, join(r.Problems))
	case len(r.Problems) > 0:
		return fmt.Errorf("%w: %s", ErrAttention, join(r.Problems))
	}
	return nil
}

func join(problems []string) string { return strings.Join(problems, "; ") }

// stopped names a condition under which a run must not touch anything.
func (r *Rotator) stopped(s *state, link uint64, current *pair) string {
	if a := s.Attempt; link != s.Confirmed && (a == nil || link != a.Generation) {
		return "current is missing or points to a pair that the state does not know; an adoption was interrupted or the link was changed by hand; repeat rotate adopt"
	}
	// A switch would take the directory from the group that reads the current pair,
	// so that not even a way back would help it.
	if same, err := r.store.shared(s.Confirmed); err != nil || !same {
		return "the group in the configuration is not the one that can read the current pair; repeat rotate adopt with the files in current"
	}
	// The clocks of issuer and device may differ a little. A clock that was never
	// set would hide that a rotation is due.
	if r.now().Add(time.Hour).Before(current.leaf.NotBefore) {
		return fmt.Sprintf("the device clock shows %s, before the current certificate starts on %s; correct the clock", stamp(r.now()), stamp(current.leaf.NotBefore))
	}
	return ""
}

func (r *Rotator) assess(s *state, link uint64, current *pair) Report {
	now, expiry := r.now(), stamp(current.leaf.NotAfter)
	report := Report{APIVersion: APIVersion, Directory: r.store.dir, Generation: s.Confirmed, Subject: identity(current.leaf), Serial: serial(current), NotAfter: current.leaf.NotAfter.UTC(), Due: r.due(current).UTC().Truncate(time.Second), Verified: s.Unverified == "" && !s.Adopted && link == s.Confirmed, Problems: []string{}, Attempt: s.Attempt, expired: r.expired(current)}
	add := func(format string, arguments ...any) {
		report.Problems = append(report.Problems, fmt.Sprintf(format, arguments...))
	}
	if problem := r.stopped(s, link, current); problem != "" {
		add("%s", problem)
	}
	if report.expired {
		add("the certificate expired on %s and the device clock shows %s; if no new one can be issued, enroll the device again and adopt the new pair", expiry, stamp(now))
	}
	problem := ""
	if a := s.Attempt; a != nil {
		if problem = a.Problem; problem == "" && exhausted(a) {
			problem = "too many runs have ended during a switch"
		}
	}
	if a := s.Attempt; a == nil {
		if opens := r.opens(s, current); now.Before(opens) && !now.Before(r.due(current)) {
			add("the certificate was replaced on %s and is due again already; correct the device clock or the validity that the authority grants", stamp(s.ConfirmedAt))
		} else if now.After(opens.Add(r.pause(current))) {
			add("a rotation has been due since %s and no run has started it; check the timer", stamp(r.due(current)))
		}
	} else if problem == "" {
		if now.After(a.Started.Add(r.pause(current))) {
			add("the rotation that started on %s has not finished; check the timer", stamp(a.Started))
		}
	} else if exhausted(a) {
		add("%s; no further attempt before the certificate expires on %s; correct the cause and run rotate run --now", problem, expiry)
	} else if until, rest := r.resting(a.Paused, current); rest {
		add("%s; next attempt after %s", problem, stamp(until))
	} else {
		add("%s", problem)
	}
	if s.Adopted {
		add("no rotation has been completed yet; run rotate run --now while someone can watch it")
	}
	if s.Unverified != "" {
		last := ""
		if p, err := r.store.pair(s.Previous); err == nil {
			last = fmt.Sprintf("; the last pair that is known to work is in %s and valid until %s", r.store.generation(s.Previous), stamp(p.leaf.NotAfter))
		}
		add("%s; it is not certain that the application works with the new certificate%s; correct the cause and run rotate run --now", s.Unverified, last)
	}
	return report
}
