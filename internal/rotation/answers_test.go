// SPDX-License-Identifier: Apache-2.0

package rotation

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knowndevice/knowndevice/internal/endpoint"
	"github.com/knowndevice/knowndevice/internal/testpki"
)

// choice picks the answer to a question from a number of possibilities.
type choice func(question string, possibilities int) int

// A trial is a device in surroundings without any logic. choose picks every answer of the
// endpoint, the issuer, the commands and the watch. The rules hold for all answers.
type trial struct {
	*world
	choose choice

	// These last until the next run. A pair is named by its serial number, and "" stands
	// for a client without a certificate.
	accepted map[string]bool // pairs that the endpoint has accepted
	refusals map[string]int  // refusals of each pair without another answer in between
	beaten   map[string]bool // pairs that it has refused, and not accepted since, in favor of another one
	question []reply         // answers to a question that is not finished
	refused  string          // pair that the last question was about, if the endpoint refuses it
	force    bool            // a person has started the run
	before   *state          // on disk before the run
	stored   *pair           // new pair that was complete before the run
	begun    bool            // an earlier run has begun to replace it
	held     bool            // the run started in a pause or at the limit of reloads
	left     string          // serial number of the pair that the link has left
	loaded   string          // serial number of the pair at the last reload
	reloaded bool            // result of that reload
	opened   bool            // a process has opened the new key
	worked   bool            // the health command passed before the reload
	healthy  bool            // last result of the health command
	log      []string

	running string        // serial number of the pair that the application was told to load
	stopped bool          // it is not known to have started since then
	issued  time.Time     // when the last certificate arrived by the clock of the device
	clock   time.Duration // error of that clock at the last run
}

// A reply is one answer of the endpoint.
type reply struct {
	about string
	err   error
}

func (a reply) accepts() bool { return a.err == nil }
func (a reply) serves() bool  { return a.err == nil || errors.Is(a.err, endpoint.ErrNotAsked) }
func (a reply) refuses() bool { return a.err != nil && !errors.Is(a.err, endpoint.ErrNotJudged) }

func newTrial(w *world, answers []error, choose choice) *trial {
	q := &trial{world: w, choose: choose, stopped: w.app == nil}
	if w.app != nil {
		q.running = serial(w.app)
	}
	yes := func(what string) bool {
		answer := choose(what, 2) == 0
		q.note("%s: %t", what, answer)
		return answer
	}
	anonymous := slices.DeleteFunc(slices.Clone(answers), func(err error) bool { return err == endpoint.ErrNotAsked })
	w.r.try = func(certificate *tls.Certificate) error {
		defer w.step("endpoint answered")
		about, possible := number(w.t, certificate), answers
		if about == "" {
			possible = anonymous
		}
		answer := reply{about, possible[choose(about, len(possible))]}
		q.note("endpoint about %q: %v", about, answer.err)
		q.learn(answer)
		return answer.err
	}
	w.r.issue = func(ctx context.Context, current *pair, csr []byte) ([]byte, error) {
		if !yes("certificate") {
			w.step("issuer asked")
			return nil, errors.New("issuer unavailable")
		}
		return w.issue(ctx, current, csr)
	}
	w.r.reload = func(context.Context, *pair) error {
		q.stopped = true
		w.step("reload started")
		defer w.step("reload finished")
		q.loaded, q.healthy = serial(w.current()), false
		q.running = q.loaded
		q.reloaded = yes("reload")
		if q.stopped = !q.reloaded; q.stopped {
			return errors.New("the reload failed")
		}
		return nil
	}
	w.r.watch = func(string, string) (func(time.Duration) bool, error) {
		return func(limit time.Duration) bool {
			if limit > 0 {
				w.step("key awaited")
				q.opened = yes("key opened")
			}
			return limit > 0 && q.opened
		}, nil
	}
	w.r.health = func(context.Context, *pair) error {
		defer w.step("health answered")
		if q.healthy = yes("healthy"); q.loaded == "" {
			q.worked = q.healthy
		}
		if !q.healthy {
			return errors.New("unhealthy")
		}
		return nil
	}
	w.observe = q.rules
	return q
}

func (q *trial) note(format string, arguments ...any) {
	q.log = append(q.log, fmt.Sprintf(format, arguments...))
}

func (q *trial) fail(format string, arguments ...any) {
	q.t.Helper()
	q.t.Fatalf("FAILED "+format+"\n%s", append(arguments, strings.Join(q.log, "\n"))...)
}

// learn keeps what an answer proves about a pair, and what a whole question proves. The
// program asks about a pair at most twice, and about another one whenever the first one did
// not pass, so that a refusal can be told from an endpoint that is down.
func (q *trial) learn(answer reply) {
	about := answer.about
	switch {
	case answer.serves():
		q.accepted[about] = q.accepted[about] || answer.accepts()
		q.refusals[about], q.beaten[about] = 0, false
	case answer.refuses():
		q.refusals[about]++
	default:
		q.refusals[about] = 0
	}
	q.question, q.refused = append(q.question, answer), ""
	if answers := q.question; complete(answers) {
		q.question = nil
		q.conclude(answers)
	}
}

func complete(answers []reply) bool {
	first, last := answers[0].about, answers[len(answers)-1]
	switch {
	case last.about == first && last.serves():
		return true
	case len(answers) == 2:
		return last.about == first // there is no other pair
	case len(answers) == 3:
		return answers[1].accepts()
	}
	return len(answers) == 4
}

// conclude draws the conclusion from a question in which two refusals of a pair prove
// something. The pair is beaten if the endpoint has accepted the other one.
func (q *trial) conclude(answers []reply) {
	if len(answers) < 3 || !answers[0].refuses() || !answers[2].refuses() {
		return
	}
	about, other := answers[0].about, answers[1].about
	preferred := answers[1].accepts() || len(answers) == 4 && answers[3].accepts()
	neither := len(answers) == 4 && answers[1].refuses() && answers[3].refuses()
	q.beaten[about] = q.beaten[about] || preferred
	if neither && about == "" {
		q.refused = other
	} else if neither || preferred {
		q.refused = about
	}
}

// gone reports whether nothing is left to protect of the confirmed pair.
func (q *trial) gone(p *pair) bool {
	return q.beaten[serial(p)] || q.r.expired(p) && !q.accepted[serial(p)]
}

// rules checks every request for a certificate, every move of the link and every reload.
func (q *trial) rules(step string) {
	if step != "issuer asked" && step != "issuer answered" && step != "link renamed" && step != "reload started" {
		return
	}
	s := q.state()
	if s.Attempt == nil {
		return
	}
	link, err := q.r.store.current()
	must(q.t, err)
	confirmed, err := q.r.store.pair(s.Confirmed)
	must(q.t, err)
	kept, used, forward := serial(confirmed), serial(q.current()), link == s.Attempt.Generation
	switch step {
	case "issuer asked":
		if q.stored != nil {
			q.replaces(confirmed, kept, serial(q.stored))
		}
		if age := q.r.now().Sub(q.issued); !q.issued.IsZero() && age >= 0 && age < q.r.pause(confirmed) {
			q.fail("the last certificate arrived only %s ago", age)
		}
		return
	case "issuer answered":
		q.issued = q.r.now()
		return
	}
	q.note("%s, generation %d", step, link)
	if q.left = kept; !forward {
		q.left = ""
		if candidate, err := q.r.store.pair(s.Attempt.Generation); err == nil {
			q.left = serial(candidate)
		}
	}
	if step == "reload started" {
		if q.reloads++; q.reloads > reloadLimit+2 || forward && q.reloads > reloadLimit && !q.gone(confirmed) {
			q.fail("%d reloads for one certificate", q.reloads)
		}
		if s.Attempt.Reloads < q.reloads {
			q.fail("%d reloads, but %d on record", q.reloads, s.Attempt.Reloads)
		}
		return
	}
	back, err := q.r.store.target(backLink)
	must(q.t, err)
	switch {
	case !forward && q.beaten[used] && q.refusals[q.left] < 2:
		q.fail("a way back to a pair that the endpoint refuses")
	case !forward:
	case !q.accepted[used]:
		q.fail("a switch to a pair that the endpoint has not accepted")
	case q.refusals[used] > 1:
		q.fail("a switch to a pair that the endpoint has refused twice since")
	case q.gone(confirmed):
	case q.held:
		q.fail("a switch in a pause or beyond the limit, although the pair in use still works")
	case !s.Attempt.Reserved || back != s.Confirmed || s.Attempt.Reloads < q.reloads+2:
		q.fail("a switch without a way back: %+v, %d reloads so far, its link points to %d", s.Attempt, q.reloads, back)
	}
}

// replaces checks a request for a certificate although there is a complete new pair.
func (q *trial) replaces(confirmed *pair, kept, stored string) {
	age, patience := q.r.now().Sub(q.before.Attempt.Started), q.r.window(confirmed)/4
	switch {
	case q.beaten[kept] && q.refusals[stored] < 2:
		q.fail("another certificate although the endpoint accepts only the stored pair")
	case q.begun:
	case q.refusals[stored] < 2:
		q.fail("another certificate although the endpoint has not refused the stored pair")
	case q.force:
	case q.gone(confirmed) && q.r.expired(q.stored):
	case !q.accepted[kept]:
		q.fail("another certificate although the endpoint may be unavailable")
	case age < patience || !q.r.now().Add(patience).Before(confirmed.leaf.NotAfter):
		q.fail("another certificate after %s, although the current one expires on %s", age, confirmed.leaf.NotAfter)
	}
}

// run performs one run and checks its result. It returns false after a crash.
func (q *trial) run(force bool) bool {
	before, _, confirmed, err := q.r.load()
	must(q.t, err)
	q.force, q.before, q.stored, q.begun, q.held, q.worked = force, before, nil, false, false, false
	q.accepted, q.beaten = map[string]bool{}, map[string]bool{}
	q.refusals, q.question, q.refused = map[string]int{}, nil, ""
	q.loaded, q.reloaded, q.opened, q.healthy = "", false, false, false
	if q.steps, q.log, q.world.issued = nil, nil, 0; force || before.Attempt == nil {
		q.reloads = 0
	}
	if force || q.skew != q.clock { // no pause for a person, and none is certain if the clock has jumped
		q.issued, q.clock = time.Time{}, q.skew
	}
	if a := before.Attempt; a != nil {
		for _, n := range []uint64{a.Fallback, a.Generation} {
			if p, err := q.r.store.pair(n); err == nil {
				q.stored, q.begun = p, n != a.Generation
			}
		}
		_, rest := q.r.resting(a.Paused, confirmed)
		q.held, q.worked = !force && (rest || exhausted(a)), a.HealthBefore
	}
	var report Report
	finished := q.survive(func() { report, err = q.r.Run(force) })
	after, link, _, loadErr := q.r.load()
	must(q.t, loadErr)
	if after.Confirmed != before.Confirmed {
		q.reloads = 0
	}
	if slow := slowSteps(q.steps); slow > stepLimit {
		q.fail("%d steps with a time limit", slow)
	}
	if q.world.issued > 1 {
		q.fail("%d certificates in one run", q.world.issued)
	}
	if link != after.Confirmed && (after.Attempt == nil || link != after.Attempt.Generation) {
		q.fail("current points to generation %d: %+v", link, after)
	}
	if after.Unverified != "" {
		proven := before.Confirmed
		if before.Unverified != "" {
			proven = before.Previous
		}
		if _, err := q.r.store.pair(proven); err != nil || after.Previous != proven {
			q.fail("the last pair that is known to work is gone: %+v, %v", after, err)
		}
	}
	if a := after.Attempt; before.Attempt != nil && before.Attempt.Returning && a != nil && !a.Returning && q.loaded == "" && !strings.Contains(a.Problem, "the application was not reloaded") {
		q.fail("an unfinished way back is forgotten: %+v", a)
	}
	if !finished {
		if a := after.Attempt; q.world.issued > 0 && (a == nil || !a.Issued.Equal(q.issued)) {
			// Nothing on disk tells the next run about the certificate.
			if stored := slices.Index(q.steps, "cert.pem durable"); a != nil && stored >= 0 && slices.Contains(q.steps[stored:], "endpoint answered") {
				q.fail("a kill hides a certificate that arrived: %+v", a)
			}
			q.issued = time.Time{}
		}
		return false
	}
	used, problems := serial(q.current()), join(report.Problems)
	if (err == nil) != (problems == "") || err == nil && (link != after.Confirmed || after.Attempt != nil && exhausted(after.Attempt)) {
		q.fail("result %v with the problems %q", err, problems)
	}
	if a := after.Attempt; a != nil && (a.Problem == "" && !exhausted(a) || q.loaded == serial(confirmed) && !strings.HasPrefix(a.Problem, switchedBack)) {
		q.fail("nobody learns what became of the rotation: %+v", a)
	}
	if q.running != used && problems == "" {
		q.fail("nobody learns that the application uses another pair")
	}
	if force && q.stored != nil && q.refused == serial(q.stored) && !slices.ContainsFunc(q.steps, func(step string) bool {
		return step == "issuer asked" || step == "link renamed" || step == "reload started"
	}) {
		q.fail("a person cannot replace a pair that the endpoint refuses")
	}
	if slices.Contains(q.steps, "link renamed") {
		if q.beaten[used] && q.refusals[q.left] < 2 {
			q.fail("the run left a pair that the endpoint accepts for one that it refuses")
		}
		if q.loaded != used && !strings.Contains(problems, "the application was not reloaded") {
			q.fail("nobody learns that the application has to be restarted")
		}
	}
	if report.Result == "rotated" {
		if broken := q.loaded == used && (!q.reloaded || q.worked && !q.healthy); broken && !q.gone(confirmed) {
			q.fail("the application keeps a pair that it cannot use, although the last one still works")
		}
		if a := before.Attempt; q.loaded == "" && q.stopped && a != nil && !a.Paused.IsZero() && (a.Reserved || a.Reloads < reloadLimit+2) && !q.gone(confirmed) {
			q.fail("a reload is left, but not used for the pair that works: %+v", a)
		}
		if report.Verified && (q.refusals[""] < 2 || q.loaded != used || !q.reloaded || !q.opened || !q.healthy) {
			q.fail("a rotation is verified without all signs")
		}
	}
	return true
}

// clone returns the same device in another directory.
func (w *world) clone(dir string) *world {
	c := newWorldIn(w.t, dir)
	c.ca, c.r.config.roots = w.ca, w.ca.Roots
	c.real, c.skew, c.lateIssue, c.app, c.reloads = w.real, w.skew, w.lateIssue, w.app, w.reloads
	must(w.t, os.MkdirAll(filepath.Dir(dir), 0o755))
	must(w.t, filepath.WalkDir(w.r.store.dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(w.r.store.dir, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dir, relative)
		switch {
		case info.IsDir():
			return os.Mkdir(target, info.Mode().Perm())
		case info.Mode()&fs.ModeSymlink != 0:
			link, err := os.Readlink(path)
			if err != nil {
				return err
			}
			return os.Symlink(link, target)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, info.Mode().Perm())
	}))
	return c
}

// leftovers returns every different state that a run leaves when it is interrupted or
// has finished.
func leftovers(t *testing.T) map[string]*world {
	found, seen := map[string]*world{}, map[string]bool{}
	for name, prepare := range map[string]func(*world){
		"rotation":    func(*world) {},
		"way back":    func(w *world) { w.breaks = newest(w) },
		"refusal":     func(w *world) { w.refuses = newest(w) },
		"replacement": func(w *world) { w.refuses = newest(w); run(w); w.real = w.real.Add(lifetime/3/4 + time.Minute) },
		"last way back": func(w *world) {
			w.breaks = newest(w)
			for range reloadLimit/2 - 1 {
				run(w)
				w.real = w.real.Add(25 * time.Hour)
			}
		},
		"beyond the limit": func(w *world) {
			refusesOld := only(w.app)
			w.breaks = newest(w)
			for range reloadLimit / 2 {
				run(w)
				w.real = w.real.Add(25 * time.Hour)
			}
			w.refuses = refusesOld
		},
	} {
		for point := 1; ; point++ {
			w := adopted(t)
			prepare(w)
			w.crash = at(point)
			finished := w.survive(func() { run(w) })
			w.crash, w.breaks, w.refuses = nil, nil, nil
			s, link, err := w.r.store.load()
			must(t, err)
			files, err := filepath.Glob(w.r.store.path("*", "*", "*"))
			must(t, err)
			for i := range files {
				files[i] = strings.TrimPrefix(files[i], w.r.store.dir)
			}
			key := fmt.Sprint(s.Confirmed, link, files)
			if a := s.Attempt; a != nil {
				key += fmt.Sprint(a.Generation, a.Fallback, a.Returning, a.Reloads, a.Reserved, a.HealthBefore, a.Paused.IsZero(), a.Issued.IsZero(), a.Problem == "")
			}
			key += fmt.Sprint(w.reloads, w.app != nil && serial(w.app) == serial(w.current()))
			if !seen[key] {
				seen[key] = true
				found[fmt.Sprintf("%s, step %d", name, point)] = w
			}
			if finished {
				break
			}
		}
	}
	return found
}

// every calls act with all possible sequences of choices and returns their number.
func every(act func(choice)) (sequences int) {
	for path := []int{}; ; {
		var sizes []int
		act(func(_ string, possibilities int) int {
			if sizes = append(sizes, possibilities); len(sizes) > len(path) {
				path = append(path, 0)
			}
			return path[len(sizes)-1]
		})
		sequences++
		path = path[:len(sizes)]
		for len(path) > 0 && path[len(path)-1] == sizes[len(path)-1]-1 {
			path = path[:len(path)-1]
		}
		if len(path) == 0 {
			return sequences
		}
		path[len(path)-1]++
	}
}

var errRefused = errors.New("refused")

// From every state that an interrupted run leaves in the situations of leftovers, the next
// run meets every sequence of answers in which the endpoint either accepts or refuses, and
// every sequence in which it either accepts or says nothing about the certificate. Without
// KNOWNDEVICE_ROTATION_ALL it meets a few of them.
func TestAllAnswers(t *testing.T) {
	for name, left := range leftovers(t) {
		for later, wait := range map[string]func(*world){
			"at once":                 func(*world) {},
			"after the expiry":        func(w *world) { w.real = w.current().leaf.NotAfter },
			"after both have expired": func(w *world) { w.real, w.lateIssue = w.real.Add(2*lifetime), true },
		} {
			for otherwise, answer := range map[string]error{"refusals": errRefused, "silence": endpoint.ErrNotJudged} {
				for _, force := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s, %s, %s, force %t", name, later, otherwise, force), func(t *testing.T) {
						t.Parallel()
						root := testpki.Dir(t)
						start := left.clone(filepath.Join(root, "start", "gateway"))
						start.t = t
						wait(start)
						longest := 0
						play := func(choose choice) {
							dir := filepath.Join(root, "devices")
							q := newTrial(start.clone(filepath.Join(dir, "gateway")), []error{nil, answer}, choose)
							q.run(force)
							longest = max(longest, slowSteps(q.steps))
							must(t, os.RemoveAll(dir))
						}
						if os.Getenv("KNOWNDEVICE_ROTATION_ALL") != "" {
							sequences := every(play)
							t.Logf("at most %d steps with a time limit in %d sequences", longest, sequences)
							return
						}
						random := rand.New(rand.NewPCG(1, 3))
						for range 10 {
							play(func(_ string, possibilities int) int { return random.IntN(possibilities) })
						}
					})
				}
			}
		}
	}
}

// Over many runs everything answers by chance, and runs are interrupted. Within a run most
// answers to one question are the same, because pure noise seldom gets far.
func TestArbitraryAnswers(t *testing.T) {
	answers := []error{nil, nil, errRefused, errRefused, endpoint.ErrNotJudged, endpoint.ErrNotAsked}
	campaign(t, func(t *testing.T, seed uint64) {
		w, random := newWorld(t), rand.New(rand.NewPCG(seed, 2))
		w.adopt()
		habits := map[string]int{}
		q := newTrial(w, answers, func(question string, possibilities int) int {
			habit, known := habits[question]
			if !known || random.IntN(4) == 0 {
				habit = random.IntN(possibilities)
			}
			if !known {
				habits[question] = habit
			}
			return habit
		})
		for range 60 {
			clear(habits)
			w.real = w.real.Add([]time.Duration{time.Hour, 25 * time.Hour, 30 * day}[random.IntN(3)])
			w.skew = []time.Duration{0, 0, 100 * day}[random.IntN(3)]
			w.lateIssue = random.IntN(2) == 0
			if random.IntN(2) == 0 {
				w.crash = at(1 + random.IntN(50))
			}
			q.run(random.IntN(6) == 0)
			w.crash = nil
		}
	})
}
