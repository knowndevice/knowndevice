// SPDX-License-Identifier: Apache-2.0

package rotation

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// powerCutVariable names a directory for disk images. The test mounts them, so it
// needs an isolated container with the right to use loop devices.
const powerCutVariable = "KNOWNDEVICE_POWER_CUT_DIR"

// disk is an ext4 file system in an image file. The image holds only what the
// file system has sent to its device. Everything that waits in the page cache is
// missing there, as after a power cut.
type disk struct {
	t     *testing.T
	image string
	mount string
}

func (d disk) run(name string, arguments ...string) {
	d.t.Helper()
	if output, err := exec.Command(name, arguments...).CombinedOutput(); err != nil {
		d.t.Fatalf("%s %v: %v\n%s", name, arguments, err, output)
	}
}

// attach mounts the image. The long commit interval keeps ext4 from saving
// unsynced changes on its own during the test.
func (d disk) attach() {
	d.t.Helper()
	must(d.t, os.MkdirAll(d.mount, 0o755))
	d.run("mount", "-t", "ext4", "-o", "loop,commit=300", d.image, d.mount)
}

func (d disk) detach() {
	d.t.Helper()
	d.run("umount", d.mount)
}

func (d disk) copy(to string) disk {
	d.t.Helper()
	source, err := os.Open(d.image)
	must(d.t, err)
	defer source.Close()
	target, err := os.Create(to)
	must(d.t, err)
	defer target.Close()
	_, err = io.Copy(target, source)
	must(d.t, err)
	return disk{t: d.t, image: to, mount: to + ".mount"}
}

// otherProgram syncs an unrelated file. That commits the names of all new files,
// but not the content of files that nobody synced.
func (d disk) otherProgram() {
	d.t.Helper()
	f, err := os.Create(filepath.Join(d.mount, "unrelated"))
	must(d.t, err)
	defer f.Close()
	_, err = f.WriteString("data")
	must(d.t, err)
	must(d.t, f.Sync())
}

func TestPowerCutAtEveryStep(t *testing.T) {
	work := os.Getenv(powerCutVariable)
	if work == "" {
		t.Skipf("needs %s in an isolated container with loop devices", powerCutVariable)
	}
	base := disk{t: t, image: filepath.Join(work, "base"), mount: filepath.Join(work, "base.mount")}
	must(t, os.WriteFile(base.image, nil, 0o600))
	must(t, os.Truncate(base.image, 16<<20))
	base.run("mkfs.ext4", "-q", "-F", base.image)
	live := filepath.Join(work, "live.mount")

	scenarios := map[string]struct {
		prepare func(*world)
		act     func(*world)
	}{
		"rotation": {(*world).prepareRotation, run},
		"way back": {func(w *world) { w.prepareRotation(); w.breaks = newest(w) }, run},
		"continued": {func(w *world) {
			w.prepareRotation()
			w.crash = func(step string) bool { return step == "reload finished" }
			if w.survive(func() { run(w) }) {
				t.Fatal("the switch was not interrupted")
			}
		}, run},
		"adoption": {(*world).prepareRotation, func(w *world) {
			certificate, key := w.pair("gateway")
			_, _ = w.r.Adopt(certificate, key)
		}},
	}
	for name, scenario := range scenarios {
		for _, synced := range []bool{true, false} {
			broken, points := 0, 0
			for point := 1; ; point++ {
				before := base.copy(filepath.Join(work, "live"))
				before.mount = live
				before.attach()
				w := newWorldIn(t, filepath.Join(live, "devices", "gateway"))
				w.r.store.sync = (*os.File).Sync
				scenario.prepare(w)
				w.steps = nil
				if !synced {
					w.r.store.sync = func(*os.File) error { return nil }
				}
				w.crash = at(point)
				if w.survive(func() { scenario.act(w) }) {
					before.detach()
					points = point - 1
					break
				}
				step, reloads := w.steps[len(w.steps)-1], w.reloads
				w.crash = nil
				var cuts []disk
				cuts = append(cuts, before.copy(filepath.Join(work, "cut")))
				before.otherProgram()
				cuts = append(cuts, before.copy(filepath.Join(work, "cut-after-sync")))
				before.detach()
				for _, cut := range cuts {
					cut.attach()
					w.r.store.dir = filepath.Join(cut.mount, "devices", "gateway")
					problem := afterPowerCut(w, name, reloads)
					if problem != "" {
						if synced {
							t.Errorf("%s, %s, power cut at %q (step %d): %s", name, filepath.Base(cut.image), step, point, problem)
						}
						broken++
					}
					cut.detach()
				}
			}
			t.Logf("%s, synced %t: %d steps, %d broken devices", name, synced, points, broken)
			if points < 10 {
				t.Errorf("%s has only %d steps", name, points)
			}
			// Without this control the test could pass because it cannot see a loss.
			if !synced && broken == 0 {
				t.Errorf("%s: missing syncs were not noticed", name)
			}
		}
	}
}

// afterPowerCut starts the application and the next run. It returns what is wrong.
func afterPowerCut(w *world, scenario string, reloads int) string {
	p, err := readPair(w.r.store.path("current", certName), w.r.store.path("current", keyName))
	if err != nil {
		return "current is unusable: " + err.Error()
	}
	if !w.accepts(p.leaf) {
		return "current holds a pair that does not work"
	}
	// A reload that brings the device down must be on record, or it could do so
	// again without a limit. The record includes a way back that is still reserved.
	if s, link, err := w.r.store.load(); err == nil && s.Attempt != nil {
		if s.Attempt.Reserved && link == s.Attempt.Generation {
			reloads++
		}
		if s.Attempt.Reloads < reloads {
			return fmt.Sprintf("%d reloads, but %d on record", reloads, s.Attempt.Reloads)
		}
	}
	w.breaks = nil
	w.start()
	if scenario == "adoption" {
		certificate, key := w.pair("gateway")
		if _, err := w.r.Adopt(certificate, key); err != nil {
			return "the adoption cannot be repeated: " + err.Error()
		}
		w.start()
	}
	real := w.real
	defer func() { w.real = real }()
	for range 3 {
		report, err := w.r.Run(scenario == "adoption")
		if err == nil && report.Verified && w.working() && serial(w.app) == report.Serial {
			return ""
		}
		w.real = w.real.Add(day)
	}
	_, err = w.r.Status()
	return "the next runs do not finish: " + err.Error()
}
