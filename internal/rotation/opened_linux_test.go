// SPDX-License-Identifier: Apache-2.0

package rotation

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestWatchOpenSeesAnotherProcess(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "generation", "file")
	must(t, os.Mkdir(filepath.Dir(path), 0o700))
	must(t, os.WriteFile(path, []byte("secret"), 0o600))
	must(t, os.Symlink("generation", filepath.Join(dir, "current")))

	opened, err := watchOpen(path, "")
	must(t, err)
	if opened(200 * time.Millisecond) {
		t.Fatal("reported an open that did not happen")
	}
	opened, err = watchOpen(path, "")
	must(t, err)
	must(t, exec.Command("/bin/sh", "-c", "exec < "+filepath.Join(dir, "current", "file")).Run())
	if !opened(5 * time.Second) {
		t.Fatal("missed an open through the link before the wait")
	}
	opened, err = watchOpen(path, "")
	must(t, err)
	late := exec.Command("/bin/sh", "-c", "sleep 1; exec < "+filepath.Join(dir, "current", "file"))
	must(t, late.Start())
	start := time.Now()
	if !opened(20*time.Second) || time.Since(start) > 15*time.Second {
		t.Fatal("missed an open during the wait")
	}
	must(t, late.Wait())
	if _, err := watchOpen(filepath.Join(dir, "missing"), ""); err == nil {
		t.Fatal("watched a missing file")
	}
}

func TestWatchOpenIgnoresReadersBeforeTheSwitch(t *testing.T) {
	dir := t.TempDir()
	path, link := filepath.Join(dir, "generation", "file"), filepath.Join(dir, "current")
	must(t, os.Mkdir(filepath.Dir(path), 0o700))
	must(t, os.WriteFile(path, []byte("secret"), 0o600))
	read := func() { must(t, exec.Command("/bin/sh", "-c", "exec < "+path).Run()) }
	move := func(name string) {
		must(t, os.Symlink("generation", filepath.Join(dir, name+".new")))
		must(t, os.Rename(filepath.Join(dir, name+".new"), filepath.Join(dir, name)))
	}
	for name, test := range map[string]struct {
		act    func()
		opened bool
	}{
		"before the switch":           {func() { read(); move("current") }, false},
		"after another file moved":    {func() { move("state.json"); read() }, false},
		"after the switch":            {func() { move("current"); read() }, true},
		"before and after the switch": {func() { read(); move("current"); read() }, true},
	} {
		opened, err := watchOpen(path, link)
		must(t, err)
		test.act()
		if opened(200*time.Millisecond) != test.opened {
			t.Errorf("an open %s was judged wrongly", name)
		}
	}
	if _, err := watchOpen(path, filepath.Join(dir, "missing", "current")); err == nil {
		t.Error("watched a link in a missing directory")
	}
}

func TestAReaderBeforeTheSwitchConfirmsNothing(t *testing.T) {
	for _, after := range []bool{false, true} {
		w := adopted(t)
		w.deaf, w.r.health, w.r.config.Timeout = true, nil, Duration(time.Second)
		read := func() {
			_, err := os.ReadFile(w.r.store.generation(3, keyName))
			must(t, err)
		}
		w.r.watch = func(key, link string) (func(time.Duration) bool, error) {
			opened, err := watchOpen(key, link)
			if !after {
				read()
			}
			return opened, err
		}
		w.observe = func(step string) {
			if after && step == "link renamed" {
				read()
			}
		}
		if report, err := w.r.Run(false); report.Result != "rotated" || report.Verified != after {
			t.Errorf("a reader after the switch %t: %+v, %v", after, report, err)
		}
	}
}
