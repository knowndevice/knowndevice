// SPDX-License-Identifier: Apache-2.0

package rotation

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/knowndevice/knowndevice/internal/testpki"
)

// setup writes the files that a configuration names and returns their directory
// and a valid configuration.
func setup(t *testing.T) (string, string) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	must(t, err)
	must(t, os.WriteFile(filepath.Join(dir, "ca.pem"), testpki.New(t, "CA").PEM, 0o644))
	must(t, os.WriteFile(filepath.Join(dir, "reload"), []byte("#!/bin/sh\n"), 0o755))
	return dir, `apiVersion: knowndevice/rotation-v1alpha1
directory: ` + dir + `/managed
roots: ` + dir + `/ca.pem
issuer:
  stepCA: https://ca.example:9000
endpoint:
  mqtt: broker.example:8883
reload: [` + dir + `/reload, app]
`
}

func load(t *testing.T, dir, text string) (*Config, error) {
	t.Helper()
	path := filepath.Join(dir, "rotate.yaml")
	must(t, os.WriteFile(path, []byte(text), 0o600))
	return Load(path)
}

func TestConfigurationDefaults(t *testing.T) {
	dir, text := setup(t)
	c, err := load(t, dir, text)
	if err != nil {
		t.Fatal(err)
	}
	if time.Duration(c.Timeout) != time.Minute || c.gid != -1 || c.target.Roots != c.roots || c.target.Timeout != time.Minute {
		t.Fatalf("defaults: %+v", c)
	}
	c, err = load(t, dir, strings.Replace(text, "mqtt: broker.example:8883", "https: https://api.example/device\n  roots: system", 1)+"timeout: 5s\nrenewBefore: 240h\ngroup: \"0\"\n")
	if err != nil {
		t.Fatal(err)
	}
	if c.target.ExpectStatus != 200 || c.target.Roots == c.roots || c.gid != 0 || time.Duration(c.RenewBefore) != 240*time.Hour || time.Duration(c.Timeout) != 5*time.Second {
		t.Fatalf("settings: %+v", c)
	}
}

func TestConfigurationIsStrict(t *testing.T) {
	dir, text := setup(t)
	must(t, os.WriteFile(filepath.Join(dir, "plain"), nil, 0o644))
	for name, change := range map[string][2]string{
		"unknown field":          {"reload:", "relaod: [/bin/true]\nreload:"},
		"version":                {"v1alpha1", "v9"},
		"relative directory":     {dir + "/managed", "managed"},
		"root directory":         {dir + "/managed", "/"},
		"unclean directory":      {dir + "/managed", dir + "/../managed"},
		"no issuer":              {"stepCA: https://ca.example:9000", ""},
		"two issuers":            {"stepCA:", "command: [" + dir + "/reload]\n  stepCA:"},
		"issuer without TLS":     {"https://ca", "http://ca"},
		"issuer with password":   {"https://ca", "https://user:password@ca"},
		"no endpoint":            {"mqtt: broker.example:8883", ""},
		"two endpoints":          {"mqtt:", "https: https://api.example\n  mqtt:"},
		"status for MQTT":        {"mqtt:", "expectStatus: 200\n  mqtt:"},
		"nothing after a switch": {"reload: [" + dir + "/reload, app]", ""},
		"relative command":       {dir + "/reload,", "reload,"},
		"missing command":        {dir + "/reload,", dir + "/missing,"},
		"directory as command":   {dir + "/reload,", dir + ","},
		"file without execution": {dir + "/reload,", dir + "/plain,"},
		"missing roots":          {dir + "/ca.pem", dir + "/missing.pem"},
		"roots without PEM":      {dir + "/ca.pem", dir + "/plain"},
		"negative window":        {"reload:", "renewBefore: -1h\nreload:"},
		"number as duration":     {"reload:", "timeout: 5\nreload:"},
		"too short time limit":   {"reload:", "timeout: 1ms\nreload:"},
		"too long time limit":    {"reload:", "timeout: 1h\nreload:"},
		"unknown group":          {"reload:", "group: no-such-group-exists\nreload:"},
	} {
		changed := strings.Replace(text, change[0], change[1], 1)
		if changed == text {
			t.Fatalf("%s: nothing replaced", name)
		}
		if _, err := load(t, dir, changed); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestOnlyTrustedPathsAreUsed(t *testing.T) {
	dir, text := setup(t)
	open := filepath.Join(dir, "open")
	must(t, os.Mkdir(open, 0o755))
	must(t, os.Chmod(open, 0o777))
	must(t, os.WriteFile(filepath.Join(open, "script"), []byte("#!/bin/sh\n"), 0o755))
	must(t, os.Symlink(filepath.Join(open, "script"), filepath.Join(dir, "link")))
	must(t, os.Symlink("loop", filepath.Join(dir, "loop")))
	must(t, os.WriteFile(filepath.Join(dir, "shared"), []byte("#!/bin/sh\n"), 0o755))
	must(t, os.Chmod(filepath.Join(dir, "shared"), 0o775))
	for name, problem := range map[string]string{
		"open/script": "open is writable by other users",
		"link":        "open is writable by other users",
		"shared":      "shared is writable by other users (mode 0775)",
		"loop":        "too many symbolic links",
	} {
		if _, err := load(t, dir, strings.Replace(text, "/reload,", "/"+name+",", 1)); err == nil || !strings.Contains(err.Error(), problem) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// In a directory with the sticky bit nobody else can replace the entry.
	must(t, os.Chmod(open, 0o777|os.ModeSticky))
	if _, err := load(t, dir, strings.Replace(text, "/reload,", "/link,", 1)); err != nil {
		t.Errorf("sticky directory: %v", err)
	}
	path := filepath.Join(dir, "rotate.yaml")
	must(t, os.Chmod(path, 0o666))
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "writable by other users") {
		t.Errorf("open configuration: %v", err)
	}
	if os.Geteuid() != 0 {
		return
	}
	must(t, os.Chmod(path, 0o600))
	must(t, os.Chown(filepath.Join(dir, "reload"), 12345, -1))
	if _, err := load(t, dir, text); err == nil || !strings.Contains(err.Error(), "belongs to another user") {
		t.Errorf("command of another user: %v", err)
	}
}
