// SPDX-License-Identifier: Apache-2.0

package rotation

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/knowndevice/knowndevice/internal/testpki"
)

// The test binary also plays the commands of a configuration and the rotation
// itself, so that a real process can be killed.
var helpers = map[string]func([]string) error{"issuer": helpIssue, "reload": helpReload, "health": helpHealth, "run": helpRun}

const helperVariable = "KNOWNDEVICE_ROTATION_HELPER"

func TestMain(m *testing.M) {
	if os.Getenv(helperVariable) == "1" && len(os.Args) > 1 && helpers[os.Args[1]] != nil {
		if err := helpers[os.Args[1]](os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func helpIssue(arguments []string) error {
	input, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	block, _ := pem.Decode(input)
	request, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return err
	}
	ca, err := readPair(arguments[0], arguments[1])
	if err != nil {
		return err
	}
	current, err := readPair(os.Getenv("KNOWNDEVICE_CERT"), os.Getenv("KNOWNDEVICE_KEY"))
	if err != nil {
		return err
	}
	number, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return err
	}
	template := &x509.Certificate{SerialNumber: number, RawSubject: current.leaf.RawSubject, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(lifetime), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.leaf, request.PublicKey, ca.tls.PrivateKey)
	if err != nil {
		return err
	}
	return pem.Encode(os.Stdout, &pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func helpReload(arguments []string) error {
	p, err := readPair(os.Getenv("KNOWNDEVICE_CERT"), os.Getenv("KNOWNDEVICE_KEY"))
	if err != nil {
		return err
	}
	return os.WriteFile(arguments[0], []byte(serial(p)), 0o600)
}

func helpHealth(arguments []string) error {
	loaded, err := os.ReadFile(arguments[0])
	if err == nil && string(loaded) != os.Getenv("KNOWNDEVICE_SERIAL") {
		err = errors.New("the application uses another certificate")
	}
	return err
}

func helpRun(arguments []string) error {
	last, err := strconv.Atoi(arguments[1])
	if err != nil {
		return err
	}
	config, err := Load(arguments[0])
	if err != nil {
		return err
	}
	r := New(config, os.Stderr)
	if runtime.GOOS != "linux" {
		r.watch = func(string, string) (func(time.Duration) bool, error) {
			return func(time.Duration) bool { return true }, nil
		}
	}
	r.store.step = func(string) {
		if last--; last == 0 {
			_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
			select {}
		}
	}
	_, err = r.Run(false)
	return err
}

func TestKilledProcessIsContinuedByTheNextOne(t *testing.T) {
	program, err := os.Executable()
	must(t, err)
	program, err = filepath.EvalSymlinks(program)
	must(t, err)
	if err := trusted(program); err != nil {
		t.Skipf("the test binary cannot act as a command here: %v", err)
	}
	ca := testpki.New(t, "device CA")
	address := testpki.Broker(t, ca.Server(t), func(*x509.Certificate) int { return 0 })
	caKey, err := x509.MarshalPKCS8PrivateKey(ca.Key)
	must(t, err)

	device := func(t *testing.T) (r *Rotator, configPath, app string) {
		dir, err := filepath.EvalSymlinks(t.TempDir())
		must(t, err)
		file := func(name string, data []byte) string {
			path := filepath.Join(dir, name)
			must(t, os.WriteFile(path, data, 0o600))
			return path
		}
		roots := file("ca.crt", ca.PEM)
		private := file("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: caKey}))
		chain, key := ca.Pair(t, "gateway", time.Now().Add(-60*day), time.Now().Add(20*day))
		app = filepath.Join(dir, "app")
		configPath = file("rotate.yaml", fmt.Appendf(nil, `apiVersion: knowndevice/rotation-v1alpha1
directory: %s/managed
roots: %s
issuer: {command: [%s, issuer, %s, %s]}
endpoint: {mqtt: "%s"}
reload: [%s, reload, %s]
health: [%s, health, %s]
timeout: 20s
`, dir, roots, program, roots, private, address, program, app, program, app))
		config, err := Load(configPath)
		must(t, err)
		r = New(config, io.Discard)
		if _, err := r.Adopt(file("client.crt", chain), file("client.pem", key)); err != nil {
			t.Fatal(err)
		}
		must(t, os.WriteFile(app, []byte(serial(mustPair(t, r))), 0o600))
		return r, configPath, app
	}
	run := func(configPath string, last int) (string, error) {
		var output bytes.Buffer
		cmd := exec.Command(program, "run", configPath, strconv.Itoa(last))
		cmd.Env = append(os.Environ(), helperVariable+"=1")
		cmd.Stdout, cmd.Stderr = &output, &output
		err := cmd.Run()
		return output.String(), err
	}
	var kills atomic.Int32
	t.Cleanup(func() {
		if !t.Failed() && kills.Load() < 8 {
			t.Errorf("only %d runs were killed", kills.Load())
		}
	})
	for last := 1; last <= 40; last += 3 {
		t.Run(fmt.Sprint(last), func(t *testing.T) {
			// The adoption takes the lock in this process. A process that another
			// subtest starts at the same moment would inherit it.
			r, configPath, app := device(t)
			t.Parallel()
			output, err := run(configPath, last)
			var exit *exec.ExitError
			killed := errors.As(err, &exit) && exit.Sys().(syscall.WaitStatus).Signal() == syscall.SIGKILL
			if killed {
				kills.Add(1)
			} else if err != nil {
				t.Fatalf("%v\n%s", err, output)
			}
			mustPair(t, r)
			if output, err := run(configPath, 0); err != nil {
				t.Fatalf("the next run: %v\n%s", err, output)
			}
			report, err := r.Status()
			if err != nil || report.Generation != 2 || !report.Verified || report.Attempt != nil {
				t.Fatalf("status: %+v, %v", report, err)
			}
			if loaded, err := os.ReadFile(app); err != nil || strings.TrimSpace(string(loaded)) != report.Serial || serial(mustPair(t, r)) != report.Serial {
				t.Fatalf("the application uses %s, current is %s: %v", loaded, report.Serial, err)
			}
		})
	}
}

func mustPair(t *testing.T, r *Rotator) *pair {
	t.Helper()
	p, err := readPair(r.store.path("current", certName), r.store.path("current", keyName))
	if err != nil {
		t.Fatalf("current does not hold a usable pair: %v", err)
	}
	return p
}
