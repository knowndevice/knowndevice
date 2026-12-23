// SPDX-License-Identifier: Apache-2.0

// Package rotation replaces the private key and certificate of one TLS client
// on a device without losing a working pair.
package rotation

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"time"

	"github.com/knowndevice/knowndevice/internal/device"
	"github.com/knowndevice/knowndevice/internal/endpoint"
)

const APIVersion = "knowndevice/rotation-v1alpha1"

// Duration reads values such as "720h" or "30s".
type Duration time.Duration

func (d *Duration) UnmarshalJSON(b []byte) error {
	var text string
	if err := json.Unmarshal(b, &text); err != nil {
		return err
	}
	value, err := time.ParseDuration(text)
	*d = Duration(value)
	return err
}

type Issuer struct {
	StepCA  string   `json:"stepCA,omitempty"`
	Command []string `json:"command,omitempty"`
}

type Endpoint struct {
	MQTT         string `json:"mqtt,omitempty"`
	HTTPS        string `json:"https,omitempty"`
	Roots        string `json:"roots,omitempty"`
	ServerName   string `json:"serverName,omitempty"`
	ClientID     string `json:"clientId,omitempty"`
	ExpectStatus int    `json:"expectStatus,omitempty"`
}

type Config struct {
	APIVersion  string   `json:"apiVersion"`
	Directory   string   `json:"directory"`
	Group       string   `json:"group,omitempty"`
	Roots       string   `json:"roots"`
	Issuer      Issuer   `json:"issuer"`
	Endpoint    Endpoint `json:"endpoint"`
	Reload      []string `json:"reload,omitempty"`
	Health      []string `json:"health,omitempty"`
	RenewBefore Duration `json:"renewBefore,omitempty"`
	Timeout     Duration `json:"timeout,omitempty"`

	roots  *x509.CertPool
	target endpoint.Target
	gid    int
}

// Load reads a configuration that only root or the current user can change,
// because it names the commands that a rotation runs.
func Load(path string) (*Config, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err := trusted(path); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	c := &Config{}
	if err := device.DecodeStrict(f, c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := c.resolve(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

func (c *Config) resolve() error {
	if c.APIVersion != APIVersion {
		return fmt.Errorf("apiVersion must be %s", APIVersion)
	}
	if !filepath.IsAbs(c.Directory) || filepath.Clean(c.Directory) != c.Directory || c.Directory == "/" {
		return errors.New("directory must be a clean absolute path")
	}
	if c.Timeout == 0 {
		c.Timeout = Duration(time.Minute)
	}
	if c.Timeout < Duration(time.Second) || c.Timeout > Duration(10*time.Minute) {
		return errors.New("timeout must be between 1s and 10m")
	}
	if c.RenewBefore < 0 {
		return errors.New("renewBefore must not be negative")
	}
	c.gid = -1
	if c.Group != "" {
		gid, err := groupID(c.Group)
		if err != nil {
			return err
		}
		c.gid = gid
	}
	var err error
	if c.roots, err = trustedRoots(c.Roots); err != nil {
		return fmt.Errorf("roots: %w", err)
	}
	if (c.Issuer.StepCA == "") == (len(c.Issuer.Command) == 0) {
		return errors.New("set exactly one of issuer.stepCA and issuer.command")
	}
	if c.Issuer.StepCA != "" {
		u, err := url.Parse(c.Issuer.StepCA)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("issuer.stepCA needs a URL such as https://ca.example:9000")
		}
	}
	if len(c.Reload) == 0 && len(c.Health) == 0 {
		return errors.New("set reload, health or both; without them nothing shows that the application uses a new pair")
	}
	for name, argv := range map[string][]string{"issuer.command": c.Issuer.Command, "reload": c.Reload, "health": c.Health} {
		if len(argv) == 0 {
			continue
		}
		if err := trusted(argv[0]); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if info, err := os.Stat(argv[0]); err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
			return fmt.Errorf("%s: %s is not an executable file", name, argv[0])
		}
	}
	if c.Endpoint.HTTPS != "" && c.Endpoint.ExpectStatus == 0 {
		c.Endpoint.ExpectStatus = http.StatusOK
	}
	c.target = endpoint.Target{MQTT: c.Endpoint.MQTT, HTTPS: c.Endpoint.HTTPS, Roots: c.roots, ServerName: c.Endpoint.ServerName, ClientID: c.Endpoint.ClientID, ExpectStatus: c.Endpoint.ExpectStatus, Timeout: time.Duration(c.Timeout)}
	if c.Endpoint.Roots != "" {
		if c.target.Roots, err = trustedRoots(c.Endpoint.Roots); err != nil {
			return fmt.Errorf("endpoint.roots: %w", err)
		}
	}
	if err := c.target.Validate(); err != nil {
		return fmt.Errorf("endpoint: %w", err)
	}
	return nil
}

func groupID(name string) (int, error) {
	if group, err := user.LookupGroup(name); err == nil {
		name = group.Gid
	}
	gid, err := strconv.ParseUint(name, 10, 31)
	if err != nil {
		return 0, fmt.Errorf("group %q does not exist", name)
	}
	return int(gid), nil
}

// systemRoots selects the authorities of the operating system.
const systemRoots = "system"

func trustedRoots(path string) (*x509.CertPool, error) {
	if path != systemRoots {
		if err := trusted(path); err != nil {
			return nil, err
		}
	}
	return Roots(path)
}

// Roots reads PEM authorities.
func Roots(path string) (*x509.CertPool, error) {
	if path == systemRoots {
		return x509.SystemCertPool()
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("%s contains no PEM certificate", path)
	}
	return pool, nil
}
