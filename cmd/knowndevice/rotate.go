// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/knowndevice/knowndevice/internal/rotation"
	"github.com/spf13/cobra"
)

func checkCommand(stdout io.Writer) *cobra.Command {
	var o rotation.CheckOptions
	var roots, issuerRoots string
	c := &cobra.Command{
		Use:   "check",
		Short: "Test one key and certificate against a real endpoint",
		Long: `Test one key and certificate against a real endpoint.

The command connects with the certificate and waits for the answer of the MQTT
broker or HTTPS server, because a finished TLS handshake does not prove that the
certificate was accepted. It connects once more without a certificate to show that
the endpoint asks for one. With --current-cert it also tells a refused certificate
from an endpoint that accepts nothing. No state is kept and no file is changed.`,
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if o.Target.HTTPS != "" && o.Target.ExpectStatus == 0 {
				o.Target.ExpectStatus = http.StatusOK
			}
			if err := o.Target.Validate(); err != nil {
				return exitError{2, err}
			}
			var err error
			if o.Target.Roots, err = rotation.Roots(roots); err != nil {
				return exitError{2, fmt.Errorf("--roots: %w", err)}
			}
			if issuerRoots != "" {
				if o.IssuerRoots, err = rotation.Roots(issuerRoots); err != nil {
					return exitError{2, fmt.Errorf("--issuer-roots: %w", err)}
				}
			}
			report, problem := rotation.Check(c.Context(), o)
			if problem != nil && !errors.Is(problem, rotation.ErrCheck) {
				return exitError{2, problem}
			}
			if err := writeJSON(stdout, report); err != nil {
				return err
			}
			if problem != nil {
				return exitError{3, problem}
			}
			return nil
		},
	}
	f := c.Flags()
	f.StringVar(&o.Cert, "cert", "", "PEM certificate, followed by its intermediates")
	f.StringVar(&o.Key, "key", "", "PEM private key")
	f.StringVar(&o.Target.MQTT, "mqtt", "", "MQTT broker with TLS as host:port")
	f.StringVar(&o.Target.HTTPS, "https", "", "HTTPS URL that needs a client certificate")
	f.StringVar(&roots, "roots", "", `PEM authorities of the server certificate, or "system"`)
	f.StringVar(&o.Target.ServerName, "server-name", "", "Name in the server certificate, if it is not the host")
	f.StringVar(&o.Target.ClientID, "client-id", "", "MQTT client identifier; do not use the one of a running client")
	f.IntVar(&o.Target.ExpectStatus, "expect-status", 0, "HTTP status that proves acceptance (default 200)")
	f.DurationVar(&o.Target.Timeout, "timeout", 10*time.Second, "Time limit for one connection")
	f.StringVar(&issuerRoots, "issuer-roots", "", "PEM authorities that the certificate has to chain to")
	f.StringVar(&o.CurrentCert, "current-cert", "", "PEM certificate that works today")
	f.StringVar(&o.CurrentKey, "current-key", "", "PEM private key that works today")
	for _, name := range []string{"cert", "key", "roots"} {
		_ = c.MarkFlagRequired(name)
	}
	c.MarkFlagsOneRequired("mqtt", "https")
	c.MarkFlagsMutuallyExclusive("mqtt", "https")
	c.MarkFlagsRequiredTogether("current-cert", "current-key")
	return c
}

func rotateCommand(stdout, stderr io.Writer) *cobra.Command {
	var configPath, certPath, keyPath string
	var now bool
	rotator := func() (*rotation.Rotator, error) {
		config, err := rotation.Load(configPath)
		if err != nil {
			return nil, exitError{2, err}
		}
		return rotation.New(config, stderr), nil
	}
	root := &cobra.Command{
		Use:   "rotate",
		Short: "Replace the key and certificate of one TLS client",
		Args:  cobra.NoArgs,
		// A unit file without a subcommand must not look like a successful run.
		RunE: func(*cobra.Command, []string) error {
			return exitError{2, errors.New("choose rotate adopt, rotate run or rotate status")}
		},
	}
	adopt := &cobra.Command{
		Use:   "adopt",
		Short: "Copy a working pair into the managed directory",
		Long: `Copy a working pair into the managed directory.

The endpoint must accept the pair and refuse a client without a certificate.
Afterwards the application has to read current/cert.pem and current/key.pem in that
directory. Repeat the command after an interruption or a manual enrollment.`,
		Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			r, err := rotator()
			if err != nil {
				return err
			}
			report, err := r.Adopt(certPath, keyPath)
			if err != nil {
				return rotationError(err)
			}
			return writeJSON(stdout, report)
		},
	}
	adopt.Flags().StringVar(&certPath, "cert", "", "PEM certificate that works today, followed by its intermediates")
	adopt.Flags().StringVar(&keyPath, "key", "", "PEM private key that works today")
	_ = adopt.MarkFlagRequired("cert")
	_ = adopt.MarkFlagRequired("key")
	run := &cobra.Command{
		Use:   "run",
		Short: "Rotate the pair if it is due",
		Long: `Rotate the pair if it is due, or continue an interrupted rotation.

Start this command from a timer. It prints one line of JSON and ends with a
non-zero code whenever a person has to act.`,
		Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			r, err := rotator()
			if err != nil {
				return err
			}
			report, problem := r.Run(now)
			if report.Directory != "" {
				if err := json.NewEncoder(stdout).Encode(report); err != nil {
					return exitError{4, errors.New("write report failed")}
				}
			}
			return rotationError(problem)
		},
	}
	run.Flags().BoolVar(&now, "now", false, "Rotate before the pair is due, or allow a new series of attempts")
	status := &cobra.Command{
		Use:   "status",
		Short: "Describe the pair and what a person has to do",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			r, err := rotator()
			if err != nil {
				return err
			}
			report, problem := r.Status()
			if report.Directory != "" {
				if err := writeJSON(stdout, report); err != nil {
					return err
				}
			}
			return rotationError(problem)
		},
	}
	for _, c := range []*cobra.Command{adopt, run, status} {
		c.Flags().StringVar(&configPath, "config", "", "Rotation configuration path")
		_ = c.MarkFlagRequired("config")
		root.AddCommand(c)
	}
	return root
}

func rotationError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, rotation.ErrExpired):
		return exitError{5, err}
	case errors.Is(err, rotation.ErrStorage):
		return exitError{4, err}
	case errors.Is(err, rotation.ErrAttention), errors.Is(err, rotation.ErrBusy):
		return exitError{3, err}
	}
	return exitError{2, err}
}
