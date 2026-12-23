// SPDX-License-Identifier: Apache-2.0

package controller

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/knowndevice/knowndevice/internal/device"
	"github.com/knowndevice/knowndevice/internal/journal"
)

type refusalKeys struct {
	device.KeyStore
	signers map[uint64]crypto.Signer
	chains  map[uint64][]byte
}

func (k *refusalKeys) Signer(_ context.Context, h device.Handle) (crypto.Signer, error) {
	return k.signers[h.Binding.Generation], nil
}

func (k *refusalKeys) Certificate(_ context.Context, h device.Handle) ([]byte, error) {
	return k.chains[h.Binding.Generation], nil
}

type refusalFixture struct {
	config device.Config
	keys   *refusalKeys
	root   *x509.Certificate
	signer *ecdsa.PrivateKey
}

func newRefusalFixture(t *testing.T) *refusalFixture {
	t.Helper()
	now := time.Now().UTC()
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test root"}, NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, signer.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "root.crt")
	if err = os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	return &refusalFixture{
		config: device.Config{APIVersion: "knowndevice/v1alpha1", DeviceID: "gateway-1", ApplicationID: "application-1", RootCertificate: path, ClockTrust: "trusted-system-clock", PlanTTLSeconds: 600},
		keys:   &refusalKeys{signers: map[uint64]crypto.Signer{}, chains: map[uint64][]byte{}},
		root:   root,
		signer: signer,
	}
}

func (f *refusalFixture) issue(t *testing.T, generation uint64, notBefore, notAfter time.Time) device.Handle {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	subject := device.Subject(f.config.DeviceID, generation)
	template := &x509.Certificate{SerialNumber: big.NewInt(int64(generation) + 1), Subject: pkix.Name{CommonName: subject}, DNSNames: []string{subject}, NotBefore: notBefore, NotAfter: notAfter, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, f.root, key.Public(), f.signer)
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	f.keys.signers[generation] = key
	f.keys.chains[generation] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	slot := "A"
	if generation%2 == 0 {
		slot = "B"
	}
	return device.Handle{Binding: device.Binding{OperationID: strings.Repeat("a", 32), DeviceID: f.config.DeviceID, Generation: generation, Slot: slot}, PublicKeyDigest: device.Hash(public)}
}

func (f *refusalFixture) plan(t *testing.T, id, mode string, expected, target uint64) device.Plan {
	t.Helper()
	digest, err := f.config.Digest()
	if err != nil {
		t.Fatal(err)
	}
	slot := "A"
	if target%2 == 0 {
		slot = "B"
	}
	p := device.Plan{APIVersion: "knowndevice/v1alpha1", OperationID: strings.Repeat(id, 32), DeviceID: f.config.DeviceID, Mode: mode, ExpectedGeneration: expected, TargetGeneration: target, TargetSlot: slot, ConfigDigest: digest, ExpiresAt: time.Now().UTC().Add(5 * time.Minute)}
	if p.Digest, err = p.CalculateDigest(); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRefusedPlanLeavesTheStoredOperationUnchanged(t *testing.T) {
	ctx := context.Background()
	f := newRefusalFixture(t)
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store, err := journal.Open(ctx, filepath.Join(base, "state", "journal.db"), f.config.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	s, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pending := f.plan(t, "a", "enroll", 0, 1)
	s.Counter = 1
	s.Operation = &device.Operation{Plan: pending, Phase: device.Planned, Outcome: "unknown", Reason: "remote-outcome-unknown"}
	stored, err := store.Save(ctx, s, s.Revision)
	if err != nil {
		t.Fatal(err)
	}
	e := Engine{Config: f.config, Journal: store, Keys: f.keys}
	altered := pending
	altered.ExpiresAt = altered.ExpiresAt.Add(time.Second)
	altered.Digest, _ = altered.CalculateDigest()
	expired := f.plan(t, "c", "enroll", 0, 1)
	expired.ExpiresAt = time.Now().UTC().Add(-time.Minute)
	expired.Digest, _ = expired.CalculateDigest()
	for name, refused := range map[string]struct {
		plan device.Plan
		want error
	}{
		"another operation":              {f.plan(t, "b", "enroll", 0, 1), device.ErrConflict},
		"same operation, different plan": {altered, device.ErrConflict},
		"another expired operation":      {expired, device.ErrPlanExpired},
	} {
		t.Run(name, func(t *testing.T) {
			r, err := e.Apply(ctx, refused.plan)
			if !errors.Is(err, refused.want) {
				t.Fatalf("refusal = %v, want %v", err, refused.want)
			}
			if r.OperationID != refused.plan.OperationID || r.PlanDigest != refused.plan.Digest || r.Phase != "" || r.Outcome == "unknown" {
				t.Fatalf("receipt does not describe the refused plan: %+v", r)
			}
			after, err := store.Load(ctx)
			if err != nil || !reflect.DeepEqual(after, stored) {
				t.Fatalf("refused plan changed the stored operation: %+v, %v", after.Operation, err)
			}
		})
	}
}

func TestExpiredActiveCertificateCannotBlockRecovery(t *testing.T) {
	ctx := context.Background()
	f := newRefusalFixture(t)
	now := time.Now().UTC()
	active := f.issue(t, 1, now.Add(-2*time.Hour), now.Add(-time.Hour))
	j := &terminalWriter{state: device.State{SchemaVersion: 1, DeviceID: f.config.DeviceID, Counter: 1, Active: &active, Operation: &device.Operation{Plan: f.plan(t, "a", "enroll", 0, 1), Phase: device.Retired, Target: &active, Outcome: "succeeded"}}}
	e := Engine{Config: f.config, Journal: j, Keys: f.keys}
	if _, err := e.Apply(ctx, f.plan(t, "b", "rotate", 1, 2)); !errors.Is(err, device.ErrDenied) {
		t.Fatalf("rotation with an expired certificate = %v", err)
	}
	if j.saves != 0 {
		t.Fatal("a rotation that could never be authorized was persisted")
	}
	if _, err := NewPlan(f.config, j.state, "recover", now); err != nil {
		t.Fatalf("recovery is blocked after the refused rotation: %v", err)
	}
}

type orderedRoles struct {
	device.Platform
	device.Authority
	calls []string
}

func (r *orderedRoles) note(call string, err error) error {
	r.calls = append(r.calls, call)
	return err
}

func (r *orderedRoles) RetirementStatus(context.Context, device.Plan, device.Credential, device.Credential) (device.Retirement, error) {
	return device.Retirement{}, r.note("retirement-status", device.ErrNotFound)
}

func (r *orderedRoles) Retire(context.Context, device.Plan, device.Credential, device.Credential) (device.Retirement, error) {
	return device.Retirement{}, r.note("retire", device.ErrUnknown)
}

func (r *orderedRoles) RevocationStatus(context.Context, device.Plan, device.Credential, device.Credential) error {
	return r.note("revocation-status", device.ErrNotFound)
}

func (r *orderedRoles) Revoke(context.Context, device.Plan, device.Credential, device.Credential) error {
	return r.note("revoke", device.ErrUnknown)
}

func (r *orderedRoles) ActivationStatus(context.Context, device.Plan, device.Credential) (device.Activation, error) {
	return device.Activation{}, r.note("activation-status", device.ErrUnknown)
}

func TestResumedWithdrawalNeedsACurrentApplicationObservation(t *testing.T) {
	now := time.Now().UTC()
	for _, test := range []struct {
		phase device.Phase
		want  []string
	}{
		{device.BrokerRetireIntent, []string{"retirement-status", "activation-status"}},
		{device.CARevokeIntent, []string{"revocation-status", "activation-status"}},
	} {
		t.Run(string(test.phase), func(t *testing.T) {
			f := newRefusalFixture(t)
			previous := f.issue(t, 1, now.Add(-time.Hour), now.Add(time.Hour))
			target := f.issue(t, 2, now.Add(-time.Minute), now.Add(time.Hour))
			p := f.plan(t, "b", "rotate", 1, 2)
			j := &terminalWriter{state: device.State{SchemaVersion: 1, DeviceID: f.config.DeviceID, Counter: 2, Active: &target, Operation: &device.Operation{Plan: p, Phase: test.phase, Previous: &previous, Target: &target, Outcome: "running"}}}
			roles := &orderedRoles{}
			e := Engine{Config: f.config, Journal: j, Keys: f.keys, Platform: roles, Authority: roles}
			if _, err := e.Apply(context.Background(), p); !errors.Is(err, device.ErrUnknown) {
				t.Fatalf("apply = %v", err)
			}
			if !reflect.DeepEqual(roles.calls, test.want) {
				t.Fatalf("calls after restart = %v, want %v", roles.calls, test.want)
			}
		})
	}
}
