// SPDX-License-Identifier: Apache-2.0

package rotation

import (
	"errors"
	"fmt"
)

// Adopt copies a working pair into the managed directory and makes it current.
// It replaces whatever an earlier adoption or an unfinished rotation left.
func (r *Rotator) Adopt(certPath, keyPath string) (Report, error) {
	chain, err := readSource(certPath)
	if err != nil {
		return Report{}, err
	}
	key, err := readSource(keyPath)
	if err != nil {
		return Report{}, err
	}
	p, err := parsePair(chain, key)
	if err != nil {
		return Report{}, err
	}
	if _, _, err := p.newKey(); err != nil {
		return Report{}, err
	}
	if err := p.verify(r.config.roots, r.now()); err != nil {
		return Report{}, fmt.Errorf("the certificate does not chain to the configured roots: %w", err)
	}
	if r.expired(p) {
		return Report{}, fmt.Errorf("%w on %s", ErrExpired, stamp(p.leaf.NotAfter))
	}
	if v, _, err := judge(r.try, p, nil); v < refused {
		return Report{}, fmt.Errorf("%w: the endpoint does not accept this certificate: %w", ErrAttention, err)
	}
	switch v, _, err := judge(r.try, nil, p); v {
	case accepted:
		return Report{}, fmt.Errorf("%w: %s", ErrAttention, acceptsAll)
	case silent, neither:
		return Report{}, fmt.Errorf("%w: the endpoint stopped answering: %w", ErrAttention, err)
	}
	if err := r.store.create(); err != nil {
		return Report{}, err
	}
	release, err := r.store.lock()
	if err != nil {
		return Report{}, err
	}
	defer release()
	if err := r.store.directory(r.store.path("generations")); err != nil {
		return Report{}, err
	}
	s := &state{SchemaVersion: 1, ConfirmedAt: r.now().UTC(), Adopted: true}
	old, _, err := r.store.load()
	if errors.Is(err, ErrNotAdopted) || errors.Is(err, errDamaged) {
		old = nil
	} else if err != nil {
		return Report{}, err
	} else if s.Previous = old.Previous; old.Unverified == "" {
		s.Previous = old.Confirmed
	}
	if s.Confirmed, err = r.store.next(old); err != nil {
		return Report{}, err
	}
	if err := r.store.saveKey(s.Confirmed, p.keyPEM); err != nil {
		return Report{}, err
	}
	if err := r.store.saveChain(s.Confirmed, p.chainPEM); err != nil {
		return Report{}, err
	}
	if err := r.store.share(s.Confirmed); err != nil {
		return Report{}, err
	}
	// As long as link and state disagree, a run refuses to work and asks for the
	// adoption to be repeated.
	if err := r.store.point(s.Confirmed); err != nil {
		return Report{}, err
	}
	if err := r.store.save(s); err != nil {
		return Report{}, err
	}
	if err := r.store.clean(s, s.Confirmed); err != nil {
		return Report{}, err
	}
	report := r.assess(s, s.Confirmed, p)
	report.Result = "adopted"
	return report, nil
}
