// SPDX-License-Identifier: Apache-2.0

package rotation

import (
	"bytes"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"time"
)

const (
	keyName  = "key.pem"
	certName = "cert.pem"
)

var (
	ErrStorage    = errors.New("storage")
	ErrBusy       = errors.New("another run holds the lock")
	ErrNotAdopted = errors.New("the directory holds no adopted pair; run rotate adopt first")

	// errDamaged marks content that makes no sense, in contrast to a failed read. Only
	// a new adoption can replace it.
	errDamaged = fmt.Errorf("%w: damaged content, repeat rotate adopt", ErrStorage)
)

// attempt is one try to replace the confirmed pair.
type attempt struct {
	Generation   uint64    `json:"generation"`
	Fallback     uint64    `json:"fallback,omitempty"`  // complete pair that is kept until its successor is
	Returning    bool      `json:"returning,omitempty"` // the application has to get the confirmed pair again
	Started      time.Time `json:"started"`
	Reloads      int       `json:"reloads"`            // spent or reserved
	Reserved     bool      `json:"reserved,omitempty"` // one of them is for the way back, and backLink exists until then
	HealthBefore bool      `json:"healthBefore,omitempty"`
	Paused       time.Time `json:"paused,omitzero"`
	Issued       time.Time `json:"issued,omitzero"` // the last certificate, useful or not
	Problem      string    `json:"problem,omitempty"`

	// answer is the last one of the endpoint about the confirmed pair in this run, and
	// silent before the first one.
	answer verdict
}

// spend counts a reload before it happens, so that runs which never get past one are
// limited as well. The result is false at the limit.
func (a *attempt) spend(limit int) bool {
	if a.Reloads >= limit {
		return false
	}
	a.Reloads++
	return true
}

type state struct {
	SchemaVersion int       `json:"schemaVersion"`
	Confirmed     uint64    `json:"confirmed"`
	ConfirmedAt   time.Time `json:"confirmedAt"`
	Adopted       bool      `json:"adopted,omitempty"`    // no rotation has been completed since the adoption
	Unverified    string    `json:"unverified,omitempty"` // why it is unknown whether the application uses the pair
	Previous      uint64    `json:"previous,omitempty"`   // the last pair before it that is known to work
	Attempt       *attempt  `json:"attempt,omitempty"`
}

// store owns the managed directory.
type store struct {
	dir string
	gid int // -1 without a group
	// step is called after every change on disk; tests stop there.
	step func(string)
	// These are replaced only by tests.
	sync    func(*os.File) error
	read    func(string) ([]byte, error)
	symlink func(target, path string) error
}

// Links in the managed directory. The last two are created before a switch, because a
// full disk still allows to rename them.
const (
	currentLink = "current"
	newLink     = "current.new"
	backLink    = "current.back"
)

func openStore(dir string, gid int) *store {
	return &store{dir: dir, gid: gid, step: func(string) {}, sync: (*os.File).Sync, read: os.ReadFile, symlink: os.Symlink}
}

func (s *store) path(names ...string) string {
	return filepath.Join(append([]string{s.dir}, names...)...)
}

func (s *store) generation(n uint64, names ...string) string {
	return s.path(append([]string{"generations", strconv.FormatUint(n, 10)}, names...)...)
}

// lock keeps two runs apart. The kernel releases it when the process ends.
func (s *store) lock() (func(), error) {
	if err := trusted(s.dir); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, ErrNotAdopted
		}
		return nil, err
	}
	f, err := os.OpenFile(s.path("lock"), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrStorage, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrBusy
		}
		return nil, fmt.Errorf("%w: lock: %w", ErrStorage, err)
	}
	if err := s.untouched(); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}

// untouched checks that nobody except root and the owner of the managed directory
// can change anything in it. Somebody else could exchange a pair between its check
// and the switch.
func (s *store) untouched() error {
	dir, err := filepath.EvalSymlinks(s.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return ErrNotAdopted
	} else if err != nil {
		return fmt.Errorf("%w: %w", ErrStorage, err)
	}
	var owner uint32
	return filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		var info fs.FileInfo
		if err == nil {
			info, err = entry.Info()
		}
		// A run that works at the same time may have removed the entry.
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		} else if err != nil {
			return fmt.Errorf("%w: %w", ErrStorage, err)
		}
		if stat, ok := info.Sys().(*syscall.Stat_t); ok && path == dir {
			owner = stat.Uid
		}
		link := info.Mode()&fs.ModeSymlink != 0
		if name := entry.Name(); link && (filepath.Dir(path) != dir || name != currentLink && name != newLink && name != backLink) {
			return fmt.Errorf("%s is a symbolic link", path)
		} else if !link && info.Mode()&fs.ModeSticky != 0 {
			return fmt.Errorf("%s has the sticky bit", path)
		}
		return ownedSafely(path, info, owner)
	})
}

// load returns the state and the generation that current points to. A reader
// without the lock can meet a run between its two writes and then reads again.
func (s *store) load() (*state, uint64, error) {
	b, link, err := []byte(nil), uint64(0), error(nil)
	for {
		before := b
		if b, err = s.read(s.path("state.json")); errors.Is(err, fs.ErrNotExist) {
			return nil, 0, ErrNotAdopted
		} else if err != nil {
			return nil, 0, fmt.Errorf("%w: %w", ErrStorage, err)
		}
		if before != nil && bytes.Equal(before, b) {
			break
		}
		if link, err = s.current(); err != nil {
			return nil, 0, err
		}
	}
	st := &state{}
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(st); err != nil {
		return nil, 0, fmt.Errorf("%w: state.json: %w", errDamaged, err)
	}
	a := st.Attempt
	if st.SchemaVersion != 1 || st.Confirmed == 0 || a != nil && (a.Generation <= st.Confirmed || a.Fallback != 0 && a.Fallback <= st.Confirmed || a.Reloads < 0) {
		return nil, 0, fmt.Errorf("%w: state.json has unknown or contradictory values", errDamaged)
	}
	if a != nil && a.Reserved && link == st.Confirmed {
		// A full disk can prevent the record of a way back, but not the use of its link.
		back, err := s.target(backLink)
		if err != nil {
			return nil, 0, err
		}
		a.Returning = a.Returning || back == 0
	}
	return st, link, nil
}

func (s *store) save(st *state) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return s.write(s.dir, "state.json", append(b, '\n'))
}

// write replaces a file completely or not at all.
func (s *store) write(dir, name string, data []byte) error {
	pending := filepath.Join(dir, name+".new")
	f, err := os.OpenFile(pending, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrStorage, err)
	}
	defer f.Close()
	s.step(name + " created")
	if _, err = f.Write(data); err == nil {
		s.step(name + " written")
		err = s.sync(f)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		s.step(name + " synced")
		err = os.Rename(pending, filepath.Join(dir, name))
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrStorage, err)
	}
	s.step(name + " renamed")
	if err := s.syncPath(dir); err != nil {
		return err
	}
	s.step(name + " durable")
	return nil
}

func (s *store) syncPath(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrStorage, err)
	}
	defer f.Close()
	if err := s.sync(f); err != nil {
		return fmt.Errorf("%w: %w", ErrStorage, err)
	}
	return nil
}

// directory makes sure that a private directory exists and survives a power cut.
func (s *store) directory(path string) error {
	if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%w: %w", ErrStorage, err)
	}
	s.step("directory created")
	return s.syncPath(filepath.Dir(path))
}

// create makes the managed directory and missing directories above it. It
// refuses a directory with other content, whose permissions would change.
func (s *store) create() error {
	missing := []string{}
	parent := s.dir
	for ; ; parent = filepath.Dir(parent) {
		if _, err := os.Lstat(parent); err == nil {
			break
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		missing = append(missing, parent)
	}
	if err := trusted(parent); err != nil {
		return err
	}
	if len(missing) == 0 {
		entries, err := os.ReadDir(s.dir)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if !slices.Contains([]string{"lock", "state.json", "state.json.new", currentLink, newLink, backLink, "generations"}, entry.Name()) {
				return fmt.Errorf("%s contains %s; the managed directory must be used for nothing else", s.dir, entry.Name())
			}
		}
	}
	for i := len(missing) - 1; i >= 0; i-- {
		// It was missing a moment ago, so anything that is there now, for example a
		// link, belongs to somebody else.
		err := os.Mkdir(missing[i], 0o700)
		if err == nil && i > 0 {
			err = os.Chmod(missing[i], 0o755)
		}
		if err != nil {
			return fmt.Errorf("%w: %w", ErrStorage, err)
		}
		if err := s.directory(missing[i]); err != nil {
			return err
		}
	}
	return nil
}

func (s *store) current() (uint64, error) { return s.target(currentLink) }

// target returns the generation that a link points to, and 0 without the link.
func (s *store) target(link string) (uint64, error) {
	target, err := os.Readlink(s.path(link))
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrStorage, err)
	}
	dir, name := filepath.Split(target)
	n, err := strconv.ParseUint(name, 10, 53)
	if err != nil || dir != "generations/" {
		return 0, fmt.Errorf("%w: %s points to %q", errDamaged, link, target)
	}
	return n, nil
}

// link makes sure that the link with this name exists and points to generation n.
func (s *store) link(name string, n uint64) error {
	if found, err := s.target(name); err == nil && found == n {
		return nil
	}
	if err := os.Remove(s.path(name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: %w", ErrStorage, err)
	}
	if err := s.symlink("generations/"+strconv.FormatUint(n, 10), s.path(name)); err != nil {
		return fmt.Errorf("%w: %w", ErrStorage, err)
	}
	s.step("link created")
	return nil
}

// point moves current to generation n in one step.
func (s *store) point(n uint64) error {
	name := backLink
	if found, err := s.target(name); err != nil || found != n {
		name = newLink
		if err := s.link(name, n); err != nil {
			return err
		}
	}
	if err := os.Rename(s.path(name), s.path(currentLink)); err != nil {
		return fmt.Errorf("%w: %w", ErrStorage, err)
	}
	s.step("link renamed")
	if err := s.syncPath(s.dir); err != nil {
		return err
	}
	s.step("link durable")
	return nil
}

// share gives the group read access to generation n and search access to the
// directories above it.
func (s *store) share(n uint64) error {
	if s.gid < 0 {
		return nil
	}
	for _, item := range []struct {
		path string
		mode fs.FileMode
	}{{s.dir, 0o710}, {s.path("generations"), 0o710}, {s.generation(n, certName), 0o640}, {s.generation(n, keyName), 0o640}, {s.generation(n), 0o750}} {
		if err := os.Chown(item.path, -1, s.gid); err != nil {
			return fmt.Errorf("%w: %w", ErrStorage, err)
		}
		if err := os.Chmod(item.path, item.mode); err != nil {
			return fmt.Errorf("%w: %w", ErrStorage, err)
		}
		if err := s.syncPath(item.path); err != nil {
			return err
		}
	}
	s.step("group access set")
	return nil
}

// shared reports whether the access to generation n matches the configured group.
func (s *store) shared(n uint64) (bool, error) {
	info, err := os.Stat(s.generation(n))
	if err != nil {
		return false, fmt.Errorf("%w: %w", ErrStorage, err)
	}
	if s.gid < 0 {
		return info.Mode().Perm() == 0o700, nil
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.Mode().Perm() == 0o750 && int64(stat.Gid) == int64(s.gid), nil
}

// file reads a file of generation n. A missing file is an ordinary answer, while a
// failed read says nothing about the file and has to stop the run.
func (s *store) file(n uint64, name string) ([]byte, error) {
	data, err := s.read(s.generation(n, name))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		err = fmt.Errorf("%w: %w", ErrStorage, err)
	}
	return data, err
}

// pair returns ErrStorage only if the files could not be read. Any other error means
// that there is no usable pair.
func (s *store) pair(n uint64) (*pair, error) {
	chain, err := s.file(n, certName)
	if err != nil {
		return nil, err
	}
	key, err := s.file(n, keyName)
	if err != nil {
		return nil, err
	}
	return parsePair(chain, key)
}

func (s *store) key(n uint64) ([]byte, crypto.Signer, error) {
	data, err := s.file(n, keyName)
	if err != nil {
		return nil, nil, err
	}
	key, err := parseKey(data)
	return data, key, err
}

func (s *store) saveKey(n uint64, data []byte) error {
	if err := s.directory(s.generation(n)); err != nil {
		return err
	}
	return s.write(s.generation(n), keyName, data)
}

func (s *store) saveChain(n uint64, data []byte) error {
	return s.write(s.generation(n), certName, data)
}

func (s *store) generations() ([]uint64, error) {
	entries, err := os.ReadDir(s.path("generations"))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrStorage, err)
	}
	var found []uint64
	for _, entry := range entries {
		if n, err := strconv.ParseUint(entry.Name(), 10, 53); err == nil && n > 0 {
			found = append(found, n)
		}
	}
	return found, nil
}

// next returns a number that no generation has used while its files existed.
func (s *store) next(st *state) (uint64, error) {
	found, err := s.generations()
	if err != nil {
		return 0, err
	}
	if st != nil {
		found = append(found, st.Confirmed)
		if st.Attempt != nil {
			found = append(found, st.Attempt.Generation)
		}
	}
	found = append(found, 0)
	return slices.Max(found) + 1, nil
}

// clean removes everything that the state and the link no longer need.
func (s *store) clean(st *state, link uint64) error {
	if st.Attempt == nil {
		if err := os.Remove(s.path(backLink)); err == nil {
			s.step("link removed")
		} else if !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%w: %w", ErrStorage, err)
		}
	}
	found, err := s.generations()
	if err != nil {
		return err
	}
	keep := []uint64{st.Confirmed, st.Previous, link}
	if st.Attempt != nil {
		keep = append(keep, st.Attempt.Generation, st.Attempt.Fallback)
	}
	for _, n := range found {
		if slices.Contains(keep, n) {
			continue
		}
		if err := os.RemoveAll(s.generation(n)); err != nil {
			return fmt.Errorf("%w: %w", ErrStorage, err)
		}
		s.step("old generation removed")
	}
	return nil
}
