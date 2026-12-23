// SPDX-License-Identifier: Apache-2.0

package rotation

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

// trusted reports whether only root or the current user can change what path
// resolves to.
func trusted(path string) error {
	_, err := controlled(path, uint32(os.Geteuid()))
	return err
}

// readSource reads a key or certificate from a place that another user may control.
// That user must own the file as well. Otherwise root could copy a key that this user
// cannot read.
func readSource(path string) ([]byte, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	checked, err := controlled(path, stat.Uid)
	if err != nil {
		return nil, fmt.Errorf("%w; copy the pair to a directory that nobody else can change", err)
	}
	// Not before the check, because opening a device can have an effect.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(info, checked) || !os.SameFile(info, opened) {
		return nil, fmt.Errorf("%s was exchanged during its check", path)
	}
	return io.ReadAll(io.LimitReader(f, maxOutput))
}

// controlled reports whether only root, the current user and the owner can change what
// path resolves to. It checks every directory and symbolic link on the way and returns
// what it finds at the end. A link of the owner could lead to a file that only root can
// reach, so it is refused.
func controlled(path string, owner uint32) (fs.FileInfo, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("%q is not an absolute path", path)
	}
	user := uint32(os.Geteuid())
	current, rest := "/", parts(path)
	info, err := os.Lstat(current)
	if err == nil {
		err = ownedSafely(current, info, user, owner)
	}
	if err != nil {
		return nil, err
	}
	for links := 0; len(rest) > 0; {
		next := filepath.Join(current, rest[0])
		rest = rest[1:]
		if info, err = os.Lstat(next); err != nil {
			return nil, err
		}
		if info.Mode()&fs.ModeSymlink == 0 {
			if err := ownedSafely(next, info, user, owner); err != nil {
				return nil, err
			}
			current = next
			continue
		}
		if err := ownedSafely(next, info, user); err != nil {
			return nil, err
		}
		if links++; links > 40 {
			return nil, fmt.Errorf("%s has too many symbolic links", path)
		}
		target, err := os.Readlink(next)
		if err != nil {
			return nil, err
		}
		if filepath.IsAbs(target) {
			current = "/"
		}
		rest = append(parts(target), rest...)
	}
	return info, nil
}

func parts(path string) []string {
	return strings.FieldsFunc(path, func(r rune) bool { return r == filepath.Separator })
}

func ownedSafely(path string, info fs.FileInfo, users ...uint32) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 && !slices.Contains(users, stat.Uid) {
		return fmt.Errorf("%s belongs to another user", path)
	}
	// Only the owner of an entry can replace it in a directory with the sticky bit.
	sticky := info.IsDir() && info.Mode()&fs.ModeSticky != 0
	if info.Mode()&fs.ModeSymlink == 0 && info.Mode().Perm()&0o022 != 0 && !sticky {
		return fmt.Errorf("%s is writable by other users (mode %04o)", path, info.Mode().Perm())
	}
	return nil
}
