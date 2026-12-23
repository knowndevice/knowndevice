// SPDX-License-Identifier: Apache-2.0

package rotation

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// watchOpen reports whether any process opens key. Unless link is empty, an open
// counts only after link has been replaced with rename; both events come from one
// queue, so their order is certain. The returned function waits at most as long as
// its argument says and then ends the watch.
func watchOpen(key, link string) (func(time.Duration) bool, error) {
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "inotify")
	moved := link == ""
	if !moved {
		if _, err := syscall.InotifyAddWatch(fd, filepath.Dir(link), syscall.IN_MOVED_TO); err != nil {
			f.Close()
			return nil, err
		}
	}
	if _, err := syscall.InotifyAddWatch(fd, key, syscall.IN_OPEN); err != nil {
		f.Close()
		return nil, err
	}
	return func(limit time.Duration) bool {
		defer f.Close()
		if err := f.SetReadDeadline(time.Now().Add(limit)); err != nil {
			return false
		}
		buffer := make([]byte, 64<<10)
		for {
			n, err := f.Read(buffer)
			if err != nil {
				return false
			}
			for events := buffer[:n]; len(events) >= syscall.SizeofInotifyEvent; {
				mask := binary.NativeEndian.Uint32(events[4:])
				end := syscall.SizeofInotifyEvent + int(binary.NativeEndian.Uint32(events[12:]))
				name := string(bytes.TrimRight(events[syscall.SizeofInotifyEvent:end], "\x00"))
				if mask&syscall.IN_OPEN != 0 && moved {
					return true
				}
				moved = moved || mask&syscall.IN_MOVED_TO != 0 && name == filepath.Base(link)
				events = events[end:]
			}
		}
	}, nil
}
