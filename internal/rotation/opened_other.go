// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package rotation

import (
	"errors"
	"time"
)

func watchOpen(string, string) (func(time.Duration) bool, error) {
	return nil, errors.New("observing the key file needs Linux")
}
