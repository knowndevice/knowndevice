// SPDX-License-Identifier: Apache-2.0

package rotation

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"
)

const maxOutput = 256 << 10

// limited keeps the first maxOutput bytes and reports when there were more.
type limited struct {
	buffer bytes.Buffer
	over   bool
}

func (l *limited) Write(b []byte) (int, error) {
	if room := maxOutput - l.buffer.Len(); len(b) > room {
		l.over = true
		l.buffer.Write(b[:max(room, 0)])
	} else {
		l.buffer.Write(b)
	}
	return len(b), nil
}

// command runs argv without a shell and kills its whole process group when ctx
// ends. Only a command with input is asked for its standard output; everything
// else that it prints goes to messages.
func command(ctx context.Context, argv, environment []string, input []byte, messages io.Writer) ([]byte, error) {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = append(os.Environ(), environment...)
	cmd.Stdout, cmd.Stderr = messages, messages
	output := &limited{}
	if input != nil {
		cmd.Stdin, cmd.Stdout = bytes.NewReader(input), output
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	// A background process that inherited the output must not hold up the run.
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Run(); err != nil && !errors.Is(err, exec.ErrWaitDelay) {
		if ctx.Err() != nil {
			err = errors.New("did not finish in time")
		}
		return nil, fmt.Errorf("%s: %w", argv[0], err)
	}
	if output.over {
		return nil, fmt.Errorf("%s printed more than %d bytes", argv[0], maxOutput)
	}
	return output.buffer.Bytes(), nil
}
