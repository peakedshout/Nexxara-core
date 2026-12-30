package tty

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
)

// ReadHiddenLine prints prompt and reads one line while disabling terminal echo when
// reading from an interactive TTY (SSH-style hidden input). Non-TTY readers (pipes/tests)
// fall back cleanly to reading from reader without altering terminal state.
func ReadHiddenLine(in io.Reader, reader *bufio.Reader, out io.Writer, prompt string) (string, error) {
	if prompt != "" {
		_, _ = fmt.Fprint(out, prompt)
	}
	var (
		restore func()
		hidden  bool
	)
	if f, ok := in.(*os.File); ok {
		if rfn, ok := disableTerminalEcho(f.Fd()); ok {
			restore = rfn
			hidden = true
		}
	}
	if restore != nil {
		sigCh := make(chan os.Signal, 1)
		done := make(chan struct{})
		signal.Notify(sigCh, os.Interrupt)
		go func() {
			select {
			case <-sigCh:
				restore()
				_, _ = fmt.Fprintln(out)
				os.Exit(130)
			case <-done:
			}
		}()
		defer func() {
			signal.Stop(sigCh)
			close(done)
			restore()
		}()
	}

	line, err := reader.ReadString('\n')
	if hidden {
		_, _ = fmt.Fprintln(out)
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	val := strings.TrimRight(line, "\r\n")
	if errors.Is(err, io.EOF) && val == "" {
		return "", io.EOF
	}
	return val, nil
}

// PromptSecretWithConfirm reads a hidden secret twice and loops until both entries match.
// Returning ok=false means the user pressed Enter to skip/keep unchanged (or hit EOF).
// If skipConfirmMatch returns true for the first entry (e.g. "gen" keyword), confirmation is skipped.
func PromptSecretWithConfirm(
	in io.Reader,
	reader *bufio.Reader,
	out io.Writer,
	prompt string,
	confirmPrompt string,
	mismatchMsg string,
	skipConfirmMatch func(string) bool,
) (string, bool, error) {
	for {
		first, err := ReadHiddenLine(in, reader, out, prompt)
		if errors.Is(err, io.EOF) {
			return "", false, nil
		}
		if err != nil {
			return "", false, err
		}
		if first == "" {
			return "", false, nil
		}
		if skipConfirmMatch != nil && skipConfirmMatch(first) {
			return first, true, nil
		}
		second, err := ReadHiddenLine(in, reader, out, confirmPrompt)
		if errors.Is(err, io.EOF) {
			return "", false, errors.New("unexpected EOF while confirming secret")
		}
		if err != nil {
			return "", false, err
		}
		if first == second {
			return first, true, nil
		}
		_, _ = fmt.Fprintf(out, "  %s\n", mismatchMsg)
	}
}
