package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// openTerminal returns both ends of a pseudo-terminal: what the user types
// goes into keyboard, and the program reads from terminal.
func openTerminal(t *testing.T) (keyboard, terminal *os.File) {
	t.Helper()
	keyboard, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatalf("open /dev/ptmx: %v", err)
	}
	t.Cleanup(func() { keyboard.Close() })
	fd := int(keyboard.Fd())
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatalf("unlock the terminal: %v", err)
	}
	number, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		t.Fatalf("terminal number: %v", err)
	}
	terminal, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", number), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatalf("open the terminal: %v", err)
	}
	t.Cleanup(func() { terminal.Close() })
	return keyboard, terminal
}

// notifyWriter reports the first write, which is the prompt.
type notifyWriter struct{ prompted chan struct{} }

func (w notifyWriter) Write(p []byte) (int, error) {
	select {
	case w.prompted <- struct{}{}:
	default:
	}
	return len(p), nil
}

type typed struct {
	text  string
	after time.Duration
}

// prompt types the parts once the prompt is shown, and returns the result.
func prompt(t *testing.T, ctx context.Context, terminal, keyboard *os.File, parts ...typed) (string, error) {
	t.Helper()
	stderr := notifyWriter{make(chan struct{}, 1)}
	go func() {
		<-stderr.prompted
		time.Sleep(50 * time.Millisecond)
		for _, part := range parts {
			time.Sleep(part.after)
			io.WriteString(keyboard, part.text)
		}
	}()
	return promptOrRead(ctx, terminal, stderr, "KEY", "")
}

// requireNormal checks that the terminal echoes again, and that nothing is
// left for the shell to run.
func requireNormal(t *testing.T, terminal *os.File) {
	t.Helper()
	state, err := unix.IoctlGetTermios(int(terminal.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatalf("terminal state: %v", err)
	}
	if state.Lflag&unix.ECHO == 0 || state.Lflag&unix.ICANON == 0 || state.Oflag&unix.OPOST == 0 {
		t.Error("the terminal is not back to normal")
	}
	if left, err := unix.IoctlGetInt(int(terminal.Fd()), unix.TIOCINQ); err != nil || left != 0 {
		t.Errorf("%d bytes are left for the shell, %v", left, err)
	}
}

func TestPromptReadsOneLine(t *testing.T) {
	for _, want := range []string{"hunter2", "", "пароль", strings.Repeat("x", 4000)} {
		keyboard, terminal := openTerminal(t)
		got, err := prompt(t, t.Context(), terminal, keyboard, typed{text: want + "\n"})
		if err != nil || got != want {
			t.Errorf("got %d bytes, %v, want %d bytes", len(got), err, len(want))
		}
		requireNormal(t, terminal)
	}
}

func TestPromptRefusesSeveralLines(t *testing.T) {
	for name, parts := range map[string][]typed{
		"pasted at once":     {{text: "-----BEGIN KEY-----\nhunter2\n-----END KEY-----\n"}},
		"without a last end": {{text: "first\nhunter2"}},
		"in slow pieces":     {{text: "first\n"}, {text: "hunter2\n", after: 60 * time.Millisecond}, {text: "third\n", after: 60 * time.Millisecond}},
	} {
		t.Run(name, func(t *testing.T) {
			keyboard, terminal := openTerminal(t)
			got, err := prompt(t, t.Context(), terminal, keyboard, parts...)
			if err == nil || got != "" {
				t.Fatalf("accepted %d bytes", len(got))
			}
			if !strings.Contains(err.Error(), "--from-file") || strings.Contains(err.Error(), "hunter2") {
				t.Errorf("error %q, want advice to use --from-file", err)
			}
			requireNormal(t, terminal)
		})
	}
}

// The kernel cuts longer lines without an error.
func TestPromptRefusesCutLine(t *testing.T) {
	keyboard, terminal := openTerminal(t)
	got, err := prompt(t, t.Context(), terminal, keyboard, typed{text: strings.Repeat("x", 5000) + "\n"})
	if err == nil || got != "" || !strings.Contains(err.Error(), "--from-file") {
		t.Fatalf("got %d bytes, %v, want a refusal", len(got), err)
	}
	requireNormal(t, terminal)
}

func TestPromptInterrupted(t *testing.T) {
	keyboard, terminal := openTerminal(t)
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	if got, err := prompt(t, ctx, terminal, keyboard); err == nil || got != "" {
		t.Fatalf("got %d bytes, %v, want an error", len(got), err)
	}
	requireNormal(t, terminal)
}
