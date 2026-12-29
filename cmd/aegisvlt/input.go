package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"golang.org/x/term"
)

// maxValueBytes is the server's limit. It is checked here too, so that an
// endless input is not read into memory.
const maxValueBytes = 64 << 10

// readSecretValue reads a value from a file, or from stdin if fromFile is
// empty. It removes one line ending from stdin, because "echo" and most
// other tools add one that is not part of the value.
func readSecretValue(stdin io.Reader, fromFile string) (string, error) {
	source := stdin
	if fromFile != "" {
		f, err := os.Open(fromFile)
		if err != nil {
			return "", err
		}
		defer f.Close()
		source = f
	}
	// Two more bytes than the limit for a line ending, and one to notice
	// that there is more.
	data, err := io.ReadAll(io.LimitReader(source, maxValueBytes+3))
	if err != nil {
		return "", fmt.Errorf("read the value: %w", err)
	}
	value := string(data)
	if fromFile == "" {
		if line, ok := strings.CutSuffix(value, "\n"); ok {
			value = strings.TrimSuffix(line, "\r")
		}
	}
	return checked(value)
}

// promptOrRead asks for the value without echo if stdin is a terminal, and
// is readSecretValue otherwise.
func promptOrRead(ctx context.Context, stdin io.Reader, stderr io.Writer, name, fromFile string) (string, error) {
	file, ok := stdin.(*os.File)
	if fromFile != "" || !ok || !term.IsTerminal(int(file.Fd())) {
		return readSecretValue(stdin, fromFile)
	}
	fd := int(file.Fd())
	// ReadPassword turns the echo off and on again by itself. It stays off
	// here until the rest of a paste has arrived.
	state, err := term.MakeRaw(fd)
	if err != nil {
		return "", fmt.Errorf("read the value: %w", err)
	}
	defer func() {
		term.Restore(fd, state)
		fmt.Fprintln(stderr)
	}()
	fmt.Fprintf(stderr, "Value of %s (one line, not shown): ", name)

	type result struct {
		data []byte
		more bool
		err  error
	}
	done := make(chan result, 1)
	go func() {
		data, err := term.ReadPassword(fd)
		done <- result{data, err == nil && discardInput(fd), err}
	}()
	select {
	case <-ctx.Done():
		return "", errors.New("interrupted")
	case r := <-done:
		switch {
		case r.err != nil:
			return "", fmt.Errorf("read the value: %w", r.err)
		case r.more:
			return "", errors.New("the value has more than one line, and nothing was stored: use --from-file, or pipe it to stdin")
		case len(r.data) >= maxTerminalLine:
			return "", errors.New("the value is too long for a terminal, and nothing was stored: use --from-file, or pipe it to stdin")
		}
		return checked(string(r.data))
	}
}

// checked returns the value if the server would accept it.
func checked(value string) (string, error) {
	switch {
	case len(value) > maxValueBytes:
		return "", fmt.Errorf("the value is longer than %d bytes", maxValueBytes)
	case !utf8.ValidString(value):
		return "", errors.New("the value is not valid UTF-8; encode binary data, for example with base64")
	case strings.ContainsRune(value, 0):
		return "", errors.New("the value contains a NUL byte; encode binary data, for example with base64")
	}
	return value, nil
}
