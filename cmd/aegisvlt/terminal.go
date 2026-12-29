//go:build linux || darwin

package main

import (
	"runtime"
	"time"

	"golang.org/x/sys/unix"
)

// maxTerminalLine is the length at which the kernel may have cut a line
// without an error.
var maxTerminalLine = func() int {
	if runtime.GOOS == "darwin" {
		return 1023
	}
	return 4095
}()

// pasteGap is how long the next part of a paste may take to arrive.
const pasteGap = 250 * time.Millisecond

// discardInput drops what is still being typed or pasted, and reports whether
// there was anything. What it leaves would go to the shell.
func discardInput(fd int) bool {
	found := false
	buf := make([]byte, 4096)
	for {
		var ready unix.FdSet
		ready.Set(fd)
		timeout := unix.NsecToTimeval(pasteGap.Nanoseconds())
		n, err := unix.Select(fd+1, &ready, nil, nil, &timeout)
		if err == unix.EINTR {
			continue
		}
		if err != nil || n == 0 {
			return found
		}
		if n, err := unix.Read(fd, buf); err != nil || n == 0 {
			return found
		}
		found = true
	}
}
