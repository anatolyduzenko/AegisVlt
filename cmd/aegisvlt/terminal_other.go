//go:build !linux && !darwin

package main

// maxTerminalLine is a careful guess for other systems.
const maxTerminalLine = 1023

// discardInput is not supported here.
func discardInput(int) bool { return false }
