package main

import (
	"fmt"
	"io"
	"os"

	"serverguard/internal/core"
)

// For the program that started this one. Rattib runs ServerGuard on a server
// over SSH: it has to know how far the audit is, and to be able to stop it.

// exitStopped is the exit code of an audit that was told to stop.
const exitStopped = 130

// progressLine says on standard error how far the audit is, in a form that is
// easy to read for a program: "SGPROGRESS <done> <total> <what comes next>".
func progressLine(done, total int, next string) {
	fmt.Fprintf(os.Stderr, "SGPROGRESS %d %d %s\n", done, total, next)
}

// stopWithStdin ends the audit when standard input closes. Ending an SSH
// command from the other side does just that, and so does a lost connection,
// so nothing keeps running on the server with nobody waiting for the result:
// neither ServerGuard nor a program it started. (Files it was about to remove
// stay: who starts it this way gives it a temporary folder of its own.)
func stopWithStdin() {
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		core.Started.Stop()
		os.Exit(exitStopped)
	}()
}
