package main

import (
	"io"
	"os"
	"time"
)

const stopLimit = 15 * time.Second

// AVPN (Windows blue screen 0x50, 01.01.2027): the end of standard input is the request to stop. Tribe-service keeps the
// other end of the pipe: it closes it to stop the tunnel, and Windows closes it when the service itself dies. So this
// program always ends its wintun session in order (wintun_drain.go); a process killed from outside cannot.
func inputClosed() <-chan struct{} {
	closed := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		// With the service gone nobody else would end a stop that hangs.
		time.AfterFunc(stopLimit, func() { os.Exit(1) })
		close(closed)
	}()
	return closed
}
