//go:build !windows

package main

// AVPN: only Windows asks for the end through standard input; elsewhere it is SIGTERM.
func inputClosed() <-chan struct{} { return nil }
