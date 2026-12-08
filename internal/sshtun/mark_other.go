//go:build !linux

package sshtun

import "syscall"

func markControl(int) func(network, address string, c syscall.RawConn) error { return nil }
