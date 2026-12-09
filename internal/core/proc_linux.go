//go:build linux

package core

import (
	"os/exec"
	"syscall"
)

// setChildAttrs makes the core die with the daemon (the kill switch, if
// on, keeps blocking traffic after that).
func setChildAttrs(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM, Setpgid: true}
}

func terminate(cmd *exec.Cmd) error { return cmd.Process.Signal(syscall.SIGTERM) }
