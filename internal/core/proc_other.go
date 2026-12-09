//go:build !linux

package core

import "os/exec"

func setChildAttrs(*exec.Cmd) {}

func terminate(cmd *exec.Cmd) error { return cmd.Process.Kill() }
