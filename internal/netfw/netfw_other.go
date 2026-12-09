//go:build !linux

package netfw

import "errors"

var errLinux = errors.New("only supported on Linux")

func EnableKillSwitch(KillSwitch) error { return errLinux }
func DisableKillSwitch() error          { return nil }
func KillSwitchActive() bool            { return false }
func AddMarkRule(int) error             { return errLinux }
func DelMarkRule()                      {}
