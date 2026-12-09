//go:build linux

package netfw

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Run as root in a container with NET_ADMIN:
//
//	PANJEREH_ROOT_TESTS=1 ./netfw.test -test.v
func TestKillSwitchRoot(t *testing.T) {
	if os.Getenv("PANJEREH_ROOT_TESTS") == "" {
		t.Skip("set PANJEREH_ROOT_TESTS=1 (root, NET_ADMIN) to run")
	}
	for _, lan := range []bool{true, false} {
		if !have("nft") {
			t.Log("nft missing: testing the iptables fallback")
			break
		}
		cmd := exec.Command("nft", "-c", "-f", "-")
		cmd.Stdin = strings.NewReader(NFTScript(KillSwitch{Tun: "panjereh0", Mark: Mark, AllowLAN: lan}))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("nft rejects the script (lan=%v): %v\n%s", lan, err, out)
		}
	}
	k := KillSwitch{Tun: "panjereh0", Mark: Mark, AllowLAN: true}
	if err := EnableKillSwitch(k); err != nil {
		t.Fatal(err)
	}
	if err := EnableKillSwitch(k); err != nil { // replacing must work too
		t.Fatal(err)
	}
	if !KillSwitchActive() {
		t.Fatal("not active after enable")
	}
	if err := DisableKillSwitch(); err != nil {
		t.Fatal(err)
	}
	if KillSwitchActive() {
		t.Fatal("still active after disable")
	}
	if err := AddMarkRule(Mark); err != nil {
		t.Fatal(err)
	}
	out, _ := exec.Command("ip", "rule").CombinedOutput()
	if !strings.Contains(string(out), "8999:") || !strings.Contains(string(out), "fwmark 0x474f5a lookup main") {
		t.Fatalf("ip rule missing:\n%s", out)
	}
	AddMarkRule(Mark) // must not duplicate
	out, _ = exec.Command("ip", "rule").CombinedOutput()
	if strings.Count(string(out), "8999:") != 1 {
		t.Fatalf("duplicate rule:\n%s", out)
	}
	DelMarkRule()
	out, _ = exec.Command("ip", "rule").CombinedOutput()
	if strings.Contains(string(out), "8999:") {
		t.Fatalf("rule left:\n%s", out)
	}
}
