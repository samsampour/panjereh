//go:build linux

package netfw

import (
	"bytes"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
)

const (
	nftTable = "panjereh"
	ipChain  = "PANJEREH_KS"
)

func run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(out.String()))
	}
	return nil
}

func have(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// NFTScript is the nftables rule set of the kill switch.
func NFTScript(k KillSwitch) string {
	var b strings.Builder
	fmt.Fprintf(&b, "add table inet %s\ndelete table inet %s\n", nftTable, nftTable)
	fmt.Fprintf(&b, "table inet %s {\n\tchain output {\n", nftTable)
	b.WriteString("\t\ttype filter hook output priority filter; policy accept;\n")
	b.WriteString("\t\toifname \"lo\" accept\n")
	fmt.Fprintf(&b, "\t\toifname %q accept\n", k.Tun)
	fmt.Fprintf(&b, "\t\tmeta mark 0x%x accept\n", k.Mark)
	b.WriteString("\t\tudp sport 68 udp dport 67 accept\n")
	b.WriteString("\t\tudp sport 546 udp dport 547 accept\n")
	b.WriteString("\t\ticmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept\n")
	if k.AllowLAN {
		fmt.Fprintf(&b, "\t\tip daddr { %s } accept\n", strings.Join(lan4, ", "))
		fmt.Fprintf(&b, "\t\tip6 daddr { %s } accept\n", strings.Join(lan6, ", "))
	}
	b.WriteString("\t\tcounter reject\n\t}\n}\n")
	return b.String()
}

// EnableKillSwitch installs (or replaces) the kill switch rules.
func EnableKillSwitch(k KillSwitch) error {
	if have("nft") {
		cmd := exec.Command("nft", "-f", "-")
		cmd.Stdin = strings.NewReader(NFTScript(k))
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("nft: %v: %s", err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	if !have("iptables") {
		return fmt.Errorf("neither nft nor iptables is installed; the kill switch cannot work")
	}
	if err := iptablesKS("iptables", k, lan4); err != nil {
		return err
	}
	if have("ip6tables") {
		return iptablesKS("ip6tables", k, lan6)
	}
	return nil
}

func iptablesKS(bin string, k KillSwitch, lan []string) error {
	if run(bin, "-w", "-N", ipChain) != nil {
		if err := run(bin, "-w", "-F", ipChain); err != nil {
			return err
		}
	}
	mark := "0x" + strconv.FormatInt(int64(k.Mark), 16)
	rules := [][]string{
		{"-o", "lo", "-j", "ACCEPT"},
		{"-o", k.Tun, "-j", "ACCEPT"},
		{"-m", "mark", "--mark", mark, "-j", "ACCEPT"},
	}
	if bin == "iptables" {
		rules = append(rules, []string{"-p", "udp", "--sport", "68", "--dport", "67", "-j", "ACCEPT"})
	} else {
		rules = append(rules,
			[]string{"-p", "udp", "--sport", "546", "--dport", "547", "-j", "ACCEPT"},
			[]string{"-p", "ipv6-icmp", "-j", "ACCEPT"})
	}
	if k.AllowLAN {
		for _, n := range lan {
			rules = append(rules, []string{"-d", n, "-j", "ACCEPT"})
		}
	}
	rules = append(rules, []string{"-j", "REJECT"})
	for _, r := range rules {
		if err := run(bin, append([]string{"-w", "-A", ipChain}, r...)...); err != nil {
			return err
		}
	}
	if run(bin, "-w", "-C", "OUTPUT", "-j", ipChain) != nil {
		return run(bin, "-w", "-I", "OUTPUT", "1", "-j", ipChain)
	}
	return nil
}

// DisableKillSwitch removes the kill switch rules; it is fine to call
// when they are not there.
func DisableKillSwitch() error {
	if have("nft") {
		if KillSwitchActive() {
			return run("nft", "delete", "table", "inet", nftTable)
		}
	}
	for _, bin := range []string{"iptables", "ip6tables"} {
		if !have(bin) {
			continue
		}
		for run(bin, "-w", "-D", "OUTPUT", "-j", ipChain) == nil {
		}
		_ = run(bin, "-w", "-F", ipChain)
		_ = run(bin, "-w", "-X", ipChain)
	}
	return nil
}

// KillSwitchActive reports whether the kill switch rules are installed.
func KillSwitchActive() bool {
	if have("nft") && run("nft", "list", "table", "inet", nftTable) == nil {
		return true
	}
	return have("iptables") && run("iptables", "-w", "-C", "OUTPUT", "-j", ipChain) == nil
}

// AddMarkRule routes marked packets by the main table, so the tunnel's
// own sockets skip the TUN routes.
func AddMarkRule(mark int) error {
	DelMarkRule()
	m := "0x" + strconv.FormatInt(int64(mark), 16)
	pref := strconv.Itoa(RulePriority)
	if err := run("ip", "rule", "add", "fwmark", m, "lookup", "main", "pref", pref); err != nil {
		return err
	}
	_ = run("ip", "-6", "rule", "add", "fwmark", m, "lookup", "main", "pref", pref)
	return nil
}

// DelMarkRule removes the rules AddMarkRule made.
func DelMarkRule() {
	pref := strconv.Itoa(RulePriority)
	for i := 0; i < 8 && run("ip", "rule", "del", "pref", pref) == nil; i++ {
	}
	for i := 0; i < 8 && run("ip", "-6", "rule", "del", "pref", pref) == nil; i++ {
	}
}
