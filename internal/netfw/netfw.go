// Package netfw changes the host's firewall and routing rules: the kill
// switch (nftables, or iptables where nft is missing), the routing rule
// that lets marked sockets skip the TUN, and finding the network's own
// DNS server.
package netfw

import (
	"bufio"
	"net"
	"os"
	"strings"
)

// Mark is the routing mark of the tunnel's own sockets (sing-box, the
// SSH engine, Xray). Packets carrying it go out the real interface and
// pass the kill switch.
const Mark = 0x474f5a

// RulePriority is the ip rule priority; sing-box's TUN rules start at 9000.
const RulePriority = 8999

// KillSwitch describes what stays allowed while the kill switch is on.
type KillSwitch struct {
	Tun      string // TUN interface name
	Mark     int
	AllowLAN bool
}

var lan4 = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32"}
var lan6 = []string{"fe80::/10", "fc00::/7", "ff00::/8"}

// DirectDNS returns the network's own DNS server (not a local stub), or
// "" when none is found.
func DirectDNS() string {
	for _, f := range []string{
		"/run/systemd/resolve/resolv.conf",
		"/run/NetworkManager/no-stub-resolv.conf",
		"/etc/resolv.conf",
	} {
		if ip := firstNameserver(f); ip != "" {
			return ip
		}
	}
	return ""
}

func firstNameserver(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		host, _, _ := strings.Cut(fields[1], "%")
		ip := net.ParseIP(host)
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
			continue
		}
		return ip.String()
	}
	return ""
}
