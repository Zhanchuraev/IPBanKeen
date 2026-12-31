//go:build linux

package main

import (
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

// CI only. Never invoke iptables on the host namespace, even if the
// opt-in environment variable was accidentally set.
func requireEmptyNetns(t *testing.T) {
	t.Helper()
	if os.Getenv("IPBK_NETNS_TEST") != "1" {
		t.Skip("requires an explicitly isolated network namespace")
	}
	if os.Geteuid() != 0 {
		t.Fatal("CI fixture requires root in a disposable namespace")
	}
	ns := func(path string) string {
		v, err := os.Readlink(path)
		if err != nil || !strings.HasPrefix(v, "net:[") {
			t.Fatalf("cannot verify %s: %v", path, err)
		}
		return v
	}
	self := ns("/proc/self/ns/net")
	if self == ns("/proc/1/ns/net") || self != ns("/proc/thread-self/ns/net") {
		t.Fatal("refusing to alter host or mixed network namespaces")
	}
	ifaces, err := net.Interfaces()
	if err != nil || len(ifaces) != 2 {
		t.Fatalf("expected exactly lo and testwan: %v", err)
	}
	lo, wan := false, false
	for _, iface := range ifaces {
		switch iface.Name {
		case "lo":
			lo = iface.Flags&net.FlagLoopback != 0
		case "testwan":
			wan = iface.Flags&net.FlagLoopback == 0
		}
	}
	if !lo || !wan {
		t.Fatal("namespace includes an unexpected interface")
	}
	out, err := fwExec("ip", []string{"-j", "-d", "link", "show", "dev", "testwan"}, "")
	if err != nil {
		t.Fatal(err)
	}
	var links []struct {
		Name string `json:"ifname"`
		Info struct {
			Kind string `json:"info_kind"`
		} `json:"linkinfo"`
	}
	if json.Unmarshal([]byte(out), &links) != nil || len(links) != 1 || links[0].Name != "testwan" || links[0].Info.Kind != "dummy" {
		t.Fatal("testwan must be a dummy link, never a real NIC or veth")
	}
	if _, err := os.Stat("/proc/net/if_inet6"); err != nil {
		t.Fatal("IPv6 required for this test")
	}
}

func TestLinuxFirewallIntegration(t *testing.T) {
	requireEmptyNetns(t)
	families := []string{"iptables", "ip6tables"}
	table := func(bin string) string {
		t.Helper()
		out, err := fwExec(bin, []string{"-t", "mangle", "-S"}, "")
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	// Refuse any populated table before the fixture's very first mutation.
	for _, bin := range families {
		dump := table(bin)
		if !strings.Contains(dump, "-P PREROUTING ACCEPT") {
			t.Fatalf("%s: unexpected initial policy", bin)
		}
		for _, line := range strings.Split(strings.TrimSpace(dump), "\n") {
			if !strings.HasPrefix(line, "-P ") || !strings.HasSuffix(line, " ACCEPT") {
				t.Fatalf("%s: expected empty mangle table", bin)
			}
		}
	}
	original := map[string]string{}
	for _, bin := range families {
		_, err := fwExec(bin, []string{"-t", "mangle", "-A", "PREROUTING", "-p", "udp", "--dport", "48888", "-j", "RETURN"}, "")
		if err != nil {
			t.Fatal(err)
		}
		original[bin] = table(bin)
	}
	// The namespace is discarded by unshare when the last process exits.
	// The fixture rule deliberately remains present until then.
	p := testFWPolicy()
	p.WAN = []string{"testwan"}
	p.RequireTime = true
	check := func(leases map[netip.Addr]time.Time) {
		t.Helper()
		for _, bin := range families {
			got, err := fwRead(fwExec, bin)
			if err != nil {
				t.Fatal(err)
			}
			want, err := fwBuild(p, leases, time.Now(), bin == "ip6tables")
			if err != nil {
				t.Fatal(err)
			}
			if !fwEqual(got, want) || !strings.Contains(table(bin), "--dport 48888 -j RETURN") {
				t.Fatalf("%s: unexpected rules or fixture lost\n%s", bin, table(bin))
			}
		}
	}
	if err := applyFirewall(p, nil); err != nil {
		t.Fatalf("initial apply: %v\n%s\n%s", err, table("iptables"), table("ip6tables"))
	}
	check(nil)
	until := time.Now().Add(120 * time.Second)
	leases := map[netip.Addr]time.Time{
		netip.MustParseAddr("198.51.100.5"):  until,
		netip.MustParseAddr("2001:db8:2::1"): until,
	}
	if err := applyFirewall(p, leases); err != nil {
		t.Fatal(err)
	}
	check(leases)
	for _, bin := range families {
		if _, err := fwExec(bin, []string{"-t", "mangle", "-D", "PREROUTING", "-j", "IPBK_WAN"}, ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := ensureFirewall(p, leases); err != nil {
		t.Fatal(err)
	}
	if err := ensureFirewall(p, leases); err != nil {
		t.Fatal(err)
	}
	check(leases)
	p.All = true
	if err := applyFirewall(p, nil); err != nil {
		t.Fatal(err)
	}
	check(nil)
	if err := clearFirewall(); err != nil {
		t.Fatal(err)
	}
	if err := clearFirewall(); err != nil {
		t.Fatal(err)
	}
	for _, bin := range families {
		if got := table(bin); got != original[bin] {
			t.Fatalf("%s: cleanup changed the preexisting rule\n%s", bin, got)
		}
	}
}
