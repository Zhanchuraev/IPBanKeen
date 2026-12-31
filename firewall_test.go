package main

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func testFWPolicy() Policy {
	return Policy{
		WAN: []string{"ppp0", "eth1.2"}, Control: 47443,
		Ports: []Port{{"both", 46779, 0}, {"tcp", 10000, 10005}},
		White: []string{"192.0.2.0/24", "2001:db8:1::/64"},
		Black: []string{"192.0.2.3", "2001:db8:1::2"},
	}
}

func TestFWValidation(t *testing.T) {
	for i, mutate := range []func(*Policy){
		func(p *Policy) { p.WAN = nil },
		func(p *Policy) { p.WAN = []string{"ppp+"} },
		func(p *Policy) { p.WAN = []string{"lo"} },
		func(p *Policy) { p.WAN = []string{"wan0\nCOMMIT"} },
		func(p *Policy) { p.WAN = []string{"eth0", "eth0"} },
		func(p *Policy) { p.Control = 65536 },
		func(p *Policy) { p.Black = []string{"::/0"} },
		func(p *Policy) { p.White = []string{"203.0.113.15/24"} },
		func(p *Policy) { p.White = []string{"203.0.113.1 -j RETURN"} },
		func(p *Policy) { p.White = []string{"fe80::1%eth0"} },
		func(p *Policy) { p.White = []string{"192.0.2.1", "192.0.2.1/32"} },
		func(p *Policy) { p.Black = []string{"::ffff:192.0.2.1"} },
		func(p *Policy) { p.Ports = nil },
		func(p *Policy) { p.Ports[0].Proto = "tcp\nCOMMIT" },
		func(p *Policy) { p.Ports[0].To = 2 },
		func(p *Policy) { p.Ports[0].From = 0 },
		func(p *Policy) { p.Ports[0].To = 65536 },
		func(p *Policy) { p.Ports[0].To = 47443 },
		func(p *Policy) { p.Black = make([]string, 257) },
		func(p *Policy) { p.Ports = make([]Port, 65) },
	} {
		p := testFWPolicy()
		mutate(&p)
		if validatePolicy(p) == nil {
			t.Errorf("accepted unsafe policy %d", i)
		}
	}
	p := testFWPolicy()
	p.Ports = []Port{{"udp", p.Control, 0}}
	if err := validatePolicy(p); err != nil {
		t.Fatal(err)
	}
}

func TestFWRenderScopeAndOrder(t *testing.T) {
	p := testFWPolicy()
	now := time.Date(2026, 1, 1, 2, 3, 4, 0, time.FixedZone("MSK", 10800))
	leases := map[netip.Addr]time.Time{
		netip.MustParseAddr("198.51.100.10"): now.Add(120 * time.Second),
		netip.MustParseAddr("198.51.100.11"): now.Add(time.Millisecond),
		netip.MustParseAddr("198.51.100.12"): now.Add(-time.Second),
		netip.MustParseAddr("2001:db8::2"):   now.Add(120 * time.Second),
	}
	v4, err := fwBuild(p, leases, now, false)
	if err != nil {
		t.Fatal(err)
	}
	text := fwDelta(fwState{}, v4)
	for _, bad := range []string{"-j ACCEPT", "2001:db8", "198.51.100.11", "198.51.100.12", "--dport 3389", "-F ", "-P ", "*filter", "*nat", "-p udp -m udp --dport 10000"} {
		if strings.Contains(text, bad) {
			t.Errorf("unexpected %q", bad)
		}
	}
	last := -1
	for _, want := range []string{
		"-i ppp0 -m addrtype --dst-type LOCAL -m conntrack --ctstate NEW --ctdir ORIGINAL -j IPBK_PORT",
		"-i eth1.2 ", "-p tcp -m tcp --dport 47443 -j RETURN", "--sport 67 --dport 68 -j RETURN",
		"-p tcp -m tcp --dport 46779 -j IPBK_ACL", "-p udp -m udp --dport 46779 -j IPBK_ACL",
		"-p tcp -m tcp --dport 10000:10005 -j IPBK_ACL", "-s 192.0.2.3/32 -j DROP",
		"-s 192.0.2.0/24 -j RETURN", "-s 198.51.100.10/32 -m time --datestart 2025-12-31T23:03:04 --datestop 2025-12-31T23:05:03 -j RETURN",
		"-A IPBK_ACL -m comment --comment IPBanKeen-v1-", "-j DROP\n-I PREROUTING 1 -j IPBK_WAN\nCOMMIT",
	} {
		idx := strings.Index(text, want)
		if idx <= last {
			t.Fatalf("missing or misplaced %q:\n%s", want, text)
		}
		last = idx
	}
	p.All = true
	v6, err := fwBuild(p, leases, now, true)
	if err != nil {
		t.Fatal(err)
	}
	text = fwDelta(fwState{}, v6)
	for _, want := range []string{"--dst-type UNICAST -m conntrack", "--dport 47443 -m addrtype --dst-type LOCAL -j RETURN", "--sport 547 --dport 546 -m addrtype --dst-type LOCAL -j RETURN", "-p tcp -j IPBK_ACL", "-p udp -j IPBK_ACL", "-s 2001:db8:1::2/128 -j DROP", "-s 2001:db8:1::/64 -j RETURN", "-s 2001:db8::2/128 -m time"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(text, "46779") || strings.Contains(text, "192.0.2.") {
		t.Fatal(text)
	}
}

func TestFWTimeSupportRequiredBeforeFirstDevice(t *testing.T) {
	p := testFWPolicy()
	if strings.Contains(previewFirewall(p, nil), "-m time") {
		t.Fatal("unexpected xt_time dependency without devices")
	}
	p.RequireTime = true
	if strings.Count(previewFirewall(p, nil), "-m time --datestop 2000-01-01T00:00:00 -j DROP") != 2 {
		t.Fatal("xt_time not exercised")
	}
	now := time.Now()
	leases := map[netip.Addr]time.Time{netip.MustParseAddr("203.0.113.1"): now.Add(time.Hour)}
	if _, err := fwBuild(p, leases, now, false); err == nil {
		t.Fatal("overlong lease")
	}
}

// Model only the iptables operations IPBanKeen is allowed to perform.
// No process, kernel rule or network is touched by these tests.
type fwFake struct {
	t      *testing.T
	dump   map[string]string
	fail   string
	writes int
}

const fwForeign = "-P PREROUTING ACCEPT\n-N OTHER\n-A PREROUTING -j OTHER\n-A OTHER -p tcp -j RETURN\n"

func newFWFake(t *testing.T) *fwFake {
	return &fwFake{t: t, dump: map[string]string{"iptables": fwForeign, "ip6tables": fwForeign}}
}

func (f *fwFake) run(tool string, args []string, in string) (string, error) {
	f.t.Helper()
	if !strings.HasSuffix(tool, "-restore") {
		if strings.Join(args, " ") != "-t mangle -S" || in != "" {
			f.t.Fatalf("unexpected read %s %v", tool, args)
		}
		return f.dump[tool], nil
	}
	if args[0] != "--noflush" {
		f.t.Fatal("unsafe restore")
	}
	key := strings.TrimSuffix(tool, "-restore")
	lines := strings.Split(strings.TrimSpace(f.dump[key]), "\n")
	if !strings.HasPrefix(in, "*mangle\n") || !strings.HasSuffix(in, "\nCOMMIT\n") {
		f.t.Fatal(in)
	}
	for _, line := range strings.Split(strings.TrimSpace(in), "\n") {
		fields := strings.Fields(line)
		switch {
		case line == "*mangle" || line == "COMMIT":
		case line == "-D "+fwHook:
			i := slices.Index(lines, "-A "+fwHook)
			if i < 0 {
				f.t.Error("removed an absent hook")
				return "", errors.New("bad delete")
			}
			lines = slices.Delete(lines, i, i+1)
		case strings.HasPrefix(line, "-I PREROUTING ") && strings.HasSuffix(line, " -j IPBK_WAN"):
			n, _ := strconv.Atoi(fields[2])
			lines = slices.Insert(lines, n+1, "-A "+fwHook)
		case strings.HasPrefix(line, "-A IPBK_"):
			if strings.Contains(line, "--comment") {
				fields[5] = strconv.Quote(fields[5])
				line = strings.Join(fields, " ")
			}
			lines = append(lines, line)
		case strings.HasPrefix(line, ":IPBK_") || strings.HasPrefix(line, "-F IPBK_") || strings.HasPrefix(line, "-X IPBK_"):
			name := fields[1]
			if fields[0][0] == ':' {
				name = fields[0][1:]
			}
			if !slices.Contains(fwChains, name) {
				f.t.Fatal(line)
			}
			lines = slices.DeleteFunc(lines, func(l string) bool { return strings.HasPrefix(l, "-A "+name+" ") || l == "-N "+name })
			if fields[0] != "-X" {
				lines = append(lines, "-N "+name)
			}
		default:
			f.t.Fatalf("unauthorized mutation %q", line)
		}
	}
	if slices.Contains(args, "--test") {
		if f.fail == "test-"+key {
			return "", errors.New("test rejected")
		}
		return "", nil
	}
	f.writes++
	if f.fail == "apply-"+key {
		f.fail = ""
		return "", errors.New("commit rejected")
	}
	f.dump[key] = strings.Join(lines, "\n") + "\n"
	if f.fail == "normalize-"+key {
		f.fail = ""
		f.dump[key] = strings.Replace(f.dump[key], "--ctstate NEW --ctdir ORIGINAL", "--ctdir ORIGINAL --ctstate NEW", 1)
	}
	if f.fail == "unknown-"+key {
		f.fail = ""
		return "", errors.New("timeout during commit")
	}
	return "", nil
}

func TestFWSyncRepeatRepairClear(t *testing.T) {
	p := testFWPolicy()
	f := newFWFake(t)
	run := func(p *Policy) {
		t.Helper()
		if err := fwSync(f.run, p, nil, true, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	run(&p)
	run(&p)
	if f.writes != 2 {
		t.Fatal("unnecessary restore", f.writes)
	}
	f.dump["iptables"] = strings.Replace(f.dump["iptables"], "-A "+fwHook+"\n", "", 1)
	run(&p)
	if f.writes != 3 {
		t.Fatal("missing hook was not repaired")
	}
	f.dump["ip6tables"] = strings.Replace(f.dump["ip6tables"], "-A "+fwHook+"\n-A PREROUTING -j OTHER", "-A PREROUTING -j OTHER\n-A "+fwHook+"\n-A "+fwHook, 1)
	run(&p)
	if f.writes != 4 {
		t.Fatal("duplicate/late hooks were not repaired")
	}
	run(nil)
	run(nil)
	for key, got := range f.dump {
		if got != fwForeign {
			t.Fatalf("%s changed foreign rules: %s", key, got)
		}
	}
	if f.writes != 6 {
		t.Fatal(f.writes)
	}
}

func TestFWPreflightAndCompensation(t *testing.T) {
	for _, failure := range []string{"test-ip6tables", "apply-ip6tables", "unknown-ip6tables", "unknown-iptables", "normalize-ip6tables"} {
		t.Run(failure, func(t *testing.T) {
			f := newFWFake(t)
			p := testFWPolicy()
			now := time.Now()
			if err := fwSync(f.run, &p, nil, true, now); err != nil {
				t.Fatal(err)
			}
			a, b := f.dump["iptables"], f.dump["ip6tables"]
			p.All = true
			f.fail = failure
			if err := fwSync(f.run, &p, nil, true, now); err == nil {
				t.Fatal("reported success")
			}
			if f.dump["iptables"] != a || f.dump["ip6tables"] != b {
				t.Fatal("previous policy not restored")
			}
			if strings.HasPrefix(failure, "test-") && f.writes != 2 {
				t.Fatal("write before complete preflight")
			}
		})
	}
}

func TestFWRejectForeignOwnership(t *testing.T) {
	for i, fragment := range []string{"-N IPBK_WAN\n", "-N IPBK_ACL\n-A IPBK_ACL -j ACCEPT\n", "-A FORWARD -j IPBK_PORT\n"} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			f := newFWFake(t)
			f.dump["ip6tables"] += fragment
			p := testFWPolicy()
			if fwSync(f.run, &p, nil, true, time.Now()) == nil || fwSync(f.run, nil, nil, true, time.Now()) == nil || f.writes != 0 {
				t.Fatal("foreign chain ownership ignored")
			}
		})
	}
}
