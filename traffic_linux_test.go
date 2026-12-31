//go:build linux

package main

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestIsolatedTraffic(t *testing.T) {
	raw := os.Getenv("IPBK_TRAFFIC_TEST")
	if raw == "" {
		t.Skip("requires nested private network namespaces")
	}
	pid, err := strconv.Atoi(raw)
	if err != nil || pid <= 1 || os.Geteuid() != 0 {
		t.Fatal("invalid fixture")
	}
	ns := func(path string) string {
		id, e := os.Readlink(path)
		if e != nil || !strings.HasPrefix(id, "net:[") {
			t.Fatal("network namespace unavailable")
		}
		return id
	}
	peer := fmt.Sprintf("/proc/%d/ns/net", pid)
	host, self, other := ns("/proc/1/ns/net"), ns("/proc/self/ns/net"), ns(peer)
	if host == self || host == other || self == other || self != ns("/proc/thread-self/ns/net") {
		t.Fatal("non-isolated network")
	}
	client := func(args ...string) (string, error) {
		if ns(peer) != other {
			t.Fatal("client changed")
		}
		return fwExec("nsenter", append([]string{"--net=" + peer}, args...), "")
	}
	for _, name := range []string{"testwan", "testpc"} {
		var output string
		if name == "testpc" {
			output, err = client("ip", "-o", "-d", "link", "show")
		} else {
			output, err = fwExec("ip", []string{"-o", "-d", "link", "show"}, "")
		}
		if err != nil || strings.Count(strings.TrimSpace(output), "\n") != 1 || !strings.Contains(output, ": lo:") || !strings.Contains(output, ": "+name+"@") || !strings.Contains(output, "veth") {
			t.Fatalf("unexpected links %v %q", err, output)
		}
	}
	for _, port := range []string{"46001", "46002"} {
		ln, e := net.Listen("tcp4", "192.0.2.1:"+port)
		if e != nil {
			t.Fatal(e)
		}
		defer ln.Close()
		go func() {
			for {
				c, e := ln.Accept()
				if e != nil {
					return
				}
				_ = c.Close()
			}
		}()
	}
	udp, e := net.ListenPacket("udp4", "192.0.2.1:46001")
	if e != nil {
		t.Fatal(e)
	}
	defer udp.Close()
	go func() {
		var b [1]byte
		for {
			_, a, e := udp.ReadFrom(b[:])
			if e != nil {
				return
			}
			_, _ = udp.WriteTo(b[:], a)
		}
	}()
	probe := func(last, port int, proto string, want bool) {
		t.Helper()
		out, e := client("python3", "-I", "-c", `
import socket, sys
src, port, proto=sys.argv[1:]
with socket.socket(socket.AF_INET, socket.SOCK_STREAM if proto=="tcp" else socket.SOCK_DGRAM) as s:
    s.bind(("192.0.2."+src,0))
    s.settimeout(0.55)
    try:
        s.connect(("192.0.2.1",int(port)))
        if proto=="udp":
            s.send(b"x")
            assert s.recv(1)==b"x"
        print("allow")
    except socket.timeout:
        print("drop")
`, strconv.Itoa(last), strconv.Itoa(port), proto)
		expected := "drop"
		if want {
			expected = "allow"
		}
		if e != nil || strings.TrimSpace(out) != expected {
			t.Fatalf("%d %s %d expected %s got %s %v", last, proto, port, expected, out, e)
		}
	}
	p := Policy{WAN: []string{"testwan"}, Ports: []Port{{"both", 46001, 0}}, Control: 47443, White: []string{"192.0.2.2/31"}, Black: []string{"192.0.2.3"}}
	probe(4, 46001, "tcp", true)
	probe(4, 46001, "udp", true)
	if err = applyFirewall(p, nil); err != nil {
		t.Fatal(err)
	}
	for _, proto := range []string{"tcp", "udp"} {
		probe(2, 46001, proto, true)
		probe(3, 46001, proto, false)
		probe(4, 46001, proto, false)
	}
	probe(4, 46002, "tcp", true)
	p.All = true
	if err = applyFirewall(p, nil); err != nil {
		t.Fatal(err)
	}
	probe(4, 46002, "tcp", false)
	until := time.Now().Add(5 * time.Second)
	if err = applyFirewall(p, map[netip.Addr]time.Time{netip.MustParseAddr("192.0.2.4"): until}); err != nil {
		t.Fatal(err)
	}
	probe(4, 46002, "tcp", true)
	time.Sleep(time.Until(until) + 100*time.Millisecond)
	probe(4, 46002, "tcp", false)
	if err = clearFirewall(); err != nil {
		t.Fatal(err)
	}
	probe(4, 46002, "tcp", true)
}
