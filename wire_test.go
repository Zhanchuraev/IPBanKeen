package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testWireID(t *testing.T) Identity {
	t.Helper()
	id, err := newIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func testWireStart(t *testing.T, server Identity, allow func(string, netip.Addr) bool) (string, string) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx, ln, allow) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(2 * time.Second):
			t.Error("listener failed to close")
		}
	})
	inv, err := server.Invite("127.0.0.1", ln.Addr().(*net.TCPAddr).Port)
	if err != nil {
		t.Fatal(err)
	}
	return inv, ln.Addr().String()
}

func TestWirePinningAndRevocation(t *testing.T) {
	server, client, other := testWireID(t), testWireID(t), testWireID(t)
	var calls atomic.Int32
	var revoked atomic.Bool
	inv, addr := testWireStart(t, server, func(token string, ip netip.Addr) bool {
		calls.Add(1)
		return !revoked.Load() && token == client.Token() && ip == netip.MustParseAddr("127.0.0.1")
	})
	ctx := context.Background()
	ip, err := client.Ping(ctx, inv)
	if err != nil || ip != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("loopback %v %v", ip, err)
	}
	forged := "ZHS2|" + addr + "|" + wireB64.EncodeToString(other.ServerCert)
	if _, err = client.Ping(ctx, forged); err == nil || calls.Load() != 1 {
		t.Fatal("pin mismatch not enforced")
	}
	if _, err = other.Ping(ctx, inv); err == nil || calls.Load() != 2 {
		t.Fatal("unauthorized peer")
	}
	revoked.Store(true)
	if _, err = client.Ping(ctx, inv); err == nil || calls.Load() != 3 {
		t.Fatal("revocation not enforced")
	}
}

func TestWireIdentityAndAddressValidation(t *testing.T) {
	id := testWireID(t)
	saved, err := json.Marshal(id)
	if err != nil {
		t.Fatal(err)
	}
	var recovered Identity
	if err = json.Unmarshal(saved, &recovered); err != nil || recovered.Validate() != nil || recovered.Token() != id.Token() || !validToken(id.Token()) {
		t.Fatal("identity round trip")
	}
	recovered.ServerCert = testWireID(t).ServerCert
	if recovered.Validate() == nil {
		t.Error("wrong key accepted")
	}
	if validToken(wireDevice+wireB64.EncodeToString(make([]byte, 32))) || validToken(id.Token()+"=") || validToken("") {
		t.Error("bad token")
	}
	for _, bad := range []string{"", "http://host", "[::1]", "1.2.3.4:80", "0.0.0.0", "127.1", "x\r\nHost: y", "a..b", "host/suffix", "bad-", "::", "ff02::1", "10.0.0.1:42"} {
		if _, err = id.Invite(bad, 443); err == nil {
			t.Errorf("accepted invalid hostname %q", bad)
		}
	}
	for host, want := range map[string]string{"2001:db8::1": "[2001:db8::1]:8851", "server.example": "server.example:8851"} {
		inv, err := id.Invite(host, 8851)
		if err != nil {
			t.Fatal(err)
		}
		got, err := endpoint(inv)
		if err != nil || got != want {
			t.Errorf("address %v, %v", got, err)
		}
		for _, bad := range []string{inv + "|other", inv + "=", strings.Replace(inv, ":8851", ":08851", 1), "ZHS2|localhost:1|Zg", strings.Repeat("x", 3073)} {
			if _, err = endpoint(bad); err == nil {
				t.Error("malformed invitation accepted")
			}
		}
	}
}

func TestWireUnsignedNeverAuthorized(t *testing.T) {
	server, client := testWireID(t), testWireID(t)
	var calls atomic.Int32
	inv, addr := testWireStart(t, server, func(string, netip.Addr) bool { calls.Add(1); return true })
	_, cert, err := wireParse(inv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := wireTLS()
	cfg.RootCAs = x509.NewCertPool()
	cfg.RootCAs.AddCert(cert)
	cfg.ServerName = wireSAN
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", addr, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	key, err := wireB64.DecodeString(strings.TrimPrefix(client.Token(), wireDevice))
	if err != nil {
		t.Fatal(err)
	}
	frame := append([]byte(wirePost), key...)
	if _, err = c.Write(append(frame, make([]byte, 64)...)); err != nil {
		t.Fatal(err)
	}
	var response [len(wireDenied)]byte
	if _, err = io.ReadFull(c, response[:]); err != nil || string(response[:]) != wireDenied || calls.Load() != 0 {
		t.Fatalf("signature check failed: %v", err)
	}
}

func TestWireStopWithIdlePeer(t *testing.T) {
	id := testWireID(t)
	var raw net.Conn
	t.Cleanup(func() {
		if raw != nil {
			_ = raw.Close()
		}
	})
	_, addr := testWireStart(t, id, func(string, netip.Addr) bool { return false })
	var err error
	raw, err = net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	// Keep an incomplete handshake in flight until the test server stops.
	_, _ = raw.Write([]byte{22})
	time.Sleep(10 * time.Millisecond)
}
