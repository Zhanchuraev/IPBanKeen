package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fixture(t *testing.T) (*agent, string) {
	t.Helper()
	pass := randomText()
	d, e := createDisk(pass)
	if e != nil {
		t.Fatal(e)
	}
	a := &agent{path: filepath.Join(t.TempDir(), "state.json"), disk: d, ctx: context.Background(), panelPort: 9088, revision: 1}
	if e = a.install(d.Config, nil, true); e != nil {
		t.Fatal(e)
	}
	if e = a.save(d.Config); e != nil {
		t.Fatal(e)
	}
	return a, pass
}
func serverConfig() Config {
	return Config{Server: true, Host: "vpn.example.org", Control: 47443, WAN: []string{"testwan"}, Ports: []Port{{"both", 46789, 46789}}}
}
func TestTrialIsNotPersistedAndTimesOut(t *testing.T) {
	a, _ := fixture(t)
	c := serverConfig()
	if err := a.change(c); err != nil {
		t.Fatal(err)
	}
	if a.pending.IsZero() || !a.cfg.Server {
		t.Fatal("missing trial")
	}
	d, err := loadDisk(a.path)
	if err != nil || d.Config.Server {
		t.Fatal("trial escaped to disk")
	}
	if a.change(c) == nil {
		t.Fatal("second trial replaced first")
	}
	a.pending = time.Now().Add(-1 * time.Second)
	if a.confirm() == nil {
		t.Fatal("expired confirmation")
	}
	a.tick(false)
	if a.cfg.Server || !a.pending.IsZero() {
		t.Fatal("missed rollback")
	}
	if err = a.change(c); err != nil {
		t.Fatal(err)
	}
	if err = a.confirm(); err != nil {
		t.Fatal(err)
	}
	d, err = loadDisk(a.path)
	if err != nil || !d.Config.Server {
		t.Fatal("confirmed change was lost")
	}
	if d.ID.Token() != a.disk.ID.Token() {
		t.Fatal("replaced device identity")
	}
	c.Server = false
	if err = a.change(c); err != nil {
		t.Fatal(err)
	}
	if err = a.rollback(); err != nil || !a.cfg.Server {
		t.Fatal("disable could not be revoked")
	}
}
func TestLeaseOnSharedAddress(t *testing.T) {
	a, _ := fixture(t)
	c := serverConfig()
	one, _ := newIdentity()
	two, _ := newIdentity()
	c.Devices = []Device{{"One", one.Token(), true}, {"Two", two.Token(), true}}
	c.Black = []Address{{"198.51.100.0/24", "deny"}}
	c.White = []Address{{"198.51.100.4", "allow"}}
	if err := a.change(c); err != nil {
		t.Fatal(err)
	}
	if err := a.confirm(); err != nil {
		t.Fatal(err)
	}
	if a.authorize(nil, one.Token(), netip.MustParseAddr("198.51.100.4")) {
		t.Fatal("blacklist overridden")
	}
	ip := netip.MustParseAddr("192.0.2.7")
	if a.authorize(nil, "", ip) {
		t.Fatal("missing token")
	}
	if !a.authorize(nil, one.Token(), ip) || !a.authorize(nil, two.Token(), ip) {
		t.Fatal("registered clients denied")
	}
	if len(collect(a.leases)) != 1 || len(a.leases) != 2 {
		t.Fatal("expected one NAT IP")
	}
	c.Devices = []Device{{"Two", two.Token(), true}}
	if err := a.change(c); err != nil {
		t.Fatal(err)
	}
	if len(a.leases) != 1 || a.authorize(nil, one.Token(), ip) {
		t.Fatal("revocation failed")
	}
	if !a.authorize(nil, two.Token(), netip.MustParseAddr("203.0.113.8")) {
		t.Fatal("new IP not bound")
	}
	if _, ok := collect(a.leases)[ip]; ok {
		t.Fatal("old IP still allowed")
	}
	if err := a.rollback(); err != nil {
		t.Fatal(err)
	}
	if _, ok := collect(a.leases)[ip]; !ok {
		t.Fatal("old IP missing on rollback")
	}
	for k, v := range a.leases {
		v.Until = time.Now().Add(-time.Second)
		a.leases[k] = v
	}
	if len(a.active(a.cfg, a.leases)) != 0 {
		t.Fatal("stale lease")
	}
}
func TestPanelSessionAndCSRF(t *testing.T) {
	a, pass := fixture(t)
	p := newPanel(a, netip.MustParseAddrPort("127.0.0.1:9088"))
	var ck *http.Cookie
	call := func(path, body, origin string, want int) string {
		t.Helper()
		method := "POST"
		if path == "state" {
			method = "GET"
		}
		r := httptest.NewRequest(method, "http://127.0.0.1:9088/api/"+path, strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:43000"
		r.Header.Set("X-IPBanKeen", "1")
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		if ck != nil {
			r.AddCookie(ck)
		}
		w := httptest.NewRecorder()
		p.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s returned %d expected %d", path, w.Code, want)
		}
		if path == "login" && want == 200 {
			ck = w.Result().Cookies()[0]
			if !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode {
				t.Fatal("weak session cookie")
			}
		}
		return w.Body.String()
	}
	call("state", "", "", 401)
	call("login", `{"password":"invalid"}`, "", 401)
	b, _ := json.Marshal(map[string]string{"password": pass})
	call("login", string(b), "http://127.0.0.1:9088", 200)
	state := call("state", "", "", 200)
	for _, secret := range [][]byte{a.disk.ID.ClientSeed, a.disk.ID.ServerKey, a.disk.Hash} {
		if strings.Contains(state, base64.StdEncoding.EncodeToString(secret)) {
			t.Fatal("secret in response")
		}
	}
	call("apply", `{"revision":1,"config":{}}`, "https://outside.invalid", 403)
	call("apply", `{"revision":0,"config":{}}`, "", 409)
	call("apply", `{"revision":1,"config":{"bad":true}}`, "", 400)
	call("apply", `{"revision":1,"config":{"control":47443,"server":true,"wan":["eth0"],"host":"vpn.example.org","all":true}}`, "", 200)
	call("confirm", `{"revision":2}`, "", 200)
	call("logout", "{}", "", 200)
	call("state", "", "", 401)
}
func TestControlAndDashboardSeparation(t *testing.T) {
	a, _ := fixture(t)
	c := serverConfig()
	c.Control = 9088
	if a.change(c) == nil {
		t.Fatal("shared listener")
	}
	c = serverConfig()
	c.White = []Address{{"192.0.2.50", "A"}}
	c.Black = []Address{{"192.0.2.50/32", "B"}}
	if a.change(c) == nil {
		t.Fatal("contradictory exception")
	}
	for _, bad := range []string{"0.0.0.0:9088", "[::]:9088", ":9088", "203.0.113.4:9088", "localhost:8080"} {
		if _, e := parseBind(bad); e == nil {
			t.Fatal("unrestricted panel bind")
		}
	}
	ip := netip.MustParseAddr("192.168.1.1")
	p, e := panelPair(a.path, ip)
	if e != nil {
		t.Fatal(e)
	}
	q, e := panelPair(a.path, ip)
	if e != nil || string(q.Certificate[0]) != string(p.Certificate[0]) {
		t.Fatal("dashboard certificate reset")
	}
	if string(a.disk.ID.ServerCert) == string(p.Certificate[0]) {
		t.Fatal("shared cert")
	}
}
