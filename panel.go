package main

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

//go:embed web/*
var assets embed.FS

type panel struct {
	a          *agent
	bind       netip.AddrPort
	files      http.Handler
	salt, hash []byte
	mu         sync.Mutex
	sessions   map[string]time.Time
	attempts   []time.Time
	busy       bool
}

func newPanel(a *agent, b netip.AddrPort) *panel {
	root, _ := fs.Sub(assets, "web")
	return &panel{a: a, bind: b, files: http.FileServer(http.FS(root)), salt: a.disk.Salt, hash: a.disk.Hash, sessions: map[string]time.Time{}}
}
func response(w http.ResponseWriter, n int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(n)
	_ = json.NewEncoder(w).Encode(v)
}
func problem(w http.ResponseWriter, n int, s string) { response(w, n, map[string]string{"error": s}) }
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 192<<10))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.Decode(&struct{}{}) != io.EOF {
		problem(w, 400, "Проверьте поля и размер запроса")
		return false
	}
	return true
}
func (p *panel) cookie(w http.ResponseWriter, value string, seconds int) {
	http.SetCookie(w, &http.Cookie{Name: "ipbk_session", Value: value, Path: "/", HttpOnly: true, Secure: !p.bind.Addr().IsLoopback(), SameSite: http.SameSiteStrictMode, MaxAge: seconds})
}
func (p *panel) login(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Password string `json:"password"`
	}
	if !decode(w, r, &b) {
		return
	}
	p.mu.Lock()
	now := time.Now()
	for len(p.attempts) > 0 && now.Sub(p.attempts[0]) > time.Minute {
		p.attempts = p.attempts[1:]
	}
	if p.busy || len(p.attempts) >= 6 {
		p.mu.Unlock()
		problem(w, 429, "Подождите минуту и попробуйте снова")
		return
	}
	p.busy = true
	p.attempts = append(p.attempts, now)
	p.mu.Unlock()
	var ok bool
	if len(b.Password) >= 14 && len(b.Password) <= 256 {
		h, e := pbkdf2.Key(sha256.New, b.Password, p.salt, iterations, 32)
		ok = e == nil && subtle.ConstantTimeCompare(h, p.hash) == 1
	}
	p.mu.Lock()
	p.busy = false
	if !ok {
		p.mu.Unlock()
		problem(w, 401, "Проверьте пароль")
		return
	}
	for k, expiry := range p.sessions {
		if !expiry.After(now) {
			delete(p.sessions, k)
		}
	}
	if len(p.sessions) >= 16 {
		p.mu.Unlock()
		problem(w, 429, "Достигнут лимит сеансов")
		return
	}
	p.attempts = nil
	token := randomText()
	p.sessions[token] = time.Now().Add(8 * time.Hour)
	p.mu.Unlock()
	p.cookie(w, token, 8*3600)
	response(w, 200, struct{}{})
}
func (p *panel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	host := r.Host
	local := p.bind.Addr().IsLoopback()
	validHost := host == p.bind.String()
	if local {
		if dst, e := netip.ParseAddrPort(host); e == nil {
			validHost = dst.Addr().IsLoopback()
		} else {
			validHost = strings.HasPrefix(host, "localhost:")
		}
	} else if p.bind.Port() == 443 && host == p.bind.Addr().String() {
		validHost = true
	}
	if err != nil || !validHost || (!peer.Addr().IsLoopback() && (local || !peer.Addr().IsPrivate())) || (!local && r.TLS == nil) {
		problem(w, 403, "Доступ к панели ограничен")
		return
	}
	path := r.URL.Path
	if !strings.HasPrefix(path, "/api/") {
		p.files.ServeHTTP(w, r)
		return
	}
	if path == "/api/state" {
		if r.Method != "GET" {
			problem(w, 405, "Нужен GET")
			return
		}
	} else {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		origin := r.Header.Get("Origin")
		if r.Method != "POST" || r.Header.Get("X-IPBanKeen") != "1" || strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/json" || (origin != "" && origin != scheme+"://"+host) {
			problem(w, 403, "Проверьте адрес и источник запроса")
			return
		}
	}
	if path == "/api/login" {
		p.login(w, r)
		return
	}
	ck, err := r.Cookie("ipbk_session")
	if err != nil {
		problem(w, 401, "Войдите в панель")
		return
	}
	p.mu.Lock()
	valid := p.sessions[ck.Value].After(time.Now())
	if !valid || path == "/api/logout" {
		delete(p.sessions, ck.Value)
	}
	p.mu.Unlock()
	if !valid {
		problem(w, 401, "Войдите в панель")
		return
	}
	if path == "/api/logout" {
		p.cookie(w, "", -1)
		response(w, 200, struct{}{})
		return
	}
	var b struct {
		Revision uint64  `json:"revision"`
		Config   *Config `json:"config"`
	}
	if path != "/api/state" && !decode(w, r, &b) {
		return
	}
	a := p.a
	if path == "/api/ping" {
		if err = a.ping(); err != nil {
			problem(w, 400, err.Error())
			return
		}
	}
	a.mu.Lock()
	if path != "/api/state" && path != "/api/ping" && b.Revision != a.revision {
		a.mu.Unlock()
		problem(w, 409, "Настройки уже изменились. Обновите страницу.")
		return
	}
	switch path {
	case "/api/state", "/api/ping":
	case "/api/apply":
		if b.Config == nil {
			err = errors.New("Не переданы настройки")
		} else {
			err = a.change(*b.Config)
		}
	case "/api/confirm":
		err = a.confirm()
	case "/api/revert":
		err = a.rollback()
	default:
		a.mu.Unlock()
		problem(w, 404, "Нет такого запроса")
		return
	}
	if err != nil {
		a.mu.Unlock()
		problem(w, 400, err.Error())
		return
	}
	v := a.snapshot()
	a.mu.Unlock()
	response(w, 200, v)
}
