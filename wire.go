package main

// IPBan Windows 2.1.1 wire protocol. Each connection carries a single
// fixed-size heartbeat, bound to that TLS 1.3 session by the RFC 9266 exporter.
// The only source of the address is the TCP socket; do not terminate TLS or
// introduce a reverse proxy on this port.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	wireDevice        = "ZHD2-"
	wireInvitation    = "ZHS2"
	wireSAN           = "ipban.home.arpa"
	wireLabel         = "EXPORTER-Channel-Binding"
	wirePost          = "POST /v2/heartbeat HTTP/1.1\r\nHost: ipban.home.arpa\r\nContent-Type: application/octet-stream\r\nContent-Length: 96\r\nConnection: close\r\n\r\n"
	wireOK            = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 16\r\nConnection: close\r\n\r\n"
	wireDenied        = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
	wireTimeout       = 5 * time.Second
	wireMaxConcurrent = 16
	wireMaxPerIP      = 6
	wireMaxRate       = 48
)

var (
	wireB64         = base64.RawURLEncoding.Strict()
	wireBadCode     = errors.New("некорректный код подключения сервера")
	wireBadIdentity = errors.New("повреждены ключи IPBanKeen")
)

// Identity is private persistent state. Only Token() and Invite() can be
// shared with the peer. Key material is never part of API responses.
type Identity struct {
	ClientSeed []byte `json:"client_seed"`
	ServerKey  []byte `json:"server_key"`
	ServerCert []byte `json:"server_cert"`
}

func newIdentity() (Identity, error) {
	_, client, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Identity{}, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return Identity{}, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return Identity{}, err
	}
	// A private pin, not a Web PKI certificate. Router clocks can initially
	// be near the Unix epoch until NTP sync.
	tmpl := &x509.Certificate{
		DNSNames:    []string{wireSAN},
		NotBefore:   time.Unix(0, 0).UTC(),
		NotAfter:    time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	cert, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return Identity{}, err
	}
	id := Identity{ClientSeed: client.Seed(), ServerKey: der, ServerCert: cert}
	return id, id.Validate()
}

func (id Identity) keyPair() (tls.Certificate, error) {
	if len(id.ClientSeed) != ed25519.SeedSize || len(id.ServerKey) > 1024 || len(id.ServerCert) > 2048 {
		return tls.Certificate{}, wireBadIdentity
	}
	priv, err := x509.ParsePKCS8PrivateKey(id.ServerKey)
	key, ok := priv.(*ecdsa.PrivateKey)
	if err != nil || !ok || key.Curve != elliptic.P256() {
		return tls.Certificate{}, wireBadIdentity
	}
	cert, err := wireCertificate(id.ServerCert)
	if err != nil || !key.PublicKey.Equal(cert.PublicKey) {
		return tls.Certificate{}, wireBadIdentity
	}
	return tls.Certificate{Certificate: [][]byte{id.ServerCert}, PrivateKey: key, Leaf: cert}, nil
}

func (id Identity) Validate() error {
	_, err := id.keyPair()
	return err
}

func (id Identity) Token() string {
	if len(id.ClientSeed) != ed25519.SeedSize {
		return ""
	}
	key := ed25519.NewKeyFromSeed(id.ClientSeed)
	return wireDevice + wireB64.EncodeToString(key.Public().(ed25519.PublicKey))
}

func validToken(s string) bool {
	if len(s) != len(wireDevice)+43 || !strings.HasPrefix(s, wireDevice) {
		return false
	}
	raw, err := wireB64.DecodeString(s[len(wireDevice):])
	return err == nil && len(raw) == ed25519.PublicKeySize && !bytes.Equal(raw, make([]byte, ed25519.PublicKeySize))
}

func wireAuthority(host string, port int) (string, error) {
	if port < 1 || port > 65535 || len(host) > 253 || host == "" {
		return "", wireBadCode
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" || ip.IsMulticast() || ip.IsUnspecified() {
			return "", wireBadCode
		}
		host = ip.String()
	} else {
		letters := false
		for _, label := range strings.Split(host, ".") {
			if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return "", wireBadCode
			}
			for _, r := range label {
				switch {
				case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z':
					letters = true
				case r >= '0' && r <= '9' || r == '-':
				default:
					return "", wireBadCode
				}
			}
		}
		if !letters {
			return "", wireBadCode
		}
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

func wireCertificate(der []byte) (*x509.Certificate, error) {
	if len(der) == 0 || len(der) > 2048 {
		return nil, wireBadCode
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil || cert.VerifyHostname(wireSAN) != nil || cert.IsCA ||
		cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) != nil {
		return nil, wireBadCode
	}
	return cert, nil
}

func (id Identity) Invite(host string, port int) (string, error) {
	address, err := wireAuthority(strings.TrimSpace(host), port)
	if err != nil {
		return "", errors.New("укажите IP или доменное имя без протокола и порт от 1 до 65535")
	}
	if err = id.Validate(); err != nil {
		return "", err
	}
	return wireInvitation + "|" + address + "|" + wireB64.EncodeToString(id.ServerCert), nil
}

func wireParse(inv string) (string, *x509.Certificate, error) {
	if len(inv) > 3072 {
		return "", nil, wireBadCode
	}
	fields := strings.SplitN(strings.TrimSpace(inv), "|", 4)
	if len(fields) != 3 || fields[0] != wireInvitation {
		return "", nil, wireBadCode
	}
	host, p, err := net.SplitHostPort(fields[1])
	if err != nil {
		return "", nil, wireBadCode
	}
	port, err := strconv.Atoi(p)
	if err != nil {
		return "", nil, wireBadCode
	}
	addr, err := wireAuthority(host, port)
	if err != nil || addr != fields[1] {
		return "", nil, wireBadCode
	}
	raw, err := wireB64.DecodeString(fields[2])
	if err != nil || wireB64.EncodeToString(raw) != fields[2] {
		return "", nil, wireBadCode
	}
	cert, err := wireCertificate(raw)
	if err != nil {
		return "", nil, err
	}
	return addr, cert, nil
}

func endpoint(inv string) (string, error) {
	addr, _, err := wireParse(inv)
	return addr, err
}

func wireTLS() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		SessionTicketsDisabled: true,
		CurvePreferences:       []tls.CurveID{tls.X25519, tls.CurveP256},
	}
}

func wireBinding(conn *tls.Conn) ([]byte, error) {
	state := conn.ConnectionState()
	return state.ExportKeyingMaterial(wireLabel, []byte{}, 32)
}

func (id Identity) Ping(ctx context.Context, inv string) (netip.Addr, error) {
	var zero netip.Addr
	if len(id.ClientSeed) != ed25519.SeedSize {
		return zero, wireBadIdentity
	}
	addr, cert, err := wireParse(inv)
	if err != nil {
		return zero, err
	}
	cfg := wireTLS()
	cfg.RootCAs = x509.NewCertPool()
	cfg.RootCAs.AddCert(cert)
	cfg.ServerName = wireSAN
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) != 1 || !cs.PeerCertificates[0].Equal(cert) {
			return errors.New("изменился сертификат сервера")
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, wireTimeout)
	defer cancel()
	raw, err := (&net.Dialer{Timeout: wireTimeout}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return zero, errors.New("сервер недоступен")
	}
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	end, _ := ctx.Deadline()
	if err = raw.SetDeadline(end); err != nil {
		return zero, err
	}
	conn := tls.Client(raw, cfg)
	if err = conn.HandshakeContext(ctx); err != nil {
		return zero, errors.New("не удалось подтвердить сертификат сервера или установить TLS")
	}
	binding, err := wireBinding(conn)
	if err != nil {
		return zero, err
	}
	key := ed25519.NewKeyFromSeed(id.ClientSeed)
	msg := append([]byte(wirePost), key.Public().(ed25519.PublicKey)...)
	msg = append(msg, ed25519.Sign(key, binding)...)
	if _, err = conn.Write(msg); err != nil {
		return zero, err
	}
	var head [len(wireOK)]byte
	if _, err = io.ReadFull(conn, head[:12]); err != nil {
		return zero, err
	}
	if string(head[:12]) == "HTTP/1.1 403" {
		return zero, errors.New("сервер отклонил устройство, проверьте токен")
	}
	if _, err = io.ReadFull(conn, head[12:]); err != nil || string(head[:]) != wireOK {
		return zero, errors.New("неизвестный ответ сервера")
	}
	var octets [16]byte
	if _, err = io.ReadFull(conn, octets[:]); err != nil {
		return zero, err
	}
	return netip.AddrFrom16(octets).Unmap(), nil
}

func wirePeer(ctx context.Context, raw net.Conn, cfg *tls.Config, ip netip.Addr, allow func(string, netip.Addr) bool) {
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	if raw.SetDeadline(time.Now().Add(wireTimeout)) != nil {
		return
	}
	conn := tls.Server(raw, cfg)
	if conn.HandshakeContext(ctx) != nil {
		return
	}
	var frame [len(wirePost) + ed25519.PublicKeySize + ed25519.SignatureSize]byte
	if _, err := io.ReadFull(conn, frame[:]); err != nil || string(frame[:len(wirePost)]) != wirePost {
		return
	}
	body := frame[len(wirePost):]
	key := ed25519.PublicKey(body[:ed25519.PublicKeySize])
	binding, err := wireBinding(conn)
	if err != nil || ctx.Err() != nil {
		return
	}
	if !ed25519.Verify(key, binding, body[ed25519.PublicKeySize:]) || !allow(wireDevice+wireB64.EncodeToString(key), ip) {
		_, _ = io.WriteString(conn, wireDenied)
	} else {
		octets := ip.As16()
		_, _ = conn.Write(append([]byte(wireOK), octets[:]...))
	}
	_ = conn.CloseWrite()
}

// Serve takes ownership of ln. Cancellation closes the listener and all active
// sockets, then waits for in-flight authorization callbacks to finish.
func (id Identity) Serve(ctx context.Context, ln net.Listener, allow func(string, netip.Addr) bool) error {
	defer ln.Close()
	pair, err := id.keyPair()
	if err != nil {
		return err
	}
	if allow == nil {
		return errors.New("не задана проверка доверенных устройств")
	}
	cfg := wireTLS()
	cfg.Certificates = []tls.Certificate{pair}
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer func() { stop(); cancel(); wg.Wait() }()
	var mu sync.Mutex
	active := 0
	perIP := make(map[netip.Addr]int)
	start, count := time.Now(), 0
	for ctx.Err() == nil {
		if elapsed := time.Since(start); elapsed >= time.Second {
			start, count = time.Now(), 0
		} else if count >= wireMaxRate {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(time.Second - elapsed):
				continue
			}
		}
		raw, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		count++
		remote, ok := raw.RemoteAddr().(*net.TCPAddr)
		if !ok {
			raw.Close()
			continue
		}
		ip := remote.AddrPort().Addr().Unmap()
		mu.Lock()
		if active >= wireMaxConcurrent || perIP[ip] >= wireMaxPerIP || !ip.IsValid() || ip.Zone() != "" {
			mu.Unlock()
			raw.Close()
			continue
		}
		active++
		perIP[ip]++
		mu.Unlock()
		wg.Add(1)
		go func() {
			defer wg.Done()
			wirePeer(ctx, raw, cfg, ip, allow)
			mu.Lock()
			active--
			perIP[ip]--
			if perIP[ip] == 0 {
				delete(perIP, ip)
			}
			mu.Unlock()
		}()
	}
	return nil
}
