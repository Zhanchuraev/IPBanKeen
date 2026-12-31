package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
)

func panelPair(path string, ip netip.Addr) (tls.Certificate, error) {
	var zero tls.Certificate
	name := filepath.Join(filepath.Dir(path), "panel-"+ip.String()+".json")
	var key struct{ DER, Key []byte }
	raw, e := os.ReadFile(name)
	if errors.Is(e, os.ErrNotExist) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return zero, err
		}
		tpl := &x509.Certificate{IPAddresses: []net.IP{net.IP(ip.AsSlice())}, NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: time.Now().AddDate(5, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		if key.DER, err = x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k); err != nil {
			return zero, err
		}
		if key.Key, err = x509.MarshalECPrivateKey(k); err != nil {
			return zero, err
		}
		raw, _ = json.Marshal(key)
		f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return zero, err
		}
		_, err = f.Write(raw)
		if err == nil {
			err = f.Sync()
		}
		ce := f.Close()
		if err != nil {
			return zero, err
		}
		if ce != nil {
			return zero, ce
		}
	} else if e != nil {
		return zero, e
	}
	if json.Unmarshal(raw, &key) != nil {
		return zero, errors.New("повреждён файл HTTPS")
	}
	priv, e := x509.ParseECPrivateKey(key.Key)
	if e != nil {
		return zero, e
	}
	crt, e := x509.ParseCertificate(key.DER)
	if e != nil || crt.VerifyHostname(ip.String()) != nil || !priv.PublicKey.Equal(crt.PublicKey) {
		return zero, errors.New("неверный сертификат панели")
	}
	return tls.Certificate{Certificate: [][]byte{key.DER}, PrivateKey: priv}, nil
}

func parseBind(addr string) (netip.AddrPort, error) {
	b, e := netip.ParseAddrPort(addr)
	if e != nil || !b.Addr().Is4() || (!b.Addr().IsPrivate() && b.Addr().String() != "127.0.0.1") || b.Port() == 0 {
		return b, errors.New("укажите частный IPv4 или 127.0.0.1 и порт")
	}
	return b, nil
}
func launch(ctx context.Context, path string, d Disk, b netip.AddrPort, live bool) error {
	if live && runtime.GOOS != "linux" {
		return errors.New("рабочий режим доступен на Linux")
	}
	if !live && !b.Addr().IsLoopback() {
		return errors.New("предпросмотр доступен через 127.0.0.1")
	}
	if runtime.GOOS == "linux" && live {
		for _, file := range []string{path, filepath.Dir(path)} {
			st, e := os.Lstat(file)
			if e != nil || st.Mode()&os.ModeSymlink != 0 || st.Mode().Perm()&0077 != 0 {
				return errors.New("нужны закрытые права на каталог и настройки (700 и 600)")
			}
		}
	}
	ln, err := net.Listen("tcp4", b.String())
	if err != nil {
		return err
	}
	defer ln.Close()
	a := &agent{path: path, disk: d, cfg: d.Config, live: live, panelPort: int(b.Port()), ctx: ctx, revision: 1}
	serve := &http.Server{Handler: newPanel(a, b), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 12 * time.Second, WriteTimeout: 50 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
	if !b.Addr().IsLoopback() {
		pair, err := panelPair(path, b.Addr())
		if err != nil {
			return err
		}
		serve.TLSConfig = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13}
	}
	// Keep the control plane available for recovery if a WAN interface or
	// extension is temporarily missing at boot. Never show a false green state.
	a.mu.Lock()
	if err := a.install(d.Config, nil, true); err != nil {
		a.retry = true
		a.setStatus("Ошибка запуска · " + err.Error())
	}
	a.mu.Unlock()
	go a.run()
	go func() { <-ctx.Done(); _ = serve.Close() }()
	if b.Addr().IsLoopback() {
		err = serve.Serve(ln)
	} else {
		err = serve.ServeTLS(ln, "", "")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.pending.IsZero() {
		if e := a.rollback(); e != nil {
			return e
		}
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
func command(args []string) error {
	if len(args) == 0 {
		return errors.New("ipbankeen init | serve | version | password | fingerprint | clear -yes")
	}
	cmd := args[0]
	if cmd == "version" {
		fmt.Println("IPBanKeen", version, runtime.GOOS, runtime.GOARCH)
		return nil
	}
	f := flag.NewFlagSet(cmd, flag.ContinueOnError)
	path := f.String("state", "/opt/etc/ipbankeen/state.json", "файл настроек")
	addr := f.String("bind", "127.0.0.1:9088", "адрес панели")
	live := f.Bool("live", false, "разрешить работу сети и фильтра Linux")
	yes := f.Bool("yes", false, "снять только правила IPBanKeen")
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New("лишний параметр")
	}
	b, e := parseBind(*addr)
	if e != nil {
		return e
	}
	if cmd == "init" {
		if err := os.MkdirAll(filepath.Dir(*path), 0700); err != nil {
			return err
		}
	}
	if cmd != "fingerprint" {
		unlock, err := lockState(*path)
		if err != nil {
			return err
		}
		defer unlock()
	}
	if cmd == "clear" {
		if !*yes {
			return errors.New("подтвердите снятие фильтра через clear -yes")
		}
		if err := clearFirewall(); err != nil {
			return err
		}
		if err := os.Remove(*path + ".filter"); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if cmd == "init" {
		if _, err := os.Lstat(*path); !errors.Is(err, os.ErrNotExist) {
			return errors.New("файл настроек уже существует или недоступен")
		}
		pass := randomText()[:24]
		d, err := createDisk(pass)
		if err != nil {
			return err
		}
		if err = writeDisk(*path, d); err != nil {
			return err
		}
		fmt.Println("Пароль панели IPBanKeen (сохраните сейчас)", pass)
		return nil
	}
	d, err := loadDisk(*path)
	if err != nil {
		return err
	}
	switch cmd {
	case "password":
		pass := randomText()[:24]
		if err = d.setPassword(pass); err != nil {
			return err
		}
		if err = writeDisk(*path, d); err != nil {
			return err
		}
		fmt.Println("Новый пароль панели IPBanKeen", pass)
		return nil
	case "fingerprint":
		if b.Addr().IsLoopback() {
			return errors.New("с loopback нужен локальный SSH-туннель, HTTPS есть только на адресе LAN")
		}
		pair, err := panelPair(*path, b.Addr())
		if err != nil {
			return err
		}
		fmt.Printf("HTTPS SHA-256 %X\n", sha256.Sum256(pair.Certificate[0]))
		return nil
	case "serve":
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		return launch(ctx, *path, d, b, *live)
	}
	return errors.New("неизвестная команда")
}
func main() {
	if err := command(os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}
