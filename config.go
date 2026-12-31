package main

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
)

const version = "0.1.0-beta.1"
const iterations = 600000

type Address struct {
	Address string `json:"address"`
	Name    string `json:"name"`
}
type Device struct {
	Name    string `json:"name"`
	Token   string `json:"token"`
	Enabled bool   `json:"enabled"`
}
type Config struct {
	Server     bool      `json:"server"`
	Client     bool      `json:"client"`
	Host       string    `json:"host"`
	Control    int       `json:"control"`
	Invitation string    `json:"invitation"`
	WAN        []string  `json:"wan"`
	All        bool      `json:"all"`
	Ports      []Port    `json:"ports"`
	White      []Address `json:"white"`
	Black      []Address `json:"black"`
	Devices    []Device  `json:"devices"`
}

func (c Config) policy() Policy {
	p := Policy{WAN: c.WAN, All: c.All, Ports: c.Ports, Control: c.Control}
	for _, d := range c.Devices {
		if d.Enabled {
			p.RequireTime = true
			break
		}
	}
	for _, a := range c.White {
		p.White = append(p.White, a.Address)
	}
	for _, a := range c.Black {
		p.Black = append(p.Black, a.Address)
	}
	return p
}
func prefix(address string) (netip.Prefix, error) {
	if ip, err := netip.ParseAddr(address); err == nil && ip.Zone() == "" && !ip.Is4In6() {
		return netip.PrefixFrom(ip, ip.BitLen()), nil
	}
	p, err := netip.ParsePrefix(address)
	if err != nil || p.Addr().Is4In6() || p != p.Masked() || p.Bits() == 0 {
		return netip.Prefix{}, errors.New("Укажите IP или правильный адрес сети CIDR с ненулевой маской")
	}
	return p, nil
}
func validName(s string) bool {
	return utf8.RuneCountInString(s) <= 64 && strings.IndexFunc(s, unicode.IsControl) < 0
}
func (c *Config) check(id Identity) error {
	c.Host = strings.TrimSpace(c.Host)
	c.Invitation = strings.TrimSpace(c.Invitation)
	if c.Control < 1 || c.Control > 65535 {
		return errors.New("Укажите служебный порт от 1 до 65535")
	}
	if c.Server || c.Host != "" {
		if _, err := id.Invite(c.Host, c.Control); err != nil {
			return errors.New("Укажите внешний IP или домен сервера без протокола и порта")
		}
	}
	if c.Client || c.Invitation != "" {
		if _, err := endpoint(c.Invitation); err != nil {
			return errors.New("Проверьте код подключения ZHS2 от сервера")
		}
	}
	if c.WAN == nil {
		c.WAN = []string{}
	}
	if c.Ports == nil {
		c.Ports = []Port{}
	}
	if c.Devices == nil {
		c.Devices = []Device{}
	}
	if c.White == nil {
		c.White = []Address{}
	}
	if c.Black == nil {
		c.Black = []Address{}
	}
	if len(c.Devices) > 64 || len(c.White) > 256 || len(c.Black) > 256 || len(c.Ports) > 64 || len(c.WAN) > 8 {
		return errors.New("Слишком много записей в одном из списков")
	}
	seen := map[string]bool{}
	for i := range c.Devices {
		d := &c.Devices[i]
		d.Name = strings.TrimSpace(d.Name)
		d.Token = strings.TrimSpace(d.Token)
		if !validName(d.Name) || d.Name == "" || !validToken(d.Token) {
			return errors.New("Проверьте название устройства и токен ZHD2")
		}
		if seen[d.Token] || d.Token == id.Token() {
			return errors.New("Токен уже добавлен или принадлежит этому роутеру")
		}
		seen[d.Token] = true
	}
	for _, list := range [][]Address{c.White, c.Black} {
		for i := range list {
			a := &list[i]
			a.Name = strings.TrimSpace(a.Name)
			a.Address = strings.TrimSpace(a.Address)
			if !validName(a.Name) {
				return errors.New("В названии допустимо до 64 символов")
			}
			p, err := prefix(a.Address)
			if err != nil {
				return err
			}
			if seen[p.String()] {
				return fmt.Errorf("Адрес %s уже в одном из списков", p)
			}
			seen[p.String()] = true
		}
	}
	if c.Server {
		return validatePolicy(c.policy())
	}
	return nil
}
func (c Config) allowed(token string, ip netip.Addr) bool {
	if !c.Server || !ip.IsValid() || ip.IsMulticast() || ip.IsUnspecified() || ip.Zone() != "" {
		return false
	}
	for _, a := range c.Black {
		p, e := prefix(a.Address)
		if e != nil || p.Contains(ip) {
			return false
		}
	}
	for _, d := range c.Devices {
		if d.Enabled && d.Token == token {
			return true
		}
	}
	return false
}

type Disk struct {
	Format     int
	ID         Identity
	Salt, Hash []byte
	Config     Config
}

func randomText() string {
	var buf [32]byte
	rand.Read(buf[:])
	return base64.RawURLEncoding.EncodeToString(buf[:])
}
func (d *Disk) setPassword(pass string) error {
	if len(pass) < 14 || len(pass) > 256 {
		return errors.New("Нужен пароль длиной от 14 до 256 байт")
	}
	d.Salt = make([]byte, 16)
	rand.Read(d.Salt)
	h, err := pbkdf2.Key(sha256.New, pass, d.Salt, iterations, 32)
	if err == nil {
		d.Hash = h
	}
	return err
}
func createDisk(pass string) (Disk, error) {
	id, err := newIdentity()
	if err != nil {
		return Disk{}, err
	}
	d := Disk{Format: 1, ID: id, Config: Config{Control: 47443}}
	if err = d.Config.check(id); err != nil {
		return Disk{}, err
	}
	err = d.setPassword(pass)
	return d, err
}
func loadDisk(path string) (Disk, error) {
	var d Disk
	st, err := os.Lstat(path)
	if err != nil {
		return d, err
	}
	if !st.Mode().IsRegular() || st.Size() > 2<<20 {
		return d, errors.New("Неверный тип или размер файла настроек")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return d, err
	}
	if json.Unmarshal(b, &d) != nil || d.Format != 1 || len(d.Salt) != 16 || len(d.Hash) != 32 || d.ID.Validate() != nil {
		return d, errors.New("Проверьте версию и целостность файла настроек")
	}
	return d, d.Config.check(d.ID)
}
func writeDisk(path string, d Disk) error {
	buf, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".ipbankeen-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(buf); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	if df, e := os.Open(dir); e == nil {
		_ = df.Sync()
		_ = df.Close()
	}
	return nil
}
