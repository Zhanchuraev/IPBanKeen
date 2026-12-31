package main

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"sync"
	"time"
)

const trialDuration = 120 * time.Second
const leaseDuration = 120 * time.Second

type lease struct {
	IP    netip.Addr
	Until time.Time
}
type event struct {
	Time string `json:"time"`
	Text string `json:"text"`
}
type leaseView struct {
	Token   string `json:"token"`
	IP      string `json:"ip"`
	Seconds int    `json:"seconds"`
}
type agent struct {
	mu                   sync.Mutex
	ctx                  context.Context
	path                 string
	live                 bool
	panelPort            int
	disk                 Disk // Last confirmed configuration only. Trial changes are never persisted.
	cfg                  Config
	revision             uint64
	pending              time.Time
	leases               map[string]lease
	previous             map[string]lease
	log                  []event
	status, clientStatus string
	ln                   net.Listener
	stop                 context.CancelFunc
	nextPing             time.Time
	pinging              bool
	retry                bool
}

func (a *agent) note(text string) {
	a.log = append([]event{{time.Now().Format(time.RFC3339), text}}, a.log...)
	if len(a.log) > 100 {
		a.log = a.log[:100]
	}
}
func (a *agent) active(c Config, ls map[string]lease) map[string]lease {
	out := map[string]lease{}
	for k, v := range ls {
		if time.Now().Before(v.Until) && c.allowed(k, v.IP) {
			out[k] = v
		}
	}
	return out
}
func collect(ls map[string]lease) map[netip.Addr]time.Time {
	m := map[netip.Addr]time.Time{}
	for _, v := range ls {
		if v.Until.After(m[v.IP]) {
			m[v.IP] = v.Until
		}
	}
	return m
}
func (a *agent) setStatus(s string) {
	if a.status != s {
		a.status = s
		a.note(s)
	}
}
func (a *agent) reconcile(c Config, ls map[string]lease, force bool) error {
	if !a.live {
		return nil
	}
	marker := a.path + ".filter"
	if !c.Server {
		if _, e := os.Lstat(marker); errors.Is(e, os.ErrNotExist) && !a.cfg.Server {
			return nil
		}
		if err := clearFirewall(); err != nil {
			return err
		}
		if err := os.Remove(marker); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if _, e := os.Lstat(marker); errors.Is(e, os.ErrNotExist) {
		if err := os.WriteFile(marker, []byte("managed\n"), 0600); err != nil {
			return err
		}
	}
	if force {
		return applyFirewall(c.policy(), collect(ls))
	}
	return ensureFirewall(c.policy(), collect(ls))
}
func (a *agent) normalStatus() {
	switch {
	case !a.live:
		a.setStatus("Предпросмотр без изменения сетевых правил")
	case a.cfg.Server:
		a.setStatus("Правила проверены")
	default:
		a.setStatus("Защита портов выключена")
	}
}

// Caller holds mu. Never start the replacement listener after making the
// trial permanent. Reserve its port first, and keep the old one on failure.
func (a *agent) install(c Config, source map[string]lease, boot bool) error {
	if c.Control == a.panelPort && c.Server {
		return errors.New("Служебный порт занят веб-панелью")
	}
	var next net.Listener
	var err error
	if a.live && c.Server && (a.ln == nil || c.Control != a.cfg.Control) {
		next, err = net.Listen("tcp", ":"+strconv.Itoa(c.Control))
		if err != nil {
			return errors.New("Не удалось занять служебный TCP-порт")
		}
	}
	ls := a.active(c, source)
	if c.Server || a.cfg.Server || boot || a.retry {
		if err = a.reconcile(c, ls, true); err != nil {
			if next != nil {
				_ = next.Close()
			}
			return fmt.Errorf("проверка сетевых правил не прошла: %w", err)
		}
	}
	if a.ln != nil && (next != nil || !c.Server) {
		a.stop()
		_ = a.ln.Close()
		a.ln = nil
	}
	if next != nil {
		ctx, cancel := context.WithCancel(a.ctx)
		a.ln = next
		a.stop = cancel
		id := a.disk.ID
		go func() {
			err := id.Serve(ctx, next, func(t string, ip netip.Addr) bool { return a.authorize(next, t, ip) })
			a.mu.Lock()
			defer a.mu.Unlock()
			if a.ln == next && a.ctx.Err() == nil {
				a.ln = nil
				a.retry = true
				a.setStatus("Служебный порт остановлен, повторный запуск")
				if err != nil {
					a.note("Ошибка приёма подтверждений")
				}
			}
		}()
	}
	if boot || a.clientStatus == "" || a.cfg.Client != c.Client || a.cfg.Invitation != c.Invitation {
		a.nextPing = time.Time{}
		a.clientStatus = "Клиент выключен"
		if c.Client {
			a.clientStatus = "Ожидание подтверждения"
			if !a.live {
				a.clientStatus = "Предпросмотр без подключения"
			}
		}
	}
	a.cfg = c
	a.leases = ls
	a.retry = false
	a.normalStatus()
	return nil
}
func (a *agent) authorize(ln net.Listener, t string, ip netip.Addr) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	ip = ip.Unmap()
	if a.ctx.Err() != nil || ln != a.ln || !a.cfg.allowed(t, ip) || (!a.pending.IsZero() && !time.Now().Before(a.pending)) {
		return false
	}
	old := a.leases[t]
	if old.IP == ip && time.Until(old.Until) > leaseDuration-15*time.Second {
		return true
	}
	ls := a.active(a.cfg, a.leases)
	ls[t] = lease{ip, time.Now().Add(leaseDuration)}
	if err := a.reconcile(a.cfg, ls, true); err != nil {
		a.setStatus("Не удалось применить допуск устройства")
		a.retry = true
		return false
	}
	a.leases = ls
	if old.IP != ip || !old.Until.After(time.Now()) {
		for _, d := range a.cfg.Devices {
			if d.Token == t {
				a.note("Подтверждён адрес " + ip.String() + " · " + d.Name)
				break
			}
		}
	}
	return true
}
func (a *agent) save(c Config) error {
	d := a.disk
	d.Config = c
	if err := writeDisk(a.path, d); err != nil {
		return errors.New("Не удалось сохранить настройки на диске")
	}
	a.disk = d
	return nil
}
func (a *agent) change(c Config) error {
	if !a.pending.IsZero() {
		return errors.New("Подтвердите или отмените предыдущую проверку")
	}
	if err := c.check(a.disk.ID); err != nil {
		return err
	}
	trial := a.cfg.Server || c.Server
	before := maps.Clone(a.leases)
	if !trial {
		if a.retry {
			if err := a.reconcile(a.cfg, a.leases, true); err != nil {
				return err
			}
			a.retry = false
		}
		if err := a.save(c); err != nil {
			return err
		}
	}
	if err := a.install(c, a.leases, false); err != nil {
		a.retry = true
		a.setStatus("Изменения не применены, проверка предыдущих правил")
		return err
	}
	if trial {
		a.previous = before
		a.pending = time.Now().Add(trialDuration)
		a.note("Пробная настройка на 120 секунд. Проверьте новое подключение.")
	} else {
		a.note("Настройки сохранены")
	}
	a.revision++
	return nil
}
func (a *agent) rollback() error {
	if a.pending.IsZero() {
		return errors.New("Нет пробных изменений")
	}
	// Never retain an IP newly granted during a cancelled trial.
	if err := a.install(a.disk.Config, a.previous, false); err != nil {
		a.pending = time.Now().Add(-time.Second)
		a.retry = true
		a.setStatus("Ошибка отката, повторяю восстановление")
		return err
	}
	a.pending = time.Time{}
	a.previous = nil
	a.revision++
	a.note("Возвращены подтверждённые настройки")
	return nil
}
func (a *agent) confirm() error {
	if a.pending.IsZero() || !time.Now().Before(a.pending) {
		return errors.New("Срок подтверждения истёк")
	}
	if a.live && a.cfg.Server && a.ln == nil {
		return errors.New("Служебный порт недоступен")
	}
	if err := a.reconcile(a.cfg, a.leases, false); err != nil {
		return err
	}
	if !time.Now().Before(a.pending) {
		return errors.New("Срок подтверждения истёк")
	}
	if err := a.save(a.cfg); err != nil {
		return err
	}
	a.pending = time.Time{}
	a.previous = nil
	a.revision++
	a.note("Настройки подтверждены")
	return nil
}
func (a *agent) ping() error {
	a.mu.Lock()
	if !a.live {
		a.mu.Unlock()
		return errors.New("Для проверки связи нужен рабочий режим")
	}
	if !a.cfg.Client || a.pinging {
		a.mu.Unlock()
		return errors.New("Клиент выключен или проверка уже идёт")
	}
	a.pinging = true
	a.nextPing = time.Now().Add(30 * time.Second)
	inv, id := a.cfg.Invitation, a.disk.ID
	a.mu.Unlock()
	ctx, cancel := context.WithTimeout(a.ctx, 6*time.Second)
	defer cancel()
	ip, err := id.Ping(ctx, inv)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pinging = false
	if !a.cfg.Client || inv != a.cfg.Invitation {
		return errors.New("Настройки клиента изменились")
	}
	msg := "Адрес подтверждён · " + ip.String()
	if err != nil {
		msg = "Нет подтверждения. Проверьте адрес сервера и доверенный токен."
	}
	if msg != a.clientStatus {
		a.clientStatus = msg
		a.note(msg)
	}
	if err != nil {
		return errors.New(msg)
	}
	return nil
}
func (a *agent) tick(check bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.pending.IsZero() && !time.Now().Before(a.pending) {
		_ = a.rollback()
		return
	}
	if check && (a.cfg.Server || a.retry) {
		ls := a.active(a.cfg, a.leases)
		if err := a.install(a.cfg, ls, false); err != nil {
			a.retry = true
			a.setStatus("Ошибка проверки правил · " + err.Error())
		}
	}
	if a.live && a.cfg.Client && !a.pinging && time.Now().After(a.nextPing) {
		a.nextPing = time.Now().Add(time.Second * 30)
		go func() { _ = a.ping() }()
	}
}
func (a *agent) run() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for i := 1; ; i++ {
		select {
		case <-a.ctx.Done():
			return
		case <-t.C:
			a.tick(i%15 == 0)
		}
	}
}
func devicesAvailable() []string {
	names := []string{}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback == 0 && interfaceName.MatchString(i.Name) {
			names = append(names, i.Name)
		}
	}
	slices.Sort(names)
	return names
}
func seconds(t time.Time) int { return max(0, int((time.Until(t)+time.Second-1)/time.Second)) }
func (a *agent) snapshot() map[string]any {
	mode := "preview"
	if a.live {
		mode = "live"
	}
	rows := []leaseView{}
	for _, d := range a.cfg.Devices {
		v := a.leases[d.Token]
		if n := seconds(v.Until); n > 0 {
			rows = append(rows, leaseView{d.Token, v.IP.String(), n})
		}
	}
	invite := ""
	if a.cfg.Server {
		invite, _ = a.disk.ID.Invite(a.cfg.Host, a.cfg.Control)
	}
	return map[string]any{"mode": mode, "version": version, "log": a.log, "leases": rows, "token": a.disk.ID.Token(), "invite": invite, "fault": a.retry,
		"interfaces": devicesAvailable(), "pending": seconds(a.pending), "config": a.cfg, "revision": a.revision, "clientStatus": a.clientStatus, "firewall": a.status}
}
