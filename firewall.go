package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Port struct {
	Proto string `json:"proto"`
	From  int    `json:"from"`
	To    int    `json:"to"`
}

type Policy struct {
	WAN         []string `json:"wan"`
	All         bool     `json:"all"`
	Ports       []Port   `json:"ports"`
	White       []string `json:"white"`
	Black       []string `json:"black"`
	Control     int      `json:"control"`
	RequireTime bool     `json:"-"`
}

var interfaceName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$`)

func fwNetwork(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		addr, err := netip.ParseAddr(s)
		if err != nil || addr.Zone() != "" {
			return netip.Prefix{}, errors.New("нужен IP или адрес сети CIDR")
		}
		p = netip.PrefixFrom(addr, addr.BitLen())
	}
	if p != p.Masked() || p.Bits() == 0 || p.Addr().Is4In6() || p.Addr().IsUnspecified() || p.Addr().IsMulticast() {
		return netip.Prefix{}, errors.New("нужен канонический адрес узла или сети с ненулевой маской")
	}
	return p, nil
}

func validatePolicy(p Policy) error {
	if len(p.WAN) == 0 || len(p.WAN) > 8 {
		return errors.New("выберите от 1 до 8 внешних интерфейсов")
	}
	for i, name := range p.WAN {
		if !interfaceName.MatchString(name) || name == "lo" || slices.Contains(p.WAN[:i], name) {
			return errors.New("проверьте имена внешних интерфейсов Linux, повторы и шаблоны запрещены")
		}
	}
	if p.Control < 1 || p.Control > 65535 {
		return errors.New("служебный порт должен быть от 1 до 65535")
	}
	for _, list := range [][]string{p.White, p.Black} {
		if len(list) > 256 {
			return errors.New("в каждом списке допустимо до 256 адресов или сетей")
		}
		seen := map[netip.Prefix]bool{}
		for i, s := range list {
			prefix, err := fwNetwork(s)
			if err != nil {
				return fmt.Errorf("запись %d: %w", i+1, err)
			}
			if seen[prefix] {
				return fmt.Errorf("адрес повторяется в списке, запись %d", i+1)
			}
			seen[prefix] = true
		}
	}
	if p.All {
		return nil
	}
	if len(p.Ports) == 0 || len(p.Ports) > 64 {
		return errors.New("выберите от 1 до 64 портов или диапазонов")
	}
	for _, r := range p.Ports {
		if r.To == 0 {
			r.To = r.From
		}
		if r.From < 1 || r.To < r.From || r.To > 65535 || (r.Proto != "both" && r.Proto != "tcp" && r.Proto != "udp") {
			return errors.New("проверьте протокол и диапазон портов от 1 до 65535")
		}
		if r.Proto != "udp" && r.From <= p.Control && r.To >= p.Control {
			return errors.New("служебный TCP-порт нельзя включить в выбранные порты")
		}
	}
	return nil
}

// mangle/PREROUTING runs after conntrack, before DNAT. Never ACCEPT a
// packet here: a successful check must still pass the router's own filters.
var fwChains = []string{"IPBK_WAN", "IPBK_PORT", "IPBK_ACL"}

const fwHook = "PREROUTING -j IPBK_WAN"
const fwDate = "2006-01-02T15:04:05"

type fwState struct {
	hooks []int
	rules [3][]string
}

func (s fwState) empty() bool {
	return len(s.hooks) == 0 && len(s.rules[0])+len(s.rules[1])+len(s.rules[2]) == 0
}

func fwBuild(p Policy, leases map[netip.Addr]time.Time, now time.Time, v6 bool) (fwState, error) {
	if err := validatePolicy(p); err != nil {
		return fwState{}, err
	}
	if len(leases) > 128 {
		return fwState{}, errors.New("слишком много временных адресов")
	}
	s := fwState{hooks: []int{1}}
	add := func(chain int, spec string) {
		s.rules[chain] = append(s.rules[chain], "-A "+fwChains[chain]+" "+spec)
	}
	dstType := "LOCAL"
	if v6 {
		// Native IPv6 also reaches global addresses of LAN hosts directly.
		// Exempt only a heartbeat addressed to the router itself.
		// On IPv6 xt_addrtype treats UNICAST,LOCAL as an intersection.
		// UNICAST alone covers both router and routed unicast addresses.
		dstType = "UNICAST"
	}
	for _, name := range p.WAN {
		add(0, "-i "+name+" -m addrtype --dst-type "+dstType+" -m conntrack --ctstate NEW --ctdir ORIGINAL -j IPBK_PORT")
	}
	if v6 {
		add(1, fmt.Sprintf("-p tcp -m tcp --dport %d -m addrtype --dst-type LOCAL -j RETURN", p.Control))
		add(1, "-p udp -m udp --sport 547 --dport 546 -m addrtype --dst-type LOCAL -j RETURN")
	} else {
		add(1, fmt.Sprintf("-p tcp -m tcp --dport %d -j RETURN", p.Control))
		add(1, "-p udp -m udp --sport 67 --dport 68 -j RETURN")
	}
	if p.All {
		add(1, "-p tcp -j IPBK_ACL")
		add(1, "-p udp -j IPBK_ACL")
	} else {
		for _, r := range p.Ports {
			ports := strconv.Itoa(r.From)
			if r.To > r.From {
				ports += ":" + strconv.Itoa(r.To)
			}
			for _, proto := range []string{"tcp", "udp"} {
				if r.Proto == proto || r.Proto == "both" {
					add(1, "-p "+proto+" -m "+proto+" --dport "+ports+" -j IPBK_ACL")
				}
			}
		}
	}
	for i, list := range [][]string{p.Black, p.White} {
		for _, a := range list {
			n, _ := fwNetwork(a)
			if n.Addr().Is6() == v6 {
				add(2, "-s "+n.String()+" -j "+[]string{"DROP", "RETURN"}[i])
			}
		}
	}
	var timed []string
	for addr, expiry := range leases {
		addr = addr.Unmap()
		if !addr.IsValid() || addr.Zone() != "" || addr.IsUnspecified() || addr.IsMulticast() {
			return fwState{}, errors.New("недопустимый адрес подтверждения")
		}
		if addr.Is6() != v6 || !expiry.Truncate(time.Second).After(now) {
			continue
		}
		// xt_time uses UTC, with an inclusive stop second. Never round up
		// or rely on a userspace timer to revoke the temporary permission.
		stop := expiry.UTC().Add(-time.Second)
		if stop.Year() > 2037 || stop.Year() < 1971 {
			return fwState{}, errors.New("проверьте системные часы и допустимую дату xt_time")
		}
		// Also cap the start date: if a device loses its clock, stale
		// permissions must not become valid from the Unix epoch onward.
		start := expiry.UTC().Add(-120 * time.Second)
		if start.Truncate(time.Second).After(now) {
			return fwState{}, errors.New("срок аренды превышает 120 секунд")
		}
		timed = append(timed, "-s "+netip.PrefixFrom(addr, addr.BitLen()).String()+" -m time --datestart "+start.Format(fwDate)+" --datestop "+stop.Format(fwDate)+" -j RETURN")
	}
	slices.Sort(timed)
	for _, spec := range timed {
		add(2, spec)
	}
	if p.RequireTime && len(timed) == 0 {
		// A parse-only test cannot prove that the kernel supports xt_time.
		// Exercise the real module even before the first lease. This rule
		// and the immediately following default verdict are both DROP.
		add(2, "-m time --datestop 2000-01-01T00:00:00 -j DROP")
	}
	hash := sha256.New()
	for _, chain := range s.rules {
		fmt.Fprintln(hash, strings.Join(chain, "\n"))
	}
	marker := fmt.Sprintf("-m comment --comment IPBanKeen-v1-%x -j ", hash.Sum(nil)[:12])
	add(0, marker+"RETURN")
	add(1, marker+"RETURN")
	add(2, marker+"DROP")
	return s, nil
}

// A single COMMIT per family. --noflush only replaces the three declared
// private chains. Delete jumps by exact rule, never by a stale rule number.
func fwDelta(old, next fwState) string {
	var b strings.Builder
	b.WriteString("*mangle\n")
	if !next.empty() {
		for _, name := range fwChains {
			fmt.Fprintf(&b, ":%s - [0:0]\n", name)
		}
	}
	for range old.hooks {
		fmt.Fprintln(&b, "-D "+fwHook)
	}
	if next.empty() {
		for _, name := range fwChains {
			fmt.Fprintln(&b, "-F "+name)
		}
		for _, name := range fwChains {
			fmt.Fprintln(&b, "-X "+name)
		}
	} else {
		for _, chain := range next.rules {
			for _, line := range chain {
				fmt.Fprintln(&b, line)
			}
		}
		for _, index := range next.hooks {
			fmt.Fprintf(&b, "-I PREROUTING %d -j IPBK_WAN\n", index)
		}
	}
	b.WriteString("COMMIT\n")
	return b.String()
}

func previewFirewall(p Policy, leases map[netip.Addr]time.Time) string {
	var b strings.Builder
	now := time.Now()
	for _, tool := range []string{"iptables", "ip6tables"} {
		s, err := fwBuild(p, leases, now, tool == "ip6tables")
		if err != nil {
			return err.Error()
		}
		fmt.Fprintf(&b, "# %s-restore --noflush\n%s", tool, fwDelta(fwState{}, s))
	}
	return b.String()
}

var fwMarker = regexp.MustCompile(`^-A IPBK_(WAN|PORT|ACL) -m comment --comment (IPBanKeen-v1-[0-9a-f]{24}) -j (RETURN|DROP)$`)
var fwSafeLine = regexp.MustCompile(`^[a-zA-Z0-9 _./:-]+$`)

// Read the actual table before each transaction. Never adopt chains just
// because their names match. Only our own single-line -A records may be used
// for compensation. No foreign rule is saved or replayed.
func fwInspect(text string) (fwState, error) {
	s := fwState{}
	var exists [3]bool
	n := 0
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		idx := slices.Index(fwChains, f[1])
		if f[0] == "-N" && idx >= 0 {
			exists[idx] = true
			continue
		}
		if f[0] != "-A" {
			continue
		}
		if f[1] == "PREROUTING" {
			n++
		}
		if line == "-A "+fwHook {
			s.hooks = append(s.hooks, n)
			continue
		}
		if idx < 0 {
			for j, word := range f {
				if j > 0 && (f[j-1] == "-j" || f[j-1] == "-g") && slices.Contains(fwChains, word) {
					return fwState{}, errors.New("чужое правило ссылается на цепочки IPBanKeen")
				}
			}
			continue
		}
		line = strings.ReplaceAll(line, `"`, "")
		if len(line) > 512 || !fwSafeLine.MatchString(line) || len(s.rules[idx]) > 700 {
			return fwState{}, errors.New("неизвестный формат правил IPBanKeen")
		}
		s.rules[idx] = append(s.rules[idx], line)
	}
	if s.empty() && exists == [3]bool{} {
		return s, nil
	}
	tag := ""
	for i, rules := range s.rules {
		if !exists[i] || len(rules) == 0 {
			return fwState{}, errors.New("обнаружены неполные или чужие цепочки IPBanKeen")
		}
		m := fwMarker.FindStringSubmatch(rules[len(rules)-1])
		if len(m) == 0 || (i > 0 && tag != m[2]) || (i == 2) != (m[3] == "DROP") {
			return fwState{}, errors.New("совпадение имён с посторонними цепочками, изменения отменены")
		}
		tag = m[2]
	}
	return s, nil
}

func fwEqual(x, y fwState) bool {
	if !slices.Equal(x.hooks, y.hooks) {
		return false
	}
	for i, r := range x.rules {
		if len(r) != len(y.rules[i]) {
			return false
		}
		for j, line := range r {
			if line == y.rules[i][j] {
				continue
			}
			// Different xt_time releases may omit trailing zeroes in
			// either UTC endpoint. Keep all other arguments intact.
			norm := func(line string) string {
				args := strings.Split(line, " ")
				for n, word := range args {
					if (word != "--datestart" && word != "--datestop") || n+1 >= len(args) {
						continue
					}
					for _, layout := range []string{fwDate, "2006-01-02T15:04", "2006-01-02T15", "2006-01-02"} {
						if d, err := time.Parse(layout, args[n+1]); err == nil {
							args[n+1] = d.Format(fwDate)
							break
						}
					}
				}
				return strings.Join(args, " ")
			}
			if norm(line) != norm(y.rules[i][j]) {
				return false
			}
		}
	}
	return true
}

// A firmware may normalize an extension differently from the tested
// iptables version. Never call that a success; identify just the generation
// we submitted so even this failed verification can restore the old state.
func fwGeneration(x, y fwState) bool {
	if x.empty() || y.empty() {
		return x.empty() && y.empty()
	}
	if !slices.Equal(x.hooks, y.hooks) {
		return false
	}
	for i, r := range x.rules {
		q := y.rules[i]
		if len(r) == 0 || len(r) != len(q) || r[len(r)-1] != q[len(q)-1] {
			return false
		}
	}
	return true
}

type fwRunner func(tool string, args []string, stdin string) (string, error)

// Bound memory even if the router is running other rule generators.
type fwBuffer struct{ data bytes.Buffer }

func (b *fwBuffer) Write(p []byte) (int, error) {
	if b.data.Len()+len(p) > 2<<20 {
		return 0, errors.New("слишком большой вывод netfilter")
	}
	return b.data.Write(p)
}

func fwExec(tool string, args []string, stdin string) (string, error) {
	const path = "/opt/sbin:/opt/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	var found string
	for _, dir := range strings.Split(path, ":") {
		if p, err := exec.LookPath(dir + "/" + tool); err == nil {
			found = p
			break
		}
	}
	if found == "" {
		return "", fmt.Errorf("%s не установлен", tool)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, found, args...)
	cmd.Env = []string{"PATH=" + path, "LC_ALL=C", "TZ=UTC"}
	cmd.Stdin = strings.NewReader(stdin)
	var out, diagnostic fwBuffer
	cmd.Stdout = &out
	cmd.Stderr = &diagnostic
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		diag := strings.TrimSpace(diagnostic.data.String())
		if len(diag) > 250 {
			diag = diag[:250]
		}
		return "", fmt.Errorf("%s: %w (%s)", tool, err, diag)
	}
	return out.data.String(), nil
}

func fwRead(run fwRunner, tool string) (fwState, error) {
	out, err := run(tool, []string{"-t", "mangle", "-S"}, "")
	if err != nil {
		return fwState{}, err
	}
	if !strings.Contains(out, "-P PREROUTING ") {
		return fwState{}, errors.New("не удалось прочитать mangle/PREROUTING")
	}
	return fwInspect(out)
}

func fwWrite(run fwRunner, tool string, old, next fwState, test bool) error {
	args := []string{"--noflush"}
	if test {
		args = append(args, "--test")
	}
	_, err := run(tool+"-restore", args, fwDelta(old, next))
	return err
}

func fwCommit(run fwRunner, tool string, old, next fwState) error {
	prior, err := fwRead(run, tool)
	if err != nil {
		return err
	}
	if !fwEqual(prior, old) {
		return errors.New("правила изменились во время проверки")
	}
	if err := fwWrite(run, tool, prior, next, false); err != nil {
		return err
	}
	check, err := fwRead(run, tool)
	if err != nil {
		return err
	}
	if !fwEqual(check, next) {
		return fmt.Errorf("%s не подтвердил новые правила", tool)
	}
	return nil
}

func fwSync(run fwRunner, policy *Policy, leases map[netip.Addr]time.Time, ipv6 bool, now time.Time) error {
	type change struct {
		tool      string
		old, next fwState
	}
	var changes []change
	for _, tool := range []string{"iptables", "ip6tables"} {
		if tool == "ip6tables" && !ipv6 {
			continue
		}
		next := fwState{}
		var err error
		if policy != nil {
			next, err = fwBuild(*policy, leases, now, tool == "ip6tables")
			if err != nil {
				return err
			}
		}
		old, err := fwRead(run, tool)
		if err != nil {
			return err
		}
		if fwEqual(old, next) {
			continue
		}
		if err := fwWrite(run, tool, old, next, true); err != nil {
			return err
		}
		changes = append(changes, change{tool, old, next})
	}
	// Legacy xtables commits one family at a time. Preflight both before
	// the first write and compensate in reverse order on any failure.
	for i, c := range changes {
		if err := fwCommit(run, c.tool, c.old, c.next); err != nil {
			for j := i; j >= 0; j-- {
				r := changes[j]
				cur, e := fwRead(run, r.tool)
				if e == nil && fwEqual(cur, r.old) {
					continue
				}
				if e == nil {
					if !fwGeneration(cur, r.next) {
						e = errors.New("правила изменены извне, автоматическая замена небезопасна")
					} else {
						e = fwCommit(run, r.tool, cur, r.old)
					}
				}
				if e != nil {
					err = errors.Join(err, fmt.Errorf("откат %s не подтверждён: %w", r.tool, e))
				}
			}
			return err
		}
	}
	return nil
}

var fwMutex sync.Mutex

func fwRun(p *Policy, leases map[netip.Addr]time.Time) error {
	if runtime.GOOS != "linux" {
		return errors.New("применение доступно только в Linux")
	}
	fwMutex.Lock()
	defer fwMutex.Unlock()
	_, err := os.Stat("/proc/net/if_inet6")
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	v6 := err == nil
	if p != nil {
		if err := validatePolicy(*p); err != nil {
			return err
		}
		for _, name := range p.WAN {
			n, err := net.InterfaceByName(name)
			if err != nil || n.Flags&net.FlagLoopback != 0 {
				return fmt.Errorf("нет внешнего интерфейса %s", name)
			}
		}
		if !v6 {
			for _, list := range [][]string{p.White, p.Black} {
				for _, entry := range list {
					if strings.Contains(entry, ":") {
						return errors.New("адрес IPv6 задан, но IPv6 выключен")
					}
				}
			}
			for addr := range leases {
				if addr.Unmap().Is6() {
					return errors.New("аренда IPv6 при отключённом IPv6")
				}
			}
		}
	}
	return fwSync(fwExec, p, leases, v6, time.Now())
}

func applyFirewall(p Policy, leases map[netip.Addr]time.Time) error { return fwRun(&p, leases) }
func clearFirewall() error                                          { return fwRun(nil, nil) }

// Reconcile drift after a firmware or ndm reload. An intact policy only
// requires inspection; no counters are reset and no write is issued.
func ensureFirewall(p Policy, leases map[netip.Addr]time.Time) error { return applyFirewall(p, leases) }
