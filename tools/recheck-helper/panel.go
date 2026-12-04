// SPDX-License-Identifier: GPL-3.0-only
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type counters struct {
	Prefix   uint64 `json:"prefix_packets"`
	Watch    uint64 `json:"watch_packets"`
	Verdicts uint64 `json:"verdicts"`
	Probes   uint64 `json:"probes"`
}
type site struct {
	Target    string `json:"target"`
	Proto     string `json:"proto"`
	Addresses int    `json:"addresses"`
	Recipe    string `json:"recipe"`
	State     string `json:"state"`
	Until     int64  `json:"until"`
}
type panelEvent struct {
	At     int64  `json:"at"`
	Target string `json:"target"`
	Kind   string `json:"kind"`
	Text   string `json:"text"`
}
type engineStatus struct {
	PID   int  `json:"pid"`
	Ready bool `json:"ready"`
	pathState
}
type info struct {
	Output string `json:"output"`
	engineStatus
	Counters counters     `json:"counters"`
	Sites    []site       `json:"sites"`
	Events   []panelEvent `json:"events"`
	SavedAt  *int64       `json:"saved_at"`
}

var outputName = regexp.MustCompile(`^[A-Za-z0-9._][A-Za-z0-9._-]{0,30}$`)
var hostname = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*\.?$`)

func target(host string) string {
	if host == "" || host == "-" || net.ParseIP(host) != nil {
		return "Без имени"
	}
	if len(host) > 253 || !hostname.MatchString(host) {
		return ""
	}
	// Do not mistake a numeric address with a trailing dot for a DNS name.
	if strings.Trim(host, "0123456789.") == "" {
		return "Без имени"
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

var labels = map[string][2]string{
	"direct-ok": {"direct", "Открывается напрямую"}, "direct-failed": {"blocked", "Напрямую не открывается"},
	"probe-start": {"search", "Идёт подбор обхода"}, "switch-provisional": {"trial", "Найден пробный обход"},
	"switch-confirmed": {"confirmed", "Обход подтверждён"}, "confirmed": {"confirmed", "Обход подтверждён"},
	"bulk-switch-confirmed": {"confirmed", "Обход подтверждён"}, "learning-exhausted": {"blocked", "Обход не найден"}, "no-bypass": {"blocked", "Обход не найден"},
}

func parseEvent(line string, at int64) (panelEvent, bool) {
	// Only target_log records. Never copy free text, URLs, flow IDs or ip=.
	f := strings.Fields(line)
	if len(f) != 6 || !strings.HasPrefix(f[0], "event=") || !strings.HasPrefix(f[1], "ms=") || !strings.HasPrefix(f[2], "host=") || !strings.HasPrefix(f[3], "ip=") || !strings.HasPrefix(f[4], "port=") || !strings.HasPrefix(f[5], "recipe=") {
		return panelEvent{}, false
	}
	label, ok := labels[f[0][6:]]
	host := target(f[2][5:])
	if !ok || host == "" {
		return panelEvent{}, false
	}
	return panelEvent{at, host, label[0], label[1]}, true
}

var mods = [...]string{"Разрез", "Перестановка", "Ложный TLS", "Ложный хост", "Ложный QUIC", "Фрагменты IP", "Разрез QUIC", "Перестановка QUIC", "Ложный STUN"}

// DPI7/8 entry layout from state.c. F/P records are priors, not learned sites.
func readSites(path string, epoch uint32) ([]site, *int64, error) {
	rows := []site{}
	file, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if os.IsNotExist(e) {
		return rows, nil, nil
	}
	if e != nil {
		return nil, nil, e
	}
	defer file.Close()
	st, e := file.Stat()
	if e != nil {
		return nil, nil, e
	}
	if !st.Mode().IsRegular() {
		return nil, nil, errors.New("checkpoint не является обычным файлом")
	}
	s := bufio.NewScanner(file)
	if !s.Scan() {
		return nil, nil, errors.New("нет заголовка checkpoint")
	}
	h := strings.Fields(s.Text())
	if len(h) != 2 || (h[0] != "DPI7" && h[0] != "DPI8") {
		return nil, nil, errors.New("неизвестный формат checkpoint")
	}
	saved, e := strconv.ParseInt(h[1], 10, 64)
	if e != nil || saved < 0 {
		return nil, nil, errors.New("неверное время checkpoint")
	}
	saved /= 1000
	type group struct {
		i    int
		ips  map[string]bool
		rank int
	}
	groups := map[string]*group{}
	currentEpoch := strconv.FormatUint(uint64(epoch), 10)
	for s.Scan() {
		f := strings.Fields(s.Text())
		if h[0] == "DPI8" {
			if len(f) == 0 || f[0] != "E" {
				continue
			}
			f = f[1:]
		}
		if len(f) < 11 || f[5] != currentEpoch {
			continue
		}
		proto := "TCP"
		switch f[3] {
		case "6":
		case "17":
			proto = "QUIC"
			if f[6] == "3" || f[6] == "4" {
				proto = "UDP"
			}
		default:
			continue
		}
		host := target(f[8])
		ip := net.ParseIP(f[7])
		if host == "" || ip == nil {
			continue
		}
		n, e := strconv.Atoi(f[10])
		if e != nil || n < 0 || n > 3 {
			continue
		}
		end := 11 + 5*n + 2*len(mods)
		if end >= len(f) {
			continue
		}
		until, e := strconv.ParseInt(f[end], 10, 64)
		expires, e2 := strconv.ParseInt(f[0], 10, 64)
		if e != nil || e2 != nil || until < 0 || expires < 0 {
			continue
		}
		if until < expires {
			until = expires
		}
		until /= 1000
		var names []string
		for i := 0; i < n; i++ {
			k, e := strconv.Atoi(f[11+5*i])
			if e != nil || k < 0 || k >= len(mods) {
				break
			}
			names = append(names, mods[k])
		}
		if len(names) != n {
			continue
		}
		rank := 0
		if n > 0 {
			rank = 1
			if f[1] == "1" {
				rank = 2
			}
		}
		key := proto + "/" + host
		g := groups[key]
		if g == nil {
			if len(rows) >= 64 {
				continue
			}
			g = &group{len(rows), map[string]bool{}, -1}
			groups[key] = g
			rows = append(rows, site{Target: host, Proto: proto})
		}
		r := &rows[g.i]
		g.ips[ip.String()] = true
		r.Addresses = len(g.ips)
		if rank > g.rank {
			g.rank = rank
			r.State = [...]string{"none", "trial", "confirmed"}[rank]
			r.Recipe = strings.Join(names, " + ")
		}
		if until > r.Until {
			r.Until = until
		}
	}
	return rows, &saved, s.Err()
}

type panel struct {
	mu     sync.Mutex
	status engineStatus
	recent []panelEvent
}

func (p *panel) setStatus(s engineStatus) { p.mu.Lock(); defer p.mu.Unlock(); p.status = s }
func (p *panel) remember(ev panelEvent) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.recent) == 32 {
		p.recent = p.recent[:31]
	}
	p.recent = append(p.recent, panelEvent{})
	copy(p.recent[1:], p.recent)
	p.recent[0] = ev
}
func (p *panel) snapshot() (engineStatus, []panelEvent) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.status, append([]panelEvent{}, p.recent...)
}

type result struct {
	OK      bool   `json:"ok"`
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
}

var notRunning = result{false, "not_running", "Выход ReCheck не запущен"}
var unavailable = result{false, "unavailable", "Не удалось получить ответ движка"}

// One local client at a time; the packet loop receives one byte on its private
// descriptor, never a path or a shell command. Disk reads stay off that loop.
func (p *panel) serve(l net.Listener, engine io.ReadWriter, cfg config) {
	r := bufio.NewReader(engine)
	for {
		c, e := l.Accept()
		if e != nil {
			return
		}
		c.SetDeadline(time.Now().Add(8 * time.Second))
		v := p.handle(c, engine, r, cfg)
		_ = json.NewEncoder(c).Encode(v)
		c.Close()
	}
}
func (p *panel) handle(c io.Reader, engine io.Writer, r *bufio.Reader, cfg config) any {
	var op [1]byte
	if _, e := io.ReadFull(c, op[:]); e != nil || (op[0] != 'I' && op[0] != 'F') {
		return unavailable
	}
	status, _ := p.snapshot()
	if !status.Ready {
		return notRunning
	}
	if _, e := engine.Write(op[:]); e != nil {
		return notRunning
	}
	line, e := r.ReadString('\n')
	if e != nil {
		return notRunning
	}
	if op[0] == 'F' {
		switch line {
		case "ok\n":
			p.mu.Lock()
			p.recent = nil
			p.mu.Unlock()
			// Forget the other location too: toggling persist later must not
			// resurrect an older checkpoint for this output.
			other := cfg
			other.Output.Keys.Persist = !cfg.Output.Keys.Persist
			if path := other.checkpoint(); filepath.IsAbs(path) && path != cfg.checkpoint() {
				if e := os.Remove(path); e != nil && !os.IsNotExist(e) {
					return result{false, "forget_failed", "Не удалось удалить прежний checkpoint"}
				}
			}
			return result{OK: true}
		case "busy\n":
			return result{false, "busy", "Дождитесь завершения смены соединения"}
		default:
			return result{false, "forget_failed", "Не удалось очистить checkpoint"}
		}
	}
	v := info{Output: cfg.Output.Name}
	v.engineStatus, v.Events = p.snapshot()
	if n, _ := fmt.Sscan(line, &v.Counters.Prefix, &v.Counters.Watch, &v.Counters.Verdicts, &v.Counters.Probes); n != 4 {
		return unavailable
	}
	v.Sites, v.SavedAt, e = readSites(cfg.checkpoint(), v.Epoch)
	if e != nil {
		// A missing, old or rejected checkpoint must not hide live counters.
		fmt.Fprintln(os.Stderr, "recheck: нет читаемого снимка обучения")
		v.Sites, v.SavedAt = []site{}, nil
	}
	return v
}
func listenPanel(path string) (*net.UnixListener, error) {
	addr := &net.UnixAddr{Name: path, Net: "unix"}
	l, e := net.ListenUnix("unix", addr)
	if errors.Is(e, syscall.EADDRINUSE) { // SIGKILL can leave a dead socket behind.
		c, de := net.DialTimeout("unix", path, time.Second)
		if de == nil {
			c.Close()
		} else if st, se := os.Lstat(path); errors.Is(de, syscall.ECONNREFUSED) && se == nil && st.Mode()&os.ModeSocket != 0 {
			if e = os.Remove(path); e == nil {
				l, e = net.ListenUnix("unix", addr)
			}
		}
	}
	return l, e
}
func panelCLI(dir, cmd, name string, out io.Writer) int {
	fail := func(v result) int { _ = json.NewEncoder(out).Encode(v); return 1 }
	if !filepath.IsAbs(dir) || !outputName.MatchString(name) || name == "." || name == ".." {
		return fail(notRunning)
	}
	c, e := net.DialTimeout("unix", filepath.Join(dir, name+".panel"), time.Second)
	if e != nil {
		if errors.Is(e, os.ErrNotExist) || errors.Is(e, syscall.ECONNREFUSED) {
			return fail(notRunning)
		}
		return fail(unavailable)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	op := byte('I')
	if cmd == "forget" {
		op = 'F'
	}
	if _, e = c.Write([]byte{op}); e != nil {
		return fail(unavailable)
	}
	b, e := io.ReadAll(io.LimitReader(c, 128<<10))
	var v result
	if e != nil || json.Unmarshal(b, &v) != nil {
		return fail(unavailable)
	}
	if _, e = out.Write(b); e != nil || v.Code != "" {
		return 1
	}
	return 0
}
