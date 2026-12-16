// SPDX-License-Identifier: GPL-3.0-only
// Adapter only. No engine code is linked into this program or steerd.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type options struct {
	PresetHours           *int `json:"preset-hours"`
	Interface, CA, Priors string
	Strict, Persist       bool
	Watch                 bool     `json:"watch-active"`
	Resources             []string `json:"probe-resource"`
	Cache                 int      `json:"cache-limit"`
	Family                int      `json:"family-limit"`
	Predict               int      `json:"predict-limit"`
	Length                int      `json:"queue-len"`
}
type config struct {
	Plugin struct{ Version string }
	Output struct {
		Name, Mark string
		OnFail     string `json:"on_fail"`
		Keys       options
		Queues     []uint16
	}
	Paths struct {
		Plugin, Conf string
		State        string `json:"plugin_state"`
		SteerState   string `json:"state"`
	}
}

var resource = regexp.MustCompile(`^https://([A-Za-z0-9.-]{1,253})(:([0-9]{1,5}))?(/[^#[:space:]]*)$`)

func (o options) check() error {
	if o.PresetHours != nil && (*o.PresetHours < 0 || *o.PresetHours > 168) {
		return errors.New("preset-hours: 0..168")
	}
	if o.Watch && len(o.Resources) == 0 {
		return errors.New("watch-active требует probe-resource")
	}
	seen := map[string]bool{}
	for _, r := range o.Resources {
		m := resource.FindStringSubmatch(r)
		if m == nil || len(m[4]) > 255 || strings.IndexFunc(r, func(c rune) bool { return c < 33 || c > 126 }) >= 0 {
			return errors.New("probe-resource: нужен HTTPS URL с путём")
		}
		n := 443
		if m[3] != "" {
			n, _ = strconv.Atoi(m[3])
			if n < 1 || n > 65535 {
				return errors.New("probe-resource: неверный порт")
			}
		}
		authority := strings.ToLower(m[1]) + ":" + strconv.Itoa(n)
		if seen[authority] {
			return errors.New("probe-resource: повтор адреса и порта")
		}
		seen[authority] = true
	}
	for _, n := range []int{o.Cache, o.Family, o.Predict} {
		if n != 0 && n < 16 {
			return errors.New("предел памяти: 0 или не меньше 16")
		}
	}
	return nil
}

// State belongs to this output. No partially written path or status is visible.
func atomic(path string, b []byte) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".recheck-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(b)
	ec := f.Close()
	if e != nil {
		return e
	}
	if ec != nil {
		return ec
	}
	return os.Rename(f.Name(), path)
}

type pathState struct {
	Epoch     uint32 `json:"epoch"`
	Interface string `json:"interface"`
}

// Do not hash lease lifetimes (IPv6 RAs refresh them without changing the path).
// With no explicit binding, Linux routes each address family separately.
func wan(binding string) (pathState, error) {
	devs := map[string]bool{}
	var parts []string
	if binding != "" {
		devs[binding] = true
	}
	for _, family := range []string{"-4", "-6"} {
		b, e := exec.Command("ip", family, "route", "show", "default").Output()
		if e != nil {
			return pathState{}, e
		}
		for _, l := range strings.Split(string(b), "\n") {
			fields := strings.Fields(l)
			var row []string
			match := binding == ""
			for i := 0; i+1 < len(fields); i++ {
				switch fields[i] {
				case "dev":
					if fields[i+1] == binding {
						match = true
					}
					if binding == "" {
						devs[fields[i+1]] = true
					}
					fallthrough
				case "via", "metric", "weight", "pref", "src":
					row = append(row, fields[i], fields[i+1])
				}
			}
			if match && len(row) > 0 {
				parts = append(parts, family+" "+strings.Join(row, " "))
			}
		}
	}
	for d := range devs {
		it, e := net.InterfaceByName(d)
		if e != nil {
			return pathState{}, e
		}
		addr, e := it.Addrs()
		if e != nil {
			return pathState{}, e
		}
		parts = append(parts, fmt.Sprintf("%s:%d", d, it.Index))
		for _, a := range addr {
			parts = append(parts, d+"="+a.String())
		}
	}
	sort.Strings(parts)
	epoch := crc32.ChecksumIEEE([]byte(strings.Join(parts, "\n")))
	if epoch == 0 {
		epoch = 1
	}
	if binding == "" {
		binding = "-"
	}
	return pathState{epoch, binding}, nil
}
func (p pathState) write(path string) error {
	return atomic(path, []byte(fmt.Sprintf("%d %s\n", p.Epoch, p.Interface)))
}

func (c config) args(base string) ([]string, error) {
	o := c.Output
	k := o.Keys
	if len(o.Queues) != 2 || o.Queues[0] == o.Queues[1] || o.Queues[0] == 0 || o.Queues[1] == 0 {
		return nil, errors.New("нужны две выделенные очереди")
	}
	m, e := strconv.ParseUint(o.Mark, 0, 32)
	if e != nil || m == 0 {
		return nil, errors.New("не назначена метка выхода")
	}
	if o.OnFail != "drop" && o.OnFail != "direct" {
		return nil, errors.New("on_fail: direct или drop")
	}
	a := []string{"--queue", fmt.Sprint(o.Queues[0]), "--watch-queue", fmt.Sprint(o.Queues[1]), "--learn", "--probe-mark", "0x1000", "--skip-mark", "0xe0000000", "--probe-route-mark", fmt.Sprint(m | 0x40000000), "--path-file", base + ".path"}
	if k.Strict || o.OnFail == "drop" {
		a = append(a, "--strict")
	}
	if k.Watch {
		a = append(a, "--watch-active")
	}
	for _, r := range k.Resources {
		a = append(a, "--probe-resource", r)
	}
	for _, opt := range []struct {
		name string
		n    int
	}{{"cache-limit", k.Cache}, {"family-limit", k.Family}, {"predict-limit", k.Predict}, {"queue-len", k.Length}} {
		if opt.n > 0 {
			a = append(a, "--"+opt.name, strconv.Itoa(opt.n))
		}
	}
	if k.Priors != "" {
		a = append(a, "--priors", k.Priors)
	}
	if k.CA != "" {
		a = append(a, "--ca", k.CA)
	}
	if k.PresetHours != nil {
		a = append(a, "--preset-hours", strconv.Itoa(*k.PresetHours))
	}
	if c.Paths.Conf != "" {
		path := filepath.Join(c.Paths.Conf, "preset-domains.conf")
		if _, err := os.Stat(path); err == nil {
			a = append(a, "--preset-domains", path)
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	return append(a, "--panel-fd3", "--state", c.checkpoint()), nil
}
func (c config) checkpoint() string {
	dir := c.Paths.State
	if c.Output.Keys.Persist {
		dir = c.Paths.Conf
	}
	return filepath.Join(dir, c.Output.Name+".checkpoint")
}
func (c config) resolverEnv(spec string) []string {
	// Environment rather than CLI flags: older engines ignore these.
	return []string{
		"RECHECK_RESOLVE_BIN=/usr/sbin/steer",
		"RECHECK_RESOLVE_SPEC=" + spec,
		"RECHECK_RESOLVE_STATE_DIR=" + c.Paths.SteerState,
	}
}
func events() func(any) {
	n, e := strconv.Atoi(os.Getenv("STEER_EVENT_FD"))
	if e != nil || n < 3 {
		return func(any) {}
	}
	f := os.NewFile(uintptr(n), "events")
	return func(v any) { b, _ := json.Marshal(v); _, _ = f.Write(append(b, '\n')) }
}

// Даже пустой стек OpenSSL у ReCheck означает неудачную пробу. Оставляем
// первый пример на каждой стадии, затем один в десять минут. Ошибки
// сокета и TLS, а также незнакомый формат пропускаем целиком.
var quietProbe = regexp.MustCompile(`^event=probe-io stage=([0-9]{1,2}) errno=(0|11) openssl=0 reason=none( |$)`)

type probeLog map[string]time.Time

func (last probeLog) allow(line string, now time.Time) bool {
	m := quietProbe.FindStringSubmatch(line)
	if m == nil {
		return true
	}
	key := m[1] + "/" + m[2]
	if prev, ok := last[key]; ok && now.Sub(prev) < 10*time.Minute {
		return false
	}
	last[key] = now
	return true
}

func run(c config, acct string) error {
	// Require exclusive installation, not merely an idle standalone PID (procd could respawn it).
	if _, e := os.Stat("/etc/init.d/recheck"); !os.IsNotExist(e) {
		return errors.New("установлена самостоятельная служба ReCheck: остановите и удалите пакет recheck")
	}
	sig := make(chan os.Signal, 4)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT, syscall.SIGUSR1)
	defer signal.Stop(sig)
	event := events()
	event(map[string]string{"ev": "hello", "api": "1.7", "mod": "recheck", "ver": c.Plugin.Version})
	base := filepath.Join(c.Paths.State, c.Output.Name)
	a, e := c.args(base)
	if e != nil {
		return e
	}
	if c.Output.Keys.Persist {
		if e = os.MkdirAll(c.Paths.Conf, 0700); e != nil {
			return e
		}
	}
	b, e := os.ReadFile(acct)
	if e != nil {
		return e
	}
	if strings.TrimSpace(string(b)) != "1" {
		if e = os.WriteFile(acct, []byte("1\n"), 0600); e != nil {
			return e
		}
	}
	path, e := wan(c.Output.Keys.Interface)
	if e != nil {
		return e
	}
	if e = path.write(base + ".path"); e != nil {
		return e
	}
	cmd := exec.Command(filepath.Join(c.Paths.Plugin, "bin", "steer-dpi-live"), a...)
	cmd.Env = append(cmd.Environ(), c.resolverEnv(os.Getenv("STEER_HELPER_SPEC"))...)
	cmd.Stderr = os.Stderr
	// Bind in the private plugin state directory with owner-only permissions from birth.
	syscall.Umask(0077)
	listener, e := listenPanel(base + ".panel")
	if e != nil {
		return e
	}
	defer listener.Close()
	pair, e := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if e != nil {
		return e
	}
	parent := os.NewFile(uintptr(pair[0]), "panel-control")
	child := os.NewFile(uintptr(pair[1]), "engine-control")
	defer child.Close()
	// У обычного блокирующего os.NewFile нет сроков ввода-вывода. FileConn
	// подключает нашу сторону к сетевому опросу Go, fd 3 движка остаётся блокирующим.
	control, e := net.FileConn(parent)
	parent.Close()
	if e != nil {
		return e
	}
	defer control.Close()
	cmd.ExtraFiles = []*os.File{child}
	var ui panel
	// Linux ties Pdeathsig to the creating thread; keep that thread until Wait.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	reader, e := cmd.StdoutPipe()
	if e != nil {
		return e
	}
	if e = cmd.Start(); e != nil {
		return e
	}
	child.Close() // only the engine owns its end, so exit wakes any pending read
	go func() {
		if err := ui.serve(listener, control, c); err != nil {
			// У fd 3 нет переподключения. После ответа панели закрываем канал и
			// завершаем зависший процесс. Новый socketpair создаст следующий запуск
			// помощника супервизором steerd, старый ответ в него уже не попадёт.
			control.Close()
			_ = cmd.Process.Kill()
		}
	}()
	defer os.Remove(base + ".status.json")
	lines := make(chan string, 8)
	go func() {
		defer close(lines)
		last := make(probeLog)
		s := bufio.NewScanner(reader)
		for s.Scan() {
			line := s.Text()
			// Timestamp the event on receipt, before forwarding stdout. The
			// engine's ms field is monotonic, not a Unix timestamp.
			now := time.Now()
			if ev, ok := parseEvent(line, now.Unix()); ok {
				ui.remember(ev)
			}
			if last.allow(line, now) {
				fmt.Println(line)
			}
			if strings.HasPrefix(line, "event=ready ") || strings.HasPrefix(line, "event=path-") {
				lines <- line
			}
		}
		if s.Err() != nil {
			fmt.Fprintln(os.Stderr, s.Err())
			cmd.Process.Kill()
		}
	}()
	status := engineStatus{cmd.Process.Pid, false, path}
	publish := func() {
		ui.setStatus(status)
		v, _ := json.Marshal(status)
		if e := atomic(base+".status.json", v); e != nil {
			fmt.Fprintln(os.Stderr, e)
		}
	}
	publish()
	refresh := func() {
		p, e := wan(c.Output.Keys.Interface)
		if e == nil && p != path {
			if e = p.write(base + ".path"); e == nil {
				path = p
				e = cmd.Process.Signal(syscall.SIGHUP)
			}
		}
		if e != nil {
			fmt.Fprintln(os.Stderr, "WAN:", e)
		}
	}
	stopping := false
	for {
		select {
		case s := <-sig:
			if s == syscall.SIGUSR1 {
				if status.Ready && !stopping {
					refresh()
				}
			} else {
				stopping = true
				_ = cmd.Process.Signal(syscall.SIGTERM)
			}
		case line, ok := <-lines:
			if !ok {
				return cmd.Wait()
			}
			if strings.HasPrefix(line, "event=ready ") {
				status.Ready = true
				publish()
				event(map[string]any{"ev": "up", "watch": 1})
				refresh()
			} else if strings.HasPrefix(line, "event=path-changed ") {
				var p pathState
				if n, _ := fmt.Sscanf(line, "event=path-changed epoch=%d interface=%s", &p.Epoch, &p.Interface); n == 2 && p.Epoch != 0 && p.Interface == path.Interface {
					status.pathState = p
					publish()
					event(map[string]string{"ev": "state"})
				}
			} else if strings.HasPrefix(line, "event=path-rejected") {
				path = status.pathState
			}
		}
	}
}
func main() {
	if len(os.Args) == 3 && (os.Args[1] == "info" || os.Args[1] == "forget") {
		os.Exit(panelCLI(os.Getenv("STEER_PLUGIN_STATE"), os.Args[1], os.Args[2], os.Stdout))
	}
	var c config
	var r io.Reader = os.Stdin
	runMode := len(os.Args) == 3 && os.Args[1] == "run"
	if runMode {
		f, e := os.Open(os.Args[2])
		if e != nil {
			fatal(e)
		}
		defer f.Close()
		r = f
	} else if len(os.Args) != 2 || os.Args[1] != "check" {
		fatal(errors.New("adapter check | run CONF"))
	}
	if e := json.NewDecoder(r).Decode(&c); e != nil {
		fatal(e)
	}
	if e := c.Output.Keys.check(); e != nil {
		fatal(e)
	}
	if runMode {
		if e := run(c, "/proc/sys/net/netfilter/nf_conntrack_acct"); e != nil {
			fatal(e)
		}
	}
}
func fatal(e error) { fmt.Fprintln(os.Stderr, "recheck:", e); os.Exit(2) }
