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
	Target        string         `json:"target"`
	Proto         string         `json:"proto"`
	Addresses     int            `json:"addresses"`
	Recipe        string         `json:"recipe"`
	State         string         `json:"state"`
	Until         int64          `json:"until"`
	Stage         string         `json:"stage"`
	Variant       int            `json:"variant"`
	RecipeID      uint32         `json:"recipe_id"`
	RecipeName    string         `json:"recipe_name"`
	ActiveUntil   int64          `json:"active_until"`
	RetainedUntil int64          `json:"retained_until"`
	SavedProbe    *probeEvidence `json:"saved_probe"`
	LiveProbe     *timedProbe    `json:"live_probe"`
}
type probeEvidence struct {
	RecipeID      uint32 `json:"recipe_id"`
	RecipeName    string `json:"recipe_name"`
	Variant       int    `json:"variant"`
	Stage         string `json:"stage"`
	Reason        uint8  `json:"reason"`
	ReasonText    string `json:"reason_text"`
	HTTPStatus    uint16 `json:"http_status"`
	BodyBytes     uint64 `json:"body_bytes"`
	EvidenceUntil int64  `json:"evidence_until,omitempty"`
}
type liveProbe struct {
	Proto string `json:"proto"`
	Epoch uint32 `json:"epoch"`
	probeEvidence
}
type timedProbe struct {
	At int64 `json:"at"`
	probeEvidence
}
type panelEvent struct {
	At     int64      `json:"at"`
	Target string     `json:"target"`
	Kind   string     `json:"kind"`
	Text   string     `json:"text"`
	Probe  *liveProbe `json:"probe,omitempty"`
}
type engineStatus struct {
	PID   int  `json:"pid"`
	Ready bool `json:"ready"`
	pathState
}

// PresetCoverage is embedded by pointer so a 0.3.3 score stays unchanged,
// while a 0.3.4 score retains explicit zero counts and no_bypass:false.
type PresetCoverage struct {
	Direct        uint32  `json:"direct"`
	Dead          uint32  `json:"dead"`
	Hosts         uint32  `json:"hosts"`
	Unresolved    *uint32 `json:"unresolved,omitempty"`
	NoBypass      bool    `json:"no_bypass"`
	FreezeChecked *bool   `json:"freeze_checked,omitempty"`
}
type presetScore struct {
	*PresetCoverage
	Name  *string `json:"name"`
	OK    uint32  `json:"ok"`
	Total uint32  `json:"total"`
	At    int64   `json:"at"`
}
type presetInfo struct {
	Sites   presetScore            `json:"sites"`
	CDN     *presetScore           `json:"cdn,omitempty"`
	YouTube presetScore            `json:"youtube"`
	QUIC    map[string]presetScore `json:"quic"`
	Running bool                   `json:"running"`
	Phase   string                 `json:"phase"`
}
type info struct {
	Presets *presetInfo `json:"presets,omitempty"`
	Output  string      `json:"output"`
	engineStatus
	Counters   counters     `json:"counters"`
	CountersAt int64        `json:"counters_at"`
	Sites      []site       `json:"sites"`
	Events     []panelEvent `json:"events"`
	SavedAt    *int64       `json:"saved_at"`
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
	// Only known target_log and probe-evidence records. Never copy free text,
	// URLs, flow IDs or ip=.
	f := strings.Fields(line)
	if len(f) > 0 && f[0] == "event=probe-evidence" {
		return parseProbeEvent(f, at)
	}
	if len(f) != 6 || !strings.HasPrefix(f[0], "event=") || !strings.HasPrefix(f[1], "ms=") || !strings.HasPrefix(f[2], "host=") || !strings.HasPrefix(f[3], "ip=") || !strings.HasPrefix(f[4], "port=") || !strings.HasPrefix(f[5], "recipe=") {
		return panelEvent{}, false
	}
	label, ok := labels[f[0][6:]]
	host := target(f[2][5:])
	if !ok || host == "" {
		return panelEvent{}, false
	}
	return panelEvent{At: at, Target: host, Kind: label[0], Text: label[1]}, true
}

var mods = [...]string{"Разрез", "Перестановка", "Ложный TLS", "Ложный хост", "Ложный QUIC", "Фрагменты IP", "Разрез QUIC", "Перестановка QUIC", "Ложный STUN"}

var recipeNames = map[uint32]string{
	1: "Разрез", 2: "Перестановка", 3: "Ложный TLS", 4: "Ложный хост",
	5: "Ложный TLS ×1 + разрез", 6: "Ложный TLS ×2 + разрез",
	7: "Разрез с перекрытием 681 STUN", 8: "Перестановка с перекрытием 1",
	9: "Ложный TLS (MD5) + ложный хост", 10: "Ложный TLS (TS) + ложный хост",
	11: "Ложный TLS + перестановка", 12: "Ложный TLS (TS) + разрез",
	13: "Ложный TLS (BADSEQ)", 14: "Ложный TLS (BADSUM)",
	15: "Ложный TLS (BADSEQ/BADSUM) + перестановка", 16: "Ложный TLS (BADSEQ/BADSUM) + разрез",
	17: "Ложный TLS (BADSEQ/BADSUM)",
	18: "Подмена имени google.com (Yv08)", 19: "Разрез у SNI с перекрытием 1",
	20: "Перекрытие 681 Google TLS", 21: "Перестановка 1,midsld,endhost-1",
	22:  "discord.media: перекрытие 652",
	101: "Ложный QUIC Google ×1", 102: "Разрез QUIC", 103: "Перестановка QUIC",
	104: "Ложный QUIC Google ×1 + перестановка", 105: "Ложный QUIC Google ×2 + перестановка",
	106: "Ложный QUIC Google ×2", 107: "Ложный QUIC default ×2",
	201: "Ложный STUN ×1", 202: "Ложный STUN ×2", 203: "Ложный QUIC Google ×3",
	204: "Ложный STUN ×4", 205: "Ложный STUN ×2 + ложный QUIC Google ×3",
	206: "STUN ×6", 207: "dbank ×6",
}

func recipeName(id uint32, fallback string) string {
	if name := recipeNames[id]; name != "" {
		return name
	}
	if fallback != "" {
		return fallback
	}
	return fmt.Sprintf("Рецепт №%d", id)
}

// Stable reason values from picker.h, shared by DPI9 and probe-evidence.
const (
	reasonHandshake = 1
	reasonUnfit     = 2
	reasonConfirmed = 11
)

var reasonTexts = [...]string{
	"",
	"Рукопожатие прошло, передача не проверена: нет разрешённого ресурса",
	"Непригодный тест: прямой путь и рецепт дали одинаковый непоказательный ответ",
	"Неподходящий HTTP-статус",
	"Законченное тело короче порога",
	"Передача прошла, но применение модификации не доказано",
	"Ошибка сертификата",
	"Таймаут",
	"Транспортная ошибка",
	"Ошибка прикладного обмена",
	"Достаточное тело прошло напрямую",
	"Достаточное тело прошло с подтверждённым рецептом",
	"Прямую пробу не удалось запустить; это не блокировка сайта",
}

func parseEvidence(variant int, reason, recipe, status, bytes string) (probeEvidence, bool) {
	r, e1 := strconv.ParseUint(reason, 10, 8)
	id, e2 := strconv.ParseUint(recipe, 10, 32)
	s, e3 := strconv.ParseUint(status, 10, 16)
	b, e4 := strconv.ParseUint(bytes, 10, 64)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || r >= uint64(len(reasonTexts)) || (s != 0 && (s < 200 || s > 599)) {
		return probeEvidence{}, false
	}
	if r == 0 {
		return probeEvidence{}, id == 0 && s == 0 && b == 0
	}
	name := "Напрямую"
	if id != 0 {
		name = recipeName(uint32(id), "")
	}
	stage := "none"
	switch r {
	case reasonHandshake:
		stage = "handshake_only"
	case reasonUnfit:
		stage = "unfit_test"
	case reasonConfirmed:
		if id != 0 {
			stage = "confirmed"
		}
	}
	return probeEvidence{
		RecipeID: uint32(id), RecipeName: name, Variant: variant, Stage: stage, Reason: uint8(r), ReasonText: reasonTexts[r],
		HTTPStatus: uint16(s), BodyBytes: b,
	}, true
}

func protocol(proto string, variant int) string {
	switch {
	case proto == "6" && variant == 0:
		return "TCP"
	case proto == "17" && (variant == 1 || variant == 2):
		return "QUIC"
	case proto == "17" && (variant == 3 || variant == 4):
		return "UDP"
	}
	return ""
}

func parseProbeEvent(f []string, at int64) (panelEvent, bool) {
	keys := [...]string{"ms=", "host=", "ip=", "port=", "af=", "proto=", "variant=", "epoch=", "recipe=", "reason=", "status=", "bytes="}
	var v [len(keys)]string
	if len(f) != len(v)+1 {
		return panelEvent{}, false
	}
	for i, k := range keys {
		if !strings.HasPrefix(f[i+1], k) {
			return panelEvent{}, false
		}
		v[i] = f[i+1][len(k):]
	}
	_, msErr := strconv.ParseUint(v[0], 10, 64)
	host, ip := target(v[1]), net.ParseIP(v[2])
	port, portErr := strconv.ParseUint(v[3], 10, 16)
	variant, variantErr := strconv.Atoi(v[6])
	proto := protocol(v[5], variant)
	epoch, epochErr := strconv.ParseUint(v[7], 10, 32)
	ev, ok := parseEvidence(variant, v[9], v[8], v[10], v[11])
	if msErr != nil || host == "" || ip == nil || !((v[4] == "4" && ip.To4() != nil) || (v[4] == "6" && strings.Contains(v[2], ":"))) ||
		portErr != nil || port == 0 || variantErr != nil || proto == "" || epochErr != nil || !ok || ev.Reason == 0 {
		return panelEvent{}, false
	}
	return panelEvent{At: at, Target: host, Kind: "probe-evidence", Text: ev.ReasonText,
		Probe: &liveProbe{Proto: proto, Epoch: uint32(epoch), probeEvidence: ev}}, true
}

// DPI9 appends evidence after the variable-length backup, outcomes and groups.
// Check the boundaries rather than interpreting the last five words of a
// truncated history as evidence. The history itself is opaque to the panel.
func evidenceFields(f []string, start int) ([]string, bool) {
	skip := func(width, max int) bool {
		if start >= len(f) {
			return false
		}
		count, err := strconv.Atoi(f[start])
		start++
		if err != nil || count < 0 || count > max || count > (len(f)-start)/width {
			return false
		}
		start += count * width
		return true
	}
	if start >= len(f) {
		return nil, false
	}
	start++ // backup recipe ID
	if !skip(5, 3) || !skip(5, 8) || start >= len(f) {
		return nil, false
	}
	start++ // flags
	if !skip(4, len(f)) || len(f)-start != 5 {
		return nil, false
	}
	return f[start:], true
}

// DPI7/8/9 entry layout from state.c. F/P records are priors, not learned sites.
func readSites(path string, epoch uint32, now time.Time) ([]site, *int64, error) {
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
	if len(h) != 2 || (h[0] != "DPI7" && h[0] != "DPI8" && h[0] != "DPI9") {
		return nil, nil, errors.New("неизвестный формат checkpoint")
	}
	saved, e := strconv.ParseInt(h[1], 10, 64)
	if e != nil || saved < 0 {
		return nil, nil, errors.New("неверное время checkpoint")
	}
	saved /= 1000
	type group struct {
		i              int
		ips            map[string]bool
		rank           int
		rankedEvidence int64 // tie-break for the representative row
		latestEvidence int64 // most recent retained probe across the group
	}
	groups := map[string]*group{}
	currentEpoch := strconv.FormatUint(uint64(epoch), 10)
	for s.Scan() {
		f := strings.Fields(s.Text())
		if h[0] != "DPI7" {
			if len(f) == 0 || f[0] != "E" {
				continue
			}
			f = f[1:]
		}
		if len(f) < 11 || f[5] != currentEpoch {
			continue
		}
		variant, e := strconv.Atoi(f[6])
		proto := protocol(f[3], variant)
		if e != nil || proto == "" {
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
		retained, e := strconv.ParseInt(f[end], 10, 64)
		expires, e2 := strconv.ParseInt(f[0], 10, 64)
		id, e3 := strconv.ParseUint(f[9], 10, 32)
		if e != nil || e2 != nil || e3 != nil || retained < 0 || expires < 0 || (f[1] != "0" && f[1] != "1") {
			continue
		}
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
		stage := "none"
		legacyRecipe, recipe := "", ""
		if n > 0 {
			rank = 1
			stage = "provisional"
			legacyRecipe = strings.Join(names, " + ")
			recipe = recipeName(uint32(id), legacyRecipe)
			if f[1] == "1" {
				rank = 2
				stage = "confirmed"
			}
		}
		var probe *probeEvidence
		var evidenceUntil int64
		if h[0] == "DPI9" {
			fields, ok := evidenceFields(f, end+1)
			if !ok {
				continue
			}
			ev, ok := parseEvidence(variant, fields[0], fields[1], fields[2], fields[3])
			expiry, err := strconv.ParseInt(fields[4], 10, 64)
			if !ok || err != nil || expiry < 0 || ((ev.Reason == 0) != (expiry == 0)) {
				continue
			}
			if ev.Reason != 0 && expiry > now.UnixMilli() {
				evidenceUntil = expiry
				ev.EvidenceUntil = expiry / 1000
				if ev.RecipeID == uint32(id) && recipe != "" {
					ev.RecipeName = recipe
				}
				probe = &ev
				if ev.Stage != "none" {
					stage = ev.Stage
				}
			}
		}
		key := proto + "/" + host
		g := groups[key]
		if g == nil {
			if len(rows) >= 64 {
				continue
			}
			g = &group{i: len(rows), ips: map[string]bool{}, rank: -1}
			groups[key] = g
			rows = append(rows, site{Target: host, Proto: proto})
		}
		r := &rows[g.i]
		g.ips[ip.String()] = true
		r.Addresses = len(g.ips)
		if rank > g.rank || (rank == g.rank && evidenceUntil > g.rankedEvidence) {
			r.State = [...]string{"none", "trial", "confirmed"}[rank]
			r.Recipe = legacyRecipe
			g.rank, g.rankedEvidence = rank, evidenceUntil
			r.Stage, r.Variant = stage, variant
			r.RecipeID, r.RecipeName = uint32(id), recipe
			if n == 0 && probe != nil {
				r.RecipeID, r.RecipeName = probe.RecipeID, probe.RecipeName
			}
			r.ActiveUntil, r.RetainedUntil = expires/1000, retained/1000
		}
		// All DPI9 observations have the same retention interval at creation;
		// expiry orders them, but is not a recorded attempt timestamp.
		if evidenceUntil > g.latestEvidence {
			g.latestEvidence = evidenceUntil
			r.SavedProbe = probe
		}
		until := retained
		if expires > until {
			until = expires
		}
		until /= 1000 // legacy group maximum only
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
	probes []panelEvent // newest observation per group, independent of the event feed
}

func (p *panel) setStatus(s engineStatus) { p.mu.Lock(); defer p.mu.Unlock(); p.status = s }

func probeGroup(ev panelEvent) string { return ev.Probe.Proto + "/" + ev.Target }

func (p *panel) remember(ev panelEvent) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.recent) == 32 {
		p.recent = p.recent[:31]
	}
	p.recent = append(p.recent, panelEvent{})
	copy(p.recent[1:], p.recent)
	p.recent[0] = ev
	if ev.Probe == nil {
		return
	}
	for i, old := range p.probes {
		if old.Probe.Epoch == ev.Probe.Epoch && old.Target == ev.Target && old.Probe.Proto == ev.Probe.Proto {
			copy(p.probes[i:], p.probes[i+1:])
			p.probes = p.probes[:len(p.probes)-1]
			break
		}
	}
	if len(p.probes) == 64 {
		p.probes = p.probes[:63]
	}
	p.probes = append(p.probes, panelEvent{})
	copy(p.probes[1:], p.probes)
	p.probes[0] = ev
}
func (p *panel) snapshot() (engineStatus, []panelEvent, []panelEvent) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.status, append([]panelEvent{}, p.recent...), append([]panelEvent(nil), p.probes...)
}

type result struct {
	OK      bool   `json:"ok"`
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
}

var notRunning = result{false, "not_running", "Выход ReCheck не запущен"}
var unavailable = result{false, "unavailable", "Не удалось получить ответ движка"}

// Один клиент за раз. Движок получает только байт команды. Ошибка клиента
// завершает его запрос, ошибка обмена с движком — всю сессию с этим fd 3.
func (p *panel) serve(l net.Listener, engine net.Conn, cfg config) error {
	r := bufio.NewReader(engine)
	for {
		c, e := l.Accept()
		if e != nil {
			return nil
		}
		// В пределах восьми секунд оставляем время и на отправку ошибки клиенту.
		now := time.Now()
		c.SetReadDeadline(now.Add(2 * time.Second))
		c.SetWriteDeadline(now.Add(8 * time.Second))
		v, err := p.handle(c, engine, r, cfg)
		if err != nil {
			v = notRunning
			if errors.Is(err, os.ErrDeadlineExceeded) {
				v = result{false, "unavailable", "Движок ReCheck не ответил вовремя. Повторите после перезапуска"}
			}
		}
		_ = json.NewEncoder(c).Encode(v)
		c.Close()
		if err != nil {
			return err
		}
	}
}

type engineWriter interface {
	io.Writer
	SetDeadline(time.Time) error
}

func (p *panel) handle(c io.Reader, engine engineWriter, r *bufio.Reader, cfg config) (any, error) {
	var op [1]byte
	if _, e := io.ReadFull(c, op[:]); e != nil || (op[0] != 'I' && op[0] != 'F') {
		return unavailable, nil
	}
	p.mu.Lock()
	status := p.status
	p.mu.Unlock()
	if !status.Ready {
		return notRunning, nil
	}
	if e := engine.SetDeadline(time.Now().Add(5 * time.Second)); e != nil {
		return nil, e
	}
	if _, e := engine.Write(op[:]); e != nil {
		return nil, e
	}
	line, e := r.ReadString('\n')
	if e != nil {
		return nil, e
	}
	return p.reply(op[0], line, cfg), nil
}

func (p *panel) reply(op byte, line string, cfg config) any {
	if op == 'F' {
		switch line {
		case "ok\n":
			p.mu.Lock()
			p.recent, p.probes = nil, nil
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
	at := time.Now()
	v := info{Output: cfg.Output.Name, CountersAt: at.Unix()}
	var probes []panelEvent
	v.engineStatus, v.Events, probes = p.snapshot()
	reply := strings.NewReader(line)
	if n, _ := fmt.Fscan(reply, &v.Counters.Prefix, &v.Counters.Watch, &v.Counters.Verdicts, &v.Counters.Probes); n != 4 {
		return unavailable
	}
	if rest := strings.TrimSpace(line[len(line)-reply.Len():]); rest != "" {
		var presets presetInfo
		if json.Unmarshal([]byte(rest), &presets) == nil && presets.Phase != "" {
			v.Presets = &presets
		}
	}
	var e error
	v.Sites, v.SavedAt, e = readSites(cfg.checkpoint(), v.Epoch, at)
	if e != nil {
		// A missing, old or rejected checkpoint must not hide live counters.
		fmt.Fprintln(os.Stderr, "recheck: нет читаемого снимка обучения")
		v.Sites, v.SavedAt = []site{}, nil
	}
	// Live observations do not update a saved winner, stage or lease. The
	// newest event for the group may refer to a different address or variant.
	latest := map[string]*panelEvent{}
	for i := range probes {
		ev := &probes[i]
		if ev.Probe.Epoch == v.Epoch {
			latest[probeGroup(*ev)] = ev
		}
	}
	events := v.Events[:0]
	for _, ev := range v.Events {
		if ev.Probe == nil || ev.Probe.Epoch == v.Epoch {
			events = append(events, ev)
		}
	}
	v.Events = events
	for i := range v.Sites {
		s := &v.Sites[i]
		if ev := latest[s.Proto+"/"+s.Target]; ev != nil {
			s.LiveProbe = &timedProbe{At: ev.At, probeEvidence: ev.Probe.probeEvidence}
		}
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
