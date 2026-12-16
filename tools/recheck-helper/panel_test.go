// SPDX-License-Identifier: GPL-3.0-only
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A real DPI8 entry prefix, followed by history, learned-until and empty backup.
func entry(epoch uint32, host, ip string, proto, variant, confirmed int, recipe string) string {
	return fmt.Sprintf("E 1900000000123 %d 4 %d 443 %d %d %s %s %s%s 1900000100456 0 0 0 0 0\n", confirmed, proto, epoch, variant, ip, host, recipe, strings.Repeat(" 0 0", 9))
}
func TestSites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "checkpoint")
	const ip = "192.0.2.1"
	const recipe = "1 1 0 1 0 0 0"
	rows := entry(42, "video.example.net", ip, 6, 0, 0, "0 0") + entry(42, "video.example.net", ip, 6, 0, 1, recipe) + entry(42, "video.example.net", "192.0.2.2", 6, 0, 0, recipe) + entry(42, "video.example.net", ip, 17, 1, 0, recipe) + entry(42, "-", ip, 17, 3, 0, "0 0") + entry(99, "stale.example", ip, 6, 0, 1, recipe) + entry(42, "https://private.example/?key=test", ip, 6, 0, 1, recipe)
	for _, version := range []string{"DPI7", "DPI8"} {
		body := rows
		if version == "DPI7" {
			body = strings.TrimPrefix(strings.ReplaceAll(body, "\nE ", "\n"), "E ")
		}
		if e := os.WriteFile(path, []byte(version+" 1800000000123\nF ignored\nP ignored\n"+body), 0600); e != nil {
			t.Fatal(e)
		}
		got, saved, e := readSites(path, 42, time.Unix(1800000001, 0))
		want := []site{
			{Target: "video.example.net", Proto: "TCP", Addresses: 2, Recipe: "Разрез", State: "confirmed", Until: 1900000100,
				Stage: "confirmed", RecipeID: 1, RecipeName: "Разрез", ActiveUntil: 1900000000, RetainedUntil: 1900000100},
			{Target: "video.example.net", Proto: "QUIC", Addresses: 1, Recipe: "Разрез", State: "trial", Until: 1900000100,
				Stage: "provisional", Variant: 1, RecipeID: 1, RecipeName: "Разрез", ActiveUntil: 1900000000, RetainedUntil: 1900000100},
			{Target: "Без имени", Proto: "UDP", Addresses: 1, State: "none", Until: 1900000100,
				Stage: "none", Variant: 3, ActiveUntil: 1900000000, RetainedUntil: 1900000100},
		}
		if e != nil || saved == nil || *saved != 1800000000 || !reflect.DeepEqual(got, want) {
			t.Fatal(got, saved, e)
		}
	}
	rows = "DPI8 123000\n"
	for i := 0; i < 80; i++ {
		rows += entry(42, fmt.Sprintf("site%d.test", i), ip, 6, 0, 1, recipe)
	}
	rows += entry(42, "site0.test", "192.0.2.2", 6, 0, 1, recipe)
	if e := os.WriteFile(path, []byte(rows), 0600); e != nil {
		t.Fatal(e)
	}
	got, _, e := readSites(path, 42, time.Unix(1800000001, 0))
	if e != nil || len(got) != 64 || got[0].Addresses != 2 {
		t.Fatal(got, e)
	}
}

const emptyHistory = " 0 0 0 0 0"

func dpi9Entry(epoch uint32, host, ip string, proto, variant, confirmed int, winner string, lease, retention int64, tail string) string {
	return fmt.Sprintf("E %d %d 4 %d 443 %d %d %s %s %s%s %d%s\n",
		lease, confirmed, proto, epoch, variant, ip, host, winner, strings.Repeat(" 0 0", 9), retention, tail)
}

func TestDPI9(t *testing.T) {
	path := filepath.Join(t.TempDir(), "checkpoint")
	const ip = "192.0.2.1"
	const nt int64 = 1800000000000
	const media = "rr.googlevideo.com"
	const web = "www.youtube.com"
	const noWinner = "0 0"
	const quic = "107 1 4 2 0 1 0"
	// Backup has one mod, two outcomes of five fields each and one group
	// of four fields. The saved winner and last tested recipe differ.
	withHistory := " 101 1 4 1 0 0 0 2 123 0 1 1 0 456 1 1 2 0 1 1 2 1 0 1"
	body := fmt.Sprintf("DPI9 %d\nF ignored\nP ignored\n", nt)
	add := func(epoch uint32, host, ip string, proto, variant, confirmed int, winner string, lease, retention int64, tail string) {
		body += dpi9Entry(epoch, host, ip, proto, variant, confirmed, winner, lease, retention, tail)
	}
	add(42, web, ip, 6, 0, 1, "18 1 3 1 8 2 0", nt+1000, nt+20000, emptyHistory+" 11 18 206 65536 1800000080000")
	add(42, web, ip, 17, 1, 0, noWinner, 0, 0, emptyHistory+" 10 0 200 65536 1800000080000")
	add(42, media, ip, 6, 0, 0, noWinner, 0, 0, emptyHistory+" 1 0 0 0 1800000080000")
	add(42, media, ip, 17, 2, 0, quic, nt+2000, nt+10000, withHistory+" 2 106 403 0 1800000080000")
	add(42, media, "192.0.2.2", 17, 1, 0, noWinner, 0, nt+30000, emptyHistory+" 2 106 403 0 1800000081000")
	add(42, "expired.test", ip, 6, 0, 0, "20 1 0 1 0 4 681", 0, nt+10000, emptyHistory+" 3 20 404 0 1800000000100")
	add(42, "empty.test", ip, 6, 0, 0, "19 1 0 1 0 3 1", nt+1000, nt+10000, emptyHistory+" 0 0 0 0 0")
	add(99, "old.test", ip, 6, 0, 0, noWinner, 0, 0, emptyHistory+" 1 0 0 0 1800000080000")
	add(42, "bad.test", ip, 6, 0, 0, noWinner, 0, 0, " 0 0 99 0 0 1 0 0 0 1800000080000")
	add(42, "truncated.test", ip, 6, 0, 0, noWinner, 0, 0, emptyHistory+" 1 0 0 0")
	add(42, "bad-code.test", ip, 6, 0, 0, noWinner, 0, 0, emptyHistory+" 2 19 999 0 1800000080000")
	add(42, "bad-empty.test", ip, 6, 0, 0, noWinner, 0, 0, emptyHistory+" 0 0 0 0 1800000080000")
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	got, saved, err := readSites(path, 42, time.UnixMilli(nt+500))
	if err != nil || saved == nil || *saved != nt/1000 || len(got) != 6 {
		t.Fatalf("sites=%+v saved=%v err=%v", got, saved, err)
	}
	for i, want := range []struct {
		stage, state string
		variant      int
		id           uint32
		reason       uint8
		status       uint16
		bytes        uint64
	}{
		{"confirmed", "confirmed", 0, 18, 11, 206, 65536},
		{"none", "none", 1, 0, 10, 200, 65536},
		{"handshake_only", "none", 0, 0, 1, 0, 0},
		{"unfit_test", "trial", 2, 107, 2, 403, 0},
		{"provisional", "trial", 0, 20, 0, 0, 0},
		{"provisional", "trial", 0, 19, 0, 0, 0},
	} {
		s := got[i]
		if s.Stage != want.stage || s.State != want.state || s.Variant != want.variant || s.RecipeID != want.id || s.LiveProbe != nil {
			t.Errorf("site %d: %+v", i, s)
		}
		p := s.SavedProbe
		evidenceUntil := int64(nt/1000 + 80)
		if i == 3 {
			evidenceUntil++ // newest evidence is for a different variant/address
		}
		if want.reason == 0 {
			if p != nil {
				t.Errorf("expired/absent evidence: %+v", p)
			}
		} else if p == nil || p.Reason != want.reason || p.HTTPStatus != want.status || p.BodyBytes != want.bytes || p.EvidenceUntil != evidenceUntil {
			t.Errorf("site %d evidence: %+v", i, p)
		}
	}
	if d := got[1]; d.Recipe != "" || d.RecipeName != "Напрямую" || d.ActiveUntil != 0 || d.RetainedUntil != 0 {
		t.Errorf("direct result is not a winner: %+v", d)
	}
	if q := got[3]; q.Addresses != 2 || q.ActiveUntil != nt/1000+2 || q.RetainedUntil != nt/1000+10 || q.Until != nt/1000+30 ||
		q.RecipeName != "Ложный QUIC default ×2" || q.SavedProbe.Variant != 1 ||
		q.SavedProbe.RecipeID != 106 || q.SavedProbe.RecipeName != "Ложный QUIC Google ×2" {
		t.Errorf("mixed group rows or confused winner with probe: %+v (probe: %+v)", q, q.SavedProbe)
	}
}

func TestRecipeNamesAndReasonCodes(t *testing.T) {
	for id, want := range map[uint32]string{
		18: "Подмена имени google.com (Yv08)", 19: "Разрез у SNI с перекрытием 1",
		20: "Перекрытие 681 Google TLS", 21: "Перестановка 1,midsld,endhost-1",
		22: "discord.media: перекрытие 652", 101: "Ложный QUIC Google ×1",
		106: "Ложный QUIC Google ×2", 107: "Ложный QUIC default ×2", 206: "STUN ×6", 207: "dbank ×6",
	} {
		if got := recipeName(id, "общая операция"); got != want {
			t.Errorf("recipe %d: %s", id, got)
		}
	}
	for reason := 1; reason <= 12; reason++ {
		ev, ok := parseEvidence(0, fmt.Sprint(reason), "1", "0", "0")
		if !ok || int(ev.Reason) != reason || ev.ReasonText == "" || ev.RecipeName != "Разрез" {
			t.Errorf("reason %d: %+v", reason, ev)
		}
	}
}

func probeLine(epoch uint32, proto, variant int, host string, id, reason, status int, bytes uint64) string {
	return fmt.Sprintf("event=probe-evidence ms=123456 host=%s ip=192.0.2.1 port=443 af=4 proto=%d variant=%d epoch=%d recipe=%d reason=%d status=%d bytes=%d",
		host, proto, variant, epoch, id, reason, status, bytes)
}

func TestProbeEvent(t *testing.T) {
	line := probeLine(42, 17, 2, "rr.googlevideo.com", 101, 2, 404, 4294967296)
	ev, ok := parseEvent(line, 1800000001)
	if !ok || ev.At != 1800000001 || ev.Target != "rr.googlevideo.com" || ev.Kind != "probe-evidence" ||
		ev.Probe.Proto != "QUIC" || ev.Probe.Variant != 2 || ev.Probe.Epoch != 42 ||
		ev.Probe.RecipeName != "Ложный QUIC Google ×1" || ev.Probe.Reason != 2 || ev.Probe.HTTPStatus != 404 || ev.Probe.BodyBytes != 4294967296 {
		t.Fatalf("probe event: %+v", ev)
	}
	b, err := json.Marshal(ev)
	if err != nil || strings.Contains(string(b), "192.0.2.1") || strings.Contains(string(b), "123456") {
		t.Fatalf("leaked internal address/time: %s (%v)", b, err)
	}
	for _, bad := range []string{
		line + " url=https://private.test/?token=secret",
		strings.Replace(line, "host=rr.googlevideo.com", "host=https://private.test/?token=secret", 1),
		strings.Replace(line, "status=404", "status=100", 1),
		strings.Replace(line, "reason=2", "reason=13", 1),
		strings.Replace(line, "variant=2", "variant=0", 1),
		strings.Replace(line, "ip=192.0.2.1", "ip=secret", 1),
		strings.Replace(line, "epoch=42", "epoch=-1", 1),
		strings.Replace(line, "bytes=4294967296", "bytes=-1", 1),
	} {
		if _, ok := parseEvent(bad, 1); ok {
			t.Errorf("accepted %q", bad)
		}
	}
}
func TestEventPrivacy(t *testing.T) {
	var p panel
	for i := 1; i <= 2; i++ {
		ev, ok := parseEvent(probeLine(42, 17, i, "video.example.net", 107, 2, 403, 0), int64(i))
		if !ok {
			t.Fatal("invalid fixture")
		}
		p.remember(ev)
	}
	for i := 0; i < 40; i++ {
		ev, ok := parseEvent("event=confirmed ms=100 host=video.example.net ip=198.51.100.1 port=443 recipe=123", int64(i))
		if !ok {
			t.Fatal(i)
		}
		p.remember(ev)
	}
	_, events, probes := p.snapshot()
	if len(events) != 32 || events[0].At != 39 || events[31].At != 8 {
		t.Fatal(events)
	}
	if len(probes) != 1 || probes[0].At != 2 || probes[0].Probe.Variant != 2 {
		t.Fatal("new unrelated events lost the last probe", probes)
	}
	for _, line := range []string{"event=confirmed ms=1 host=https://x.test/private?key=secret ip=192.0.2.7 port=443 recipe=1", "event=secret ms=1 host=a.test ip=192.0.2.7 port=443 recipe=1", "event=confirmed ms=1 host=a.test ip=192.0.2.7 port=443 recipe=1 client=192.0.2.9"} {
		if _, ok := parseEvent(line, 1); ok {
			t.Fatal(line)
		}
	}
	for _, host := range []string{"", "-", "192.0.2.4", "2001:db8::1"} {
		if target(host) != "Без имени" {
			t.Fatal(host)
		}
	}
}

func callPanel(t *testing.T, dir, cmd, name string, code int) string {
	t.Helper()
	var out bytes.Buffer
	if rc := panelCLI(dir, cmd, name, &out); rc != code || !json.Valid(out.Bytes()) {
		t.Fatalf("rc=%d %s", rc, out.String())
	}
	return strings.TrimSpace(out.String())
}

func requireUnixPanel(t *testing.T) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "check.sock")
	check := func(err error) {
		t.Helper()
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EAFNOSUPPORT) {
			t.Skipf("Unix sockets not available: %v", err)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	l, err := net.Listen("unix", path)
	check(err)
	defer l.Close()
	c, err := net.DialTimeout("unix", path, time.Second)
	check(err)
	c.Close()
}

func TestNotRunning(t *testing.T) {
	requireUnixPanel(t)
	d := t.TempDir()
	if e := os.WriteFile(filepath.Join(d, "old.status.json"), []byte(`{"ready":true,"pid":1}`), 0600); e != nil {
		t.Fatal(e)
	}
	for _, cmd := range []string{"info", "forget"} {
		for _, name := range []string{"old", "direct", "../outside"} {
			got := callPanel(t, d, cmd, name, 1)
			if got != `{"ok":false,"code":"not_running","message":"Выход ReCheck не запущен"}` {
				t.Fatal(got)
			}
		}
	}
}

type fakeEngine struct{ bytes.Buffer }

func (*fakeEngine) SetDeadline(time.Time) error { return nil }

// Exercise the same panel command round trip without network syscalls. The
// lifecycle test also runs these assertions through the real Unix sockets.
func TestPanelRoundTrip(t *testing.T) {
	const epoch, pid = 42, 1234
	d := t.TempDir()
	var cfg config
	cfg.Paths.State = d
	cfg.Paths.Conf = filepath.Join(d, "conf")
	cfg.Output.Name = "adaptive"
	cfg.Output.Keys.Persist = true
	if err := os.Mkdir(cfg.Paths.Conf, 0700); err != nil {
		t.Fatal(err)
	}
	var p panel
	p.setStatus(engineStatus{PID: pid, Ready: true, pathState: pathState{Epoch: epoch, Interface: "lo"}})
	for _, line := range []string{
		"event=confirmed ms=10 host=video.example.net ip=192.0.2.1 port=443 recipe=1",
		probeLine(epoch, 6, 0, "video.example.net", 19, 2, 403, 0),
		probeLine(epoch, 17, 2, "live-only.example.net", 106, 1, 0, 0),
		probeLine(0, 6, 0, "video.example.net", 20, 7, 0, 0),
	} {
		ev, ok := parseEvent(line, time.Now().Unix())
		if !ok {
			t.Fatal(line)
		}
		p.remember(ev)
	}
	checkPanelRoundTrip(t, d, epoch, pid, func(cmd string) string {
		op, reply := "I", "4294967300 3 4294967303 2\n"
		if cmd == "forget" {
			op, reply = "F", "ok\n"
			if err := os.Remove(cfg.checkpoint()); err != nil {
				t.Fatal(err)
			}
		}
		var engine fakeEngine
		v, err := p.handle(strings.NewReader(op), &engine, bufio.NewReader(strings.NewReader(reply)), cfg)
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(v)
		if err != nil || engine.String() != op {
			t.Fatalf("request=%q response=%s err=%v", engine.String(), b, err)
		}
		return string(b)
	})
}

func TestPresetInfo(t *testing.T) {
	var p panel
	p.setStatus(engineStatus{Ready: true})
	cfg := config{}
	cfg.Paths.State = t.TempDir()
	cfg.Output.Name = "example"
	const legacy = `{"name":"split-midsld","ok":2,"total":3,"at":123}`
	const score = `{"name":"direct","ok":0,"total":0,"direct":18,"dead":0,"hosts":18,"at":123,"no_bypass":true}`
	const cdn = `{"name":"fake-md5+split","ok":2,"total":3,"direct":32,"dead":1,"hosts":36,"at":124,"no_bypass":false,"freeze_checked":true}`
	const pending = `{"name":null,"ok":0,"total":0,"direct":0,"dead":0,"hosts":0,"at":0,"no_bypass":false,"freeze_checked":false}`
	for _, tc := range []struct{ name, presets string }{
		{"с пробелами", `{"sites":` + legacy + `, "youtube":` + score + `, "quic":null, "running":false, "phase":"idle"}`},
		{"0.3.3", `{"sites":` + legacy + `,"youtube":{"name":"direct","ok":3,"total":3,"at":123},"quic":{"sites":{"name":"quic-split","ok":1,"total":3,"at":123}},"running":false,"phase":"idle"}`},
		{"0.3.4", `{"sites":` + score + `,"cdn":` + cdn + `,"youtube":` + score + `,"quic":{"sites":` + score + `,"youtube":` + score + `},"running":false,"phase":"idle"}`},
		{"0.3.4 CDN pending", `{"sites":` + score + `,"cdn":` + pending + `,"youtube":` + score + `,"quic":null,"running":true,"phase":"dns"}`},
		{"0.3.5", `{"sites":` + strings.Replace(score, `"hosts":18`, `"hosts":18,"unresolved":0`, 1) +
			`,"cdn":` + strings.Replace(cdn, `"hosts":36`, `"hosts":36,"unresolved":4`, 1) +
			`,"youtube":` + score + `,"quic":null,"running":false,"phase":"idle"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			line := "0 0 0 0 " + tc.presets + "\n"
			v, ok := p.reply('I', line, cfg).(info)
			if !ok || v.Presets == nil {
				t.Fatal("нет результата подбора")
			}
			b, err := json.Marshal(v.Presets)
			if err != nil {
				t.Fatal(err)
			}
			var got, want map[string]any
			if err := json.Unmarshal(b, &got); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(tc.presets), &want); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("got %s\nwant %s", b, tc.presets)
			}
		})
	}
}

func checkPanelRoundTrip(t *testing.T, d string, epoch uint32, pid int, call func(string) string) {
	t.Helper()
	got := call("info")
	if !strings.Contains(got, `"sites":[]`) || !strings.Contains(got, `"saved_at":null`) ||
		!strings.Contains(got, `"probes":2`) || !strings.Contains(got, `"target":"live-only.example.net"`) {
		t.Fatal(got)
	}
	cp := filepath.Join(d, "conf", "adaptive.checkpoint")
	if err := os.WriteFile(cp, []byte("unknown checkpoint\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got = call("info"); !strings.Contains(got, `"sites":[]`) || !strings.Contains(got, `"saved_at":null`) ||
		!strings.Contains(got, `"probes":2`) {
		t.Fatal(got)
	}
	now := time.Now().Unix()
	data := dpi9Entry(epoch, "video.example.net", "192.0.2.1", 6, 0, 1, "18 1 3 1 8 2 0",
		(now-60)*1000, (now+120)*1000, emptyHistory+fmt.Sprintf(" 11 18 206 65536 %d", (now+30)*1000))
	for _, path := range []string{cp, filepath.Join(d, "adaptive.checkpoint"), filepath.Join(d, "conf", "other.checkpoint")} {
		if e := os.WriteFile(path, []byte(fmt.Sprintf("DPI9 %d\n%s", (now-120)*1000, data)), 0600); e != nil {
			t.Fatal(e)
		}
	}
	got = call("info")
	var v info
	if e := json.Unmarshal([]byte(got), &v); e != nil {
		t.Fatal(e)
	}
	if v.Output != "adaptive" || v.PID != pid || !v.Ready || v.Epoch != epoch || v.Interface != "lo" ||
		v.Counters != (counters{4294967300, 3, 4294967303, 2}) || v.CountersAt < now || v.SavedAt == nil || *v.SavedAt != now-120 ||
		len(v.Sites) != 1 || len(v.Events) != 3 || v.Events[0].Target != "live-only.example.net" || v.Events[2].Kind != "confirmed" {
		t.Fatal(got)
	}
	s := v.Sites[0]
	if s.Target != "video.example.net" || s.Proto != "TCP" || s.Addresses != 1 || s.State != "confirmed" ||
		s.Recipe != "Ложный хост" || s.Until != now+120 ||
		s.Stage != "confirmed" || s.RecipeID != 18 || s.RecipeName != "Подмена имени google.com (Yv08)" ||
		s.ActiveUntil != now-60 || s.RetainedUntil != now+120 ||
		s.SavedProbe == nil || s.SavedProbe.BodyBytes != 65536 || s.SavedProbe.HTTPStatus != 206 ||
		s.LiveProbe == nil || s.LiveProbe.At <= *v.SavedAt || s.LiveProbe.At > v.CountersAt ||
		s.LiveProbe.RecipeID != 19 || s.LiveProbe.Stage != "unfit_test" ||
		s.LiveProbe.Reason != 2 || s.LiveProbe.HTTPStatus != 403 ||
		strings.Contains(got, "secret") || strings.Contains(got, "192.0.2.1") {
		t.Fatal(got)
	}
	if got = call("forget"); got != `{"ok":true}` {
		t.Fatal(got)
	}
	got = call("info")
	if !strings.Contains(got, `"sites":[],"events":[],"saved_at":null`) || !strings.Contains(got, fmt.Sprintf(`"pid":%d,`, pid)) {
		t.Fatal(got)
	}
	for _, p := range []string{cp, filepath.Join(d, "adaptive.checkpoint")} {
		if _, e := os.Stat(p); !os.IsNotExist(e) {
			t.Fatal(p, e)
		}
	}
	if _, e := os.Stat(filepath.Join(d, "conf", "other.checkpoint")); e != nil {
		t.Fatal(e)
	}
}

func TestEqualRank(t *testing.T) {
	path := filepath.Join(t.TempDir(), "checkpoint")
	const now = 1800000000000
	const host = "video.example.net"
	// При одинаковом ранге выбирается запись с более свежим подтверждением.
	a := dpi9Entry(42, host, "192.0.2.1", 6, 0, 1, "1 1 0 1 0 0 0", now+1000, now+2000, emptyHistory+" 11 1 200 65536 1800000010000")
	b := dpi9Entry(42, host, "192.0.2.2", 6, 0, 1, "2 1 1 1 0 0 0", now+3000, now+4000, emptyHistory+" 11 2 200 65536 1800000020000")
	for _, body := range []string{a + b, b + a} {
		if err := os.WriteFile(path, []byte("DPI9 1800000000000\n"+body), 0600); err != nil {
			t.Fatal(err)
		}
		rows, _, err := readSites(path, 42, time.UnixMilli(now))
		if err != nil || len(rows) != 1 || rows[0].RecipeID != 2 || rows[0].Recipe != "Перестановка" || rows[0].RecipeName != rows[0].Recipe {
			t.Fatalf("несогласованные поля: %+v (%v)", rows, err)
		}
	}
}
