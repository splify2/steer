// SPDX-License-Identifier: GPL-3.0-only
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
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
		got, saved, e := readSites(path, 42)
		want := []site{{"video.example.net", "TCP", 2, "Разрез", "confirmed", 1900000100}, {"video.example.net", "QUIC", 1, "Разрез", "trial", 1900000100}, {"Без имени", "UDP", 1, "", "none", 1900000100}}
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
	got, _, e := readSites(path, 42)
	if e != nil || len(got) != 64 || got[0].Addresses != 2 {
		t.Fatal(got, e)
	}
}
func TestEventPrivacy(t *testing.T) {
	var p panel
	for i := 0; i < 40; i++ {
		ev, ok := parseEvent("event=confirmed ms=100 host=video.example.net ip=198.51.100.1 port=443 recipe=123", int64(i))
		if !ok {
			t.Fatal(i)
		}
		p.remember(ev)
	}
	_, events := p.snapshot()
	if len(events) != 32 || events[0].At != 39 || events[31].At != 8 {
		t.Fatal(events)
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
func TestNotRunning(t *testing.T) {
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

// Exercise the real child descriptor, helper socket, status + event ingestion,
// checkpoint location, and the same CLI functions invoked by the manifest.
func checkLivePanel(t *testing.T, d string, epoch uint32, pid int) {
	t.Helper()
	cp := filepath.Join(d, "conf", "adaptive.checkpoint")
	data := entry(epoch, "video.example.net", "192.0.2.1", 6, 0, 1, "1 1 0 1 0 0 0")
	for _, path := range []string{cp, filepath.Join(d, "adaptive.checkpoint"), filepath.Join(d, "conf", "other.checkpoint")} {
		if e := os.WriteFile(path, []byte("DPI8 1800000000123\n"+data), 0600); e != nil {
			t.Fatal(e)
		}
	}
	got := callPanel(t, d, "info", "adaptive", 0)
	var v info
	if e := json.Unmarshal([]byte(got), &v); e != nil {
		t.Fatal(e)
	}
	if len(v.Sites) != 1 || len(v.Events) != 1 || v.Events[0].Kind != "confirmed" || v.Events[0].At <= 0 || v.Events[0].At > time.Now().Unix() {
		t.Fatal(got)
	}
	want := fmt.Sprintf(`{"output":"adaptive","pid":%d,"ready":true,"epoch":%d,"interface":"lo","counters":{"prefix_packets":4294967300,"watch_packets":3,"verdicts":4294967303,"probes":2},"sites":[{"target":"video.example.net","proto":"TCP","addresses":1,"recipe":"Разрез","state":"confirmed","until":1900000100}],"events":[{"at":%d,"target":"video.example.net","kind":"confirmed","text":"Обход подтверждён"}],"saved_at":1800000000}`, pid, epoch, v.Events[0].At)
	if got != want {
		t.Fatalf("unexpected public fields: %s", got)
	}
	if got = callPanel(t, d, "forget", "adaptive", 0); got != `{"ok":true}` {
		t.Fatal(got)
	}
	got = callPanel(t, d, "info", "adaptive", 0)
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
