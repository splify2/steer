// SPDX-License-Identifier: GPL-3.0-only
package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestResolverEnv(t *testing.T) {
	var c config
	c.Paths.State = "/run/steer/plugin/recheck"
	c.Paths.SteerState = "/run/steer custom"
	want := []string{"RECHECK_RESOLVE_BIN=/usr/sbin/steer",
		"RECHECK_RESOLVE_SPEC=/etc/steer/spec custom.yaml",
		"RECHECK_RESOLVE_STATE_DIR=/run/steer custom"}
	if got := c.resolverEnv("/etc/steer/spec custom.yaml"); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestOptions(t *testing.T) {
	for _, o := range []options{{Watch: true}, {Cache: 15}, {Resources: []string{"http://invalid/"}}, {Resources: []string{"https://a:0/"}}, {Resources: []string{"https://a/", "https://A:443/test"}}} {
		if o.check() == nil {
			t.Fatalf("accepted %+v", o)
		}
	}
	var c config
	c.Paths.State = "/run/sample"
	c.Paths.Conf = "/etc/sample"
	c.Output.Name = "wan"
	c.Output.Mark = "0x00100000"
	c.Output.Queues = []uint16{4302, 4310}
	c.Output.Keys = options{Watch: true, Resources: []string{"https://example.test/a"}, Cache: 16}
	c.Output.OnFail = "direct"
	if e := c.Output.Keys.check(); e != nil {
		t.Fatal(e)
	}
	for _, mode := range []string{"direct", "drop", "explicit"} {
		c.Output.OnFail = "direct"
		c.Output.Keys.Persist = mode != "direct"
		c.Output.Keys.Strict = mode == "explicit"
		if mode == "drop" {
			c.Output.OnFail = mode
		}
		args, e := c.args("/run/sample/wan")
		if e != nil {
			t.Fatal(e)
		}
		a := strings.Join(args, " ")
		for _, s := range []string{"--queue 4302 --watch-queue 4310", "--probe-route-mark 1074790400", "--watch-active", "--probe-resource https://example.test/a", "--cache-limit 16"} {
			if !strings.Contains(a, s) {
				t.Fatalf("missing %s: %s", s, a)
			}
		}
		if strings.Contains(a, "--strict") != (mode != "direct") || strings.Contains(a, "/etc/sample/wan.checkpoint") != c.Output.Keys.Persist {
			t.Fatal(a)
		}
	}
}

// Run the actual adapter signal/child/status loop in a separate process. Only
// the accounting sysctl, route command and NFQUEUE executable are test doubles.
func TestAdapterChild(t *testing.T) {
	d := os.Getenv("RECHECK_TEST_ROOT")
	if d == "" {
		return
	}
	var c config
	c.Paths.State = d
	c.Paths.Plugin = d
	c.Paths.Conf = filepath.Join(d, "conf")
	c.Paths.SteerState = filepath.Join(d, "core-state")
	c.Output.Keys.Persist = true
	c.Output.Keys.Resources = []string{"https://private.example/path?key=secret"}
	c.Output.Name = "adaptive"
	c.Output.Mark = "0x00100000"
	c.Output.OnFail = "direct"
	c.Output.Keys.Interface = "lo"
	c.Output.Queues = []uint16{4311, 4312}
	if err := run(c, filepath.Join(d, "acct")); err != nil {
		t.Fatal(err)
	}
}

func startAdapter(t *testing.T, d string, stdout io.Writer) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestAdapterChild$")
	cmd.Env = append(os.Environ(), "RECHECK_TEST_ROOT="+d, "PATH="+filepath.Join(d, "bin")+":"+os.Getenv("PATH"),
		"STEER_HELPER_SPEC="+filepath.Join(d, "spec custom.yaml"))
	cmd.Stdout = stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			timer := time.AfterFunc(3*time.Second, func() { cmd.Process.Kill() })
			defer timer.Stop()
			cmd.Process.Signal(syscall.SIGTERM)
			cmd.Wait()
		}
	})
	return cmd
}

func awaitReady(t *testing.T, d string, previous uint32) engineStatus {
	t.Helper()
	for until := time.Now().Add(15 * time.Second); time.Now().Before(until); {
		var s engineStatus
		b, _ := os.ReadFile(filepath.Join(d, "adaptive.status.json"))
		if json.Unmarshal(b, &s) == nil && s.Ready && s.Epoch != previous && s.Interface == "lo" {
			return s
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("нет подтверждённой эпохи")
	return engineStatus{}
}

func TestLifecycle(t *testing.T) {
	if _, err := os.Stat("/etc/init.d/recheck"); !os.IsNotExist(err) {
		t.Skip("standalone service installed")
	}
	requireUnixPanel(t)
	d := t.TempDir()
	bin := filepath.Join(d, "bin")
	if e := os.Mkdir(bin, 0700); e != nil {
		t.Fatal(e)
	}
	write := func(name, text string) {
		t.Helper()
		if e := os.WriteFile(filepath.Join(d, name), []byte(text), 0700); e != nil {
			t.Fatal(e)
		}
	}
	write("acct", "0\n")
	write("route", "default via 192.0.2.1 dev lo expires 20sec\n")
	write("bin/ip", "#!/bin/sh\n[ \"$1\" != -4 ] || cat \"$RECHECK_TEST_ROOT/route\"\n")
	write("bin/steer-dpi-live", `#!/bin/sh
[ "$RECHECK_RESOLVE_BIN" = /usr/sbin/steer ] &&
[ "$RECHECK_RESOLVE_SPEC" = "$RECHECK_TEST_ROOT/spec custom.yaml" ] &&
[ "$RECHECK_RESOLVE_STATE_DIR" = "$RECHECK_TEST_ROOT/core-state" ] || exit 2
trap 'read ep dev < "$RECHECK_TEST_ROOT/adaptive.path"; echo "event=path-changed epoch=$ep interface=$dev"; echo hup >> "$RECHECK_TEST_ROOT/hups"' HUP
while :; do
  op=$(dd bs=1 count=1 <&3 2>/dev/null) || break
  case "$op" in I) echo '4294967300 3 4294967303 2' >&3;; F) rm -f "$RECHECK_TEST_ROOT/conf/adaptive.checkpoint" && echo ok >&3;; *) break;; esac
done &
worker=$!
trap 'kill "$worker" 2>/dev/null; exit 0' TERM
echo 'event=confirmed ms=10 host=video.example.net ip=192.0.2.1 port=443 recipe=1'
echo 'event=confirmed ms=11 host=https://private.example/path?key=secret ip=192.0.2.2 port=443 recipe=1'
read ep dev < "$RECHECK_TEST_ROOT/adaptive.path"
echo "event=probe-evidence ms=12 host=video.example.net ip=192.0.2.1 port=443 af=4 proto=6 variant=0 epoch=$ep recipe=19 reason=2 status=403 bytes=0"
echo "event=probe-evidence ms=13 host=live-only.example.net ip=192.0.2.1 port=443 af=4 proto=17 variant=2 epoch=$ep recipe=106 reason=1 status=0 bytes=0"
echo 'event=probe-evidence ms=14 host=video.example.net ip=192.0.2.1 port=443 af=4 proto=6 variant=0 epoch=0 recipe=20 reason=7 status=0 bytes=0'
for code in 0 0 11 11 111 111; do
  echo "event=probe-io stage=2 errno=$code openssl=0 reason=none headers=0 pending=0 buffered=0"
done
echo 'event=probe-io stage=3 errno=0 openssl=0 reason=none headers=0 pending=0 buffered=0'
echo 'event=probe-io stage=2 errno=0 openssl=1 reason=none headers=0 pending=0 buffered=0'
echo 'event=probe-io stage=2 errno=0 openssl=0 reason=broken pipe'
echo 'event=ready queue=4311'
while :; do sleep .02; done
`)
	var log bytes.Buffer
	cmd := startAdapter(t, d, &log)
	first := awaitReady(t, d, 0)
	checkPanelRoundTrip(t, d, first.Epoch, first.PID, func(cmd string) string {
		return callPanel(t, d, cmd, "adaptive", 0)
	})
	write("route", "default via 192.0.2.1 dev lo expires 10sec\n")
	cmd.Process.Signal(syscall.SIGUSR1)
	time.Sleep(100 * time.Millisecond)
	if _, e := os.Stat(filepath.Join(d, "hups")); !os.IsNotExist(e) {
		t.Fatal("lease refresh restarted path")
	}
	write("route", "default via 192.0.2.2 dev lo\n")
	cmd.Process.Signal(syscall.SIGUSR1)
	second := awaitReady(t, d, first.Epoch)
	if second.PID != first.PID {
		t.Fatal("restarted engine")
	}
	if st, e := os.Stat(filepath.Join(d, "adaptive.path")); e != nil || st.Mode().Perm() != 0600 {
		t.Fatal(st, e)
	}
	cmd.Process.Signal(syscall.SIGTERM)
	if e := cmd.Wait(); e != nil {
		t.Fatal(e)
	}
	for line, want := range map[string]int{
		"stage=2 errno=0 openssl=0 reason=none": 1,
		"stage=2 errno=11 ":                     1,
		"stage=2 errno=111 ":                    2,
		"stage=3 errno=0 ":                      1,
		"openssl=1 reason=none":                 1,
		"reason=broken pipe":                    1,
	} {
		if got := strings.Count(log.String(), line); got != want {
			t.Errorf("строка %q встречается %d раз, ожидалось %d", line, got, want)
		}
	}
	if _, e := os.Stat(filepath.Join(d, "adaptive.status.json")); !os.IsNotExist(e) {
		t.Fatal("status survived exit")
	}
}

// Унаследованный fd 3 можно заменить только с запуском новой пары адаптер — движок.
// Повторный запуск в тесте делает ту же работу, что и супервизор steerd.
func TestPanelTimeout(t *testing.T) {
	if _, err := os.Stat("/etc/init.d/recheck"); !os.IsNotExist(err) {
		t.Skip("установлена самостоятельная служба ReCheck")
	}
	requireUnixPanel(t)
	d := t.TempDir()
	bin := filepath.Join(d, "bin")
	if err := os.Mkdir(bin, 0700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"acct":   "1\n",
		"bin/ip": "#!/bin/sh\nexit 0\n",
		"bin/steer-dpi-live": `#!/bin/sh
echo 'event=ready queue=4311'
op=$(dd bs=1 count=1 <&3 2>/dev/null)
if [ "$op" = F ]; then
    # Начало подтверждения без конца строки. Ждём закрытия канала,
    # а если придёт ещё команда — запоздалый ответ уйдёт уже ей.
    printf ok >&3
    dd bs=1 count=1 <&3 >/dev/null 2>&1
    echo >&3
    exec sleep 30
fi
trap 'exit 0' TERM
echo '17 2 3 4' >&3
while :; do sleep .02; done
`,
	} {
		if err := os.WriteFile(filepath.Join(d, name), []byte(body), 0700); err != nil {
			t.Fatal(err)
		}
	}
	cmd := startAdapter(t, d, nil)
	first := awaitReady(t, d, 0)
	begin := time.Now()
	got := callPanel(t, d, "forget", "adaptive", 1)
	var v result
	if json.Unmarshal([]byte(got), &v) != nil || v.OK || v.Code != "unavailable" ||
		!strings.Contains(v.Message, "не ответил") || time.Since(begin) >= 8*time.Second {
		t.Fatalf("нет своевременного отказа: %s", got)
	}
	timer := time.AfterFunc(4*time.Second, func() { cmd.Process.Kill() })
	err := cmd.Wait()
	if !timer.Stop() || err == nil || syscall.Kill(first.PID, 0) != syscall.ESRCH {
		t.Fatal("зависший движок не остановлен", err)
	}
	startAdapter(t, d, nil)
	second := awaitReady(t, d, 0)
	got = callPanel(t, d, "info", "adaptive", 0)
	var fresh info
	if json.Unmarshal([]byte(got), &fresh) != nil || fresh.PID == first.PID || fresh.PID != second.PID || fresh.Counters.Prefix != 17 {
		t.Fatalf("нет ответа нового движка: %s", got)
	}
}

func TestProbeInterval(t *testing.T) {
	last := make(probeLog)
	start := time.Now()
	line := "event=probe-io stage=3 errno=0 openssl=0 reason=none"
	if !last.allow(line, start) || last.allow(line, start.Add(599*time.Second)) ||
		!last.allow(line, start.Add(600*time.Second)) {
		t.Fatal("нарушен интервал повтора probe-io")
	}
}
