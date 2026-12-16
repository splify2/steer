// Демон --supervise и два процесса xsteer. Подменены только границы ОС
// (xsrouter.c). Профиль, TLS, Noise, Upgrade и проверка каталога настоящие.
package main

import (
	"bufio"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func routerChain(cfg *tls.Config, src *[2]fdHub, profile string, updates [][]byte) {
	dir := os.Getenv("XS_ROUTER")
	check(os.Mkdir(dir+"/state", 0700))
	spec := fmt.Sprintf(`version: 2
outputs:
  main: {kind: xsteer, conf: %[1]s/home}
  backup: {kind: xsteer, conf: %[1]s/home}
  old: {kind: xsteer, conf: %[1]s/home}
  offline: {kind: xsteer, conf: %[1]s/home}
  direct: {kind: direct}
rules: []
`, dir)
	check(os.WriteFile(dir+"/spec.yaml", []byte(spec), 0600))
	check(os.WriteFile(dir+"/home", []byte(profile), 0600))
	cmd := exec.Command(dir+"/steerd", "daemon", "--supervise", "--socket", dir+"/ctl",
		"--spec", dir+"/spec.yaml", "--state-dir", dir+"/state", "--allow-uid", strconv.Itoa(os.Getuid()))
	cmd.Stderr = os.Stderr
	cmd.Env = append(os.Environ(), "STEER_PLUGINS_ROOT="+dir+"/plugins", "STEER_PLUGINS_ETC="+dir+"/etc", "STEER_PLUGIN_SEED="+dir+"/none")
	pair := func(kind int) (*os.File, *os.File) {
		fds, err := syscall.Socketpair(syscall.AF_UNIX, kind|syscall.SOCK_CLOEXEC, 0)
		check(err)
		check(syscall.SetNonblock(fds[0], true))
		return os.NewFile(uintptr(fds[0]), "go"), os.NewFile(uintptr(fds[1]), "steer")
	}
	control, server := pair(syscall.SOCK_SEQPACKET)
	defer control.Close()
	cmd.ExtraFiles = []*os.File{server}
	var hubs [2]fdHub
	for i := range hubs {
		hubs[i].priv, hubs[i].trust, hubs[i].router = src[i].priv, src[i].trust, true
		if src[i].replacement != nil {
			hubs[i].trust.Chain = src[i].replacement
		}
	}
	type dial struct{ PID, Port uint32 }
	calls := make(chan dial, 12)
	hold := make(chan struct{})
	for i := 1; i <= 16; i++ {
		local, remote := pair(syscall.SOCK_STREAM)
		cmd.ExtraFiles = append(cmd.ExtraFiles, remote)
		go func(number int) {
			defer local.Close()
			var d dial
			if err := binary.Read(local, binary.BigEndian, &d); err != nil {
				return
			}
			calls <- d
			if number == 8 {
				<-hold
			}
			var directory [][]byte
			if number >= 10 && number <= 12 {
				directory = updates[number-10 : number-9]
			}
			hubs[d.Port-443].serve(tls.Server(localConn{local}, cfg), directory...)
		}(i)
	}
	check(cmd.Start())
	defer func() { cmd.Process.Signal(syscall.SIGTERM); cmd.Wait() }()
	for _, f := range cmd.ExtraFiles {
		f.Close()
	}
	next := func() dial {
		select {
		case d := <-calls:
			return d
		case <-time.After(5 * time.Second):
			panic("нет подключения xsteer")
		}
	}
	type reply struct {
		V              int
		Cmd            string
		Code           int
		Stdout, Stderr string
	}
	sendAs := func(line string, allowed byte) *os.File {
		client, daemon := pair(syscall.SOCK_STREAM)
		defer daemon.Close()
		check(client.SetDeadline(time.Now().Add(5 * time.Second)))
		_, err := io.WriteString(client, line+"\n")
		check(err)
		check(syscall.Sendmsg(int(control.Fd()), []byte{allowed}, syscall.UnixRights(int(daemon.Fd())), nil, 0))
		return client
	}
	send := func(line string) *os.File { return sendAs(line, 1) }
	refused := func(client *os.File, want string) {
		defer client.Close()
		var r struct{ Error string }
		check(json.NewDecoder(client).Decode(&r))
		if r.Error != want {
			panic("нет отказа " + want)
		}
	}
	read := func(client *os.File, wantError string) map[string]any {
		defer client.Close()
		data, err := bufio.NewReader(client).ReadBytes('\n')
		check(err)
		var r reply
		check(json.Unmarshal(data, &r))
		if r.V != 1 || (r.Cmd != "xsteer-path" && r.Cmd != "helper") {
			panic(string(data))
		}
		if wantError != "" {
			if r.Code != 1 || r.Stdout != "" || !strings.Contains(r.Stderr, wantError) {
				panic(string(data))
			}
			return nil
		}
		if r.Code != 0 || r.Stderr != "" {
			panic(string(data))
		}
		var out map[string]any
		check(json.Unmarshal([]byte(r.Stdout), &out))
		return out
	}
	waitHelper := func(name, field string, want bool) {
		for range 100 {
			r := read(send("helper "+name), "")
			if r["restarts"] != float64(0) {
				panic("перезапуск " + name)
			}
			if r[field] == want {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		panic("не дождались " + field + " у " + name)
	}
	ready := func(name string) { waitHelper(name, "up", true) }
	a, b := next(), next()
	if a.PID == b.PID || a.Port != 443 || b.Port != 443 {
		panic("неверные начальные пути")
	}
	ready("main")
	ready("backup")
	ready("old")
	waitHelper("offline", "running", false) // отказ первого соединения останавливает и обработчик IPC
	refused(sendAs("xsteer-path main FR", 0), "denied")
	for _, line := range []string{"xsteer-path", "xsteer-path main FR DE", "xsteer-path main --auto", "xsteer-path main ../file", "xsteer-path main FR\x00tail", "xsteer-path main " + strings.Repeat("x", 254)} {
		refused(send(line), "bad-request")
	}
	read(send("xsteer-path missing"), "нет в спеке")
	read(send("xsteer-path direct"), "kind=xsteer")
	read(send("xsteer-path old"), "с поддержкой xsteer-path")
	read(send("xsteer-path offline"), "нет работающего клиента")
	read(send("xsteer-path main ZZ"), "подписанном каталоге")
	read(send("xsteer-path main absent.test.xst"), "подписанном каталоге")
	check(os.WriteFile(dir+"/spec.yaml", []byte(spec+"\n"), 0600))
	read(send("xsteer-path main"), "примените спеку")
	check(os.WriteFile(dir+"/spec.yaml", []byte(spec), 0600))
	var pid uint32
	path := func(choice, node, country string, port uint32) {
		r := read(send("xsteer-path main"+choice), "")
		d := next()
		if pid == 0 {
			pid = d.PID
		}
		if (pid != a.PID && pid != b.PID) || d.PID != pid || d.Port != port || r["out"] != "main" ||
			r["accepted"] != true || r["node"] != node+".test.xst" || r["country"] != country ||
			r["transport"] != "tcp" || r["rtt_us"].(float64) <= 0 ||
			r["pinned"] != strings.HasSuffix(choice, ".xst") ||
			(strings.HasSuffix(choice, ".xst") && r["last_switch_reason"] != "manual") {
			panic(fmt.Sprint(r, d))
		}
	}
	path("", "home", "DE", 443)
	path(" DE", "home", "DE", 443)
	path(" auto", "home", "DE", 443)
	path(" paris.test.xst", "paris", "FR", 444)
	var state struct {
		Switches []struct{ Reason string }
		Pinned   bool
	}
	data, err := os.ReadFile(dir + "/state/plugin/xsteer/main.status.json")
	check(err)
	check(json.Unmarshal(data, &state))
	if !state.Pinned || len(state.Switches) != 1 || state.Switches[0].Reason != "manual" {
		panic("история выхода")
	}
	status, err := exec.Command(dir+"/plugins/xsteer/bin/xsteer", "xsteer-status", dir+"/home", "--state-dir", dir+"/state").Output()
	check(err)
	if !strings.Contains(string(status), `"last_switch_reason":"manual"`) {
		panic(string(status))
	}
	read(send("xsteer-path main DE"), "не удалось подключиться") // шестое подключение отклонено
	path(" FR", "paris", "FR", 444)
	// Восьмое рукопожатие задержано до тайм-аута. Чтение helper доступно,
	// следующая запись дождётся очереди и получит собственный результат.
	slow := send("xsteer-path main home.test.xst")
	if d := next(); d.PID != pid || d.Port != 443 {
		panic("чужой выход")
	}
	queued := send("xsteer-path main FR")
	ready("backup")
	read(slow, "истёк срок ожидания")
	close(hold)
	r := read(queued, "")
	if d := next(); d.PID != pid || d.Port != 444 || r["country"] != "FR" {
		panic("запоздалый ответ")
	}
	path(" home.test.xst", "home", "DE", 443)
	ready("main")
	ready("backup")
	for name, want := range map[string]string{"spec.yaml": spec, "home": profile} {
		got, err := os.ReadFile(dir + "/" + name)
		check(err)
		if string(got) != want {
			panic("изменён " + name)
		}
	}
	waitState := func(up, pinned bool, reason string) {
		for range 250 {
			var snapshot struct {
				Up, Pinned bool
				Reason     string `json:"last_switch_reason"`
			}
			data, err := os.ReadFile(dir + "/state/plugin/xsteer/main.status.json")
			check(err)
			check(json.Unmarshal(data, &snapshot))
			if snapshot.Up == up && snapshot.Pinned == pinned && snapshot.Reason == reason {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		panic("не дождались состояния " + reason)
	}
	// В XSN5 остался только Париж. Закреплённый home должен отключиться.
	waitState(false, true, "manual")
	select {
	case d := <-calls:
		panic(fmt.Sprint("подмена закреплённого узла ", d))
	default:
	}
	path(" auto", "paris", "FR", 444)
	// Следующий подписанный каталог исключает Париж. В последнем
	// оба узла разрешены, но home перестаёт принимать соединения.
	for i, why := range []string{"removed", "unavailable"} {
		if d := next(); d.PID != pid || d.Port != 443+uint32(i) {
			panic(fmt.Sprint(why, d))
		}
		waitState(true, false, why)
	}
	ready("backup")
	fmt.Println("XSN5: отключение закреплённого узла, removed и unavailable прошли")
	fmt.Println("xsteer-path: два выхода, тот же процесс, имя, страна, auto, отказ и тайм-аут прошли")
}
