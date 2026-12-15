// Проверяем профиль Device в обе стороны без сети. Новые ключи на каждый
// прогон, подписи и упаковка каталога принадлежат эталонной библиотеке Go.
package main

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/invite"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/xlink"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}
func run(body string, fail bool, args ...string) []byte {
	cmd := exec.Command(os.Args[1], args...)
	cmd.Stdin = strings.NewReader(body)
	var diag bytes.Buffer
	cmd.Stderr = &diag
	b, err := cmd.Output()
	if (err != nil) != fail {
		panic(fmt.Sprintf("%s, ошибка %v, %s", args[0], err, diag.String()))
	}
	return b
}
func profile(count int) {
	tmp, err := os.MkdirTemp("", "xsprofile")
	check(err)
	defer os.RemoveAll(tmp)
	root, sk, err := ed25519.GenerateKey(rand.Reader)
	check(err)
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	check(err)
	now := time.Now()
	start, end := uint64(now.Unix()-60), uint64(now.Unix()+3600)
	cert, err := (provider.Cert{Role: provider.Device, Rights: 31, Key: [32]byte(key.PublicKey().Bytes()), Start: start, End: end}).Sign(sk)
	check(err)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, root, sk)
	check(err)
	d := xlink.Directory{Start: start, End: end, Serial: 7, SNI: []string{"test.example"}, CAHash: sha256.Sum256(der), Pool: netip.MustParsePrefix("10.77.0.0/16")}
	for i := 0; i < count; i++ {
		n := xlink.Node{Name: fmt.Sprintf("n%d.test.xst", i), Addr: netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", 443+i)), Modes: 3, Country: "DE", Load: 80, DisplayName: "Берлин"}
		if i == 1 {
			n.Country = "FR"
			n.DisplayName = "Париж"
		}
		if i > 1 {
			n.DisplayName = strings.Repeat("🌍", 48)
		}
		rand.Read(n.Key[:])
		d.Nodes = append(d.Nodes, n)
	}
	d.Main = d.Nodes[0].Key
	nodes, err := d.Sign(sk)
	check(err)
	b64 := base64.StdEncoding.EncodeToString
	raw := fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.77.0.2/16
# XToken Дом
# XNodes64 %s
ProviderRoot = %s
Certificate = %x
SNI = test.example
TLSName = @node
TLSCA = %s
Transport = auto
ReceiveKbps = 51200
TrafficClass = udp/444/xlossless
TrafficClass = tcp/443/bulk
[Peer]
PublicKey = %s
Endpoint = n0.test.xst
AllowedIPs = 0.0.0.0/0
`, b64(key.Bytes()), b64(nodes), b64(root), cert, b64(der), b64(d.Main[:]))
	_, _, err = conf.Parse([]byte(raw), conf.RoleSpoke)
	check(err)
	link, err := invite.Seal(invite.Device, []byte(raw), "")
	check(err)
	file := tmp + "/home"
	run(link, false, "xsteer-bootstrap", file)
	run(link, true, "xsteer-bootstrap", file)
	st, err := os.Stat(file)
	check(err)
	if st.Mode().Perm() != 0600 {
		panic("права профиля")
	}
	out := run("", false, "xsteer-status", file)
	var status map[string]any
	check(json.Unmarshal(out, &status))
	if status["node"] != d.Nodes[0].Name || status["token_label"] != "Дом" || status["device_until"] != float64(end) || bytes.Contains(out, []byte(b64(key.Bytes()))) {
		panic("статус")
	}
	list := run("", false, "xsteer-nodes", file)
	if bytes.Count(list, []byte("\n")) != count || !bytes.Contains(list, []byte("Париж")) {
		panic("каталог")
	}
	run("", true, "xsteer-select", file, "ZZ", file+".bad")
	run("", false, "xsteer-select", file, "FR", file+".fr")
	back := run("", false, "xsteer-link", file+".fr")
	kind, b, err := invite.Open(strings.TrimSpace(string(back)), "")
	check(err)
	c, s, err := conf.Parse(b, conf.RoleSpoke)
	check(err)
	if kind != invite.Device || !bytes.Equal(c.SignedNodes, nodes) || c.Peers[0].Pub != d.Nodes[1].Key || !bytes.Equal(s.Priv[:], key.Bytes()) || c.ReceiveKbps != 51200 || len(c.Traffic) != 2 || c.Traffic[1].String() != "tcp/443/bulk" {
		panic("обратное чтение профиля")
	}
	if count == 2 && len(os.Args) > 2 {
		// Для старого XSN4 с единственным IP обе стороны вычисляют имя из корня.
		legacy := d
		legacy.Serial = 0
		legacy.Main = [32]byte{}
		legacy.Nodes = []xlink.Node{d.Nodes[0]}
		legacy.Nodes[0].DisplayName = ""
		legacy.Nodes[0].Country = ""
		legacy.SNI = []string{"a.example"}
		old, err := legacy.Sign(sk)
		check(err)
		copy(old[59:], "127.0.0.1")
		copy(old[len(old)-64:], ed25519.Sign(sk, old[:len(old)-64]))
		oldText := strings.Replace(strings.Replace(raw, b64(nodes), b64(old), 1), "test.example", "127.0.0.1", 1)
		parsed, _, err := conf.Parse([]byte(oldText), conf.RoleSpoke)
		check(err)
		check(os.WriteFile(file+".old", []byte(oldText), 0600))
		encoded := run("", false, "xsteer-link", file+".old")
		_, payload, err := invite.Open(strings.TrimSpace(string(encoded)), "")
		check(err)
		if !bytes.Contains(payload, []byte("SNI = "+parsed.SNI+"\n")) {
			panic("имя старого XSN4")
		}
		_, _, err = conf.Parse(payload, conf.RoleSpoke)
		check(err)
		fmt.Println("Рабочее имя XSN4 из корня совпало с Go")

		if len(os.Args) > 3 {
			guest(tmp+"/guest", root, der, nodes)
		}
		hub, err := ecdh.X25519().GenerateKey(rand.Reader)
		check(err)
		chain, err := (provider.Cert{Role: provider.Hub, Rights: 31, Key: [32]byte(hub.PublicKey().Bytes()), Start: start, End: end}).Sign(sk)
		check(err)
		cfg := func(priv, pub, chain []byte, addr, extra string) []byte {
			return []byte(fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = %s/24
ProviderRoot = %s
Certificate = %x
TLSMode = legacy
Transport = tcp
%s
`, b64(priv), addr, b64(root), chain, extra+"[Peer]\nPublicKey = "+b64(pub)+"\nAllowedIPs = 10.77.0.0/24"))
		}
		a := cfg(key.Bytes(), hub.PublicKey().Bytes(), cert, "10.77.0.1", "")
		a = append(a, []byte("Endpoint = 127.0.0.1:443\n")...)
		b := cfg(hub.Bytes(), key.PublicKey().Bytes(), chain, "10.77.0.2", "ListenPort = 443\n")
		check(os.WriteFile(file+".client", a, 0600))
		check(os.WriteFile(file+".hub", b, 0600))
		cmd := exec.Command(os.Args[2], file+".client", file+".hub")
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		check(cmd.Run())
	}
	if len(os.Args) > 2 {
		// Смена корня, подпись отзыва через промежуточный ключ и смена IP.
		next, nsk, err := ed25519.GenerateKey(rand.Reader)
		check(err)
		cross, err := (provider.Cert{Role: provider.Cross, Name: "test", Key: [32]byte(next), Rights: 31, Start: start, End: end}).Sign(sk)
		check(err)
		issuer, isk, err := ed25519.GenerateKey(rand.Reader)
		check(err)
		parent, err := (provider.Cert{Role: provider.Intermediate, Name: "test", Key: [32]byte(issuer), Rights: 31, Start: start, End: end + 1800}).Sign(nsk)
		check(err)
		leaf, err := (provider.Cert{Role: provider.Device, Rights: 31, Key: [32]byte(key.PublicKey().Bytes()), Start: start, End: end + 900}).Sign(isk)
		check(err)
		d.Serial++
		d.Nodes[0].Addr = netip.MustParseAddrPort("127.0.0.2:443")
		directory, err := d.Sign(nsk)
		check(err)
		crl := provider.Revocations{Stamp: uint64(now.Unix()), Revision: 123}
		for i := 0; i < 256; i++ {
			var id [32]byte
			rand.Read(id[:])
			crl.Entries = append(crl.Entries, provider.Revocation{Key: id, Until: end})
		}
		crl.Entries = append(crl.Entries, provider.Revocation{Key: d.Nodes[1].Key, Until: end})
		// Издатель списка отличается от издателя удостоверения. Так тест
		// запрета проверяет именно XSR2, даже при годной цепочке клиента.
		crlPub, crlKey, err := ed25519.GenerateKey(rand.Reader)
		check(err)
		crlCA, err := (provider.Cert{Role: provider.Intermediate, Name: "test", Key: [32]byte(crlPub), Rights: 31, Start: start, End: end + 1800}).Sign(nsk)
		check(err)
		revoked, err := crl.Sign(crlKey, crlCA)
		check(err)
		original, secret, err := conf.Parse([]byte(raw), conf.RoleSpoke)
		check(err)
		defer secret.Wipe()
		u := conf.Credentials{Cross: cross, Chain: cert, Nodes: directory}
		if _, e := original.WithCredentials(u, secret.Priv); e == nil {
			panic("при переходе принят старый сертификат устройства")
		}
		check(os.WriteFile(file+".stale", xlink.EncodeUpdate(cross, cert, directory, revoked), 0600))
		u.Chain = append(bytes.Clone(parent), leaf...)
		rotated, err := original.WithCredentials(u, secret.Priv)
		check(err)
		rotated.Trust.PreviousUntil = 0
		_, err = rotated.Trust.Local(secret.Priv, false, provider.Tun, uint64(time.Now().Unix()))
		check(err)
		update := xlink.EncodeUpdate(cross, u.Chain, directory, revoked)
		check(os.WriteFile(file+".update", update, 0600))
		var parts []byte
		for i := 0; i*8000 < len(directory); i++ {
			b := xlink.Fragment(directory, uint32(i))
			parts = append(parts, byte(len(b)>>8), byte(len(b)))
			parts = append(parts, b...)
		}
		check(os.WriteFile(file+".parts", parts, 0600))
		cmd := exec.Command(os.Args[2], file, file+".update", file+".parts", file+".stale")
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		check(cmd.Run())
		local := tmp + "/revoked"
		check(os.WriteFile(local, []byte(b64(d.Nodes[1].Key[:])+"\n"), 0600))
		check(os.WriteFile(file+".local", []byte(strings.Replace(raw, "[Interface]", "[Interface]\nRevokedFile = "+local, 1)), 0600))
		run("", true, "xsteer-select", file+".local", "FR", file+".denied")
		check(os.WriteFile(local, []byte("испорчено"), 0600))
		run("", true, "xsteer-status", file+".local")
	}
	original := b64(nodes)
	nodes[len(nodes)-1] ^= 1
	bad := strings.Replace(raw, original, b64(nodes), 1)
	link, err = invite.Seal(invite.Device, []byte(bad), "")
	check(err)
	run(link, true, "xsteer-bootstrap", file+".bad")
	fmt.Printf("XSN5, нод %d, профиль %d байт, Go → C → Go, подмена отклонена\n", count, len(raw))
}
func main() {
	profile(2)
	profile(20)
	profile(256)
	if len(os.Args) > 3 {
		fdChain()
	}
}

// HTTPS поверх пары без IP. В ответе XSB3 выдаём гостю подписанный каталог
// без сертификата устройства. Выдачу после одобрения проверяет сетевой стенд.
type localConn struct{ *os.File }

func (localConn) LocalAddr() net.Addr    { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443} }
func (c localConn) RemoteAddr() net.Addr { return c.LocalAddr() }
func guest(path string, root, der, nodes []byte) {
	sk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	leaf, err := x509.CreateCertificate(rand.Reader, cert, cert, &sk.PublicKey, sk)
	check(err)
	target := invite.Target{Name: "n0.test.xst", Address: netip.MustParseAddrPort("127.0.0.1:443"), Root: [32]byte(root), Pin: sha256.Sum256(leaf)}
	rand.Read(target.Token[:])
	link, err := target.Link(invite.Bootstrap, "")
	check(err)
	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	check(err)
	for _, fd := range pair {
		syscall.CloseOnExec(fd)
	}
	check(syscall.SetNonblock(pair[0], true))
	parent := os.NewFile(uintptr(pair[0]), "go")
	defer parent.Close()
	check(parent.SetDeadline(time.Now().Add(10 * time.Second)))
	child := os.NewFile(uintptr(pair[1]), "steer")
	cmd := exec.Command(os.Args[3], "guest", path)
	cmd.Env = append(os.Environ(), "XS_GUEST=1")
	cmd.ExtraFiles = []*os.File{child}
	cmd.Stdin = strings.NewReader(link)
	cmd.Stderr = os.Stderr
	check(cmd.Start())
	child.Close()
	server := tls.Server(localConn{parent}, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leaf}, PrivateKey: sk}}, MinVersion: tls.VersionTLS13})
	req, err := http.ReadRequest(bufio.NewReader(server))
	check(err)
	b, err := io.ReadAll(req.Body)
	check(err)
	req.Body.Close()
	if req.Method != "POST" || req.URL.Path != "/v2/bootstrap" || len(b) != 64 || !bytes.Equal(b[:32], target.Token[:]) {
		panic("запрос настроек")
	}
	response := append([]byte("XSB3"), root...)
	response = append(response, 0xf0, 0, 0, 0, byte(len(der)>>8), byte(len(der)))
	response = append(response, der...)
	response = append(response, nodes...)
	_, err = fmt.Fprintf(server, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(response))
	check(err)
	_, err = server.Write(response)
	check(err)
	server.Close()
	check(cmd.Wait())
	raw, err := os.ReadFile(path)
	check(err)
	c, s, err := conf.Parse(raw, conf.RoleSpoke)
	check(err)
	priv, err := ecdh.X25519().NewPrivateKey(s.Priv[:])
	check(err)
	if len(c.Trust.Chain) != 0 || !bytes.Equal(c.SignedNodes, nodes) || !bytes.Equal(priv.PublicKey().Bytes(), b[32:]) {
		panic("гостевой профиль")
	}
	fmt.Println("Гостевые настройки по HTTPS с закреплением, XSB3, Go → C → Go")
}
