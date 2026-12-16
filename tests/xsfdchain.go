// Проверка живого клиента. Сокеты заменены парами, TLS, Noise, Upgrade,
// ответы xlink, подписи профиля и отзывов формируются библиотеками Go.
package main

import (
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
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/netip"
	"os"
	"os/exec"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/wire"
	"github.com/splify2/xsteer/xlink"
)

type fdHub struct {
	router                      bool
	priv                        [32]byte
	trust                       provider.Trust
	update, revoke              []byte
	updates, tunnels, activated atomic.Int32
	replacement                 []byte
	observed                    [2]chan struct{}
}

func record(s *wire.Stream) []byte {
	h := make([]byte, 5)
	check(s.ReadFull(h))
	b := make([]byte, binary.BigEndian.Uint16(h[3:]))
	check(s.ReadFull(b))
	return append(h, b...)
}

func (h *fdHub) serve(c *tls.Conn, directory ...[]byte) {
	st := wire.NewStream(c)
	hs := noise.HS{Provider: true}
	defer hs.Wipe()
	check(hs.ServerRead(h.priv, record(st), nil))
	hs.ClassFlag = noise.FlagClasses
	hs.ReceiveFlag = noise.FlagReceive
	hs.PathFlag = noise.FlagPath
	if h.replacement != nil && h.tunnels.Load() == 0 {
		hs.PathFlag |= xlink.FlagSwitch // Первый IK в Париже разрешает XSW1, продление — старый формат.
	}
	answer, tx, rx, err := hs.ServerWrite(1439)
	check(err)
	defer tx.Close()
	defer rx.Close()
	check(st.WriteRaw(answer))
	_, err = hs.ServerConfirm(rx, record(st))
	check(err)
	ch := noise.Channel{Mask: provider.Tun | provider.Link}
	trust := h.trust
	if h.replacement != nil && h.tunnels.Load() > 0 {
		trust.Chain = h.replacement
	}
	tx, rx, err = hs.Upgrade(st, tx, rx, trust, true, &ch)
	check(err)
	s := noise.NewSession(st, tx, rx, ch)
	defer s.Close()
	if ch.Mask == provider.Link {
		f, _, err := s.Read()
		check(err)
		if f.Op != 14 {
			panic("запрос XSU2")
		}
		data := h.update
		if seq := h.updates.Add(1); h.revoke != nil {
			// Прежде чем отвечать на XSU2, проверяем настоящий отчёт
			// с XSW1, а перед отзывом — отчёт после продления без флага.
			select {
			case <-h.observed[seq-1]:
			case <-time.After(4 * time.Second):
				panic(fmt.Sprint("нет отчёта после активации ", seq))
			}
			if seq > 1 {
				data = h.revoke
			}
		}
		check(s.Write(34, 0, data))
		s.Read()
		return
	}
	if !ch.Receive || ch.Mode != noise.PathMode {
		panic("нет согласования")
	}
	h.tunnels.Add(1)
	probes := 0
	active := false
	for {
		b, hdr, off, err := st.ReadRecord()
		if err != nil {
			return
		}
		plain, err := rx.Open(b, hdr, off)
		check(err)
		if plain[0] == 1 {
			_, body, err := wire.ParseFrame(plain, 1)
			check(err)
			if !active && wire.MTUValue(body) > 0 {
				active = true
				h.activated.Add(1)
				if h.router && len(directory) == 0 {
					io.Copy(io.Discard, c)
					return
				}
			}
			if wire.ProbeSize(body) > 0 {
				probes++
				if probes > 1 {
					panic("лишняя проба на пути с подтверждёнными отчётами")
				}
			}
			continue
		}
		f, p, err := wire.ParseFrame(plain, 2)
		check(err)
		if h.router {
			// После восстановления двух узлов ждём подтверждения Serial,
			// затем обрываем сокет, чтобы проверить аварийный выбор.
			if f.ID == 2 && binary.BigEndian.Uint64(p[len(p)-12:]) == 10 {
				return
			}
			d := xlink.Delivery{Mode: "bbr"}
			reply := d.Append(xlink.Report{}.Encode())
			// Закреплённому клиенту даём подтвердить исходное состояние.
			if f.ID == 2 && binary.BigEndian.Uint64(p[len(p)-12:]) == 7 ||
				f.ID == 1 && binary.BigEndian.Uint64(p[len(p)-12:]) > 7 {
				reply = append(reply, directory[0]...)
			}
			s.Service = 2
			check(s.Write(8, f.ID, reply))
			continue
		}
		if hs.PathFlag&xlink.FlagSwitch != 0 {
			if len(p) != xlink.ReportSize+44+12+64 {
				panic("нет расширения XSW1")
			}
			e := p[len(p)-68 : len(p)-4]
			if string(e[:4]) != "XSW1" || binary.BigEndian.Uint64(e[4:]) == 0 ||
				e[12] != 0 || e[13] != 5 || binary.BigEndian.Uint16(e[18:]) != 443 ||
				binary.BigEndian.Uint16(e[43:]) != 444 || e[26] != 1 || e[51] != 1 {
				panic("неверное событие ручной смены")
			}
			p = append(p[:len(p)-68], p[len(p)-4:]...)
		}
		if f.Op != 7 || len(p) != xlink.ReportSize+44+12 {
			panic("формат отчёта")
		}
		if h.replacement != nil && f.ID == 1 {
			if hs.PathFlag&xlink.FlagSwitch != 0 {
				close(h.observed[0])
			} else {
				close(h.observed[1])
			}
		}
		r, ok := xlink.DecodeClasses(p[:len(p)-12])
		if !ok || (h.replacement == nil && r.Classes.Bulk != 1) {
			panic("нет bulk")
		}
		want := binary.BigEndian.Uint32(p[len(p)-4:])
		d := xlink.Delivery{Mode: "bbr", Delivered: 30000}
		if f.ID == 2 {
			d.Delivered = 27000
		}
		if h.replacement == nil && f.ID >= 3 {
			if want != 30000 {
				panic("автооценка")
			}
			d = xlink.Delivery{Requested: want, Target: 20000, Delivered: 19000, Mode: "brutal"}
		} else if want != 0 {
			panic("преждевременная заявка")
		}
		s.Service = 2
		check(s.Write(8, f.ID, d.Append(xlink.Report{}.Encode())))
	}
}
func fdChain() {
	tmp, err := os.MkdirTemp("", "xs-fdchain")
	check(err)
	defer os.RemoveAll(tmp)
	root, sk, err := ed25519.GenerateKey(rand.Reader)
	check(err)
	issuer, isk, err := ed25519.GenerateKey(rand.Reader)
	check(err)
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	check(err)
	key := [32]byte(priv.PublicKey().Bytes())
	now := time.Now()
	start, end := uint64(now.Unix()-60), uint64(now.Unix()+3600)
	parent, err := (provider.Cert{Role: provider.Intermediate, Name: "test", Rights: 31, Key: [32]byte(issuer), Start: start, End: end + 1800}).Sign(sk)
	check(err)
	leaf := func(until uint64) []byte {
		b, e := (provider.Cert{Role: provider.Device, Rights: 31, Key: key, Start: start, End: until}).Sign(isk)
		check(e)
		return append(bytes.Clone(parent), b...)
	}
	tlsKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	ca := &x509.Certificate{SerialNumber: big.NewInt(9), DNSNames: []string{"test.example"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, tlsKey.Public(), tlsKey)
	check(err)
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: tlsKey}}, MinVersion: tls.VersionTLS13, NextProtos: []string{"xsteer/2"}}
	d := xlink.Directory{Start: start, End: end, Serial: 7, SNI: []string{"test.example"}, CAHash: sha256.Sum256(der), Pool: netip.MustParsePrefix("10.77.0.0/16")}
	var hubs [2]fdHub
	for i, name := range []string{"home.test.xst", "paris.test.xst"} {
		k, e := ecdh.X25519().GenerateKey(rand.Reader)
		check(e)
		pub := [32]byte(k.PublicKey().Bytes())
		chain, e := (provider.Cert{Role: provider.Hub, Rights: 31, Name: name, Key: pub, Start: start, End: end}).Sign(sk)
		check(e)
		hubs[i].priv = [32]byte(k.Bytes())
		if i == 1 {
			hubs[i].observed = [2]chan struct{}{make(chan struct{}), make(chan struct{})}
			hubs[i].replacement = chain
			chain, e = (provider.Cert{Role: provider.Hub, Rights: 31, Name: name, Key: pub, Start: start, End: uint64(now.Unix() + 45)}).Sign(sk)
			check(e)
		}
		hubs[i].trust = provider.Trust{Root: [32]byte(root), Chain: chain}
		d.Nodes = append(d.Nodes, xlink.Node{Name: name, Key: pub, Addr: netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", 443+i)), Modes: 1, Country: []string{"DE", "FR"}[i]})
	}
	d.Nodes[0].Load = 80 // нагрузка сама по себе не меняет путь в auto
	d.Nodes[1].Rate = 500000
	d.Main = d.Nodes[0].Key
	nodes, err := d.Sign(sk)
	check(err)
	crl := provider.Revocations{Stamp: uint64(now.Unix()), Revision: 123}
	signed, err := crl.Sign(isk, parent)
	check(err)
	old, renewed := leaf(end), leaf(end+900)
	hubs[0].update = xlink.EncodeUpdate(nil, old, nodes, signed)
	hubs[1].update = xlink.EncodeUpdate(nil, renewed, nodes, signed)
	crl.Revision++
	crl.Entries = []provider.Revocation{{Key: key, Until: end}}
	signed, err = crl.Sign(isk, parent)
	check(err)
	hubs[1].revoke = xlink.EncodeUpdate(nil, renewed, nodes, signed)
	enc := base64.StdEncoding.EncodeToString
	raw := fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.77.0.1/16
# XNodes64 %s
ProviderRoot = %s
Certificate = %x
SNI = test.example
TLSName = @node
TLSCA = %s
Transport = tcp
TrafficClass = udp/1025/bulk
[Peer]
PublicKey = %s
Endpoint = home.test.xst
AllowedIPs = 0.0.0.0/0
`, enc(priv.Bytes()), enc(nodes), enc(root), old, enc(der), enc(d.Main[:]))
	check(os.WriteFile(tmp+"/old", []byte(raw), 0600))
	cmd := exec.Command(os.Args[3], "chain", tmp+"/old", tmp+"/new")
	cmd.Env = append(os.Environ(), "XS_CHAIN=1", "XS_CACHE="+tmp)
	cmd.Stderr = os.Stderr
	for range 12 {
		pair, e := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
		check(e)
		check(syscall.SetNonblock(pair[0], true))
		parent := os.NewFile(uintptr(pair[0]), "go")
		child := os.NewFile(uintptr(pair[1]), "steer")
		cmd.ExtraFiles = append(cmd.ExtraFiles, child)
		go func() {
			defer parent.Close()
			var port [2]byte
			if _, err := io.ReadFull(parent, port[:]); err != nil {
				return
			}
			h := &hubs[binary.BigEndian.Uint16(port[:])-443]
			h.serve(tls.Server(localConn{parent}, cfg))
		}()
	}
	check(cmd.Start())
	for _, f := range cmd.ExtraFiles {
		f.Close()
	}
	check(cmd.Wait())
	if hubs[0].tunnels.Load() != 1 || hubs[1].activated.Load() != 2 {
		panic("число подключений при обновлении")
	}
	cached, err := os.ReadFile(fmt.Sprintf("%s/receive-%x.json", tmp, d.Main))
	check(err)
	var history conf.ReceiveHistory
	check(json.Unmarshal(cached, &history))
	if history.Rate(time.Now()) != 30000 {
		panic("история скорости")
	}
	c, k, err := conf.Load(tmp+"/new", conf.RoleSpoke)
	check(err)
	defer k.Wipe()
	if !bytes.Equal(c.Trust.Chain, renewed) || c.Peers[0].Pub != d.Nodes[1].Key || !bytes.Equal(k.Priv[:], priv.Bytes()) {
		panic("сохранён неверный профиль")
	}
	fmt.Println("xs_run_fd: TLS, Delivery, выбор FR, продление и подписанный отзыв устройства прошли")
	var updates [][]byte
	for _, nodes := range [][]xlink.Node{d.Nodes[1:], d.Nodes[:1], d.Nodes} {
		d.Serial++
		next := d
		next.Nodes, next.Main = nodes, nodes[0].Key
		update, err := next.Sign(sk)
		check(err)
		updates = append(updates, update)
	}
	routerChain(cfg, &hubs, raw, updates)
}
