// Проверка с настоящим device.Device из соседнего дерева. В режиме memory
// граница датаграмм проходит через каналы Go, в udp — через loopback.
package main

/*
#include "awgwire.h"
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <assert.h>

typedef struct {
    struct aw_ctx ctx;
    struct awg_conf c;
    struct awg_secrets sec;
    int count, delivered;
    size_t size[16], iplen;
    uint8_t frames[16][2048], ip[2048];
    struct sockaddr_storage ep;
} fixture;
static void capture(void *v, const struct sockaddr_storage *ep, socklen_t sl, const uint8_t *m, size_t n) {
    fixture *f=v;
    assert(f->count<16 && n<=2048);
    memcpy(f->frames[f->count],m,n);
    f->size[f->count++]=n;
}
static void deliver(void *v,const uint8_t *ip,size_t n) {
    fixture *f=v;
    assert(n<=sizeof f->ip);
    memcpy(f->ip,ip,n);
    f->iplen=n;
    f->delivered++;
}
static fixture *setup(const char *text) {
    fixture *f=calloc(1,sizeof *f);
    char err[128];
    assert(!awg_conf_parse(text,strlen(text),&f->c,&f->sec,err,sizeof err));
    f->ep.ss_family=AF_INET;
    f->c.peer[0].ep=f->ep;
    f->c.peer[0].ep_len=sizeof(struct sockaddr_in);
    f->ctx.arg=f;
    f->ctx.send=capture;
    f->ctx.deliver=deliver;
    f->ctx.now=1000;
    assert(!aw_start(&f->ctx,&f->c,&f->sec));
    assert(aw_tick(&f->ctx)==-1 && !f->count);
    return f;
}
static void retry(fixture *f) {
    f->ctx.now=f->ctx.peer[0].retry;
    aw_tick(&f->ctx);
}
static void release(fixture *f) {
    aw_close(&f->ctx);
    awg_conf_free(&f->c);
    awg_secrets_wipe(&f->sec);
    free(f);
}
static void receive(fixture *f,void *b,int n) {
    aw_in(&f->ctx,b,n,&f->ep,sizeof(struct sockaddr_in));
}
static int prepare(void *arg,int fd) {
    ++*(int*)arg;
    return fcntl(fd,F_GETFD)<0;
}
static int run(int tun,int stop,int network,const char *text) {
    int calls=0;
    struct awg_fd_options o={tun,stop,prepare,&calls,NULL,network,1};
    return awg_run_fd(&o,text,strlen(text)) || calls!=2;
}
*/
import "C"
import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn/bindtest"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/curve25519"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

func check(ok bool, why string) {
	if !ok {
		panic(why)
	}
}
func must(err error) {
	if err != nil {
		panic(err)
	}
}
func recv(ch <-chan []byte) []byte {
	select {
	case b := <-ch:
		return b
	case <-time.After(4 * time.Second):
		panic("нет пакета от Go")
	}
}
func ptr(b []byte) unsafe.Pointer { return unsafe.Pointer(&b[0]) }
func test(mode string, version int) {
	a, b, psk, hpk := bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{13}, 32), bytes.Repeat([]byte{11}, 32), bytes.Repeat([]byte{17}, 32)
	ap, e := curve25519.X25519(a, curve25519.Basepoint)
	must(e)
	bp, e := curve25519.X25519(b, curve25519.Basepoint)
	must(e)
	tun := tuntest.NewChannelTUN()
	pair := bindtest.NewChannelBinds()
	var bind conn.Bind = pair[0]
	if mode == "udp" {
		bind = conn.NewDefaultBind()
	}
	dev := device.NewDevice(tun.TUN(), bind, device.NewLogger(device.LogLevelError, "Go: "))
	defer dev.Close()
	enc := base64.StdEncoding.EncodeToString
	extra, goExtra := "", ""
	if version >= 2 {
		extra = "S1=13\nS2=14\nS3=15\nS4=16\nH1=100-199\nH2=200-299\nH3=300-399\nH4=400-499\nJc=2\nJmin=11\nJmax=12\nI1=<b 0xaaff><dz 2><d><ds>\nI5=<rd 3><rc 4><r 2><t>\n"
		goExtra = strings.ToLower(extra)
	}
	if version == 3 {
		extra += "RandomTrailers=true\nContentPaddingAddition=3-9\nHeaderProtectionKey=" + enc(hpk) + "\n"
		goExtra += fmt.Sprintf("random_trailers=true\ncontent_padding_addition=3-9\nheader_protection_key=%x\n", hpk)
	}
	must(dev.IpcSet(fmt.Sprintf("private_key=%x\n%sreplace_peers=true\npublic_key=%x\npreshared_key=%x\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\n", b, goExtra, ap, psk)))
	if mode == "reverse" {
		must(dev.IpcSet(fmt.Sprintf("public_key=%x\nendpoint=127.0.0.1:3\n", ap)))
	}
	must(dev.Up())
	cfg, e := dev.IpcGet()
	must(e)
	var port int
	for _, line := range strings.Split(cfg, "\n") {
		fmt.Sscanf(line, "listen_port=%d", &port)
	}
	check(port > 0, "listen port")
	profile := fmt.Sprintf("[Interface]\nPrivateKey=%s\nAddress=10.0.0.1/32,fd00::1/128\n%s[Peer]\nPublicKey=%s\nPresharedKey=%s\nEndpoint=127.0.0.1:%d\nAllowedIPs=0.0.0.0/0,::/0\n", enc(a), extra, enc(bp), enc(psk), port)
	if version == 3 {
		profile += "RelayKey=" + enc(psk) + "\nRelayPath=00010203ff\n"
	}
	text := C.CString(profile)
	defer C.free(unsafe.Pointer(text))
	ip := tuntest.Ping(netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.0.1"))
	v6 := make([]byte, 61)
	v6[0] = 0x60
	v6[5] = 21
	v6[6] = 59
	v6[8] = 0xfd
	v6[24] = 0xfd
	v6[39] = 1
	if mode == "udp" {
		f, e := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
		must(e)
		defer syscall.Close(f[0])
		defer syscall.Close(f[1])
		must(syscall.SetNonblock(f[0], true))
		stop, wake := make([]int, 2), make([]int, 2)
		must(syscall.Pipe(stop))
		must(syscall.Pipe(wake))
		for _, fd := range append(stop, wake...) {
			defer syscall.Close(fd)
		}
		done := make(chan C.int, 1)
		go func() { done <- C.run(C.int(f[0]), C.int(stop[0]), C.int(wake[0]), text) }()
		for i := 0; i < 2; i++ {
			if i > 0 {
				_, e = syscall.Write(wake[1], []byte{1})
				must(e)
				time.Sleep(50 * time.Millisecond)
			}
			_, e = syscall.Write(f[1], ip)
			must(e)
			check(bytes.Equal(recv(tun.Inbound), ip), "IPv4 udp")
			tun.Outbound <- v6
			buf := make([]byte, 2048)
			n, e := syscall.Read(f[1], buf)
			must(e)
			check(bytes.Equal(buf[:n], v6), "IPv6 udp")
		}
		_, e = syscall.Write(stop[1], []byte{1})
		must(e)
		check(<-done == 0, "fd stop/protect")
	} else {
		f := C.setup(text)
		defer C.release(f)
		reads, _, e := pair[1].Open(0)
		must(e)
		defer pair[1].Close()
		ch := make(chan []byte, 16)
		go func() {
			for {
				b := make([]byte, 2048)
				s := []int{0}
				_, err := reads[1]([][]byte{b}, s, make([]conn.Endpoint, 1))
				if err != nil {
					return
				}
				ch <- b[:s[0]]
			}
		}()
		take := func() [][]byte {
			var out [][]byte
			for j := 0; j < int(f.count); j++ {
				out = append(out, C.GoBytes(unsafe.Pointer(&f.frames[j][0]), C.int(f.size[j])))
			}
			f.count = 0
			return out
		}
		send := func(frames [][]byte) { must(pair[1].Send(frames, bindtest.ChannelEndpoint(4))) }
		input := func(b []byte) { tmp := bytes.Clone(b); C.receive(f, ptr(tmp), C.int(len(tmp))) }
		if mode == "reverse" {
			tun.Outbound <- v6
			if version >= 2 {
				check(bytes.Equal(recv(ch), []byte{0xaa, 0xff, 0, 0}), "CPS Go")
				check(len(recv(ch)) == 13 && len(recv(ch)) == 11 && len(recv(ch)) == 11, "J Go")
			}
			input(recv(ch))
			reply := take()
			check(len(reply) == 1, "ответ C")
			send(reply)
			input(recv(ch))
			check(f.delivered == 1 && bytes.Equal(C.GoBytes(unsafe.Pointer(&f.ip[0]), C.int(f.iplen)), v6), "IPv6 Go → C")
			C.aw_out(&f.ctx, (*C.uint8_t)(ptr(ip)), C.size_t(len(ip)))
			send(take())
			check(bytes.Equal(ip, recv(tun.Inbound)), "IPv4 C → Go")
			fmt.Printf("awg %s v%d: Go → C, ответчик OK\n", mode, version)
			return
		}
		C.aw_out(&f.ctx, (*C.uint8_t)(ptr(ip)), C.size_t(len(ip)))
		frames := take()
		if version >= 2 {
			check(len(frames) == 5 && bytes.Equal(frames[0], []byte{0xaa, 0xff, 0, 0}) && len(frames[1]) == 13 && len(frames[2]) == 11 && len(frames[3]) == 11, "CPS/J")
			msg := bytes.Clone(frames[4])
			if version == 3 {
				cipher, e := chacha20.NewUnauthenticatedCipher(hpk, msg[:12])
				must(e)
				cipher.XORKeyStream(msg[13:161], msg[13:161])
				relay, e := chacha20.NewUnauthenticatedCipher(psk, msg[:12])
				must(e)
				tail := msg[len(msg)-5:]
				relay.XORKeyStream(tail, tail)
				check(bytes.Equal(tail, []byte{0, 1, 2, 3, 255}), "RelayPath")
			}
			h := binary.LittleEndian.Uint32(msg[13:])
			check(h >= 100 && h <= 199, "H1")
		} else {
			check(len(frames) == 1 && len(frames[0]) == 148, "init")
		}
		// Эталон сам создаёт cookie, проверяет MAC1 и доказывает,
		// что на повторе C прислал MAC2 именно для этого адреса.
		unmask := func(packet []byte, pad, n int) []byte {
			msg := bytes.Clone(packet[pad : pad+n])
			if version == 3 {
				cipher, e := chacha20.NewUnauthenticatedCipher(hpk, packet[:12])
				must(e)
				cipher.XORKeyStream(msg, msg)
			}
			return msg
		}
		s1, s3, h3 := 0, 0, uint32(3)
		if version >= 2 {
			s1, s3, h3 = 13, 15, 377
		}
		msg := unmask(frames[len(frames)-1], s1, 148)
		src := []byte{127, 0, 0, 1, 1, 2}
		var checker device.CookieChecker
		checker.Init(device.NoisePublicKey(bp))
		check(checker.CheckMAC1(msg), "MAC1")
		cookie, e := checker.CreateReply(msg, binary.LittleEndian.Uint32(msg[4:]), src, h3)
		must(e)
		var buf bytes.Buffer
		must(binary.Write(&buf, binary.LittleEndian, cookie))
		packet := append(bytes.Repeat([]byte{27}, s3), buf.Bytes()...)
		copy(packet[s3:], unmask(packet, s3, 64))
		input(packet)
		C.retry(f)
		frames = take()
		msg = unmask(frames[len(frames)-1], s1, 148)
		check(checker.CheckMAC1(msg) && checker.CheckMAC2(msg, src), "MAC2")
		send(frames)
		reply := recv(ch)
		bad := bytes.Clone(reply)
		bad[30] ^= 1
		input(bad)
		check(f.count == 0, "поддельный ответ")
		input(reply)
		data := take()
		check(len(data) == 1, "ответ Go не принят")
		send(data)
		check(bytes.Equal(ip, recv(tun.Inbound)), "IPv4")
		tun.Outbound <- v6
		transport := recv(ch)
		bad = bytes.Clone(transport)
		bad[len(bad)-1] ^= 1
		input(bad)
		check(f.delivered == 0, "подмена")
		input(transport)
		input(transport)
		check(f.delivered == 1 && bytes.Equal(C.GoBytes(unsafe.Pointer(&f.ip[0]), C.int(f.iplen)), v6), "IPv6/replay")
	}
	fmt.Printf("awg %s v%d: Go ↔ C IPv4/IPv6 OK\n", mode, version)
}
func main() {
	time.AfterFunc(30*time.Second, func() { panic("таймаут межъязыковой проверки") })
	for _, v := range []int{1, 2, 3} {
		test(os.Args[1], v)
		if os.Args[1] == "memory" {
			test("reverse", v)
		}
	}
}
