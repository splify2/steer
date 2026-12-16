"""Запускаем TestInterop эталона через пару файловых дескрипторов.
Подменяются только соединение и его передача дочернему процессу.
Нет IP-сокетов, UDP-служб и отдельной пробы с новым подключением.
"""
import json
import os
from pathlib import Path
import subprocess
import tempfile

root = Path(os.environ.get("XSTEER_GO", "../xsteer-go")).resolve()
test = root / "hub/interop_test.go"
src = test.read_text().replace('import (', 'import (\n "syscall"\n "crypto/tls"\n "crypto/ecdsa"\n "crypto/elliptic"\n "math/big"\n "crypto/x509"\n "encoding/pem"', 1)
# readLegacyOutput у Go дописывает legacy даже в файл с обычным TLS.
src = src.replace('if !bytes.Contains(b, []byte("TLSMode = legacy")) {',
                  'if !bytes.Contains(b, []byte("TLSName = ")) && !bytes.Contains(b, []byte("TLSMode = legacy")) {')
begin = src.index("var accept func()")
end = src.index("out, _ := cmd.StdoutPipe()", begin)
src = src[:begin] + """
    kind,carrier:=syscall.SOCK_STREAM,"memory"
    if proto=="quic" { kind,carrier=syscall.SOCK_DGRAM,"quic" }
    pair, err := syscall.Socketpair(syscall.AF_UNIX, kind, 0)
    if err != nil { t.Fatal(err) }
    if proto=="quic" {
        if err=syscall.SetNonblock(pair[0],true); err!=nil { t.Fatal(err) }
    }
    parent := os.NewFile(uintptr(pair[0]), "go")
    child := os.NewFile(uintptr(pair[1]), "c")
    syscall.CloseOnExec(pair[0])
    syscall.CloseOnExec(pair[1])
    conn := fileConn{parent}
    defer conn.Close()
    accept := func() (net.Conn, error) { return conn,nil }
    port := 0
    if proto=="quic" {
        port=12346
        transport.TestSocket=memoryPacket{parent}
        if side=="client" {
            l,e:=transport.Listen("127.0.0.1:12346",0)
            if e!=nil { t.Fatal(e) }
            defer l.Close()
            accept=func()(net.Conn,error) {
                fn,e:=l.Accept(ctx)
                if e!=nil {return nil,e}
                return fn(ctx)
            }
        }
    }
    cmd := exec.CommandContext(ctx, bin, append([]string{side,carrier,fmt.Sprint(port),path}, args...)...)
    cmd.ExtraFiles = []*os.File{child}
    if os.Getenv("XS_TEST_FD")!="" {
        r,w,e:=os.Pipe()
        if e!=nil {t.Fatal(e)}
        defer r.Close()
        defer w.Close()
        cmd.ExtraFiles=append(cmd.ExtraFiles,r)
        stopClient=w
    }
    if proto=="tcp" && side=="client" && os.Getenv("XS_TEST_TLS")!="" {
        sk,err:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader)
        if err!=nil {t.Fatal(err)}
        template:=&x509.Certificate{SerialNumber:big.NewInt(1),DNSNames:[]string{"test.example"},
            NotBefore:time.Now().Add(-time.Hour), NotAfter:time.Now().Add(time.Hour),IsCA:true,
            BasicConstraintsValid:true,KeyUsage:x509.KeyUsageDigitalSignature|x509.KeyUsageCertSign}
        der,err:=x509.CreateCertificate(rand.Reader,template,template,sk.Public(),sk)
        if err!=nil {t.Fatal(err)}
        ca:=t.TempDir()+"/ca.pem"
        if err=os.WriteFile(ca,pem.EncodeToMemory(&pem.Block{Type:"CERTIFICATE",Bytes:der}),0600); err!=nil {t.Fatal(err)}
        cmd.Env=append(os.Environ(),"XS_INTEROP_CA="+ca)
        accept=func()(net.Conn,error) {
            srv:=tls.Server(conn,&tls.Config{Certificates:[]tls.Certificate{{Certificate:[][]byte{der},PrivateKey:sk}},
                    MinVersion:tls.VersionTLS13,NextProtos:[]string{"xsteer/2"}})
            if err:=srv.Handshake(); err!=nil {return nil,err}
            if srv.ConnectionState().NegotiatedProtocol!="xsteer/2" || srv.ConnectionState().ServerName!="test.example" {
                t.Fatal("неверные SNI или ALPN")
            }
            return srv,nil
        }
    }
""" + src[end:]
src = src.replace('var runErr error', 'child.Close()\n var runErr error')
src = src.replace("127.0.0.1:12345", "127.0.0.1:12346")
src = src.replace('net.Dial("tcp", addr)', 'accept()')
# Локальное эхо lossless заменено парой в service/lossless.go.
begin = src.index('if side == "client" {', src.index('lossPort := 0'))
end = src.index('resolverPort := 0', begin)
src = src[:begin] + 'lossPort = 5355\n}\n' + src[end:]
# Остановить цикл TUN после доставки пакета и первого отчёта xlink.
src = src.replace('d.packets = append(d.packets, bytes.Clone(b))',
    """d.packets = append(d.packets, bytes.Clone(b))
       if w:=stopClient; w!=nil {time.AfterFunc(2300*time.Millisecond, func(){w.Write([]byte{1})})}""")
src += """
var stopClient *os.File
func (*captureIP) SetMTU(mtu int) error { if mtu<576 || mtu>1439 {return fmt.Errorf("неверный MTU %d",mtu)};return nil }
func (*captureIP) Name() string {return "xsmem0"}
type memoryPacket struct{ *os.File }
func (memoryPacket) LocalAddr() net.Addr { return &net.UDPAddr{IP:net.IPv4(127,0,0,1),Port:12346} }
func (p memoryPacket) WriteTo(b []byte, _ net.Addr) (int,error) { return p.Write(b) }
func (p memoryPacket) ReadFrom(b []byte) (int,net.Addr,error) {
    n,e:=p.Read(b)
    return n,&net.UDPAddr{IP:net.IPv4(127,0,0,1),Port:12345},e
}
type fileConn struct{ *os.File }
func (fileConn) LocalAddr() net.Addr { return &net.TCPAddr{IP:net.IPv4(127,0,0,1),Port:12345} }
func (c fileConn) RemoteAddr() net.Addr { return c.LocalAddr() }
"""
with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp) / 'interop_test.go'
    path.write_text(src)
    overlay = path.with_suffix('.json')
    transport = root / 'transport/quic.go'
    quic = transport.read_text()
    begin = quic.index('lc := net.ListenConfig')
    end = quic.index('cfg := c.cfg',begin)
    quic = quic[:begin] + 'socket := TestSocket\nif socket==nil {return nil,net.ErrClosed}\n' + quic[end:]
    quic = quic.replace('quic.ListenAddr(addr, cfg, config())', 'quic.Listen(TestSocket, cfg, config())')
    qfile = path.with_name('quic.go')
    qfile.write_text(quic + '\nvar TestSocket net.PacketConn\n')
    tls = root / 'transport/tls.go'
    tfile = path.with_name('tls.go')
    tfile.write_text(tls.read_text().replace('return d.DialContext(ctx, "tcp", addr)',
                      'return TestStream, nil') + '\nvar TestStream net.Conn\n')
    if os.environ.get('XS_PERF'):
        tfile.write_text(tfile.read_text().replace('dialer := tls.Dialer{NetDialer: d, Config: c.cfg}\n\treturn dialer.DialContext(ctx, "tcp", addr)',
            'conn:=tls.Client(TestStream,c.cfg); return conn,conn.HandshakeContext(ctx)'))
    live = root / 'hub/interop_run_test.go'
    lfile = path.with_name('interop_run_test.go')
    run = live.read_text().replace('import (', 'import (\n "syscall"\n "github.com/splify2/xsteer/transport"',1)
    run = run.replace('cmd := exec.CommandContext(ctx, bin, "hub", proto, "0", path, "live", "-")', """
            kind,carrier:=syscall.SOCK_STREAM,"memory"
            if proto=="quic" { kind,carrier=syscall.SOCK_DGRAM,"quic" }
            pair,err:=syscall.Socketpair(syscall.AF_UNIX,kind,0)
            if err!=nil {t.Fatal(err)}
            for _,fd:=range pair { syscall.CloseOnExec(fd) }
            if err=syscall.SetNonblock(pair[0],true);err!=nil {t.Fatal(err)}
            parent:=os.NewFile(uintptr(pair[0]),"go")
            defer parent.Close()
            child:=os.NewFile(uintptr(pair[1]),"c")
            defer child.Close()
            transport.TestSocket=nil
            transport.TestStream=fileConn{parent}
            if proto=="quic" {transport.TestSocket=memoryPacket{parent}; transport.TestStream=nil}
            cmd:=exec.CommandContext(ctx,bin,"hub",carrier,"0",path,"live","-")
            cmd.ExtraFiles=[]*os.File{child}
    """).replace('var port int','child.Close()\n var port int')
    lfile.write_text(run)
    overlay.write_text(json.dumps({'Replace': {str(test): str(path), str(transport): str(qfile),
                                               str(tls): str(tfile), str(live): str(lfile)}}))
    if os.environ.get('XS_PERF'):
        perf = path.with_name('steer_perf_test.go')
        perf.write_text(Path("tests/xsperf.go.in").read_text().replace('import (', 'import (\n "syscall"', 1) + """
type perfPacket struct{memoryPacket}
func (perfPacket) LocalAddr() net.Addr {return &net.UDPAddr{IP:net.IPv4(127,0,0,1),Port:12345}}
func (p perfPacket) ReadFrom(b []byte)(int,net.Addr,error){
    n,e:=p.Read(b)
    return n,p.memoryPacket.LocalAddr(),e
}
// Вносим потери только во внешний QUIC, без подмены оценок или решений клиента.
type lossyPacket struct { memoryPacket; in, out int }
func (p *lossyPacket) ReadFrom(b []byte)(int,net.Addr,error){
    for {
        n,a,e:=p.memoryPacket.ReadFrom(b)
        if e!=nil || n<1000 {return n,a,e}
        p.in++
        if p.in%67!=0 {return n,a,e}
    }
}
func (p *lossyPacket) WriteTo(b []byte, a net.Addr)(int,error){
    if len(b)>=1000 {
        p.out++
        if p.out%67==0 {return len(b),nil}
    }
    return p.memoryPacket.WriteTo(b,a)
}
type timedPacket struct { data []byte; due time.Time }
type delayedPacket struct { memoryPacket; delay time.Duration; tx chan timedPacket; done chan struct{} }
func (p delayedPacket) WriteTo(b []byte,_ net.Addr)(int,error) {
    select {
    case p.tx<-timedPacket{append([]byte(nil),b...),time.Now().Add(p.delay)}:return len(b),nil
    case <-p.done:return 0,net.ErrClosed
    }
}
func (p delayedPacket) deliver() {
    for {
        select {
        case <-p.done:return
        case b:=<-p.tx:
            time.Sleep(time.Until(b.due))
            if _,err:=p.Write(b.data);err!=nil {return}
        }
    }
}
func init() {
    perfDial=func(t *testing.T,quic bool) {
        if e:=syscall.SetNonblock(3,true);e!=nil {t.Fatal(e)}
        f:=os.NewFile(3,"transport")
        t.Cleanup(func(){f.Close()})
        if quic {transport.TestSocket=perfPacket{memoryPacket{f}}} else {transport.TestStream=fileConn{f}}
    }
    perfMemory=func(t *testing.T,quic bool,delay time.Duration,cert *tls.Certificate)(*os.File,func()(net.Conn,error)){
        kind:=syscall.SOCK_STREAM
        if quic { kind=syscall.SOCK_DGRAM }
        pair,e:=syscall.Socketpair(syscall.AF_UNIX,kind|syscall.SOCK_CLOEXEC,0)
        if e!=nil { t.Fatal(e) }
        if e=syscall.SetNonblock(pair[0],true);e!=nil { t.Fatal(e) }
        parent:=os.NewFile(uintptr(pair[0]),"go")
        child:=os.NewFile(uintptr(pair[1]),"c")
        t.Cleanup(func(){parent.Close()})
        if quic {
            transport.TestSocket=memoryPacket{parent}
            if os.Getenv("XS_PERF_XLOSS")=="loss" {
                transport.TestSocket=&lossyPacket{memoryPacket:memoryPacket{parent}}
            } else if delay>0 {
                p:=delayedPacket{memoryPacket{parent},delay,make(chan timedPacket,4096),make(chan struct{})}
                transport.TestSocket=p
                t.Cleanup(func(){close(p.done)})
                go p.deliver()
            }
            return child,nil
        }
        return child,func()(net.Conn,error) {
            return tls.Server(fileConn{parent},&tls.Config{Certificates:[]tls.Certificate{*cert},
                MinVersion:tls.VersionTLS13,NextProtos:[]string{"xsteer/2"}}),nil
        }
    }
}
""")
        mapping = json.loads(overlay.read_text())
        mapping['Replace'][str(root / 'hub' / perf.name)] = str(perf)
        overlay.write_text(json.dumps(mapping))
        subprocess.run(['go', 'test', '-overlay', str(overlay), '-count=1', '-v',
                        '-run', os.environ.get('XS_PERF_RUN','^TestSteerPerf$'), './hub'], cwd=root, check=True)
        raise SystemExit(0)

    # Через QUIC идут настоящие DATAGRAM. Только локальный UDP-сервер
    # заменён эхом в памяти. Не меняем ни согласование, ни проверку кадров.
    loss = root / 'service/lossless.go'
    code = loss.read_text()
    begin = code.index('a := &net.UDPAddr')
    end = code.index('keys, e := s.Datagrams()', begin)
    lsrc = path.with_name('lossless.go')
    lsrc.write_text(code[:begin] + """
    a,b := net.Pipe()
    sock := echoSocket{a}
    defer sock.Close()
    go func() {
        defer b.Close()
        var buf [noise.DatagramMax]byte
        for {
            n,e:=b.Read(buf[:])
            if e!=nil {return}
            if _,e=b.Write(buf[:n]); e!=nil {return}
        }
    }()
    """ + code[end:] + """
type echoSocket struct { net.Conn }
func (s echoSocket) WriteToUDP(p []byte, _ *net.UDPAddr) (int,error) { return s.Write(p) }
func (s echoSocket) ReadFromUDP(p []byte) (int,*net.UDPAddr,error) {
    n,e:=s.Read(p)
    return n,nil,e
}
""")
    mapping = json.loads(overlay.read_text())
    mapping['Replace'][str(loss)] = str(lsrc)
    mapping['Replace'][str(root / 'hub/steer_service_test.go')] = str(Path('tests/xsservice.go.in').resolve())
    overlay.write_text(json.dumps(mapping))
    subprocess.run(['go', 'test', '-overlay', str(overlay), '-count=1', '-v',
                    '-run', '^TestLosslessAfterDenial$', './hub'], cwd=root, check=True)

    cases = 'ok|named|wrongname|meter|link|list|pending|down|foreign|revoke|intermediate|expired'
    subprocess.run(['go', 'test', '-overlay', str(overlay), '-count=1', '-v',
                    '-run', '^TestInterop$/tcp/./^(' + cases + ')$', './hub'], cwd=root, check=True)

    print("Внешний TLS 1.3, клиент C и хаб Go", flush=True)
    subprocess.run(['go', 'test', '-overlay', str(overlay), '-count=1', '-v',
                    '-run', '^TestInterop$/tcp/client/^(' + cases + ')$', './hub'],
                   cwd=root, env=dict(os.environ, XS_TEST_TLS='1'), check=True)

    print("QUIC и QUIC DATAGRAM на пакетной паре",flush=True)
    subprocess.run(['go', 'test', '-overlay', str(overlay), '-count=1', '-v', '-failfast',
                    '-run', '^TestInterop$/quic/./^(ok|named|wrongname|meter|probe|link|list|down|loss)$',
                    './hub'],cwd=root,
                   env=dict(os.environ,XS_DG_STALL='1'),check=True)

    subprocess.run(['go', 'test', '-overlay', str(overlay), '-count=1', '-v',
                    '-run', '^TestInteropRun$', './hub'],cwd=root,check=True)

    stream = root / 'hub/stream.go'
    wide = 'XLoss: true' in stream.read_text()
    print("xs_run_fd с хабом Go, TLS и QUIC DATAGRAM",flush=True)
    subprocess.run(['go', 'test', '-overlay', str(overlay), '-count=1', '-v',
                    '-run', '^TestInterop$/^(tcp|quic)$/client/^ok$', './hub'],
                   cwd=root,env=dict(os.environ,XS_TEST_FD='1',XS_TEST_TLS='1',
                                     XS_TEST_MTU='1200' if wide else '1439'),check=True)

    # Отдельно исключаем каждую возможность ответа IK. Бит Path остаётся.
    if wide:
        hub = stream.read_text()
        legacy = path.with_name('legacy.go')
        settings = json.loads(overlay.read_text())
        settings['Replace'][str(stream)] = str(legacy)
        old = path.with_name('legacy.json')
        old.write_text(json.dumps(settings))

        def quic_variant(source, mtu, **options):
            legacy.write_text(source)
            subprocess.run(['go', 'test', '-overlay', str(old), '-count=1', '-v',
                            '-run', '^TestInterop$/quic/client/^ok$', './hub'], cwd=root,
                           env=dict(os.environ, XS_TEST_FD='1', XS_TEST_MTU=mtu,
                                    **options), check=True)

        for option, before, after in [
            ('XLD1', 'XLoss: true', 'XLoss: false'),
            ('classes', 'hs.ClassFlag = noise.FlagClasses', 'hs.ClassFlag = 0'),
            ('DATAGRAM', 'TunDatagrams: outerUntil == 0', 'TunDatagrams: false && outerUntil == 0'),
        ]:
            print("xs_run_fd с хабом QUIC без", option, flush=True)
            assert before in hub
            quic_variant(hub.replace(before, after), '1439', XS_TEST_WITHOUT=option)

        # Два прежних ответа IK. Не трогаем XLD1, классы или DATAGRAM.
        offer = 'hs.PathFlag = noise.FlagPath | xlink.FlagSwitch'
        if offer in hub:
            for bits in ('0x40', '0x42'):
                print('xs_run_fd, QUIC, Path без XSW1, маска', bits, flush=True)
                source = hub.replace(offer, 'hs.PathFlag = ' + bits).replace(
                    'hs.ReconnectIP = p.ip', '// only explicit flags in this test')
                quic_variant(source, '1200', XS_TEST_PATH_BITS=bits)

    print("xs_run_fd в auto при отсутствии ответов UDP", flush=True)
    subprocess.run(['go', 'test', '-overlay', str(overlay), '-count=1', '-v',
                    '-run', '^TestInterop$/tcp/client/^ok$', './hub'],
                   cwd=root,env=dict(os.environ,XS_TEST_FD='1',XS_TEST_TLS='1',XS_TEST_AUTO='1'),check=True)
