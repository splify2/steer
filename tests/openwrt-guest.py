"""OpenWrt x86/64 lab. Never boots the original disk or enables a NIC."""
import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import tarfile
import tempfile
import zlib

if not __debug__:
    raise SystemExit("test requires Python assertions")

ROOT=Path(__file__).resolve().parents[1]
IMAGE="5b854a7a2909a0b21887ba9be773b0964eb28fef81d6b8399d32a0f270a5d8ff"
PIN="b5e967c9162f3b4e07ad45f9661c5e8785a41247"


def archive(files):
    stream=io.BytesIO()
    with tarfile.open(fileobj=stream,mode="w:gz",format=tarfile.GNU_FORMAT) as tar:
        dirs={str(d) for name in files for d in Path(name).parents if str(d)!="."}
        for name in sorted(dirs):
            info=tarfile.TarInfo("./"+name+"/")
            info.type=tarfile.DIRTYPE
            info.mode=0o755
            tar.addfile(info)
        for name,(data,mode) in sorted(files.items()):
            info=tarfile.TarInfo("./"+name)
            info.mode=mode
            info.size=len(data)
            tar.addfile(info,io.BytesIO(data))
    return stream.getvalue()


def package(version,files):
    control=f"""Package: steer-gate
Version: {version}
Architecture: x86_64
Maintainer: Steer lab
Description: Disposable compatibility check
Section: net
Priority: optional
"""
    return archive({"control.tar.gz":(archive({"control":(control.encode(),0o644)}),0o644),
                    "debian-binary":(b"2.0\n",0o644),"data.tar.gz":(archive(files),0o644)})


def payload(args):
    with (args.ui/"docs/splify2.tsv").open() as f:
        names=[r["method"] for r in csv.DictReader(f,delimiter="\t")]
    assert len(names)==len(set(names))==98
    files={"gate/names":("\n".join(names).encode()+b"\n",0o644)}
    # Read the pinned tree directly. Do not copy untracked scripts or active configuration.
    source=subprocess.check_output(["git","-C",args.splify,"archive",PIN,"files/usr/lib/splify2",
                                    "files/usr/libexec/rpcd/splify2","files/usr/sbin/splify2-host"])
    with tarfile.open(fileobj=io.BytesIO(source)) as arc:
        for m in arc:
            if m.isfile():
                files[m.name.removeprefix("files/")]=(arc.extractfile(m).read(),m.mode)
    baseline=args.baseline/"rollback.tar"
    meta=json.loads((args.baseline/"baseline.json").read_bytes())
    assert meta["commit"]=="c635ca338fc07961d298f702c57d61bad4a58e23"
    assert hashlib.sha256(baseline.read_bytes()).hexdigest()==meta["rollback"]
    with tarfile.open(baseline) as arc:
        old=arc.extractfile("core/steerd").read()
        for src,dst in (("plugins/proxy/plugin.json","proxy/plugin.json"),
                        ("plugins/proxy/bin/proxy","proxy/bin/proxy"),
                        ("libs2p-net.so.1","net1/lib/libs2p-net.so.1")):
            files["usr/lib/steer/plugins/"+dst]=(arc.extractfile("shared/"+src).read(),0o500 if "/bin/" in src else 0o600)
    # Host glibc stays private to this experimental package, including its loader.
    common={"opt/gate/ld":(Path("/lib64/ld-linux-x86-64.so.2").read_bytes(),0o755),
            "opt/gate/libc.so.6":(Path("/lib/x86_64-linux-gnu/libc.so.6").read_bytes(),0o755),
            "opt/gate/steerd":(old,0o755),
            "usr/sbin/steer":(b'#!/bin/sh\nexec /opt/gate/ld --library-path /opt/gate /opt/gate/steerd "$@"\n',0o755)}
    for path in (ROOT/"files/lib/upgrade/keep.d").iterdir():
        common["lib/upgrade/keep.d/"+path.name]=(path.read_bytes(),0o644)
    files["gate/old.ipk"]=(package("2.7.0-1",common),0o600)
    current=common.copy()
    current["opt/gate/core"]=((ROOT/"experimental/provider/build/steer-prototype-managed").read_bytes(),0o755)
    current["opt/gate/ui"]=((args.ui/"build/steer-ui-managed").read_bytes(),0o755)
    for path in (args.ui/"assets").rglob("*"):
        if path.is_file():
            current["opt/gate/"+str(path.relative_to(args.ui))]=(path.read_bytes(),0o644)
    files["gate/new.ipk"]=(package("3.0.0-1",current),0o600)
    print("ipk bytes",len(files["gate/old.ipk"][0]),len(files["gate/new.ipk"][0]),flush=True)
    return archive(files)


def run(args):
    compressed=args.image.read_bytes()
    assert hashlib.sha256(compressed).hexdigest()==IMAGE,"expected OpenWrt 24.10.5 x86/64 generic ext4 combined"
    disk=zlib.decompress(compressed,31)
    start,length=struct.unpack_from("<II",disk,446+16+8)
    start*=512
    length*=512
    with tempfile.TemporaryDirectory() as td:
        tmp=Path(td)
        part=tmp/"part"
        part.write_bytes(disk[start:start+length])
        (tmp/"payload").write_bytes(payload(args))
        (tmp/"firmware").write_bytes(compressed)
        (tmp/"boot").write_bytes(Path(__file__).with_suffix(".sh").read_bytes())
        cmds="rm /etc/rc.local\nwrite boot /etc/rc.local\nwrite payload /gate.tgz\nwrite firmware /gate.img.gz\n"
        subprocess.run(["debugfs","-w","-f","-","part"],input=cmds.encode(),cwd=tmp,check=True)
        (tmp/"guest.img").write_bytes(disk[:start]+part.read_bytes()+disk[start+length:])
        def boot(marker):
            command=["qemu-system-x86_64","-machine","pc,accel=tcg","-m","384","-nic","none",
                     "-smbios","type=1,serial=steer-disposable-qemu",
                     "-drive","file=guest.img,format=raw,if=virtio","-display","none","-monitor","none",
                     "-serial","stdio","-no-reboot"]
            try:
                result=subprocess.run(command,cwd=tmp,capture_output=True,timeout=240)
            except subprocess.TimeoutExpired as exc:
                print((exc.stdout or b"")[-2200:].decode(errors="replace"),flush=True)
                raise
            text=result.stdout.decode(errors="replace").replace("\r","")
            print(text[-24000:],result.stderr.decode(errors="replace")[-500:],flush=True)
            assert result.returncode==0 and marker in text and "GATE-FAIL" not in text
            return text
        text=boot("GATE-FLASH")
        assert "GATE-PASS" in text
        after=boot("GATE-FIRMWARE-PASS")
        assert text.split("GATE-BOOT ")[1][:36]!=after.split("GATE-BOOT ")[1][:36]
        schema=json.loads(text.split("SCHEMA-BEGIN\n")[1].split("\nSCHEMA-END")[0])
        with (args.ui/"docs/splify2.tsv").open() as f:
            assert set(schema)=={r["method"] for r in csv.DictReader(f,delimiter="\t")}
        expected=json.loads((args.ui/"tests/fixtures/rpcd-1.3.json").read_bytes())
        assert set(expected)==set(schema)
        for method,params in sorted(schema.items()):
            # JSON boolean and integer defaults are distinct in blobmsg.
            assert json.dumps(params,sort_keys=True)==json.dumps(expected[method],sort_keys=True),method
            print("PASS rpcd registration and arguments",method)
        print("PASS 98 rpcd signatures from splify2",PIN)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("image","baseline","splify","ui"):
        parser.add_argument(name,type=Path)
    run(parser.parse_args())
