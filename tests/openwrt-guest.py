"""OpenWrt x86/64 lab. Never boots the original disk or enables a NIC."""
import argparse
import base64
import csv
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import sys
import subprocess
import tarfile
import tempfile
import zlib

from baseline_pins import verified_tag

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
    control=f"""Package: steer-core
Version: {version}
Architecture: x86_64
Maintainer: Steer lab
Description: Disposable compatibility check
Section: net
Priority: optional
"""
    return archive({"control.tar.gz":(archive({"control":(control.encode(),0o644)}),0o644),
                    "debian-binary":(b"2.0\n",0o644),"data.tar.gz":(archive(files),0o644)})


def migrated_settings(ui):
    # Real migration tool and a synthetic archive. Never stage host configuration.
    values = {"lists-catalog":{"list_shrink_factor":6}, "autoapply":{"enabled":False},
              "updater":{"check":False,"channel":"stable"}, "subscriptions":{"quota_interval":0},
              "node-check":{"parallel":2},"group-check":{"enabled":False},"backup":{"max_archive_kb":512}}
    with tempfile.TemporaryDirectory() as td:
        folder=Path(td)
        source=folder/"backup"
        source.write_text("splify2-backup 5\n"+"".join(
            f"[plugin {name} settings]\n {json.dumps(value)}\n" for name,value in values.items()))
        source.chmod(0o600)
        stage=folder/"stage"
        subprocess.run([sys.executable,"-B",ui/"tools/splify_backup.py",source,"--out",stage,
                        "--expected",hashlib.sha256(source.read_bytes()).hexdigest()],check=True)
        for name,value in values.items():
            path=f"plugins/conf/{name}/settings.json"
            data=(stage/path).read_bytes()
            assert json.loads(data)==value
            yield "etc/steer/"+path,(data,0o600)


def payload(args):
    with (args.ui/"docs/splify2.tsv").open() as f:
        rows=list(csv.DictReader(f,delimiter="\t"))
    names=[r["method"] for r in rows]
    assert len(names)==len(set(names))==98
    files={"gate/names":("\n".join(names).encode()+b"\n",0o644)}
    files["gate/format"]=(args.spec_format.encode(),0o600)
    files["gate/native.sh"]=((ROOT/"tests/native/openwrt.sh").read_bytes(),0o600)
    granted=[r["method"] for r in rows if r["profile"]=="adapter"]
    assert len(granted)==55 and all(re.fullmatch(r"[a-z0-9_]+",m) for m in granted)
    files["gate/grants"]=("\n".join(granted).encode()+b"\n",0o600)
    sample=ROOT/"tests/srs"
    files["gate/sample.b64"]=(base64.b64encode((sample/"telegram.srs").read_bytes()),0o600)
    for kind in ("dom","pfx"):
        files["gate/sample."+kind]=((sample/("telegram.read."+kind)).read_bytes(),0o600)
    # Read the pinned tree directly. Do not copy untracked scripts or active configuration.
    source=subprocess.check_output(["git","-C",args.splify,"archive",PIN,"files/usr/lib/splify2",
                                    "files/usr/libexec/rpcd/splify2","files/usr/sbin/splify2-host",
                                    "plugins/lists-catalog","plugins/subscriptions"])
    with tarfile.open(fileobj=io.BytesIO(source)) as arc:
        for m in arc:
            if m.isfile():
                path="gate/"+m.name if m.name.startswith("plugins/") else m.name.removeprefix("files/")
                files[path]=(arc.extractfile(m).read(),m.mode)
    baseline=args.baseline/"rollback.tar"
    tag = verified_tag(args.baseline)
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
    files["gate/old.ipk"]=(package(tag[1:]+"-1",common),0o600)
    current=common.copy()
    current["etc/init.d/steer"]=((ROOT/"tests/openwrt-pair.init").read_bytes(),0o755)
    current["opt/gate/core"]=((ROOT/"experimental/provider/build/steer-prototype-managed").read_bytes(),0o755)
    current["opt/gate/ui"]=((args.ui/"build/steer-ui-managed").read_bytes(),0o755)
    for path in (args.ui/"assets").rglob("*"):
        if path.is_file():
            current["opt/gate/"+str(path.relative_to(args.ui))]=(path.read_bytes(),0o644)
    files["gate/new.ipk"]=(package("3.0.0-1",current),0o600)
    print("ipk bytes",len(files["gate/old.ipk"][0]),len(files["gate/new.ipk"][0]),flush=True)
    files.update(migrated_settings(args.ui))
    return archive(files)


def verify_adapter(rows,text):
    calls=re.findall(r"^GATE-ADAPTER ([a-z0-9_]+)$",text,re.M)
    plugins=re.findall(r"^GATE-PLUGIN ([a-z0-9_]+)$",text,re.M)
    assert len(calls)==55 and set(calls)=={r["method"] for r in rows if r["profile"]=="adapter"}
    replies={"paths","xsteer_state","awg_list","steer_modules","recheck_info","engine",
             "spec_schema","sub_set","sub_del","spec_heal"}
    assert len(plugins)==14 and len(set(plugins)-replies)==12
    for row in rows:
        name=row["method"]
        result=("reply" if name in replies else "plugin" if name in plugins else
                "refusal" if name in calls else "-")
        assert result==row["adapter_guest"],name
    print("PASS 55 UI to rpcd exchanges, 22 positive methods including 12 with plugins, 33 refusal only")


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
                result=subprocess.run(command,cwd=tmp,capture_output=True,timeout=420)
            except subprocess.TimeoutExpired as exc:
                print((exc.stdout or b"")[-2200:].decode(errors="replace"),flush=True)
                raise
            text=result.stdout.decode(errors="replace").replace("\r","")
            print(text[-24000:],result.stderr.decode(errors="replace")[-500:],flush=True)
            assert result.returncode==0 and marker in text and "GATE-FAIL" not in text
            return text
        text=boot("GATE-FLASH")
        assert "GATE-PASS" in text and "GATE-ADAPTER-PASS" in text
        assert "GATE-PLUGINS-PASS" in text and "GATE-PROCD-PASS" in text
        assert "GATE-CORE-RESTART" in text and "GATE-INIT-REMOVED" in text
        assert "GATE-SESSION-REVOKED" in text and "GATE-SETTINGS" in text
        assert "PASS OpenWrt spec, 98 rpcd names, procd core and ui" in text
        after=boot("GATE-FIRMWARE-PASS")
        for log in (text, after):
            assert f"GATE-SPEC /etc/steer/spec.{args.spec_format}" in log
        assert "GATE-AMBIGUOUS-REJECTED" in text
        assert "GATE-SETTINGS-RESTORED" in after
        assert text.split("GATE-BOOT ")[1][:36]!=after.split("GATE-BOOT ")[1][:36]
        schema=json.loads(text.split("SCHEMA-BEGIN\n")[1].split("\nSCHEMA-END")[0])
        with (args.ui/"docs/splify2.tsv").open() as f:
            rows=list(csv.DictReader(f,delimiter="\t"))
        assert set(schema)=={r["method"] for r in rows}
        verify_adapter(rows,text)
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
    parser.add_argument("--spec-format", choices=("json","yaml"), default="json")
    run(parser.parse_args())
