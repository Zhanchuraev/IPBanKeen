"""Assemble self-contained Entware bundles from this checkout. No credentials."""
import gzip
import hashlib
import io
import os
from pathlib import Path
import re
import subprocess
import tarfile

root = Path(__file__).resolve().parents[1]
dist = root / 'dist'
dist.mkdir(exist_ok=True)
version = re.search(r'const version = "([0-9.a-z-]+)"', (root/'config.go').read_text(encoding="utf-8"))[1]
targets = {
    "arm64": {"GOARCH":"arm64","GOARM64":"v8.0"},
    "armv7": {"GOARCH":"arm","GOARM":"7,softfloat"},
    "mipsle": {"GOARCH":"mipsle","GOMIPS":"softfloat"},
    "mips": {"GOARCH":"mips","GOMIPS":"softfloat"},
    "amd64": {"GOARCH":"amd64","GOAMD64":"v1"},
}
def digest(b):
    return hashlib.sha256(b).hexdigest()

def checksum_list(files):
    return ''.join(f"{digest(data)}  {name}\n" for name,data in files.items()).encode()

sums=[]
for arch,extra in targets.items():
    path=dist/f'ipbankeen-{arch}'
    env=dict(os.environ, GOOS="linux", CGO_ENABLED="0", **extra)
    subprocess.run(["go","build","-trimpath","-buildvcs=false","-ldflags=-s -w -buildid=","-o",str(path),"."],cwd=root,env=env,check=True)
    b=path.read_bytes()
    assert b[:4]==b'\x7fELF'
    assert b[5]==(2 if arch=='mips' else 1)
    assert int.from_bytes(b[18:20],'big' if b[5]==2 else 'little')=={'arm64':183,'armv7':40,'amd64':62,'mipsle':8,'mips':8}[arch]
    files={"ipbankeen":b}
    for name in ['install.sh','S95ipbankeen']:
        files[name]=(root/'entware'/name).read_bytes().replace(b'\r\n',b'\n')
        assert files[name].startswith(b'#!/bin/sh\n')
    files['SHA256SUMS']=checksum_list(files)
    files['INSTALL.md']=(root/'entware'/'INSTALL.md').read_bytes().replace(b'\r\n',b'\n')
    files['Roboto-OFL.txt']=(root/'web'/'Roboto-OFL.txt').read_bytes().replace(b'\r\n',b'\n')
    archive=dist/f'IPBanKeen-{version}-linux-{arch}.tar.gz'
    with archive.open('wb') as raw, gzip.GzipFile(filename="",fileobj=raw,mode="wb",mtime=0) as zipped, tarfile.open(fileobj=zipped,mode='w') as bundle:
        for name,data in files.items():
            entry=tarfile.TarInfo(name)
            entry.mode=0o755 if name in ('ipbankeen','install.sh','S95ipbankeen') else 0o644
            entry.size=len(data)
            bundle.addfile(entry,io.BytesIO(data))
    with tarfile.open(archive,'r:gz') as f:
        assert f.getnames()==list(files)
        for name,data in files.items():
            assert f.extractfile(name).read()==data
    sums.append(f"{digest(archive.read_bytes())}  {archive.name}\n")
    print(archive.name,archive.stat().st_size,flush=True)
(dist/'SHA256SUMS').write_bytes(''.join(sums).encode())
