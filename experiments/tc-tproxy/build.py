"""Build all variants from one fc637ae prepared source (including local module replacements)."""
import os
from pathlib import Path
import shutil
import subprocess as sp
import sys

lab = Path(__file__).resolve().parent
repo = lab.parents[1]
src, out = map(lambda x: Path(x).resolve(), sys.argv[1:3])
out.mkdir(exist_ok=True, parents=True)
tags = ','.join((repo/'scripts/native-tags').read_text().split())
env = dict(os.environ, GOTOOLCHAIN='go1.26.10', CGO_ENABLED='0', GOOS='linux', GOARCH='arm64')

def replace(file, old, new):
    s = file.read_text()
    assert s.count(old) == 1, (file, old)
    file.write_text(s.replace(old, new))

variants = ('tun', 'nft', 'tc', 'tc-system')
for variant in sys.argv[3:] or variants:
    if variant not in variants: raise ValueError(variant)
    work = out/('src-' + variant)
    shutil.copytree(src, work)
    if variant != 'tun':
        listener = work/'listener/sing_tun'
        for file in listener.glob('*.go'):
            file.unlink()
        shutil.copyfile(lab/'disabled.go.txt', listener/'disabled.go')
        # The lab creates the ingress rules before launching Mihomo. Retain the
        # native provider/TTL hook even though this profile has no TUN device.
        replace(work/'config/config.go', 'rawCfg.Tun.Enable && policy != nil && policy.DNSBypassDomainSet', 'policy != nil && policy.DNSBypassDomainSet')
    if variant.startswith('tc'):
        package = work/'component/dnsmap'
        package.mkdir()
        if variant == 'tc':
            shutil.copyfile(lab/'dnsmap.go.txt', package/'dnsmap_linux.go')
            shutil.copyfile(out/'classify.o', package/'classify.o')
        else:
            shutil.copyfile(lab/'mapfd.go.txt', package/'dnsmap_linux_arm64.go')
        main = work/'main.go'
        replace(main, 'import (', 'import (\n "github.com/metacubex/mihomo/component/dnsmap"')
        replace(main, 'func main() {', 'func main() {\n if name := os.Getenv("MH_LAB_LAN"); name != "" { if err := dnsmap.Attach(name); err != nil { panic(err) } }')
        executor = work/'hub/executor/executor.go'
        replace(executor, '"github.com/metacubex/sing-tun"', '"github.com/metacubex/mihomo/component/dnsmap"')
        replace(executor, 'tun.UpdateCaptureDNS("mihomo", ttls, direct)', 'dnsmap.Publish(ttls, direct)')
    args = ['-mod=mod', '-tags', tags]
    sp.run(['go','build',*args,'-trimpath','-ldflags',
            '-X github.com/metacubex/mihomo/constant.Version=alpha-smart-96feb2a175eb-native-fc637ae73935 -w -s -buildid=',
            '-o',str(out/variant),'.'], cwd=work, env=env, check=True)
    with (out/(variant+'.deps')).open('w') as f:
        sp.run(['go','list',*args,'-deps','.'],cwd=work,env=env,stdout=f,check=True)
