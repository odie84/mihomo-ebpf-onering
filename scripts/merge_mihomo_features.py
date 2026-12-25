import pathlib, shutil, re

mh = pathlib.Path("mihomo-upstream")
GH_MH = "github.com" + "/metacubex/mihomo"
GH_CILIUM = "github.com" + "/cilium/ebpf"

# Inject Pure eBPF listener (listener/ebpf + config + executor)
ebpf_dir = mh / "listener" / "ebpf"
ebpf_dir.mkdir(parents=True, exist_ok=True)
if pathlib.Path("scripts/ebpf_prog.o").exists():
    shutil.copy2("scripts/ebpf_prog.o", ebpf_dir / "ebpf_prog.o")

ebpf_tmpl = pathlib.Path("scripts/ebpf_listener.go.tmpl").read_text()
ebpf_imports = (
    'import (\n'
    '\t"bytes"\n'
    '\t"context"\n'
    '\t_ "embed"\n'
    '\t"encoding/binary"\n'
    '\t"net"\n'
    '\t"net/netip"\n'
    '\t"os"\n'
    '\t"os/exec"\n'
    '\t"strconv"\n'
    '\t"syscall"\n'
    '\t"time"\n'
    '\t"unsafe"\n\n'
    f'\tciliumebpf "{GH_CILIUM}"\n'
    f'\t"{GH_CILIUM}/link"\n'
    f'\t"{GH_MH}/adapter/inbound"\n'
    f'\tC "{GH_MH}/constant"\n'
    f'\t"{GH_MH}/log"\n'
    f'\t"{GH_MH}/transport/socks5"\n'
    f'\t"{GH_MH}/tunnel"\n'
    ')'
)
ln_code = re.sub(r'import\s*\([\s\S]*?\)', ebpf_imports, ebpf_tmpl, count=1)
ln_code = re.sub(r'tunnel\.(?:TCPIn\(\)\.Put|HandleTCPConn)\(', 'tunnel.Tunnel.HandleTCPConn(', ln_code)
ln_code = re.sub(r'tunnel\.(?:UDPIn\(\)\.Put|HandleUDPPacket)\(', 'tunnel.Tunnel.HandleUDPPacket(', ln_code)
(ebpf_dir / "listener.go").write_text(ln_code)

cfg_file = mh / "config" / "config.go"
ct = cfg_file.read_text()
if "listener/ebpf" not in ct:
    ct = ct.replace(f'"{GH_MH}/constant"', f'"{GH_MH}/constant"\n\tebpfListener "{GH_MH}/listener/ebpf"', 1)
    ct, n_gen = re.subn(r'(TProxyPort\s+int[^\n]+)', r'\1\n\tEBPF       ebpfListener.Config `yaml:"ebpf" json:"ebpf"`', ct, count=1)
    if n_gen == 0:
        raise RuntimeError("Could not inject EBPF field into General struct in config.go!")
    # Parse ebpf: directly from raw YAML buffer in Parse(buf []byte)
    ct, n_parse = re.subn(
        r'(rawCfg,\s*err\s*:=\s*UnmarshalRawConfig\(buf\)\s*\n\s*if\s+err\s*!=\s*nil\s*\{\s*\n\s*return\s+nil,\s*err\s*\n\s*\})',
        r'\1\n\tvar ebpfWrap struct { EBPF ebpfListener.Config `yaml:"ebpf"` }\n\t_ = yaml.Unmarshal(buf, &ebpfWrap)',
        ct,
        count=1,
    )
    if n_parse == 0:
        raise RuntimeError("Could not hook yaml.Unmarshal(buf, &ebpfWrap) in config.go!")
    ct = ct.replace('general := &General{', 'general := &General{\n\t\tEBPF: ebpfWrap.EBPF,', 1)
    cfg_file.write_text(ct)

exec_file = mh / "hub" / "executor" / "executor.go"
et = exec_file.read_text()
if "listener/ebpf" not in et:
    et = et.replace(f'"{GH_MH}/listener"', f'"{GH_MH}/listener"\n\tebpfListener "{GH_MH}/listener/ebpf"', 1)
    hooked = False
    for pat in [
        r'(tuic\.ReCreateTuic\(([a-zA-Z0-9_]+)\.[^,\)]+[^\n]+\))',
        r'(listener\.ReCreateTProxy\(([a-zA-Z0-9_]+)\.[^,\)]+[^\n]+\))',
        r'(listener\.ReCreateRedir\(([a-zA-Z0-9_]+)\.[^,\)]+[^\n]+\))',
    ]:
        et, count = re.subn(pat, r'\1\n\tebpfListener.ReCreate(\2.EBPF)', et, count=1)
        if count > 0:
            hooked = True
            print(f"Hooked ebpfListener.ReCreate after {pat}")
            break
    if not hooked:
        raise RuntimeError("Could not find listener ReCreate hook in executor.go!")
    exec_file.write_text(et)

print("Successfully merged Pure eBPF onto Mihomo v1.19.29 (Native XHTTP + OneRing v2)!")
