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
(ebpf_dir / "listener.go").write_text(re.sub(r'import\s*\([\s\S]*?\)', ebpf_imports, ebpf_tmpl, count=1))

tproxy_dir = mh / "listener" / "tproxy"
tcp_push = "tunnel.TCPIn() <- inbound.NewSocket(target, c, C.TPROXY)"
udp_push = "tunnel.UDPIn() <- inbound.NewPacket(target, pkt, C.TPROXY)"
if tproxy_dir.exists():
    for tf in tproxy_dir.glob("*.go"):
        tt = tf.read_text()
        m_tcp = re.search(r'(tcpIn\s*<-.*NewSocket[^\n]+)', tt)
        m_udp = re.search(r'(udpIn\s*<-.*NewPacket[^\n]+)', tt)
        if m_tcp:
            tcp_push = m_tcp.group(1).replace("tcpIn", "tunnel.TCPIn()").replace("conn", "c")
        if m_udp:
            udp_push = m_udp.group(1).replace("udpIn", "tunnel.UDPIn()").replace("packet", "pkt")

ln_go = (ebpf_dir / "listener.go").read_text()
ln_go = re.sub(r'tcConn, meta := inbound\.NewSocket[^\n]+\n\s*tunnel\.TCPIn\(\)[^\n]+', tcp_push, ln_go)
ln_go = re.sub(r'udpPkt, meta := inbound\.NewPacket[^\n]+\n\s*tunnel\.UDPIn\(\)[^\n]+', udp_push, ln_go)
(ebpf_dir / "listener.go").write_text(ln_go)

cfg_file = mh / "config" / "config.go"
ct = cfg_file.read_text()
if "listener/ebpf" not in ct:
    ct = ct.replace(f'"{GH_MH}/listener/tuic"', f'"{GH_MH}/listener/tuic"\n\tebpfListener "{GH_MH}/listener/ebpf"')
    ct = ct.replace('TuicServer TuicServer `yaml:"tuic-server"`', 'TuicServer TuicServer `yaml:"tuic-server"`\n\tEBPF       ebpfListener.Config `yaml:"ebpf"`')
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
