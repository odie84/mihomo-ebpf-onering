import pathlib, shutil, subprocess, re

mh = pathlib.Path("mihomo-upstream")
kit = pathlib.Path("onering-kit")

GH_MH = "github.com" + "/metacubex/mihomo"
GH_CILIUM = "github.com" + "/cilium/ebpf"

# 1. Apply OneRing v2 from clash-onering
out_dir = mh / "adapter" / "outbound"
out_dir.mkdir(parents=True, exist_ok=True)
if (kit / "onering.go").exists():
    shutil.copy2(kit / "onering.go", out_dir / "onering.go")
if (kit / "onering.patch").exists():
    subprocess.run(
        ["git", "apply", "--whitespace=nowarn", "--3way", str(kit.resolve() / "onering.patch")],
        cwd=mh,
        check=False,
    )

# 2. Inject XHTTP transport (transport/xhttp + VLESS, VMess, Trojan)
xhttp_dir = mh / "transport" / "xhttp"
xhttp_dir.mkdir(parents=True, exist_ok=True)
shutil.copy2("scripts/xhttp_client.go.tmpl", xhttp_dir / "client.go")

xhttp_struct = '''
type XHTTPOptions struct {
	Host    string            `proxy:"host,omitempty"`
	Path    string            `proxy:"path,omitempty"`
	Mode    string            `proxy:"mode,omitempty"`
	Headers map[string]string `proxy:"headers,omitempty"`
}
'''

def inject_xhttp_outbound(go_path: pathlib.Path, proto_type: str):
    if not go_path.exists():
        return
    txt = go_path.read_text()
    if "transport/xhttp" in txt:
        return
    txt = re.sub(r'("github\.com/metacubex/mihomo/transport/vmess")', r'\1\n\t"github.com"', txt, count=1)
    txt = re.sub(r'(WSOpts\s+WSOptions\s+`proxy:"ws-opts,omitempty"`)', r'\1\n\tXHTTPOpts       XHTTPOptions       `proxy:"xhttp-opts,omitempty"`', txt, count=1)

    if proto_type == "vless":
        case_code = '''	case "xhttp":
		realHost := v.option.XHTTPOpts.Host
		if realHost == "" && v.option.XHTTPOpts.Headers != nil {
			realHost = v.option.XHTTPOpts.Headers["Host"]
		}
		if realHost == "" {
			realHost = EffectiveHostName(v.option.ServerName, v.option.Server)
		}
		tr := xhttp.NewTransport(ctx, func(dCtx context.Context) (net.Conn, error) {
			rawConn, dErr := dialer.DialContext(dCtx, "tcp", v.addr, v.Base.DialOptions(opts...)...)
			if dErr != nil {
				return nil, dErr
			}
			if v.option.TLS {
				return v.streamTLSConn(dCtx, rawConn, true)
			}
			return rawConn, nil
		}, &xhttp.Config{
			Host: realHost, Path: v.option.XHTTPOpts.Path,
			Mode: v.option.XHTTPOpts.Mode, Headers: v.option.XHTTPOpts.Headers, TLS: v.option.TLS,
		})
		conn, err = tr.Dial(ctx)
		if err != nil {
			return nil, err
		}
'''
    elif proto_type == "vmess":
        case_code = '''	case "xhttp":
		realHost := v.option.XHTTPOpts.Host
		if realHost == "" && v.option.XHTTPOpts.Headers != nil {
			realHost = v.option.XHTTPOpts.Headers["Host"]
		}
		if realHost == "" {
			realHost = EffectiveHostName(v.option.ServerName, v.option.Server)
		}
		tr := xhttp.NewTransport(ctx, func(dCtx context.Context) (net.Conn, error) {
			rawConn, dErr := dialer.DialContext(dCtx, "tcp", v.addr, v.Base.DialOptions(opts...)...)
			if dErr != nil {
				return nil, dErr
			}
			if v.option.TLS {
				return v.streamTLSConn(dCtx, rawConn, true)
			}
			return rawConn, nil
		}, &xhttp.Config{
			Host: realHost, Path: v.option.XHTTPOpts.Path,
			Mode: v.option.XHTTPOpts.Mode, Headers: v.option.XHTTPOpts.Headers, TLS: v.option.TLS,
		})
		conn, err = tr.Dial(ctx)
		if err != nil {
			return nil, err
		}
'''
    else:
        case_code = '''	case "xhttp":
		realHost := t.option.XHTTPOpts.Host
		if realHost == "" && t.option.XHTTPOpts.Headers != nil {
			realHost = t.option.XHTTPOpts.Headers["Host"]
		}
		if realHost == "" {
			realHost = EffectiveHostName(t.option.SNI, t.option.Server)
		}
		tr := xhttp.NewTransport(ctx, func(dCtx context.Context) (net.Conn, error) {
			rawConn, dErr := dialer.DialContext(dCtx, "tcp", t.addr, t.Base.DialOptions(opts...)...)
			if dErr != nil {
				return nil, dErr
			}
			return t.streamTLSConn(dCtx, rawConn, true)
		}, &xhttp.Config{
			Host: realHost, Path: t.option.XHTTPOpts.Path,
			Mode: t.option.XHTTPOpts.Mode, Headers: t.option.XHTTPOpts.Headers, TLS: true,
		})
		conn, err = tr.Dial(ctx)
		if err != nil {
			return nil, err
		}
'''

    if '\tcase "ws":' in txt:
        txt = txt.replace('\tcase "ws":', case_code + '\tcase "ws":', 1)
    if proto_type == "vless":
        txt += xhttp_struct
    go_path.write_text(txt)

inject_xhttp_outbound(mh / "adapter" / "outbound" / "vless.go", "vless")
inject_xhttp_outbound(mh / "adapter" / "outbound" / "vmess.go", "vmess")
inject_xhttp_outbound(mh / "adapter" / "outbound" / "trojan.go", "trojan")

# 3. Inject Pure eBPF listener (listener/ebpf + config + executor)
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

cfg_file = mh / "config" / "config.go"
ct = cfg_file.read_text()
if "listener/ebpf" not in ct:
    ct = ct.replace(f'"{GH_MH}/listener/tuic"', f'"{GH_MH}/listener/tuic"\n\tebpfListener "{GH_MH}/listener/ebpf"')
    ct = ct.replace('TuicServer TuicServer `yaml:"tuic-server"`', 'TuicServer TuicServer `yaml:"tuic-server"`\n\tEBPF       ebpfListener.Config `yaml:"ebpf"`')
    cfg_file.write_text(ct)

exec_file = mh / "hub" / "executor" / "executor.go"
et = exec_file.read_text()
if "listener/ebpf" not in et:
    et = et.replace(f'"{GH_MH}/listener/tuic"', f'"{GH_MH}/listener/tuic"\n\tebpfListener "{GH_MH}/listener/ebpf"')
    et = et.replace('tuic.ReCreateTuic(cfg.TuicServer, tunnel.TCPIn(), tunnel.UDPIn())', 'tuic.ReCreateTuic(cfg.TuicServer, tunnel.TCPIn(), tunnel.UDPIn())\n\tebpfListener.ReCreate(cfg.EBPF)')
    exec_file.write_text(et)

print("Successfully merged OneRing v2 + XHTTP (VLESS/VMess/Trojan) + Pure eBPF into Mihomo!")
