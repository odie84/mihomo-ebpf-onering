package main

import (
	_ "embed"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
)

//go:embed embed/mihomo-onering-arm64
var mihomoOneringBin []byte

//go:embed embed/xray-xhttp-arm64
var xrayXhttpBin []byte

func extractBin(data []byte, name string) (string, error) {
	dir := "/tmp/.xbox-mh-rt"
	_ = os.MkdirAll(dir, 0755)
	p := filepath.Join(dir, name)

	selfInfo, selfErr := os.Stat(os.Args[0])
	if st, err := os.Stat(p); err == nil && st.Size() == int64(len(data)) {
		if selfErr != nil || !selfInfo.ModTime().After(st.ModTime()) {
			_ = os.Chmod(p, 0755)
			return p, nil
		}
	}

	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, data, 0755); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, p); err != nil {
		return "", err
	}
	return p, nil
}

func detectLanBridge() string {
	raw, err := os.ReadFile("/etc/xbox/setting.ini")
	if err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "lan_bridge=") {
				val := strings.Trim(strings.TrimPrefix(line, "lan_bridge="), `"' `)
				if val != "" {
					return val
				}
			}
		}
	}
	return "br-lan"
}

func main() {
	var cleanArgs []string
	var cfgFilePath string
	cfgArgIdx := -1

	for i := 1; i < len(os.Args); i++ {
		arg := os.Args[i]
		if arg == "--ebpf" || arg == "--onering" {
			continue
		}
		cleanArgs = append(cleanArgs, arg)
		if arg == "-f" && i+1 < len(os.Args) {
			cfgFilePath = os.Args[i+1]
			cfgArgIdx = len(cleanArgs)
		}
	}

	isTestMode := false
	for _, a := range cleanArgs {
		if a == "-t" {
			isTestMode = true
			break
		}
	}

	var xrayCmd *exec.Cmd
	if !isTestMode {
		_ = startNativeEbpf(detectLanBridge(), 9898, 1053)
		defer stopNativeEbpf()

		if cfgFilePath != "" {
			rtYaml, xrJson := prepareMihomoConfigWithXhttp(cfgFilePath)
			if rtYaml != cfgFilePath && cfgArgIdx > 0 && cfgArgIdx < len(cleanArgs) {
				cleanArgs[cfgArgIdx] = rtYaml
			}
			if xrJson != "" {
				_ = exec.Command("pkill", "-9", "-f", "xray-xhttp-helper").Run()
				if xrBin, err := extractBin(xrayXhttpBin, "xray-xhttp-helper"); err == nil {
					xrayCmd = exec.Command(xrBin, "run", "-c", xrJson)
					xrayCmd.Stdout = os.Stdout
					xrayCmd.Stderr = os.Stderr
					if xrayCmd.Start() == nil && xrayCmd.Process != nil {
						registerBypassPid(xrayCmd.Process.Pid)
					}
				}
			}
		}
	}

	mhBin, err := extractBin(mihomoOneringBin, "mihomo-onering-core")
	if err != nil {
		fmt.Fprintln(os.Stderr, "extract mihomo core:", err)
		os.Exit(1)
	}

	cmd := exec.Command(mhBin, cleanArgs...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Start(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		if xrayCmd != nil && xrayCmd.Process != nil {
			_ = xrayCmd.Process.Kill()
		}
		os.Exit(1)
	}
	if cmd.Process != nil {
		registerBypassPid(cmd.Process.Pid)
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		for sig := range sigCh {
			if cmd.Process != nil {
				_ = cmd.Process.Signal(sig)
			}
			if xrayCmd != nil && xrayCmd.Process != nil {
				_ = xrayCmd.Process.Signal(sig)
			}
		}
	}()

	err = cmd.Wait()
	if xrayCmd != nil && xrayCmd.Process != nil {
		_ = xrayCmd.Process.Kill()
		_ = xrayCmd.Wait()
	}
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			os.Exit(ee.ExitCode())
		}
		os.Exit(1)
	}
}
