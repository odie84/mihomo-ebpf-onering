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

//go:embed embed/mihomo-ebpf-arm64
var mihomoEbpfBin []byte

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

func main() {
	invoked := filepath.Base(os.Args[0])
	useEbpf := invoked == "mihomo-ebpf" && !strings.Contains(invoked, "onering")

	var childArgs []string
	for _, arg := range os.Args[1:] {
		switch arg {
		case "--ebpf":
			useEbpf = true
		case "--onering":
			useEbpf = false
		default:
			childArgs = append(childArgs, arg)
		}
	}

	var (
		targetBin string
		err       error
	)
	if useEbpf {
		targetBin, err = extractBin(mihomoEbpfBin, "mihomo-ebpf-core")
	} else {
		targetBin, err = extractBin(mihomoOneringBin, "mihomo-onering-core")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "extract mihomo core:", err)
		os.Exit(1)
	}

	cmd := exec.Command(targetBin, childArgs...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Start(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		for sig := range sigCh {
			if cmd.Process != nil {
				_ = cmd.Process.Signal(sig)
			}
		}
	}()

	if err := cmd.Wait(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			os.Exit(ee.ExitCode())
		}
		os.Exit(1)
	}
}
