package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

func prepareMihomoConfigWithXhttp(origYamlPath string) (string, string) {
	raw, err := os.ReadFile(origYamlPath)
	if err != nil {
		return origYamlPath, ""
	}

	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return origYamlPath, ""
	}

	proxies, ok := doc["proxies"].([]any)
	if !ok || len(proxies) == 0 {
		return origYamlPath, ""
	}

	var xrayInbounds []any
	var xrayOutbounds []any
	var xrayRules []any
	nextSocksPort := 17891
	hasXhttp := false

	for i, item := range proxies {
		pm, ok := item.(map[string]any)
		if !ok {
			continue
		}
		pType, _ := pm["type"].(string)
		netType, _ := pm["network"].(string)
		if strings.ToLower(pType) != "vless" || (strings.ToLower(netType) != "xhttp" && strings.ToLower(netType) != "splithttp") {
			continue
		}

		hasXhttp = true
		localPort := nextSocksPort
		nextSocksPort++

		inTag := fmt.Sprintf("socks-xhttp-%d", i)
		outTag := fmt.Sprintf("vless-xhttp-%d", i)

		server, _ := pm["server"].(string)
		port := 443
		if pFloat, ok := pm["port"].(int); ok {
			port = pFloat
		} else if pF64, ok := pm["port"].(float64); ok {
			port = int(pF64)
		}
		uuid, _ := pm["uuid"].(string)
		sni, _ := pm["servername"].(string)
		if sni == "" {
			sni, _ = pm["sni"].(string)
		}
		if sni == "" {
			sni = server
		}
		tlsEnabled := true
		if tVal, ok := pm["tls"].(bool); ok {
			tlsEnabled = tVal
		}
		skipCert := false
		if sc, ok := pm["skip-cert-verify"].(bool); ok {
			skipCert = sc
		}
		fp, _ := pm["client-fingerprint"].(string)
		if fp == "" {
			fp = "chrome"
		}

		xhttpOpts := map[string]any{
			"path": "/",
			"mode": "auto",
		}
		if xo, ok := pm["xhttp-opts"].(map[string]any); ok {
			if p, ok := xo["path"].(string); ok && p != "" {
				xhttpOpts["path"] = p
			}
			if h, ok := xo["host"].(string); ok && h != "" {
				xhttpOpts["host"] = h
			}
			if m, ok := xo["mode"].(string); ok && m != "" {
				xhttpOpts["mode"] = m
			}
		}

		streamSettings := map[string]any{
			"network":       "xhttp",
			"xhttpSettings": xhttpOpts,
			"sockopt": map[string]any{
				"mark": 666,
			},
		}
		if tlsEnabled {
			streamSettings["security"] = "tls"
			streamSettings["tlsSettings"] = map[string]any{
				"serverName":    sni,
				"fingerprint":   fp,
			}
			if sc, ok := pm["skip-cert-verify"].(bool); ok && sc && server != "" {
				tlsCfg["verifyPeerCertByName"] = server
			}
			streamSettings["security"] = "tls"
			streamSettings["tlsSettings"] = tlsCfg
		} else {
			streamSettings["security"] = "none"
		}

		xrayInbounds = append(xrayInbounds, map[string]any{
			"tag":      inTag,
			"listen":   "127.0.0.1",
			"port":     localPort,
			"protocol": "socks",
			"settings": map[string]any{"auth": "noauth", "udp": true},
		})
		xrayOutbounds = append(xrayOutbounds, map[string]any{
			"tag":      outTag,
			"protocol": "vless",
			"settings": map[string]any{
				"address":    server,
				"port":       port,
				"id":         uuid,
				"encryption": "none",
			},
			"streamSettings": streamSettings,
		})
		xrayRules = append(xrayRules, map[string]any{
			"type":        "field",
			"inboundTag":  []string{inTag},
			"outboundTag": outTag,
		})

		// Ubah proxy XHTTP di Mihomo runtime menjadi SOCKS5 lokal ke Xray helper
		name, _ := pm["name"].(string)
		proxies[i] = map[string]any{
			"name":   name,
			"type":   "socks5",
			"server": "127.0.0.1",
			"port":   localPort,
			"udp":    true,
		}
	}

	if !hasXhttp {
		return origYamlPath, ""
	}

	rtDir := "/tmp/.xbox-mh-rt"
	_ = os.MkdirAll(rtDir, 0755)

	// Perbaiki juga override-destination: true pada sniffer saat redir-host
	if sniffer, ok := doc["sniffer"].(map[string]any); ok {
		sniffer["override-destination"] = true
	}

	mhRuntimePath := filepath.Join(rtDir, "config-runtime.yaml")
	if outYaml, err := yaml.Marshal(doc); err == nil {
		_ = os.WriteFile(mhRuntimePath, outYaml, 0644)
	} else {
		return origYamlPath, ""
	}

	xrayDoc := map[string]any{
		"log":       map[string]any{"loglevel": "warning"},
		"inbounds":  xrayInbounds,
		"outbounds": xrayOutbounds,
		"routing":   map[string]any{"rules": xrayRules},
	}
	xrRuntimePath := filepath.Join(rtDir, "xray-xhttp.json")
	if outJson, err := json.MarshalIndent(xrayDoc, "", "  "); err == nil {
		_ = os.WriteFile(xrRuntimePath, outJson, 0644)
	}

	return mhRuntimePath, xrRuntimePath
}
