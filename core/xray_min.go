package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"strconv"

	_ "github.com/xtls/xray-core/app/dispatcher"
	_ "github.com/xtls/xray-core/app/log"
	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	_ "github.com/xtls/xray-core/proxy/socks"
	_ "github.com/xtls/xray-core/proxy/vless/outbound"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
	_ "github.com/xtls/xray-core/transport/internet/tls"
	_ "github.com/xtls/xray-core/transport/internet/websocket"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
)

func startXrayMinimal(socksListen, bridgeHost, bridgePortStr string, v VlessCfg) (*core.Instance, error) {
	socksHost, socksPortStr, err := net.SplitHostPort(socksListen)
	if err != nil {
		return nil, fmt.Errorf("socks_listen: %w", err)
	}
	socksPort, err := strconv.Atoi(socksPortStr)
	if err != nil {
		return nil, fmt.Errorf("socks port: %w", err)
	}
	bridgePort, err := strconv.Atoi(bridgePortStr)
	if err != nil {
		return nil, fmt.Errorf("bridge port: %w", err)
	}

	security := "none"
	var tlsSettings map[string]any
	if v.TLS {
		security = "tls"
		tlsSettings = map[string]any{
			"serverName": func() string {
				if v.SNI != "" {
					return v.SNI
				}
				return v.WSHost
			}(),
			"alpn":        []string{"http/1.1"},
			"fingerprint": "chrome",
		}
	}

	wsSettings := map[string]any{
		"path": v.WSPath,
	}
	if v.WSHost != "" {
		wsSettings["host"] = v.WSHost
	}

	streamSettings := map[string]any{
		"network":    "ws",
		"security":   security,
		"wsSettings": wsSettings,
	}
	if tlsSettings != nil {
		streamSettings["tlsSettings"] = tlsSettings
	}

	xrayJSON := map[string]any{
		"log": map[string]any{
			"loglevel": "warning",
		},
		"inbounds": []map[string]any{
			{
				"listen":   socksHost,
				"port":     socksPort,
				"protocol": "socks",
				"settings": map[string]any{
					"auth": "noauth",
					"udp":  true,
				},
			},
		},
		"outbounds": []map[string]any{
			{
				"protocol": "vless",
				"settings": map[string]any{
					"vnext": []map[string]any{
						{
							"address": bridgeHost,
							"port":    bridgePort,
							"users": []map[string]any{
								{
									"id":         v.UUID,
									"encryption": "none",
								},
							},
						},
					},
				},
				"streamSettings": streamSettings,
			},
		},
	}

	raw, err := json.Marshal(xrayJSON)
	if err != nil {
		return nil, err
	}

	cfg, err := serial.LoadJSONConfig(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("load xray config: %w", err)
	}

	inst, err := core.New(cfg)
	if err != nil {
		return nil, fmt.Errorf("core.New: %w", err)
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		return nil, fmt.Errorf("inst.Start: %w", err)
	}
	return inst, nil
}
