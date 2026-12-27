package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"

	_ "github.com/xtls/xray-core/app/dispatcher"
	_ "github.com/xtls/xray-core/app/log"
	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	_ "github.com/xtls/xray-core/app/router"
	_ "github.com/xtls/xray-core/proxy/blackhole"
	_ "github.com/xtls/xray-core/proxy/socks"
	_ "github.com/xtls/xray-core/proxy/trojan"
	_ "github.com/xtls/xray-core/proxy/vless/outbound"
	_ "github.com/xtls/xray-core/proxy/vmess/outbound"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
	_ "github.com/xtls/xray-core/transport/internet/tls"
	_ "github.com/xtls/xray-core/transport/internet/grpc"
	_ "github.com/xtls/xray-core/transport/internet/httpupgrade"
	_ "github.com/xtls/xray-core/transport/internet/websocket"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
)

func startXrayMinimal(socksListen, bridgeHost, bridgePortStr string, v VlessCfg, adblock bool) (*core.Instance, error) {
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

	addr := strings.TrimSpace(v.Address)
	wsHost := strings.TrimSpace(v.WSHost)
	wsPath := strings.TrimSpace(v.WSPath)
	if wsPath == "" {
		wsPath = "/"
	} else if !strings.HasPrefix(wsPath, "/") {
		wsPath = "/" + wsPath
	}
	sni := strings.TrimSpace(v.SNI)
	targetHost := strings.TrimSpace(bridgeHost)

	security := "none"
	var tlsSettings map[string]any
	if v.TLS {
		security = "tls"
		serverName := sni
		var oneRingReal, oneRingBug string
		if len(sni) >= 8 && strings.EqualFold(sni[:8], "onering:") {
			parts := strings.Split(sni[8:], ":")
			oneRingReal = strings.Trim(strings.TrimSpace(parts[0]), "[]")
			if len(parts) > 1 {
				oneRingBug = strings.Trim(strings.TrimSpace(parts[1]), "[]")
			}
			if oneRingReal != "" {
				serverName = oneRingReal
			} else if oneRingBug != "" {
				serverName = oneRingBug
			} else {
				serverName = ""
			}
		}
		if serverName == "" {
			if wsHost != "" {
				serverName = wsHost
			} else if addr != "" {
				serverName = addr
			} else {
				serverName = targetHost
			}
		}
		tlsSettings = map[string]any{
			"serverName":  serverName,
			"alpn": func() []string {
				if strings.EqualFold(strings.TrimSpace(v.Network), "grpc") {
					return []string{"h2"}
				}
				return []string{"http/1.1"}
			}(),
			"fingerprint": "chrome",
		}
		certNames := []string{}
		addCertName := func(raw string) {
			name := strings.Trim(strings.TrimSpace(raw), "[]")
			if name == "" || net.ParseIP(name) != nil {
				return
			}
			for _, existing := range certNames {
				if strings.EqualFold(existing, name) {
					return
				}
			}
			certNames = append(certNames, name)
		}
		addCertName(serverName)
		addCertName(addr)
		addCertName(wsHost)
		addCertName(oneRingReal)
		addCertName(oneRingBug)
		if len(certNames) > 1 {
			tlsSettings["verifyPeerCertByName"] = strings.Join(certNames, ",")
		}
	}

	netType := strings.ToLower(strings.TrimSpace(v.Network))
	if netType == "" {
		netType = "ws"
	}
	streamSettings := map[string]any{
		"network":  netType,
		"security": security,
	}
	switch netType {
	case "httpupgrade":
		huSettings := map[string]any{"path": wsPath}
		if wsHost != "" {
			huSettings["host"] = wsHost
		}
		streamSettings["httpupgradeSettings"] = huSettings
	case "grpc":
		svcName := strings.TrimPrefix(wsPath, "/")
		streamSettings["grpcSettings"] = map[string]any{
			"serviceName": svcName,
			"multiMode":   false,
		}
	default:
		streamSettings["network"] = "ws"
		wsSettings := map[string]any{"path": wsPath}
		if wsHost != "" {
			wsSettings["host"] = wsHost
		}
		streamSettings["wsSettings"] = wsSettings
	}
	if tlsSettings != nil {
		streamSettings["tlsSettings"] = tlsSettings
	}

	proto := strings.ToLower(strings.TrimSpace(v.Protocol))
	if proto == "" {
		proto = "vless"
	}
	var outbound map[string]any
	switch proto {
	case "vmess":
		outbound = map[string]any{
			"protocol": "vmess",
			"settings": map[string]any{
				"vnext": []map[string]any{
					{
						"address": targetHost,
						"port":    bridgePort,
						"users": []map[string]any{
							{
								"id":       strings.TrimSpace(v.UUID),
								"alterId":  0,
								"security": "auto",
							},
						},
					},
				},
			},
			"streamSettings": streamSettings,
		}
	case "trojan":
		outbound = map[string]any{
			"protocol": "trojan",
			"settings": map[string]any{
				"servers": []map[string]any{
					{
						"address":  targetHost,
						"port":     bridgePort,
						"password": strings.TrimSpace(v.UUID),
					},
				},
			},
			"streamSettings": streamSettings,
		}
	default:
		outbound = map[string]any{
			"protocol": "vless",
			"settings": map[string]any{
				"vnext": []map[string]any{
					{
						"address": targetHost,
						"port":    bridgePort,
						"users": []map[string]any{
							{
								"id":         strings.TrimSpace(v.UUID),
								"encryption": "none",
							},
						},
					},
				},
			},
			"streamSettings": streamSettings,
		}
	}

	xrayJSON := map[string]any{
		"log": map[string]any{
			"loglevel": "warning",
			"access":   "none",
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
				"sniffing": map[string]any{
					"enabled":      adblock,
					"destOverride": []string{"http", "tls"},
				},
			},
		},
		"outbounds": []map[string]any{outbound},
	}
	if adblock {
		outbound["tag"] = "proxy"
		xrayJSON["outbounds"] = []map[string]any{
			outbound,
			{
				"tag":      "block",
				"protocol": "blackhole",
				"settings": map[string]any{},
			},
		}
		xrayJSON["routing"] = map[string]any{
			"domainStrategy": "AsIs",
			"rules": []map[string]any{
				{
					"type":        "field",
					"domain":      adblockDomains,
					"outboundTag": "block",
				},
			},
		}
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

var adblockDomains = []string{
	"domain:doubleclick.net",
	"domain:googlesyndication.com",
	"domain:googleadservices.com",
	"domain:adservice.google.com",
	"domain:pagead2.googlesyndication.com",
	"domain:admob.com",
	"domain:app-measurement.com",
	"domain:ads.tiktok.com",
	"domain:analytics.tiktok.com",
	"domain:ads-sg.tiktok.com",
	"domain:an.facebook.com",
	"domain:pixel.facebook.com",
	"domain:applovin.com",
	"domain:applvn.com",
	"domain:unityads.unity3d.com",
	"domain:ironsrc.com",
	"domain:supersonicads.com",
	"domain:vungle.com",
	"domain:chartboost.com",
	"domain:inmobi.com",
	"domain:taboola.com",
	"domain:outbrain.com",
	"domain:criteo.com",
	"domain:pubmatic.com",
	"domain:adnxs.com",
	"domain:rubiconproject.com",
	"domain:casalemedia.com",
	"domain:popads.net",
	"domain:popcash.net",
	"domain:propellerads.com",
	"domain:exoclick.com",
	"domain:adsterra.com",
	"domain:juicyads.com",
	"domain:mgid.com",
	"domain:revcontent.com",
	"domain:scorecardresearch.com",
	"domain:amazon-adsystem.com",
	"domain:ads.yahoo.com",
	"domain:advertising.com",
	"domain:ads.twitter.com",
	"domain:ads-api.twitter.com",
	"domain:mintegral.com",
	"domain:pangle.io",
	"domain:pangolin-sdk-toutiao.com",
}
