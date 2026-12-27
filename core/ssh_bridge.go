package main

import (
	"context"

	"litevpn/core/ssh"
)

type SSHConfig struct {
	Host      string `json:"host"`
	Port      int    `json:"port"`
	User      string `json:"user"`
	Password  string `json:"password"`
	Mode      string `json:"mode"` // tcp, tls, ws, wss
	SNI       string `json:"sni"`
	WSHost    string `json:"ws_host"`
	WSPath    string `json:"ws_path"`
	Payload   string `json:"payload"`
	ProxyHost string `json:"proxy_host"`
	ProxyPort int    `json:"proxy_port"`
}

func startSSHBridge(ctx context.Context, socksListen string, s SSHConfig, onReady func()) error {
	return ssh.Run(ctx, socksListen, ssh.Options{
		Host:      s.Host,
		Port:      s.Port,
		User:      s.User,
		Password:  s.Password,
		Mode:      s.Mode,
		SNI:       s.SNI,
		WSHost:    s.WSHost,
		WSPath:    s.WSPath,
		Payload:   s.Payload,
		ProxyHost: s.ProxyHost,
		ProxyPort: s.ProxyPort,
	}, onReady)
}
