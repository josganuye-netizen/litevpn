package ssh

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"strings"
	"time"
)

type Options struct {
	Host     string
	Port     int
	User     string
	Password string
	Mode     string // "tcp", "tls", "ws", "wss"
	SNI      string
	WSHost   string
	WSPath   string
	Payload  string
}

func dialTransport(ctx context.Context, opt Options) (net.Conn, error) {
	port := opt.Port
	if port < 1 || port > 65535 {
		port = 22
	}
	addr := net.JoinHostPort(strings.Trim(strings.TrimSpace(opt.Host), "[]"), fmt.Sprintf("%d", port))

	d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}

	mode := strings.ToLower(strings.TrimSpace(opt.Mode))
	if mode == "" {
		mode = "tcp"
	}

	if mode == "tls" || mode == "wss" {
		sni := strings.TrimSpace(opt.SNI)
		if sni == "" {
			sni = opt.Host
		}
		tconn := tls.Client(conn, &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: true,
		})
		_ = tconn.SetDeadline(time.Now().Add(15 * time.Second))
		if err := tconn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("tls handshake: %w", err)
		}
		_ = tconn.SetDeadline(time.Time{})
		conn = tconn
	}

	if mode == "ws" || mode == "wss" || strings.TrimSpace(opt.Payload) != "" {
		if err := doHTTPUpgrade(conn, opt); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}

	return conn, nil
}

func doHTTPUpgrade(conn net.Conn, opt Options) error {
	path := strings.TrimSpace(opt.WSPath)
	if path == "" {
		path = "/"
	}
	wsHost := strings.TrimSpace(opt.WSHost)
	if wsHost == "" {
		wsHost = opt.Host
	}

	keyBytes := make([]byte, 16)
	_, _ = rand.Read(keyBytes)
	wsKey := base64.StdEncoding.EncodeToString(keyBytes)

	var req string
	if p := strings.TrimSpace(opt.Payload); p != "" {
		req = strings.ReplaceAll(p, "[crlf]", "\r\n")
		req = strings.ReplaceAll(req, "[cr]", "\r")
		req = strings.ReplaceAll(req, "[lf]", "\n")
		req = strings.ReplaceAll(req, "[host]", wsHost)
		req = strings.ReplaceAll(req, "[path]", path)
		req = strings.ReplaceAll(req, "[ua]", "Go-http-client/1.1")
		if !strings.HasSuffix(req, "\r\n\r\n") {
			req += "\r\n\r\n"
		}
	} else {
		req = fmt.Sprintf(
			"GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
			path, wsHost, wsKey,
		)
	}

	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := conn.Write([]byte(req)); err != nil {
		return fmt.Errorf("write payload/ws: %w", err)
	}

	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		return fmt.Errorf("read http status: %w", err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return fmt.Errorf("read http header: %w", err)
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	_ = conn.SetDeadline(time.Time{})

	if !strings.Contains(statusLine, "101") && !strings.Contains(statusLine, "200") {
		return fmt.Errorf("unexpected http status: %s", strings.TrimSpace(statusLine))
	}
	return nil
}
