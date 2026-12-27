package ssh

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

type Options struct {
	Host      string
	Port      int
	User      string
	Password  string
	Mode      string // "tcp", "tls", "ws", "wss"
	SNI       string
	WSHost    string
	WSPath    string
	Payload   string
	ProxyHost string
	ProxyPort int
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

func resolveDialTarget(opt Options) (addr string, dialPort int, useProxy bool) {
	serverPort := opt.Port
	if serverPort < 1 || serverPort > 65535 {
		serverPort = 22
	}
	serverHost := strings.Trim(strings.TrimSpace(opt.Host), "[]")

	ph := strings.TrimSpace(opt.ProxyHost)
	if ph == "" {
		return net.JoinHostPort(serverHost, strconv.Itoa(serverPort)), serverPort, false
	}

	proxyHost := ph
	proxyPort := opt.ProxyPort
	if h, p, err := net.SplitHostPort(ph); err == nil {
		proxyHost = h
		if proxyPort < 1 || proxyPort > 65535 {
			if pn, err := strconv.Atoi(p); err == nil && pn >= 1 && pn <= 65535 {
				proxyPort = pn
			}
		}
	}
	proxyHost = strings.Trim(strings.TrimSpace(proxyHost), "[]")
	if proxyPort < 1 || proxyPort > 65535 {
		proxyPort = serverPort
	}
	return net.JoinHostPort(proxyHost, strconv.Itoa(proxyPort)), proxyPort, true
}

func dialTransport(ctx context.Context, opt Options) (net.Conn, error) {
	addr, dialPort, useProxy := resolveDialTarget(opt)

	d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}

	mode := strings.ToLower(strings.TrimSpace(opt.Mode))
	if mode == "" {
		mode = "tcp"
	}
	hasPayload := strings.TrimSpace(opt.Payload) != ""
	serverPort := opt.Port
	if serverPort < 1 || serverPort > 65535 {
		serverPort = 22
	}

	isPlainProxyPort := dialPort == 80 || dialPort == 8080 || dialPort == 3128 || dialPort == 8880
	if useProxy && !hasPayload && (mode == "tcp" || ((mode == "tls" || mode == "wss") && isPlainProxyPort)) {
		c2, err := doHTTPConnect(conn, opt.Host, serverPort)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = c2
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

	if mode == "ws" || mode == "wss" || hasPayload {
		c2, err := doHTTPUpgrade(conn, opt)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = c2
	}

	return conn, nil
}

func doHTTPConnect(conn net.Conn, targetHost string, targetPort int) (net.Conn, error) {
	hp := net.JoinHostPort(strings.Trim(strings.TrimSpace(targetHost), "[]"), strconv.Itoa(targetPort))
	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Connection: keep-alive\r\n\r\n", hp, hp)
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := conn.Write([]byte(req)); err != nil {
		return nil, fmt.Errorf("write http connect: %w", err)
	}
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("read http connect status: %w", err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("read http connect header: %w", err)
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	_ = conn.SetDeadline(time.Time{})
	if !strings.Contains(statusLine, " 200") {
		return nil, fmt.Errorf("proxy connect gagal: %s", strings.TrimSpace(statusLine))
	}
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

func doHTTPUpgrade(conn net.Conn, opt Options) (net.Conn, error) {
	path := strings.TrimSpace(opt.WSPath)
	if path == "" {
		path = "/"
	}
	wsHost := strings.TrimSpace(opt.WSHost)
	if wsHost == "" {
		wsHost = opt.Host
	}
	serverPort := opt.Port
	if serverPort < 1 || serverPort > 65535 {
		serverPort = 22
	}
	hostPort := net.JoinHostPort(strings.Trim(strings.TrimSpace(opt.Host), "[]"), strconv.Itoa(serverPort))

	keyBytes := make([]byte, 16)
	_, _ = rand.Read(keyBytes)
	wsKey := base64.StdEncoding.EncodeToString(keyBytes)

	var req string
	if p := strings.TrimSpace(opt.Payload); p != "" {
		req = strings.ReplaceAll(p, "[crlf]", "\r\n")
		req = strings.ReplaceAll(req, "[cr]", "\r")
		req = strings.ReplaceAll(req, "[lf]", "\n")
		req = strings.ReplaceAll(req, "[host_port]", hostPort)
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
		return nil, fmt.Errorf("write payload/ws: %w", err)
	}

	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("read http status: %w", err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("read http header: %w", err)
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	_ = conn.SetDeadline(time.Time{})

	if !strings.Contains(statusLine, "101") && !strings.Contains(statusLine, "200") {
		return nil, fmt.Errorf("unexpected http status: %s", strings.TrimSpace(statusLine))
	}
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}
