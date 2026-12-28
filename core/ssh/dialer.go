package ssh

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http/httputil"
	"regexp"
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

var (
	reDelaySplit = regexp.MustCompile(`(?i)\[delay_split\]`)
	reSplit      = regexp.MustCompile(`(?i)\[split\]`)
	reInstant    = regexp.MustCompile(`(?i)\[instant_split\]`)
	reConnLine   = regexp.MustCompile(`(?im)^(connection:[ \t]*)(.*?)(<<(?:DELAY_SPLIT|SPLIT|INSTANT_SPLIT)>>|\r?$)`)
	reWsKeyBlock = regexp.MustCompile(`(?im)(sec-websocket-key:[ \t]*)([^\r\n\[<]+)`)
)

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

func readHTTPHeaderBlock(rbr *bufio.Reader) (statusLine string, contentLength int64, chunked bool, connClose bool, err error) {
	sl, err := rbr.ReadString('\n')
	if err != nil {
		return "", 0, false, false, err
	}
	statusLine = strings.TrimSpace(sl)
	if !strings.HasPrefix(strings.ToUpper(statusLine), "HTTP/") {
		return statusLine, 0, false, false, fmt.Errorf("respons bukan HTTP: %.40s", statusLine)
	}
	for {
		h, err := rbr.ReadString('\n')
		if err != nil {
			return statusLine, contentLength, chunked, connClose, err
		}
		trimmed := strings.TrimSpace(h)
		if trimmed == "" {
			break
		}
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "content-length:") {
			val := strings.TrimSpace(trimmed[len("content-length:"):])
			if n, convErr := strconv.ParseInt(val, 10, 64); convErr == nil && n >= 0 {
				contentLength = n
			}
		} else if strings.HasPrefix(lower, "transfer-encoding:") && strings.Contains(lower, "chunked") {
			chunked = true
		} else if strings.HasPrefix(lower, "connection:") && strings.Contains(lower, "close") {
			connClose = true
		}
	}
	return statusLine, contentLength, chunked, connClose, nil
}

func hasUpgradeWS(p string) bool {
	for _, line := range strings.Split(p, "\n") {
		l := strings.ToLower(strings.TrimSpace(line))
		if strings.HasPrefix(l, "upgrade:") && strings.Contains(l, "websocket") {
			return true
		}
	}
	return false
}

func hasHdr(p, name string) bool {
	prefix := strings.ToLower(name) + ":"
	for _, line := range strings.Split(p, "\n") {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), prefix) {
			return true
		}
	}
	return false
}

func hasHdrVal(p, name, substr string) bool {
	prefix := strings.ToLower(name) + ":"
	sub := strings.ToLower(substr)
	for _, line := range strings.Split(p, "\n") {
		l := strings.ToLower(strings.TrimSpace(line))
		if strings.HasPrefix(l, prefix) && strings.Contains(l, sub) {
			return true
		}
	}
	return false
}

func cleanSplitToks(s string) string {
	s = strings.ReplaceAll(s, "<<DELAY_SPLIT>>", "\n")
	s = strings.ReplaceAll(s, "<<SPLIT>>", "\n")
	s = strings.ReplaceAll(s, "<<INSTANT_SPLIT>>", "\n")
	return s
}

func patchWSBlock(block, wsKey string) string {
	var tail string
	body := strings.TrimRight(block, "\r\n")
	for {
		moved := false
		for _, tok := range []string{"<<DELAY_SPLIT>>", "<<SPLIT>>", "<<INSTANT_SPLIT>>"} {
			if strings.HasSuffix(body, tok) {
				tail = tok + tail
				body = strings.TrimRight(strings.TrimSuffix(body, tok), "\r\n")
				moved = true
			}
		}
		if !moved {
			break
		}
	}
	check := cleanSplitToks(body)
	if !hasHdr(check, "connection") {
		body += "\r\nConnection: Upgrade"
	} else if !hasHdrVal(check, "connection", "upgrade") {
		body = reConnLine.ReplaceAllStringFunc(body, func(m string) string {
			sub := reConnLine.FindStringSubmatch(m)
			if len(sub) < 4 {
				return m
			}
			val := strings.TrimSpace(sub[2])
			if val == "" || strings.EqualFold(val, "close") {
				return sub[1] + "Upgrade" + sub[3]
			}
			return sub[1] + val + ", Upgrade" + sub[3]
		})
	}
	if hasHdr(check, "sec-websocket-key") {
		body = reWsKeyBlock.ReplaceAllString(body, "${1}"+wsKey)
	} else {
		body += "\r\nSec-WebSocket-Key: " + wsKey
	}
	if !hasHdr(check, "sec-websocket-version") {
		body += "\r\nSec-WebSocket-Version: 13"
	}
	return body + tail
}

func doHTTPUpgrade(conn net.Conn, opt Options) (net.Conn, error) {
	path := strings.TrimSpace(opt.WSPath)
	if path == "" {
		path = "/"
	} else if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	wsHost := strings.TrimSpace(opt.WSHost)
	if wsHost == "" {
		wsHost = strings.TrimSpace(opt.Host)
	}
	sni := strings.TrimSpace(opt.SNI)
	if sni == "" {
		sni = wsHost
	}
	serverPort := opt.Port
	if serverPort < 1 || serverPort > 65535 {
		serverPort = 22
	}
	portStr := strconv.Itoa(serverPort)
	hostPort := net.JoinHostPort(strings.Trim(strings.TrimSpace(opt.Host), "[]"), portStr)

	keyBytes := make([]byte, 16)
	_, _ = rand.Read(keyBytes)
	wsKey := base64.StdEncoding.EncodeToString(keyBytes)

	var req string
	multiStage := false
	if p := strings.TrimSpace(opt.Payload); p != "" {
		p = strings.ReplaceAll(p, "\r\n", "\n")
		p = strings.ReplaceAll(p, "\n", "\r\n")
		r := strings.NewReplacer(
			"[host_port]", hostPort,
			"[HOST_PORT]", hostPort,
			"[host]", wsHost,
			"[Host]", wsHost,
			"[HOST]", wsHost,
			"[port]", portStr,
			"[PORT]", portStr,
			"[sni]", sni,
			"[SNI]", sni,
			"[path]", path,
			"[Path]", path,
			"[PATH]", path,
			"[ua]", "Go-http-client/1.1",
			"[UA]", "Go-http-client/1.1",
			"[protocol]", "HTTP/1.1",
			"[crlf]", "\r\n",
			"[CRLF]", "\r\n",
			"[lfcr]", "\n\r",
			"[cr]", "\r",
			"[CR]", "\r",
			"[lf]", "\n",
			"[LF]", "\n",
			"[ws_key]", wsKey,
			"[WS_KEY]", wsKey,
		)
		p = r.Replace(p)
		p = reDelaySplit.ReplaceAllString(p, "<<DELAY_SPLIT>>")
		p = reSplit.ReplaceAllString(p, "<<SPLIT>>")
		p = reInstant.ReplaceAllString(p, "<<INSTANT_SPLIT>>")

		blocks := strings.Split(p, "\r\n\r\n")
		wsCount := 0
		for i, blk := range blocks {
			clean := cleanSplitToks(blk)
			if strings.TrimSpace(clean) == "" {
				continue
			}
			if hasUpgradeWS(clean) {
				blocks[i] = patchWSBlock(blk, wsKey)
				wsCount++
			}
		}
		multiStage = wsCount > 1 || len(blocks) > 2
		req = strings.Join(blocks, "\r\n\r\n")
		if !strings.HasSuffix(req, "\r\n\r\n") && !strings.HasSuffix(req, "\n\n") {
			req = strings.TrimRight(req, "\r\n") + "\r\n\r\n"
		}
	} else {
		req = fmt.Sprintf(
			"GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
			path, wsHost, wsKey,
		)
	}

	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	for i, seg := range strings.Split(req, "<<DELAY_SPLIT>>") {
		if i > 0 {
			time.Sleep(250 * time.Millisecond)
		}
		for j, part := range strings.Split(seg, "<<SPLIT>>") {
			if j > 0 {
				time.Sleep(50 * time.Millisecond)
			}
			for _, piece := range strings.Split(part, "<<INSTANT_SPLIT>>") {
				if piece == "" {
					continue
				}
				if _, err := conn.Write([]byte(piece)); err != nil {
					return nil, fmt.Errorf("write payload/ws: %w", err)
				}
			}
		}
	}

	br := bufio.NewReader(conn)
	maxTries := 1
	if multiStage {
		maxTries = 5
	}
	var lastStatus string
	var ok bool
	var buf bytes.Buffer
	_ = buf
	for tries := 0; tries < maxTries; tries++ {
		statusLine, contentLength, chunked, connClose, err := readHTTPHeaderBlock(br)
		if err != nil {
			return nil, fmt.Errorf("read http status: %w", err)
		}
		lastStatus = statusLine
		fields := strings.Fields(statusLine)
		code := ""
		if len(fields) >= 2 {
			code = fields[1]
		}
		if code == "101" || (code == "200" && !multiStage) {
			ok = true
			break
		}
		if code == "200" && multiStage && tries == maxTries-1 {
			ok = true
			break
		}
		if connClose || tries == maxTries-1 {
			break
		}
		if chunked {
			if _, err := io.CopyN(io.Discard, httputil.NewChunkedReader(br), 1<<20); err != nil && err != io.EOF {
				return nil, fmt.Errorf("drain chunked: %w", err)
			}
		} else if contentLength > 0 && contentLength <= 1<<20 {
			if _, err := io.CopyN(io.Discard, br, contentLength); err != nil {
				return nil, fmt.Errorf("drain body: %w", err)
			}
		}
	}
	_ = conn.SetDeadline(time.Time{})

	if !ok {
		return nil, fmt.Errorf("unexpected http status: %s", strings.TrimSpace(lastStatus))
	}
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}
