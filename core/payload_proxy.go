package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http/httputil"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

var (
	reWsKeyHeader      = regexp.MustCompile(`(?im)(sec-websocket-key:[ \t]*)[^\r\n\[]+`)
	reDelaySplitToken  = regexp.MustCompile(`(?i)\[delay_split\]`)
	reSplitToken       = regexp.MustCompile(`(?i)\[split\]`)
	reInstantSplitTok  = regexp.MustCompile(`(?i)\[instant_split\]`)
	payloadErrCount    atomic.Int64
	payloadLastLog     atomic.Int64
	payloadOkLogged    atomic.Bool
	payloadStackLogged  atomic.Bool
	payloadFailStreak   atomic.Int64
	payloadBackoffUntil atomic.Int64
)

func logPayload(msg string) {
	n := payloadErrCount.Add(1)
	now := time.Now().UnixMilli()
	last := payloadLastLog.Load()
	if n <= 5 || now-last >= 2000 {
		if payloadLastLog.CompareAndSwap(last, now) || n <= 5 {
			fmt.Printf("[PAYLOAD] %s\n", msg)
		}
	}
}

func payloadRecordFail(reason string) {
	streak := payloadFailStreak.Add(1)
	shift := streak - 1
	if shift > 3 {
		shift = 3
	}
	delay := time.Duration(250<<shift) * time.Millisecond
	if delay > 2*time.Second {
		delay = 2 * time.Second
	}
	payloadBackoffUntil.Store(time.Now().Add(delay).UnixNano())
	if streak == 1 || streak%5 == 0 {
		logPayload(fmt.Sprintf("backoff %s streak=%d delay=%v", reason, streak, delay))
	}
}

func startPayloadProxy(ctx context.Context, ln net.Listener, v VlessCfg) error {
	payloadErrCount.Store(0)
	payloadLastLog.Store(0)
	payloadOkLogged.Store(false)
	payloadStackLogged.Store(false)
	payloadFailStreak.Store(0)
	payloadBackoffUntil.Store(0)

	targetHost, targetPort := resolveDialHostPort(v)
	target := net.JoinHostPort(targetHost, targetPort)
	hasProxy := strings.TrimSpace(v.ProxyHost) != ""
	fmt.Printf("[PAYLOAD] listener siap -> target=%s proxy=%v tls=%v payload_len=%d\n", target, hasProxy, v.TLS, len(v.Payload))

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	for {
		local, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			continue
		}
		go handlePayloadConn(ctx, local, target, v)
	}
}

func handlePayloadConn(ctx context.Context, local net.Conn, target string, v VlessCfg) {
	defer local.Close()

	_ = local.SetReadDeadline(time.Now().Add(10 * time.Second))
	lbr := bufio.NewReader(local)
	var origReq bytes.Buffer
	for {
		line, err := lbr.ReadString('\n')
		if err != nil {
			logPayload(fmt.Sprintf("baca origReq gagal: %v", err))
			return
		}
		origReq.WriteString(line)
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	_ = local.SetReadDeadline(time.Time{})

	if until := payloadBackoffUntil.Load(); until > 0 {
		if rem := time.Until(time.Unix(0, until)); rem > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(rem):
			}
		}
	}

	dialer := &net.Dialer{Timeout: 12 * time.Second}
	var remote net.Conn
	var err error
	if v.TLS {
		sni := strings.TrimSpace(v.SNI)
		if len(sni) >= 8 && strings.EqualFold(sni[:8], "onering:") {
			parts := strings.Split(sni[8:], ":")
			realHost := strings.Trim(strings.TrimSpace(parts[0]), "[]")
			var bugHost string
			if len(parts) > 1 {
				bugHost = strings.Trim(strings.TrimSpace(parts[1]), "[]")
			}
			if realHost != "" {
				sni = realHost
			} else if bugHost != "" {
				sni = bugHost
			} else {
				sni = ""
			}
		}
		if sni == "" {
			sni = v.WSHost
		}
		if sni == "" {
			sni = v.Address
		}
		tlsCfg := &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: true,
			NextProtos:         []string{"http/1.1"},
		}
		td := &tls.Dialer{NetDialer: dialer, Config: tlsCfg}
		remote, err = td.DialContext(ctx, "tcp", target)
	} else {
		remote, err = dialer.DialContext(ctx, "tcp", target)
	}
	if err != nil {
		if ctx.Err() == nil {
			payloadRecordFail("dial")
		}
		logPayload(fmt.Sprintf("dial gagal ke %s (tls=%v): %v", target, v.TLS, err))
		return
	}
	defer remote.Close()

	if err := sendCustomPayload(remote, v, origReq.String()); err != nil {
		logPayload(fmt.Sprintf("kirim payload gagal: %v", err))
		return
	}

	_ = remote.SetReadDeadline(time.Now().Add(12 * time.Second))
	rbr := bufio.NewReader(remote)
	var status101 []byte
	found101 := false
	for tries := 0; tries < 5; tries++ {
		statusLine, raw, contentLength, chunked, connClose, err := readHTTPHeaderBlock(rbr)
		if err != nil {
			logPayload(fmt.Sprintf("baca respons gagal dari %s: %v", target, err))
			return
		}
		fields := strings.Fields(statusLine)
		if len(fields) >= 2 && fields[1] == "101" {
			status101 = raw
			found101 = true
			break
		}
		if len(fields) >= 2 && (fields[1] == "429" || fields[1] == "502" || fields[1] == "503" || fields[1] == "504") && connClose {
			payloadRecordFail("http-" + fields[1])
		}
		if !payloadOkLogged.Load() || connClose {
			logPayload(fmt.Sprintf("non-101 dari %s -> %s (close=%v len=%d chunked=%v)", target, statusLine, connClose, contentLength, chunked))
		}
		if connClose {
			return
		}
		if chunked {
			if _, err := io.CopyN(io.Discard, httputil.NewChunkedReader(rbr), 1<<20); err != nil && err != io.EOF {
				logPayload(fmt.Sprintf("drain chunked gagal: %v", err))
				return
			}
		} else if contentLength > 0 {
			if contentLength > 1<<20 {
				logPayload(fmt.Sprintf("body non-101 terlalu besar (%d B)", contentLength))
				return
			}
			if _, err := io.CopyN(io.Discard, rbr, contentLength); err != nil {
				logPayload(fmt.Sprintf("drain body gagal: %v", err))
				return
			}
		}
	}
	_ = remote.SetReadDeadline(time.Time{})
	if !found101 {
		payloadRecordFail("no-101")
		logPayload(fmt.Sprintf("101 tidak ditemukan setelah 5 respons dari %s", target))
		return
	}

	if payloadFailStreak.Swap(0) > 0 {
		payloadBackoffUntil.Store(0)
	}
	if payloadOkLogged.CompareAndSwap(false, true) {
		fmt.Printf("[PAYLOAD] OK 101 Switching Protocols -> %s (tls=%v)\n", target, v.TLS)
	}

	if _, err := local.Write(status101); err != nil {
		logPayload(fmt.Sprintf("tulis 101 ke xray gagal: %v", err))
		return
	}

	errCh := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(remote, lbr)
		errCh <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(local, rbr)
		errCh <- struct{}{}
	}()
	<-errCh
}

func readHTTPHeaderBlock(rbr *bufio.Reader) (statusLine string, raw []byte, contentLength int64, chunked bool, connClose bool, err error) {
	sl, err := rbr.ReadString('\n')
	if err != nil {
		return "", nil, 0, false, false, err
	}
	var hdr bytes.Buffer
	hdr.WriteString(sl)
	statusLine = strings.TrimSpace(sl)
	if !strings.HasPrefix(strings.ToUpper(statusLine), "HTTP/") {
		return statusLine, hdr.Bytes(), 0, false, false, fmt.Errorf("respons bukan HTTP: %.40s", statusLine)
	}
	for {
		h, err := rbr.ReadString('\n')
		if err != nil {
			return statusLine, hdr.Bytes(), contentLength, chunked, connClose, err
		}
		hdr.WriteString(h)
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
	return statusLine, hdr.Bytes(), contentLength, chunked, connClose, nil
}

func hasUpgradeWebSocket(p string) bool {
	for _, line := range strings.Split(p, "\n") {
		l := strings.ToLower(strings.TrimSpace(line))
		if strings.HasPrefix(l, "upgrade:") && strings.Contains(l, "websocket") {
			return true
		}
	}
	return false
}

func hasHeader(p, name string) bool {
	prefix := strings.ToLower(name) + ":"
	for _, line := range strings.Split(p, "\n") {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), prefix) {
			return true
		}
	}
	return false
}

func sendCustomPayload(remote net.Conn, v VlessCfg, origReq string) error {
	host := v.WSHost
	if host == "" {
		host = v.Address
	}
	sni := v.SNI
	if sni == "" {
		sni = host
	}
	path := strings.TrimSpace(v.WSPath)
	if path == "" {
		path = "/"
	} else if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	portStr := fmt.Sprintf("%d", v.Port)
	hostPort := net.JoinHostPort(host, portStr)

	wsKey := "dGhlIHNhbXBsZSBub25jZQ=="
	lines := strings.Split(origReq, "\n")
	netData := ""
	if len(lines) > 0 {
		netData = strings.TrimSpace(lines[0])
	}
	for _, line := range lines {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "sec-websocket-key:") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				wsKey = strings.TrimSpace(parts[1])
			}
		}
	}

	// Normalisasi Enter asli dari EditText ke CRLF sebelum ekspansi tag [cr]/[lf]
	p := strings.ReplaceAll(v.Payload, "\r\n", "\n")
	p = strings.ReplaceAll(p, "\n", "\r\n")

	proxyDialHost, proxyDialPort := resolveDialHostPort(v)
	proxyDialTarget := net.JoinHostPort(proxyDialHost, proxyDialPort)
	ua := "Mozilla/5.0 (Linux; Android 11) AppleWebKit/537.36"
	r := strings.NewReplacer(
		"[host_port]", hostPort,
		"[HOST_PORT]", hostPort,
		"[proxy_host]", proxyDialHost,
		"[PROXY_HOST]", proxyDialHost,
		"[proxy_port]", proxyDialPort,
		"[PROXY_PORT]", proxyDialPort,
		"[proxy]", proxyDialTarget,
		"[PROXY]", proxyDialTarget,
		"[host]", host,
		"[Host]", host,
		"[HOST]", host,
		"[port]", portStr,
		"[PORT]", portStr,
		"[sni]", sni,
		"[SNI]", sni,
		"[path]", path,
		"[Path]", path,
		"[PATH]", path,
		"[ua]", ua,
		"[UA]", ua,
		"[protocol]", "HTTP/1.1",
		"[Protocol]", "HTTP/1.1",
		"[PROTOCOL]", "HTTP/1.1",
		"[method]", "GET",
		"[METHOD]", "GET",
		"[netData]", netData,
		"[netdata]", netData,
		"[NETDATA]", netData,
		"[real_raw]", origReq,
		"[raw]", origReq,
		"[RAW]", origReq,
		"[crlf]", "\r\n",
		"[CRLF]", "\r\n",
		"[lfcr]", "\n\r",
		"[LFCR]", "\n\r",
		"[cr]", "\r",
		"[CR]", "\r",
		"[lf]", "\n",
		"[LF]", "\n",
		"[ws_key]", wsKey,
		"[WS_KEY]", wsKey,
	)
	p = r.Replace(p)

	p = reDelaySplitToken.ReplaceAllString(p, "<<DELAY_SPLIT>>")
	p = reSplitToken.ReplaceAllString(p, "<<SPLIT>>")
	p = reInstantSplitTok.ReplaceAllString(p, "<<INSTANT_SPLIT>>")

	blocks := strings.Split(p, "\r\n\r\n")
	wsCount := 0
	trailingNonWS := false
	for i, blk := range blocks {
		clean := cleanSplitTokensForCheck(blk)
		if strings.TrimSpace(clean) == "" {
			continue
		}
		if hasUpgradeWebSocket(clean) {
			blocks[i] = patchUpgradeBlock(blk, wsKey)
			wsCount++
			trailingNonWS = false
		} else if wsCount > 0 {
			trailingNonWS = true
		}
	}

	if wsCount == 0 {
		if !strings.HasSuffix(p, "\r\n\r\n") && !strings.HasSuffix(p, "\n\n") {
			p = strings.TrimRight(p, "\r\n") + "\r\n\r\n"
		}
		logPayload("payload tanpa header Upgrade -> lanjut kirim origReq Xray")
		p = p + origReq
	} else {
		p = strings.Join(blocks, "\r\n\r\n")
		lastClean := strings.TrimSpace(cleanSplitTokensForCheck(blocks[len(blocks)-1]))
		if !strings.HasSuffix(p, "\r\n\r\n") && !strings.HasSuffix(p, "\n\n") && lastClean != "" {
			p = strings.TrimRight(p, "\r\n") + "\r\n\r\n"
		}
		if (trailingNonWS || wsCount > 1) && payloadStackLogged.CompareAndSwap(false, true) {
			if trailingNonWS {
				fmt.Printf("[PAYLOAD] payload tumpuk: %d blok WS + blok akhir non-WS\n", wsCount)
			} else {
				fmt.Printf("[PAYLOAD] payload tumpuk: %d blok WS dipatch\n", wsCount)
			}
		}
	}

	for i, seg := range strings.Split(p, "<<DELAY_SPLIT>>") {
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
				if _, err := remote.Write([]byte(piece)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

var (
	reConnLine   = regexp.MustCompile(`(?im)^(connection:[ \t]*)(.*?)(<<(?:DELAY_SPLIT|SPLIT|INSTANT_SPLIT)>>|\r?$)`)
	reWsKeyBlock = regexp.MustCompile(`(?im)(sec-websocket-key:[ \t]*)([^\r\n\[<]+)`)
)

func hasHeaderValue(p, name, substr string) bool {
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

func cleanSplitTokensForCheck(s string) string {
	s = strings.ReplaceAll(s, "<<DELAY_SPLIT>>", "\n")
	s = strings.ReplaceAll(s, "<<SPLIT>>", "\n")
	s = strings.ReplaceAll(s, "<<INSTANT_SPLIT>>", "\n")
	return s
}

func patchUpgradeBlock(block, wsKey string) string {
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
	check := cleanSplitTokensForCheck(body)
	if !hasHeader(check, "connection") {
		body += "\r\nConnection: Upgrade"
	} else if !hasHeaderValue(check, "connection", "upgrade") {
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
	if hasHeader(check, "sec-websocket-key") {
		body = reWsKeyBlock.ReplaceAllString(body, "${1}"+wsKey)
	} else {
		body += "\r\nSec-WebSocket-Key: " + wsKey
	}
	if !hasHeader(check, "sec-websocket-version") {
		body += "\r\nSec-WebSocket-Version: 13"
	}
	return body + tail
}

func resolveDialHostPort(v VlessCfg) (string, string) {
	fallbackHost := strings.Trim(strings.TrimSpace(v.Address), "[]")
	fallbackPort := v.Port
	if fallbackPort < 1 || fallbackPort > 65535 {
		fallbackPort = 443
	}
	defaultPortStr := fmt.Sprintf("%d", fallbackPort)

	raw := strings.TrimSpace(v.ProxyHost)
	if raw == "" {
		return fallbackHost, defaultPortStr
	}
	if idx := strings.Index(raw, "://"); idx != -1 {
		raw = raw[idx+3:]
	}
	if idx := strings.IndexAny(raw, "/?#"); idx != -1 {
		raw = raw[:idx]
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fallbackHost, defaultPortStr
	}

	if h, p, err := net.SplitHostPort(raw); err == nil {
		h = strings.Trim(strings.TrimSpace(h), "[]")
		p = strings.TrimSpace(p)
		if h == "" {
			h = fallbackHost
		}
		if n, convErr := strconv.Atoi(p); convErr == nil && n >= 1 && n <= 65535 {
			return h, strconv.Itoa(n)
		}
		return h, defaultPortStr
	}
	return strings.Trim(raw, "[]"), defaultPortStr
}
