package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

func startPayloadProxy(ctx context.Context, ln net.Listener, v VlessCfg) error {
	target := net.JoinHostPort(v.Address, fmt.Sprintf("%d", v.Port))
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

	// Baca request HTTP Upgrade WS awal dari xray-core (disimpan hanya untuk cek key/header bila perlu)
	_ = local.SetReadDeadline(time.Now().Add(10 * time.Second))
	lbr := bufio.NewReader(local)
	var origReq bytes.Buffer
	for {
		line, err := lbr.ReadString('\n')
		if err != nil {
			return
		}
		origReq.WriteString(line)
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	_ = local.SetReadDeadline(time.Time{})

	// Dial ke server tujuan (atau bug host / IP CDN)
	dialer := &net.Dialer{Timeout: 12 * time.Second}
	var remote net.Conn
	var err error
	if v.TLS {
		sni := v.SNI
		if sni == "" {
			sni = v.WSHost
		}
		if sni == "" {
			sni = v.Address
		}
		tlsCfg := &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: true,
		}
		remote, err = tls.DialWithDialer(dialer, "tcp", target, tlsCfg)
	} else {
		remote, err = dialer.DialContext(ctx, "tcp", target)
	}
	if err != nil {
		return
	}
	defer remote.Close()

	// Kirim custom payload (pecah per [split] / [delay_split])
	if err := sendCustomPayload(remote, v, origReq.String()); err != nil {
		return
	}

	// Drain respons awal (mis. 200 OK / 301 / 400) sampai menemukan 101 Switching Protocols
	_ = remote.SetReadDeadline(time.Now().Add(12 * time.Second))
	rbr := bufio.NewReader(remote)
	var status101 bytes.Buffer
	found101 := false
	for tries := 0; tries < 5; tries++ {
		statusLine, err := rbr.ReadString('\n')
		if err != nil {
			return
		}
		var hdr bytes.Buffer
		hdr.WriteString(statusLine)
		for {
			h, err := rbr.ReadString('\n')
			if err != nil {
				return
			}
			hdr.WriteString(h)
			if h == "\r\n" || h == "\n" {
				break
			}
		}
		if strings.Contains(statusLine, " 101 ") {
			status101 = hdr
			found101 = true
			break
		}
	}
	_ = remote.SetReadDeadline(time.Time{})
	if !found101 {
		return
	}

	// Teruskan respons 101 asli ke xray-core
	if _, err := local.Write(status101.Bytes()); err != nil {
		return
	}

	// Relay dua arah (WS framing tetap dihandle xray-core)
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

func sendCustomPayload(remote net.Conn, v VlessCfg, origReq string) error {
	host := v.WSHost
	if host == "" {
		host = v.Address
	}
	sni := v.SNI
	if sni == "" {
		sni = host
	}
	path := v.WSPath
	if path == "" {
		path = "/"
	}

	// Ambil Sec-WebSocket-Key dari request asli xray-core supaya server WS menerima upgrade
	wsKey := "dGhlIHNhbXBsZSBub25jZQ=="
	for _, line := range strings.Split(origReq, "\n") {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "sec-websocket-key:") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				wsKey = strings.TrimSpace(parts[1])
			}
		}
	}

	p := v.Payload
	r := strings.NewReplacer(
		"[host]", host,
		"[sni]", sni,
		"[path]", path,
		"[ua]", "Mozilla/5.0 (Linux; Android 11) AppleWebKit/537.36",
		"[protocol]", "HTTP/1.1",
		"[crlf]", "\r\n",
		"[cr]", "\r",
		"[lf]", "\n",
		"[ws_key]", wsKey,
	)
	p = r.Replace(p)

	// Ganti placeholderSec-WebSocket-Key jika user tidak menuliskan [ws_key]
	if !strings.Contains(strings.ToLower(p), "sec-websocket-key:") && strings.Contains(strings.ToLower(p), "upgrade: websocket") {
		p = strings.TrimRight(p, "\r\n") + "\r\nSec-WebSocket-Key: " + wsKey + "\r\nSec-WebSocket-Version: 13\r\n\r\n"
	}

	// Pecah berdasarkan [delay_split] dan [split]
	segments := strings.Split(p, "[delay_split]")
	for i, seg := range segments {
		if i > 0 {
			time.Sleep(250 * time.Millisecond)
		}
		parts := strings.Split(seg, "[split]")
		for j, part := range parts {
			if j > 0 {
				time.Sleep(50 * time.Millisecond)
			}
			if part == "" {
				continue
			}
			if _, err := remote.Write([]byte(part)); err != nil {
				return err
			}
		}
	}
	return nil
}
