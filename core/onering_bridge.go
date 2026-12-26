package main

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"sort"
	"strings"
	"time"
)

func parseOneRingHosts(raw string) (realHost, bugHost string, ok bool) {
	s := strings.TrimSpace(raw)
	if len(s) < 8 || !strings.EqualFold(s[:8], "onering:") {
		return "", "", false
	}
	parts := strings.Split(s[8:], ":")
	realHost = strings.Trim(strings.TrimSpace(parts[0]), "[]")
	if len(parts) > 1 {
		bugHost = strings.Trim(strings.TrimSpace(parts[1]), "[]")
	}
	return realHost, bugHost, true
}

func indexASCIIFold(haystack []byte, needle string) int {
	n := len(needle)
	if n == 0 || n > len(haystack) {
		return -1
	}
	lower := func(b byte) byte {
		if b >= 'A' && b <= 'Z' {
			return b + ('a' - 'A')
		}
		return b
	}
	for i := 0; i <= len(haystack)-n; i++ {
		match := true
		for j := 0; j < n; j++ {
			if lower(haystack[i+j]) != lower(needle[j]) {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

func startOneRingBridge(ctx context.Context, ln net.Listener, target, rawSNI string) error {
	realHost, bugHost, _ := parseOneRingHosts(rawSNI)
	splitHint := realHost
	if splitHint == "" {
		splitHint = bugHost
	}
	tcpLn, isTCP := ln.(*net.TCPListener)
	for {
		if ctx.Err() != nil {
			return nil
		}
		if isTCP {
			_ = tcpLn.SetDeadline(time.Now().Add(500 * time.Millisecond))
		}
		clientConn, err := ln.Accept()
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go handleOneRingConn(ctx, clientConn, target, splitHint)
	}
}

func handleOneRingConn(ctx context.Context, client net.Conn, target, sniHint string) {
	defer client.Close()

	dialer := &net.Dialer{Timeout: 12 * time.Second}
	remote, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		return
	}
	defer remote.Close()

	if tc, ok := remote.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	var hdr [5]byte
	if _, err := io.ReadFull(client, hdr[:]); err != nil {
		return
	}
	if hdr[0] == 0x16 && hdr[1] == 0x03 {
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen > 0 && recLen <= 16384 {
			body := make([]byte, recLen)
			if _, err := io.ReadFull(client, body); err != nil {
				return
			}
			_ = client.SetReadDeadline(time.Time{})
			if err := writeSplitTLSRecord(remote, hdr[:3], body, sniHint); err != nil {
				return
			}
		} else {
			_ = client.SetReadDeadline(time.Time{})
			if _, err := remote.Write(hdr[:]); err != nil {
				return
			}
		}
	} else {
		_ = client.SetReadDeadline(time.Time{})
		if _, err := remote.Write(hdr[:]); err != nil {
			return
		}
	}

	done := make(chan struct{}, 2)
	pipe := func(dst io.Writer, src io.Reader) {
		_, _ = io.Copy(dst, src)
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}
	go pipe(remote, client)
	go pipe(client, remote)
	for i := 0; i < 2; i++ {
		select {
		case <-ctx.Done():
			return
		case <-done:
		}
	}
}

func writeSplitTLSRecord(dst net.Conn, recPrefix []byte, body []byte, sniHint string) error {
	const maxChunk = 200
	cuts := []int{0, len(body)}
	addCut := func(pos int) {
		if pos > 0 && pos < len(body) {
			cuts = append(cuts, pos)
		}
	}
	if len(sniHint) >= 2 {
		if idx := indexASCIIFold(body, sniHint); idx >= 0 {
			addCut(idx + 2)
			addCut(idx + len(sniHint)/2)
		}
	}
	for off := maxChunk; off < len(body); off += maxChunk {
		addCut(off)
	}
	sort.Ints(cuts)

	uniq := cuts[:0]
	for _, c := range cuts {
		if len(uniq) == 0 || uniq[len(uniq)-1] != c {
			uniq = append(uniq, c)
		}
	}

	for i := 0; i < len(uniq)-1; i++ {
		chunk := body[uniq[i]:uniq[i+1]]
		pkt := make([]byte, 5+len(chunk))
		copy(pkt[:3], recPrefix)
		binary.BigEndian.PutUint16(pkt[3:5], uint16(len(chunk)))
		copy(pkt[5:], chunk)
		if _, err := dst.Write(pkt); err != nil {
			return err
		}
		if i < len(uniq)-2 {
			time.Sleep(20 * time.Millisecond)
		}
	}
	return nil
}
