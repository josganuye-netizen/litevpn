package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

var oneRingConnSeq int64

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
	fmt.Printf("[ONERING] LISTEN %s -> target=%s split=%s\n", ln.Addr().String(), target, splitHint)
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

	id := atomic.AddInt64(&oneRingConnSeq, 1)
	logThis := id <= 5

	dialer := &net.Dialer{Timeout: 12 * time.Second}
	remote, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		if logThis {
			fmt.Printf("[ONERING #%d] dial err (%s): %v\n", id, target, err)
		}
		return
	}
	defer remote.Close()

	if tc, ok := remote.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	var hdr [5]byte
	if _, err := io.ReadFull(client, hdr[:]); err != nil {
		if logThis {
			fmt.Printf("[ONERING #%d] read hdr err: %v\n", id, err)
		}
		return
	}
	if hdr[0] == 0x16 && hdr[1] == 0x03 {
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen > 0 && recLen <= 16384 {
			body := make([]byte, recLen)
			if _, err := io.ReadFull(client, body); err != nil {
				if logThis {
					fmt.Printf("[ONERING #%d] read body err (len=%d): %v\n", id, recLen, err)
				}
				return
			}
			_ = client.SetReadDeadline(time.Time{})
			sniIdx, chunks, werr := writeSplitTLSRecord(remote, hdr[:3], body, sniHint)
			if logThis {
				fmt.Printf("[ONERING #%d] split hdr=%x len=%d sniIdx=%d chunks=%d err=%v\n", id, hdr[:3], recLen, sniIdx, chunks, werr)
			}
			if werr != nil {
				return
			}
			if logThis {
				_ = remote.SetReadDeadline(time.Now().Add(5 * time.Second))
				var first [16]byte
				n, rerr := remote.Read(first[:])
				_ = remote.SetReadDeadline(time.Time{})
				fmt.Printf("[ONERING #%d] first resp n=%d hex=%x err=%v\n", id, n, first[:n], rerr)
				if n > 0 {
					if _, cwerr := client.Write(first[:n]); cwerr != nil {
						return
					}
				}
				if rerr != nil {
					return
				}
			}
		} else {
			_ = client.SetReadDeadline(time.Time{})
			if logThis {
				fmt.Printf("[ONERING #%d] large/zero hdr=%x recLen=%d\n", id, hdr[:], recLen)
			}
			if _, err := remote.Write(hdr[:]); err != nil {
				return
			}
		}
	} else {
		_ = client.SetReadDeadline(time.Time{})
		if logThis {
			fmt.Printf("[ONERING #%d] non-tls hdr=%x\n", id, hdr[:])
		}
		if _, err := remote.Write(hdr[:]); err != nil {
			return
		}
	}

	done := make(chan struct{}, 2)
	pipe := func(dir string, dst io.Writer, src io.Reader) {
		srcConn, isConn := src.(net.Conn)
		buf := make([]byte, 32*1024)
		var n int64
		var perr error
		for {
			if isConn {
				_ = srcConn.SetReadDeadline(time.Now().Add(120 * time.Second))
			}
			nr, rerr := src.Read(buf)
			if nr > 0 {
				nw, werr := dst.Write(buf[:nr])
				n += int64(nw)
				if werr != nil {
					perr = werr
					break
				}
			}
			if rerr != nil {
				if rerr != io.EOF {
					perr = rerr
				}
				break
			}
		}
		if logThis {
			fmt.Printf("[ONERING #%d] %s n=%d err=%v\n", id, dir, n, perr)
		}
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}
	go pipe("c2r", remote, client)
	go pipe("r2c", client, remote)
	for i := 0; i < 2; i++ {
		select {
		case <-ctx.Done():
			return
		case <-done:
		}
	}
}

func writeSplitTLSRecord(dst net.Conn, recPrefix []byte, body []byte, sniHint string) (int, int, error) {
	const maxChunk = 200
	sniIdx := -1
	cuts := []int{0, len(body)}
	addCut := func(pos int) {
		if pos > 0 && pos < len(body) {
			cuts = append(cuts, pos)
		}
	}
	if len(sniHint) >= 2 {
		if idx := indexASCIIFold(body, sniHint); idx >= 0 {
			sniIdx = idx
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
	chunks := len(uniq) - 1

	for i := 0; i < chunks; i++ {
		chunk := body[uniq[i]:uniq[i+1]]
		pkt := make([]byte, 5+len(chunk))
		copy(pkt[:3], recPrefix)
		binary.BigEndian.PutUint16(pkt[3:5], uint16(len(chunk)))
		copy(pkt[5:], chunk)
		if _, err := dst.Write(pkt); err != nil {
			return sniIdx, chunks, err
		}
		if i < chunks-1 {
			time.Sleep(20 * time.Millisecond)
		}
	}
	return sniIdx, chunks, nil
}
