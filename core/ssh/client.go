package ssh

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	xssh "golang.org/x/crypto/ssh"
)

func Run(ctx context.Context, listenAddr string, opt Options, onReady func()) error {
	rawConn, err := dialTransport(ctx, opt)
	if err != nil {
		return fmt.Errorf("dial transport: %w", err)
	}

	sshCfg := &xssh.ClientConfig{
		User: opt.User,
		Auth: []xssh.AuthMethod{
			xssh.Password(opt.Password),
		},
		HostKeyCallback: xssh.InsecureIgnoreHostKey(),
		Timeout:         15 * time.Second,
	}

	c, chans, reqs, err := xssh.NewClientConn(rawConn, net.JoinHostPort(opt.Host, strconv.Itoa(opt.Port)), sshCfg)
	if err != nil {
		_ = rawConn.Close()
		return fmt.Errorf("ssh handshake: %w", err)
	}
	client := xssh.NewClient(c, chans, reqs)
	defer client.Close()

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("listen socks5: %w", err)
	}
	defer ln.Close()

	go func() {
		<-ctx.Done()
		_ = ln.Close()
		_ = client.Close()
	}()

	// Keepalive SSH agar tidak mudah putus saat idle
	go func() {
		t := time.NewTicker(25 * time.Second)
		kaFail := 0
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if _, _, err := client.SendRequest("keepalive@openssh.com", true, nil); err != nil {
					kaFail++
					fmt.Printf("SSH keepalive gagal (%d/3): %v\n", kaFail, err)
					if kaFail >= 3 {
						_ = ln.Close()
						return
					}
				} else {
					kaFail = 0
				}
			}
		}
	}()

	if onReady != nil {
		onReady()
	}

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go handleSOCKS5(conn, client)
	}
}

func handleSOCKS5(local net.Conn, client *xssh.Client) {
	defer local.Close()
	_ = local.SetDeadline(time.Now().Add(15 * time.Second))

	hdr := make([]byte, 2)
	if _, err := io.ReadFull(local, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(local, methods); err != nil {
		return
	}
	_, _ = local.Write([]byte{0x05, 0x00}) // No auth

	req := make([]byte, 4)
	if _, err := io.ReadFull(local, req); err != nil || req[0] != 0x05 || req[1] != 0x01 {
		_, _ = local.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var host string
	switch req[3] {
	case 0x01: // IPv4
		ip := make([]byte, 4)
		if _, err := io.ReadFull(local, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	case 0x03: // Domain
		lb := make([]byte, 1)
		if _, err := io.ReadFull(local, lb); err != nil {
			return
		}
		dm := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(local, dm); err != nil {
			return
		}
		host = string(dm)
	case 0x04: // IPv6
		ip := make([]byte, 16)
		if _, err := io.ReadFull(local, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	default:
		return
	}

	pb := make([]byte, 2)
	if _, err := io.ReadFull(local, pb); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(pb)
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))

	remote, err := client.Dial("tcp", target)
	if err != nil {
		_, _ = local.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer remote.Close()

	_, _ = local.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	_ = local.SetDeadline(time.Time{})

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		copyWithIdle(remote, local, local, 120*time.Second)
		if cw, ok := remote.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		copyWithIdle(local, remote, nil, 120*time.Second)
		if cw, ok := local.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	wg.Wait()
}

func copyWithIdle(dst io.Writer, src io.Reader, c net.Conn, idle time.Duration) {
	buf := make([]byte, 32*1024)
	for {
		if c != nil {
			_ = c.SetReadDeadline(time.Now().Add(idle))
		}
		n, rerr := src.Read(buf)
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if rerr != nil {
			return
		}
	}
}
