package dnstt

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sync"
	"time"

	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
	"www.bamsoftware.com/git/dnstt.git/dns"
	"www.bamsoftware.com/git/dnstt.git/noise"
	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

const idleTimeout = 2 * time.Minute

type Options struct {
	Domain        string
	PubkeyHex     string
	Resolver      string
	QType         string
	KCPWnd        int
	StreamBuf     int
	MaxRecvBuf    int
	UDPBufBytes   int
	Sockets       int
	RecvQueue     int
	PollLimit     int
	InitPollDelay time.Duration
	MaxPollDelay  time.Duration
	BurstPoll     int
	FastKCP       bool
	KCPInterval   int
	KCPResend     int
	KCPNC         int
	DynamicPoll   bool
}

func dnsNameCapacity(domain dns.Name) int {
	capacity := 255
	capacity -= 1
	for _, label := range domain {
		capacity -= len(label) + 1
	}
	capacity = capacity * 63 / 64
	capacity = capacity * 5 / 8
	return capacity
}

func handle(local net.Conn, sess *smux.Session, conv uint32) error {
	stream, err := sess.OpenStream()
	if err != nil {
		return fmt.Errorf("session %08x opening stream: %v", conv, err)
	}
	defer func() {
		log.Printf("end stream %08x:%d", conv, stream.ID())
		_ = stream.Close()
	}()
	log.Printf("begin stream %08x:%d", conv, stream.ID())

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, err := io.Copy(stream, local)
		if err == io.EOF {
			err = nil
		}
		if err != nil && !errors.Is(err, io.ErrClosedPipe) && !errors.Is(err, net.ErrClosed) {
			log.Printf("stream %08x:%d copy stream<-local: %v", conv, stream.ID(), err)
		}
		if tc, ok := local.(*net.TCPConn); ok {
			_ = tc.CloseRead()
		}
		_ = stream.Close()
	}()
	go func() {
		defer wg.Done()
		_, err := io.Copy(local, stream)
		if err == io.EOF {
			err = nil
		}
		if err != nil && !errors.Is(err, io.ErrClosedPipe) && !errors.Is(err, net.ErrClosed) {
			log.Printf("stream %08x:%d copy local<-stream: %v", conv, stream.ID(), err)
		}
		if tc, ok := local.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()

	return nil
}

func Run(ctx context.Context, ln net.Listener, opt Options) error {
	if opt.Resolver == "" {
		return fmt.Errorf("resolver UDP kosong")
	}
	domain, err := dns.ParseName(opt.Domain)
	if err != nil {
		return fmt.Errorf("invalid domain %+q: %w", opt.Domain, err)
	}
	pubkey, err := noise.DecodeKey(opt.PubkeyHex)
	if err != nil {
		return fmt.Errorf("pubkey format error: %w", err)
	}
	if len(pubkey) == 0 {
		return fmt.Errorf("pubkey kosong")
	}

	qtypeSpec := opt.QType
	if qtypeSpec == "" {
		qtypeSpec = os.Getenv("LITEVPN_QTYPE")
	}
	qtypeCode, qtypeLabel, err := SetQType(qtypeSpec)
	if err != nil {
		return fmt.Errorf("qtype invalid: %w", err)
	}
	log.Printf("using qtype %s (%d)", qtypeLabel, qtypeCode)

	mtu := dnsNameCapacity(domain) - 8 - 1 - numPadding - 1
	if mtu < 80 {
		return fmt.Errorf("domain %s leaves only %d bytes for payload", domain, mtu)
	}
	log.Printf("effective MTU %d", mtu)

	remoteAddr, err := net.ResolveUDPAddr("udp", opt.Resolver)
	if err != nil {
		return fmt.Errorf("resolve UDP %q: %w", opt.Resolver, err)
	}
	var udpConn net.PacketConn
	nSockets := opt.Sockets
	if nSockets <= 0 {
		nSockets = 8
	}
	recvQueue := opt.RecvQueue
	if recvQueue <= 0 {
		recvQueue = 1024
	}
	udpBuf := opt.UDPBufBytes
	if udpBuf <= 0 {
		udpBuf = 512 << 10
	}
	if mconn, merr := NewMultiUDPConnBuf(nSockets, udpBuf, recvQueue); merr == nil {
		log.Printf("using MultiUDPConn (%d sockets, buf=%d KiB, q=%d)", nSockets, udpBuf>>10, recvQueue)
		udpConn = multiUDPPacketConn{mconn}
	} else {
		log.Printf("MultiUDPConn gagal (%v), fallback 1 socket", merr)
		lc, lerr := net.ListenUDP("udp", nil)
		if lerr != nil {
			return fmt.Errorf("listen UDP: %w", lerr)
		}
		_ = lc.SetReadBuffer(udpBuf)
		_ = lc.SetWriteBuffer(udpBuf)
		udpConn = lc
	}
	defer udpConn.Close()

	pconn := NewDNSPacketConnCfg(udpConn, remoteAddr, domain, PollConfig{
		PollLimit:     opt.PollLimit,
		InitPollDelay: opt.InitPollDelay,
		MaxPollDelay:  opt.MaxPollDelay,
		BurstPoll:     opt.BurstPoll,
		DynamicPoll:   opt.DynamicPoll,
	})
	defer pconn.Close()

	stopLn := context.AfterFunc(ctx, func() {
		_ = ln.Close()
	})
	defer stopLn()

	stopUDP := context.AfterFunc(ctx, func() {
		_ = pconn.Close()
		_ = udpConn.Close()
	})
	defer stopUDP()

	conn, err := kcp.NewConn2(remoteAddr, nil, 0, 0, pconn)
	if err != nil {
		return fmt.Errorf("opening KCP conn: %w", err)
	}
	defer func() {
		log.Printf("end session %08x", conn.GetConv())
		_ = conn.Close()
	}()
	stopKCP := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stopKCP()

	log.Printf("begin session %08x", conn.GetConv())
	conn.SetStreamMode(true)
	wnd := opt.KCPWnd
	if wnd <= 0 {
		wnd = turbotunnel.QueueSize / 2
	}
	if opt.FastKCP {
		interval := opt.KCPInterval
		if interval <= 0 {
			interval = 20
		}
		resend := opt.KCPResend
		if resend <= 0 {
			resend = 2
		}
		conn.SetNoDelay(1, interval, resend, opt.KCPNC)
		conn.SetACKNoDelay(true)
		conn.SetWriteDelay(false)
		log.Printf("kcp fast mode interval=%dms resend=%d nc=%d wnd=%d", interval, resend, opt.KCPNC, wnd)
	} else {
		conn.SetNoDelay(0, 0, 0, 1)
	}
	conn.SetWindowSize(wnd, wnd)
	if rc := conn.SetMtu(mtu); !rc {
		return fmt.Errorf("setting KCP MTU %d failed", mtu)
	}

	rw, err := noise.NewClient(conn, pubkey)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("noise handshake: %w", err)
	}
	log.Printf("noise handshake ok session=%08x", conn.GetConv())

	smuxConfig := smux.DefaultConfig()
	smuxConfig.Version = 2
	smuxConfig.KeepAliveTimeout = idleTimeout
	if opt.StreamBuf > 0 {
		smuxConfig.MaxStreamBuffer = opt.StreamBuf
	} else {
		smuxConfig.MaxStreamBuffer = 256 << 10
	}
	if opt.MaxRecvBuf > 0 {
		smuxConfig.MaxReceiveBuffer = opt.MaxRecvBuf
	}
	if smuxConfig.MaxReceiveBuffer < smuxConfig.MaxStreamBuffer {
		smuxConfig.MaxReceiveBuffer = smuxConfig.MaxStreamBuffer
	}

	sess, err := smux.Client(rw, smuxConfig)
	if err != nil {
		return fmt.Errorf("opening smux session: %w", err)
	}
	log.Printf("smux ready session=%08x", conn.GetConv())
	defer sess.Close()
	stopSess := context.AfterFunc(ctx, func() {
		_ = sess.Close()
	})
	defer stopSess()

	for {
		local, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return nil
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return err
		}
		go func() {
			defer local.Close()
			if err := handle(local, sess, conn.GetConv()); err != nil {
				log.Printf("handle: %v", err)
			}
		}()
	}
}
