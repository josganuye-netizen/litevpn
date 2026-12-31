package dnstt

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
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

func handle(local net.Conn, sess *smux.Session, conv uint32, onOpen func(error)) error {
	stream, err := sess.OpenStream()
	if onOpen != nil {
		onOpen(err)
	}
	if err != nil {
		return fmt.Errorf("session %08x opening stream: %v", conv, err)
	}
	defer func() {
		if dnsttVerboseLog { log.Printf("end stream %08x:%d", conv, stream.ID()) }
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
	if dnsttVerboseLog { log.Printf("using qtype %s (%d)", qtypeLabel, qtypeCode) }

	mtu := dnsNameCapacity(domain) - 8 - 1 - numPadding - 1
	if mtu < 80 {
		return fmt.Errorf("domain %s leaves only %d bytes for payload", domain, mtu)
	}
	if dnsttVerboseLog { log.Printf("effective MTU %d", mtu) }

	resolvers, err := parseResolvers(opt.Resolver)
	if err != nil {
		return fmt.Errorf("resolve UDP %q: %w", opt.Resolver, err)
	}
	remoteAddr := resolvers[0]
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
		if dnsttVerboseLog { log.Printf("using MultiUDPConn (%d sockets, buf=%d KiB, q=%d)", nSockets, udpBuf>>10, recvQueue) }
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
	pconn.setResolvers(resolvers)
	defer pconn.releaseResolvers()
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

	type activeSession struct {
		sess       *smux.Session
		conv       uint32
		failStreak atomic.Int64
		resetOnce  sync.Once
		resetCh    chan struct{}
	}

	var curSess atomic.Pointer[activeSession]
	connCh := make(chan net.Conn, 32)
	acceptErrCh := make(chan error, 1)

	go func() {
		for {
			local, err := ln.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
					close(connCh)
					return
				}
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				acceptErrCh <- err
				close(connCh)
				return
			}
			select {
			case connCh <- local:
			case <-ctx.Done():
				_ = local.Close()
				close(connCh)
				return
			}
		}
	}()

	buildSession := func() (*kcp.UDPSession, *activeSession, error) {
		conn, err := kcp.NewConn2(remoteAddr, nil, 0, 0, pconn)
		if err != nil {
			return nil, nil, fmt.Errorf("opening KCP conn: %w", err)
		}
		if dnsttVerboseLog { log.Printf("begin session %08x", conn.GetConv()) }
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
			if dnsttVerboseLog { log.Printf("kcp fast mode interval=%dms resend=%d nc=%d wnd=%d", interval, resend, opt.KCPNC, wnd) }
		} else {
			conn.SetNoDelay(0, 20, 32, 1)
		}
		conn.SetWindowSize(wnd, wnd)
		if rc := conn.SetMtu(mtu); !rc {
			_ = conn.Close()
			return nil, nil, fmt.Errorf("setting KCP MTU %d failed", mtu)
		}

		rw, err := noise.NewClient(conn, pubkey)
		if err != nil {
			_ = conn.Close()
			if ctx.Err() != nil {
				return nil, nil, nil
			}
			return nil, nil, fmt.Errorf("noise handshake: %w", err)
		}
		if dnsttVerboseLog { log.Printf("noise handshake ok session=%08x", conn.GetConv()) }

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
			_ = conn.Close()
			return nil, nil, fmt.Errorf("opening smux session: %w", err)
		}
		if dnsttVerboseLog { log.Printf("smux ready session=%08x", conn.GetConv()) }
		return conn, &activeSession{
			sess:    sess,
			conv:    conn.GetConv(),
			resetCh: make(chan struct{}),
		}, nil
	}

	firstConn := true
	for {
		conn, st, err := buildSession()
		if err != nil {
			if firstConn {
				return err
			}
			log.Printf("dnstt auto-reset rebuild failed: %v (retry 2s)", err)
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(2 * time.Second):
				continue
			}
		}
		if st == nil {
			return nil
		}
		firstConn = false
		curSess.Store(st)

		stopKCP := context.AfterFunc(ctx, func() {
			_ = st.sess.Close()
			_ = conn.Close()
		})

		reset := false
		for !reset {
			select {
			case <-ctx.Done():
				stopKCP()
				_ = st.sess.Close()
				log.Printf("end session %08x", st.conv)
				_ = conn.Close()
				return nil
			case err := <-acceptErrCh:
				stopKCP()
				_ = st.sess.Close()
				log.Printf("end session %08x", st.conv)
				_ = conn.Close()
				return err
			case <-st.resetCh:
				reset = true
			case local, ok := <-connCh:
				if !ok {
					stopKCP()
					_ = st.sess.Close()
					log.Printf("end session %08x", st.conv)
					_ = conn.Close()
					return nil
				}
				go func(lc net.Conn, s *activeSession) {
					defer lc.Close()
					err := handle(lc, s.sess, s.conv, func(openErr error) {
						if openErr == nil {
							s.failStreak.Store(0)
							return
						}
						msg := strings.ToLower(openErr.Error())
						if strings.Contains(msg, "timeout") || strings.Contains(msg, "closed") || errors.Is(openErr, io.EOF) || errors.Is(openErr, io.ErrClosedPipe) {
							n := s.failStreak.Add(1)
							if n >= 3 {
								s.resetOnce.Do(func() {
									log.Printf("dnstt auto-reset session=%08x streak=%d err=%v", s.conv, n, openErr)
									close(s.resetCh)
								})
							}
						}
					})
					if err != nil {
						log.Printf("handle: %v", err)
					}
				}(local, st)
			}
		}

		stopKCP()
		_ = st.sess.Close()
		log.Printf("end session %08x", st.conv)
		_ = conn.Close()

		select {
		case <-ctx.Done():
			return nil
		case <-time.After(1500 * time.Millisecond):
		}
	}
}

const dnsttVerboseLog = false
