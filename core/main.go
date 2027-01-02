package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"
	"time"
)

type Config struct {
	SocksListen string    `json:"socks_listen"`
	Profile     string    `json:"profile"`
	DNS         DNSConfig `json:"dns"`
	VLESS       VlessCfg  `json:"vless"`
	SSH         SSHConfig `json:"ssh"`
	AdBlock     bool      `json:"adblock"`
}

type DNSConfig struct {
	Domain            string `json:"domain"`
	PubkeyHex         string `json:"pubkey_hex"`
	Resolver          string `json:"resolver"`
	QType             string `json:"qtype"`
	Mode              string `json:"mode"`
	TestHandshakeOnly bool   `json:"test_handshake_only"`
}

type VlessCfg struct {
	Protocol  string `json:"protocol"`
	Address   string `json:"address"`
	Port      int    `json:"port"`
	UUID      string `json:"uuid"`
	WSPath    string `json:"ws_path"`
	WSHost    string `json:"ws_host"`
	SNI       string `json:"sni"`
	TLS       bool   `json:"tls"`
	Payload   string `json:"payload"`
	ProxyHost string `json:"proxy_host"`
	Network   string `json:"network"`
}

type Preset struct {
	MemLimitBytes int64
	GOGC          int
	MaxProcs      int
	KCPWnd        int
	StreamBuf     int
	MaxRecvBuf    int
	UDPBufBytes   int
	DNSSockets    int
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

func pickPreset(name string) Preset {
	switch strings.ToLower(name) {
	case "eco": // Wnd 128: burst=1, ACKNoDelay=false, 1 socket, FastKCP=false
		return Preset{
			MemLimitBytes: 96 << 20,
			GOGC:          75,
			MaxProcs:      4,
			KCPWnd:        128,
			StreamBuf:     1 << 20,
			MaxRecvBuf:    8 << 20,
			UDPBufBytes:   2 << 20,
			DNSSockets:    1,
			RecvQueue:     2048,
			PollLimit:     512,
			InitPollDelay: 500 * time.Millisecond,
			MaxPollDelay:  10 * time.Second,
			BurstPoll:     1,
			FastKCP:       false,
			KCPInterval:   10,
			KCPResend:     2,
			KCPNC:         1,
			DynamicPoll:   true,
		}
	case "turbo": // Wnd 384: burst=1, ACKNoDelay=false, 1 socket, FastKCP=false
		return Preset{
			MemLimitBytes: 96 << 20,
			GOGC:          75,
			MaxProcs:      4,
			KCPWnd:        512,
			StreamBuf:     1 << 20,
			MaxRecvBuf:    8 << 20,
			UDPBufBytes:   2 << 20,
			DNSSockets:    1,
			RecvQueue:     2048,
			PollLimit:     512,
			InitPollDelay: 150 * time.Millisecond,
			MaxPollDelay:  3 * time.Second,
			BurstPoll:     1,
			FastKCP:       true,
			KCPInterval:   25,
			KCPResend:     2,
			KCPNC:         1,
			DynamicPoll:   true,
		}
	default: // balanced = Wnd 256: burst=1, ACKNoDelay=false, 1 socket, FastKCP=false
		return Preset{
			MemLimitBytes: 96 << 20,
			GOGC:          75,
			MaxProcs:      4,
			KCPWnd:        256,
			StreamBuf:     1 << 20,
			MaxRecvBuf:    8 << 20,
			UDPBufBytes:   2 << 20,
			DNSSockets:    1,
			RecvQueue:     2048,
			PollLimit:     512,
			InitPollDelay: 500 * time.Millisecond,
			MaxPollDelay:  10 * time.Second,
			BurstPoll:     1,
			FastKCP:       false,
			KCPInterval:   10,
			KCPResend:     2,
			KCPNC:         1,
			DynamicPoll:   true,
		}
	}
}

func main() {
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Printf("ERR baca stdin: %v\n", err)
		os.Exit(1)
	}

	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		fmt.Printf("ERR json tidak valid: %v\n", err)
		os.Exit(1)
	}
	if cfg.SocksListen == "" {
		cfg.SocksListen = "127.0.0.1:10808"
	}
	cfg.DNS.Domain = strings.TrimSpace(cfg.DNS.Domain)
	cfg.DNS.PubkeyHex = strings.TrimSpace(cfg.DNS.PubkeyHex)
	cfg.DNS.Resolver = strings.TrimSpace(cfg.DNS.Resolver)
	cfg.DNS.QType = strings.TrimSpace(cfg.DNS.QType)
	cfg.VLESS.Protocol = strings.ToLower(strings.TrimSpace(cfg.VLESS.Protocol))
	if cfg.VLESS.Protocol == "" {
		cfg.VLESS.Protocol = "vless"
	}
	cfg.VLESS.Address = strings.Trim(strings.TrimSpace(cfg.VLESS.Address), "[]")
	cfg.VLESS.UUID = strings.TrimSpace(cfg.VLESS.UUID)
	cfg.VLESS.WSPath = strings.TrimSpace(cfg.VLESS.WSPath)
	cfg.VLESS.WSHost = strings.TrimSpace(cfg.VLESS.WSHost)
	cfg.VLESS.SNI = strings.TrimSpace(cfg.VLESS.SNI)
	cfg.VLESS.ProxyHost = strings.TrimSpace(cfg.VLESS.ProxyHost)
	if cfg.VLESS.Port < 1 || cfg.VLESS.Port > 65535 {
		cfg.VLESS.Port = 443
	}

	p := pickPreset(cfg.Profile)
	runtime.GOMAXPROCS(p.MaxProcs)
	debug.SetGCPercent(p.GOGC)
	debug.SetMemoryLimit(p.MemLimitBytes)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if strings.TrimSpace(cfg.SSH.Host) != "" {
		sshCfg := cfg.SSH
		if strings.TrimSpace(cfg.DNS.Domain) != "" {
			dnsLn, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				fmt.Printf("ERR listen dnstt-ssh: %v\n", err)
				os.Exit(1)
			}
			defer dnsLn.Close()
			dnsPort := dnsLn.Addr().(*net.TCPAddr).Port
			go func() {
				bo := time.Second
				for {
					err := startDNSTTBridge(ctx, dnsLn, cfg.DNS, p)
					if ctx.Err() != nil {
						return
					}
					fmt.Printf("WARN dnstt-ssh putus (%v), auto-reconnect dalam %v...\n", err, bo)
					select {
					case <-ctx.Done():
						return
					case <-time.After(bo):
					}
					if bo < 5*time.Second {
						bo *= 2
						if bo > 5*time.Second {
							bo = 5 * time.Second
						}
					}
				}
			}()
			sshCfg.Host = "127.0.0.1"
			sshCfg.Port = dnsPort
			sshCfg.Mode = "tcp"
			sshCfg.SNI = ""
			sshCfg.WSHost = ""
			sshCfg.WSPath = ""
			sshCfg.Payload = ""
			sshCfg.ProxyHost = ""
			sshCfg.ProxyPort = 0
			fmt.Printf("DNSTT-SSH bridge aktif di 127.0.0.1:%d\n", dnsPort)
		}
		readyOnce := false
		onReady := func() {
			if !readyOnce {
				readyOnce = true
				fmt.Printf("READY %s\n", cfg.SocksListen)
			}
		}
		backoff := time.Second
		for {
			err := startSSHBridge(ctx, cfg.SocksListen, sshCfg, onReady)
			if ctx.Err() != nil {
				return
			}
			fmt.Printf("WARN ssh putus (%v), auto-reconnect dalam %v...\n", err, backoff)
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < 5*time.Second {
				backoff *= 2
				if backoff > 5*time.Second {
					backoff = 5 * time.Second
				}
			}
		}
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Printf("ERR listen internal: %v\n", err)
		os.Exit(1)
	}
	defer ln.Close()

	bridgeHost, bridgePortStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		fmt.Printf("ERR parse addr internal: %v\n", err)
		os.Exit(1)
	}

	dnsttErr := make(chan error, 1)
	xrayTLS := cfg.VLESS.TLS
	runWithReconnect := func(name string, fn func() error) {
		backoff := time.Second
		for {
			err := fn()
			if ctx.Err() != nil {
				dnsttErr <- nil
				return
			}
			fmt.Printf("WARN %s putus (%v), auto-reconnect dalam %v...\n", name, err, backoff)
			select {
			case <-ctx.Done():
				dnsttErr <- nil
				return
			case <-time.After(backoff):
			}
			if backoff < 5*time.Second {
				backoff *= 2
				if backoff > 5*time.Second {
					backoff = 5 * time.Second
				}
			}
		}
	}
	if cfg.DNS.Domain != "" {
		go runWithReconnect("dnstt", func() error {
			return startDNSTTBridge(ctx, ln, cfg.DNS, p)
		})
	} else if strings.TrimSpace(cfg.VLESS.Payload) != "" {
		xrayTLS = false
		go runWithReconnect("payload-proxy", func() error {
			return startPayloadProxy(ctx, ln, cfg.VLESS)
		})
	} else if _, _, ok := parseOneRingHosts(cfg.VLESS.SNI); cfg.VLESS.TLS && ok {
		targetHost, targetPort := resolveDialHostPort(cfg.VLESS)
		target := net.JoinHostPort(targetHost, targetPort)
		go runWithReconnect("onering-frag", func() error {
			return startOneRingBridge(ctx, ln, target, cfg.VLESS.SNI)
		})
	} else {
		_ = ln.Close()
		bridgeHost, bridgePortStr = resolveDialHostPort(cfg.VLESS)
	}

	if cfg.DNS.TestHandshakeOnly {
		conn, err := net.DialTimeout("tcp", ln.Addr().String(), 10*time.Second)
		if err != nil {
			fmt.Printf("ERR dial probe: %v\n", err)
			os.Exit(1)
		}
		_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
		buf := make([]byte, 16)
		_, rErr := conn.Read(buf)
		_ = conn.Close()
		fmt.Printf("PROBE done (err=%v)\n", rErr)
		return
	}

	vForXray := cfg.VLESS
	vForXray.TLS = xrayTLS
	xrayInst, err := startXrayMinimal(cfg.SocksListen, bridgeHost, bridgePortStr, vForXray, cfg.AdBlock)
	if err != nil {
		fmt.Printf("ERR xray start: %v\n", err)
		os.Exit(1)
	}
	defer xrayInst.Close()

	fmt.Printf("READY %s\n", cfg.SocksListen)

	select {
	case <-ctx.Done():
	case err := <-dnsttErr:
		if err != nil && ctx.Err() == nil {
			fmt.Printf("ERR dnstt: %v\n", err)
			os.Exit(1)
		}
	}
}
