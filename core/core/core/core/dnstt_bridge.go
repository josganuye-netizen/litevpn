package main

import (
	"context"
	"net"

	"litevpn/core/dnstt"
)

func startDNSTTBridge(ctx context.Context, ln net.Listener, d DNSConfig, p Preset) error {
	return dnstt.Run(ctx, ln, dnstt.Options{
		Domain:      d.Domain,
		PubkeyHex:   d.PubkeyHex,
		Resolver:    d.Resolver,
		KCPWnd:      p.KCPWnd,
		StreamBuf:   p.StreamBuf,
		MaxRecvBuf:  p.MaxRecvBuf,
		UDPBufBytes: p.UDPBufBytes,
	})
}
