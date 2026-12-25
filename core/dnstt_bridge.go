package main

import (
	"context"
	"net"

	"litevpn/core/dnstt"
)

func startDNSTTBridge(ctx context.Context, ln net.Listener, d DNSConfig, p Preset) error {
	return dnstt.Run(ctx, ln, dnstt.Options{
		Domain:        d.Domain,
		PubkeyHex:     d.PubkeyHex,
		Resolver:      d.Resolver,
		QType:         d.QType,
		KCPWnd:        p.KCPWnd,
		StreamBuf:     p.StreamBuf,
		MaxRecvBuf:    p.MaxRecvBuf,
		UDPBufBytes:   p.UDPBufBytes,
		Sockets:       p.DNSSockets,
		RecvQueue:     p.RecvQueue,
		PollLimit:     p.PollLimit,
		InitPollDelay: p.InitPollDelay,
		MaxPollDelay:  p.MaxPollDelay,
		BurstPoll:     p.BurstPoll,
		FastKCP:       p.FastKCP,
		KCPInterval:   p.KCPInterval,
		KCPResend:     p.KCPResend,
		KCPNC:         p.KCPNC,
		DynamicPoll:   p.DynamicPoll,
	})
}
