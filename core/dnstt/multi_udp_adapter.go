package dnstt

import (
	"errors"
	"net"
	"sync"
	"time"
)

// multiUDPPacketConn membungkus MultiUDPConn agar memenuhi interface net.PacketConn.
type multiUDPPacketConn struct {
	m *MultiUDPConn

	mu           sync.Mutex
	readDeadline time.Time
}

// NewMultiUDPPacketConn membuka n socket UDP (default 4) sebagai satu net.PacketConn.
func NewMultiUDPPacketConn(n int) (*multiUDPPacketConn, error) {
	if n <= 0 {
		n = 4
	}
	m, err := NewMultiUDPConn(n)
	if err != nil {
		return nil, err
	}
	return &multiUDPPacketConn{m: m}, nil
}

func (c *multiUDPPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.mu.Lock()
	dl := c.readDeadline
	c.mu.Unlock()

	if !dl.IsZero() {
		wait := time.Until(dl)
		if wait <= 0 {
			return 0, nil, errDeadlineExceeded{}
		}
		t := time.NewTimer(wait)
		defer t.Stop()
		select {
		case pkt, ok := <-c.m.recvCh:
			if !ok {
				return 0, nil, net.ErrClosed
			}
			n := copy(p, pkt.data)
			return n, pkt.addr, nil
		case <-t.C:
			return 0, nil, errDeadlineExceeded{}
		}
	}

	data, addr, ok := c.m.ReadPacket()
	if !ok {
		return 0, nil, net.ErrClosed
	}
	n := copy(p, data)
	return n, addr, nil
}

func (c *multiUDPPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	ua, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, errors.New("multiUDP: addr bukan *net.UDPAddr")
	}
	return c.m.WriteTo(p, ua)
}

func (c *multiUDPPacketConn) Close() error {
	return c.m.Close()
}

func (c *multiUDPPacketConn) LocalAddr() net.Addr {
	if len(c.m.conns) > 0 {
		return c.m.conns[0].LocalAddr()
	}
	return &net.UDPAddr{}
}

func (c *multiUDPPacketConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

func (c *multiUDPPacketConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.mu.Unlock()
	return nil
}

func (c *multiUDPPacketConn) SetWriteDeadline(t time.Time) error {
	for _, conn := range c.m.conns {
		_ = conn.SetWriteDeadline(t)
	}
	return nil
}

func (c *multiUDPPacketConn) SetReadBuffer(bytes int) error {
	var firstErr error
	for _, conn := range c.m.conns {
		if err := conn.SetReadBuffer(bytes); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (c *multiUDPPacketConn) SetWriteBuffer(bytes int) error {
	var firstErr error
	for _, conn := range c.m.conns {
		if err := conn.SetWriteBuffer(bytes); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

type errDeadlineExceeded struct{}

func (errDeadlineExceeded) Error() string   { return "i/o timeout" }
func (errDeadlineExceeded) Timeout() bool   { return true }
func (errDeadlineExceeded) Temporary() bool { return true }
