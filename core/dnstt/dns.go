package dnstt

import (
	"github.com/xtaci/kcp-go/v5"
	"bytes"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync/atomic"
	"time"

	"www.bamsoftware.com/git/dnstt.git/dns"
	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
	mrand "math/rand/v2"
)

const (
	// How many bytes of random padding to insert into queries.
	numPadding = 3
	// In an otherwise empty polling query, insert even more random padding,
	// to reduce the chance of a cache hit. Cannot be greater than 31,
	// because the prefix codes indicating padding start at 224.
	numPaddingForPoll = 8

	// sendLoop has a poll timer that automatically sends an empty polling
	// query when a certain amount of time has elapsed without a send. The
	// poll timer is initially set to initPollDelay. It increases by a
	// factor of pollDelayMultiplier every time the poll timer expires, up
	// to a maximum of maxPollDelay. The poll timer is reset to
	// initPollDelay whenever an a send occurs that is not the result of the
	// poll timer expiring.
	initPollDelay       = 500 * time.Millisecond
	maxPollDelay        = 10 * time.Second
	pollDelayMultiplier = 2.0

	// A limit on the number of empty poll requests we may send in a burst
	// as a result of receiving data.
	pollLimit = 16
)

// base32Encoding is a base32 encoding without padding.
var base32Encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// DNSPacketConn provides a packet-sending and -receiving interface over various
// forms of DNS. It handles the details of how packets and padding are encoded
// as a DNS name in the Question section of an upstream query, and as a TXT RR
// in downstream responses.
//
// DNSPacketConn does not handle the mechanics of actually sending and receiving
// encoded DNS messages. That is rather the responsibility of some other
// net.PacketConn such as net.UDPConn, HTTPPacketConn, or TLSPacketConn, one of
// which must be provided to NewDNSPacketConn.
//
// We don't have a need to match up a query and a response by ID. Queries and
// responses are vehicles for carrying data and for our purposes don't need to
// be correlated. When sending a query, we generate a random ID, and when
// receiving a response, we ignore the ID.
type PollConfig struct {
	PollLimit     int
	InitPollDelay time.Duration
	MaxPollDelay  time.Duration
	BurstPoll     int
	DynamicPoll   bool
}

type DNSPacketConn struct {
	resolvers atomic.Pointer[resolverPool]
	clientID turbotunnel.ClientID
	domain   dns.Name
	pollCfg  PollConfig
	upWin    *XqUploadWindow
	startTime   time.Time
	nextID      atomic.Uint32
	statRCE     atomic.Uint64
	statRttSkip atomic.Uint64
	statRttMiss atomic.Uint64
	statTXData  atomic.Uint64
	rttSlots    [8192]atomic.Uint64
	statTX      atomic.Uint64
	statRX      atomic.Uint64
	statRXData  atomic.Uint64
	statRXBytes atomic.Uint64
	statRC2     atomic.Uint64
	statTXErr   atomic.Uint64
	dynAdj         atomic.Int64
	rcodeErrStreak atomic.Int64
	backoffUntil   atomic.Int64
	// Sending on pollChan permits sendLoop to send an empty polling query.
	// sendLoop also does its own polling according to a time schedule.
	pollChan chan struct{}
	// QueuePacketConn is the direct receiver of ReadFrom and WriteTo calls.
	// recvLoop and sendLoop take the messages out of the receive and send
	// queues and actually put them on the network.
	outCh chan []byte
	*turbotunnel.QueuePacketConn
}

func NewDNSPacketConn(transport net.PacketConn, addr net.Addr, domain dns.Name) *DNSPacketConn {
	return NewDNSPacketConnCfg(transport, addr, domain, PollConfig{})
}

func NewDNSPacketConnCfg(transport net.PacketConn, addr net.Addr, domain dns.Name, cfg PollConfig) *DNSPacketConn {
	if cfg.PollLimit <= 0 {
		cfg.PollLimit = pollLimit
	}
	cfg.PollLimit = clamp(cfg.PollLimit, 16, 1024)
	if cfg.InitPollDelay <= 0 {
		cfg.InitPollDelay = initPollDelay
	}
	if cfg.MaxPollDelay <= 0 {
		cfg.MaxPollDelay = maxPollDelay
	}
	if cfg.MaxPollDelay < cfg.InitPollDelay {
		cfg.MaxPollDelay = cfg.InitPollDelay
	}
	if cfg.BurstPoll <= 0 {
		cfg.BurstPoll = 1
	}
	cfg.BurstPoll = clamp(cfg.BurstPoll, 1, 8)

	clientID := turbotunnel.NewClientID()
	c := &DNSPacketConn{
		clientID:        clientID,
		startTime:       time.Now(),
		domain:          domain,
		pollCfg:         cfg,
		upWin:           NewXqUploadWindow(cfg.DynamicPoll),
		pollChan:        make(chan struct{}, cfg.PollLimit),
		outCh:           make(chan []byte, 2048),
		QueuePacketConn: turbotunnel.NewQueuePacketConn(clientID, 0),
	}
	if dnsttVerboseLog { log.Printf("dnstt poll cfg limit=%d init=%v max=%v burst=%d dyn=%v", cfg.PollLimit, cfg.InitPollDelay, cfg.MaxPollDelay, cfg.BurstPoll, cfg.DynamicPoll) }
	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		err := c.recvLoop(transport)
		if err != nil {
			log.Printf("recvLoop: %v", err)
		}
	}()
	go c.statLoop(doneCh)
	go func() {
		err := c.sendLoop(transport, addr)
		if err != nil {
			log.Printf("sendLoop: %v", err)
		}
	}()
	return c
}

// dnsResponsePayload extracts the downstream payload of a DNS response, encoded
// into the RDATA of a TXT RR. It returns nil if the message doesn't pass format
// checks, or if the name in its Question entry is not a subdomain of domain.
var (
	diagTX   atomic.Uint64
	diagRX   atomic.Uint64
	diagDrop atomic.Uint64
)

func diagLogDrop(reason string) {
	n := diagDrop.Add(1)
	if n <= 12 || n%50 == 0 {
		if dnsttVerboseLog { log.Printf("dnstt drop #%d: %s", n, reason) }
	}
}

func dnsResponsePayload(resp *dns.Message, domain dns.Name) []byte {
	if resp.Flags&0x8000 != 0x8000 {
		diagLogDrop("not-response")
		return nil
	}
	if rcode := resp.Flags & 0x000f; rcode != dns.RcodeNoError {
		diagLogDrop(fmt.Sprintf("rcode=%d", rcode))
		return nil
	}

	if len(resp.Answer) != 1 {
		diagLogDrop(fmt.Sprintf("answers=%d", len(resp.Answer)))
		return nil
	}
	answer := resp.Answer[0]

	_, ok := answer.Name.TrimSuffix(domain)
	if !ok {
		diagLogDrop("domain-mismatch")
		return nil
	}

	if answer.Type != GetQType() {
		diagLogDrop(fmt.Sprintf("type=%d want=%d", answer.Type, GetQType()))
		return nil
	}
	payload, err := DecodeRDataForQType(GetQType(), answer.Data)
	if err != nil {
		n := len(answer.Data)
		if n > 32 {
			n = 32
		}
		diagLogDrop(fmt.Sprintf("decode: %v raw=%d hex=%x", err, len(answer.Data), answer.Data[:n]))
		return nil
	}

	rx := diagRX.Add(1)
	if rx <= 6 || (len(payload) > 0 && rx <= 15) || rx%500 == 0 {
		if dnsttVerboseLog { log.Printf("dnstt rx #%d bytes=%d raw=%d type=%d", rx, len(payload), len(answer.Data), answer.Type) }
		if rx <= 10 && len(answer.Data) > 0 {
			n := len(answer.Data)
			if n > 64 {
				n = 64
			}
			if dnsttVerboseLog { log.Printf("dnstt rx #%d rawhex=%x", rx, answer.Data[:n]) }
		}
	}

	return payload
}

// nextPacket reads the next length-prefixed packet from r. It returns a nil
// error only when a complete packet was read. It returns io.EOF only when there
// were 0 bytes remaining to read from r. It returns io.ErrUnexpectedEOF when
// EOF occurs in the middle of an encoded packet.
func nextPacket(r *bytes.Reader) ([]byte, error) {
	for {
		var n uint16
		err := binary.Read(r, binary.BigEndian, &n)
		if err != nil {
			// We may return a real io.EOF only here.
			return nil, err
		}
		p := make([]byte, n)
		_, err = io.ReadFull(r, p)
		// Here we must change io.EOF to io.ErrUnexpectedEOF.
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return p, err
	}
}

// recvLoop repeatedly calls transport.ReadFrom to receive a DNS message,
// extracts its payload and breaks it into packets, and stores the packets in a
// queue to be returned from a future call to c.ReadFrom.
//
// Whenever we receive a DNS response containing at least one data packet, we
// send on c.pollChan to permit sendLoop to send an immediate polling queries.
// KCP itself will also send an ACK packet for incoming data, which is
// effectively a second poll. Therefore, each time we receive data, we send up
// to 2 polling queries (or 1 + f polling queries, if KCP only ACKs an f
// fraction of incoming data). We say "up to" because sendLoop will discard an
// empty polling query if it has an organic non-empty packet to send (this goes
// also for KCP's organic ACK packets).
//
// The intuition behind polling immediately after receiving is that if server
// has just had something to send, it may have more to send, and in order for
// the server to send anything, we must give it a query to respond to. The
// intuition behind polling *2 times* (or 1 + f times) is similar to TCP slow
// start: we want to maintain some number of queries "in flight", and the faster
// the server is sending, the higher that number should be. If we polled only
// once for each received packet, we would tend to have only one query in flight
// at a time, ping-pong style. The first polling query replaces the in-flight
// query that has just finished its duty in returning data to us; the second
// grows the effective in-flight window proportional to the rate at which
// data-carrying responses are being received. Compare to Eq. (2) of
// https://tools.ietf.org/html/rfc5681#section-3.1. The differences are that we
// count messages, not bytes, and we don't maintain an explicit window. If a
// response comes back without data, or if a query or response is dropped by the
// network, then we don't poll again, which decreases the effective in-flight
// window.
func (c *DNSPacketConn) recvLoop(transport net.PacketConn) error {
	for {
		var buf [4096]byte
		n, addr, err := transport.ReadFrom(buf[:])
		if err != nil {
			return err
		}

		// Got a response. Try to parse it as a DNS message.
		resp, err := dns.MessageFromWireFormat(buf[:n])
		if err != nil {
			log.Printf("MessageFromWireFormat: %v", err)
			continue
		}

		if resp.Flags&0x8000 == 0x8000 {
			c.statRX.Add(1)
			if c.pollCfg.DynamicPoll {
				slot := int(resp.ID & 8191)
				if packed := c.rttSlots[slot].Load(); packed != 0 && uint16(packed>>48) == resp.ID {
					if c.rttSlots[slot].CompareAndSwap(packed, 0) {
						now := time.Now()
						sentUs := int64(packed & 0x0000ffffffffffff)
						nowUs := int64(now.Sub(c.startTime)/time.Microsecond) + 1
						if delta := nowUs - sentUs; delta > 0 {
							rtt := time.Duration(delta) * time.Microsecond
							if rtt >= 20*time.Millisecond && rtt < 5*time.Second {
								c.dynAdj.Store(int64(c.upWin.Reply(now, rtt)))
							} else {
								c.statRttSkip.Add(1)
							}
						} else {
							c.statRttSkip.Add(1)
						}
					}
				} else {
					c.statRttMiss.Add(1)
				}
			}
			rcode := resp.Flags & 0x000f
			rp := c.resolvers.Load()
			if rcode == 2 {
				c.statRC2.Add(1)
				if rp != nil {
					streak, delay := rp.onRcode2(addr)
					if streak == 1 || streak%5 == 0 {
						log.Printf("dnstt backoff rcode=2 resolver=%v streak=%d delay=%v", normalizeUDPAddr(addr), streak, delay)
					}
				} else {
					streak := c.rcodeErrStreak.Add(1)
					shift := streak - 1
					if shift > 3 {
					shift = 3
				}
				delay := time.Duration(50<<shift) * time.Millisecond
				if delay > 400*time.Millisecond {
					delay = 400 * time.Millisecond
				}
					c.backoffUntil.Store(time.Now().Add(delay).UnixNano())
					if streak == 1 || streak%5 == 0 {
						log.Printf("dnstt backoff rcode=2 streak=%d delay=%v", streak, delay)
					}
				}
			} else if rcode == dns.RcodeNoError {
				if rp != nil {
					rp.onSuccess(addr)
				} else if c.rcodeErrStreak.Swap(0) > 0 {
					c.backoffUntil.Store(0)
				}
			} else {
				c.statRCE.Add(1)
			}
		}
		payload := dnsResponsePayload(&resp, c.domain)

		// Pull out the packets contained in the payload.
		r := bytes.NewReader(payload)
		any := false
		for {
			p, err := nextPacket(r)
			if err != nil {
				break
			}
			any = true
			outAddr := addr
			if rp := c.resolvers.Load(); rp != nil {
				outAddr = rp.primary
			}
			c.QueuePacketConn.QueueIncoming(p, outAddr)
		}

		if any {
			c.statRXData.Add(1)
			c.statRXBytes.Add(uint64(len(payload)))
			burst := c.pollCfg.BurstPoll
			if c.pollCfg.DynamicPoll {
				burst += int(c.dynAdj.Load() / 512)
				if burst > 8 {
					burst = 8
				}
			}
			for i := 0; i < burst; i++ {
				select {
				case c.pollChan <- struct{}{}:
				default:
					i = burst
				}
			}
		}
	}
}

// chunks breaks p into non-empty subslices of at most n bytes, greedily so that
// only final subslice has length < n.
func chunks(p []byte, n int) [][]byte {
	var result [][]byte
	for len(p) > 0 {
		sz := len(p)
		if sz > n {
			sz = n
		}
		result = append(result, p[:sz])
		p = p[sz:]
	}
	return result
}

// send sends p as a single packet encoded into a DNS query, using
// transport.WriteTo(query, addr). The length of p must be less than 224 bytes.
//
// Here is an example of how a packet is encoded into a DNS name, using
//
//	p = "supercalifragilisticexpialidocious"
//	c.clientID = "CLIENTID"
//	domain = "t.example.com"
//
// as the input.
//
//  0. Start with the raw packet contents.
//
//     supercalifragilisticexpialidocious
//
//  1. Length-prefix the packet and add random padding. A length prefix L < 0xe0
//     means a data packet of L bytes. A length prefix L ≥ 0xe0 means padding
//     of L − 0xe0 bytes (not counting the length of the length prefix itself).
//
//     \xe3\xd9\xa3\x15\x22supercalifragilisticexpialidocious
//
//  2. Prefix the ClientID.
//
//     CLIENTID\xe3\xd9\xa3\x15\x22supercalifragilisticexpialidocious
//
//  3. Base32-encode, without padding and in lower case.
//
//     ingesrkokreujy6zumkse43vobsxey3bnruwm4tbm5uwy2ltoruwgzlyobuwc3djmrxwg2lpovzq
//
//  4. Break into labels of at most 63 octets.
//
//     ingesrkokreujy6zumkse43vobsxey3bnruwm4tbm5uwy2ltoruwgzlyobuwc3d.jmrxwg2lpovzq
//
//  5. Append the domain.
//
//     ingesrkokreujy6zumkse43vobsxey3bnruwm4tbm5uwy2ltoruwgzlyobuwc3d.jmrxwg2lpovzq.t.example.com
var base32Lower = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

func (c *DNSPacketConn) buildQuery(p []byte) ([]byte, uint16, error) {
	if len(p) >= 224 {
		return nil, 0, fmt.Errorf("too long")
	}
	if len(c.clientID) > 8 {
		return nil, 0, fmt.Errorf("clientID too long")
	}
	var decArr [8 + 1 + 31 + 1 + 224]byte
	pos := copy(decArr[:], c.clientID[:])
	n := numPadding
	if len(p) == 0 {
		n = numPaddingForPoll
	}
	if n > 31 {
		n = 31
	}
	decArr[pos] = byte(224 + n)
	pos++
	for i := 0; i < n; {
		r := mrand.Uint64()
		for j := 0; j < 8 && i < n; j++ {
			decArr[pos] = byte(r)
			pos++
			i++
			r >>= 8
		}
	}
	if len(p) > 0 {
		decArr[pos] = byte(len(p))
		pos++
		pos += copy(decArr[pos:], p)
	}
	decoded := decArr[:pos]

	var encArr [432]byte
	encoded := encArr[:base32Lower.EncodedLen(len(decoded))]
	base32Lower.Encode(encoded, decoded)

	var labelArr [12][]byte
	labels := labelArr[:0]
	for rem := encoded; len(rem) > 0; {
		sz := len(rem)
		if sz > 63 {
			sz = 63
		}
		labels = append(labels, rem[:sz])
		rem = rem[sz:]
	}
	labels = append(labels, c.domain...)
	name, err := dns.NewName(labels)
	if err != nil {
		return nil, 0, err
	}

	id := uint16(c.nextID.Add(1))
	query := &dns.Message{
		ID:    id,
		Flags: 0x0100, // QR = 0, RD = 1
		Question: []dns.Question{
			{
				Name:  name,
				Type:  GetQType(),
				Class: dns.ClassIN,
			},
		},
		// EDNS(0)
		Additional: []dns.RR{
			{
				Name:  dns.Name{},
				Type:  dns.RRTypeOPT,
				Class: 4096, // requester's UDP payload size
				TTL:   0,    // extended RCODE and flags
				Data:  []byte{},
			},
		},
	}
	buf, err := query.WireFormat()
	if err != nil {
		return nil, 0, err
	}

	return buf, id, nil
}

func (c *DNSPacketConn) recordRTT(id uint16) {
	if c.pollCfg.DynamicPoll {
		slot := int(id & 8191)
		us := uint64(time.Since(c.startTime)/time.Microsecond) + 1
		c.rttSlots[slot].Store((uint64(id) << 48) | (us & 0x0000ffffffffffff))
	}
}

func (c *DNSPacketConn) writePackets(transport net.PacketConn, bufs [][]byte, addrs []*net.UDPAddr, isData []bool, fallbackAddr net.Addr) error {
	if len(bufs) == 0 {
		return nil
	}
	if len(bufs) > 1 {
		if bw, ok := transport.(batchWriter); ok {
			n, err := bw.WriteBatch(bufs, addrs)
			for i := 0; i < n; i++ {
				c.statTX.Add(1)
				if isData[i] {
					c.statTXData.Add(1)
				}
				if rp := c.resolvers.Load(); rp != nil {
					rp.onTX(addrs[i])
				}
				tx := diagTX.Add(1)
				if tx <= 5 || tx%500 == 0 {
					if dnsttVerboseLog { log.Printf("dnstt tx #%d to=%v bytes=%d qtype=%d", tx, addrs[i], len(bufs[i]), GetQType()) }
				}
			}
			if err != nil {
				c.statTXErr.Add(1)
				diagLogDrop(fmt.Sprintf("tx-err: %v", err))
				return err
			}
			return nil
		}
	}
	for i := range bufs {
		var dst net.Addr = fallbackAddr
		if addrs[i] != nil {
			dst = addrs[i]
		}
		_, err := transport.WriteTo(bufs[i], dst)
		if err != nil {
			c.statTXErr.Add(1)
			diagLogDrop(fmt.Sprintf("tx-err: %v", err))
			return err
		}
		c.statTX.Add(1)
		if isData[i] {
			c.statTXData.Add(1)
		}
		if rp := c.resolvers.Load(); rp != nil {
			rp.onTX(dst)
		}
		tx := diagTX.Add(1)
		if tx <= 5 || tx%500 == 0 {
			if dnsttVerboseLog { log.Printf("dnstt tx #%d to=%v bytes=%d qtype=%d", tx, dst, len(bufs[i]), GetQType()) }
		}
	}
	return nil
}

func (c *DNSPacketConn) send(transport net.PacketConn, p []byte, addr net.Addr) error {
	buf, id, err := c.buildQuery(p)
	if err != nil {
		return err
	}
	c.recordRTT(id)
	var ua *net.UDPAddr
	if u, ok := addr.(*net.UDPAddr); ok {
		ua = u
	}
	return c.writePackets(transport, [][]byte{buf}, []*net.UDPAddr{ua}, []bool{len(p) > 0}, addr)
}

// sendLoop takes packets that have been written using c.WriteTo, and sends them
// on the network using send. It also does polling with empty packets when
// requested by pollChan or after a timeout.
func (c *DNSPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	cpBuf := make([]byte, len(p))
	copy(cpBuf, p)
	select {
	case c.outCh <- cpBuf:
		return len(p), nil
	default:
		return len(p), nil
	}
}

func (c *DNSPacketConn) OutgoingQueue(addr net.Addr) <-chan []byte {
	return c.outCh
}

func (c *DNSPacketConn) sendLoop(transport net.PacketConn, addr net.Addr) error {
	pollDelay := c.pollCfg.InitPollDelay
	pollTimer := time.NewTimer(pollDelay)
	batchPkts := make([][]byte, 0, maxTxBatch)
	batchBufs := make([][]byte, 0, maxTxBatch)
	batchAddrs := make([]*net.UDPAddr, 0, maxTxBatch)
	batchData := make([]bool, 0, maxTxBatch)
	for {
		var p []byte
		outgoing := c.outCh
		pollTimerExpired := false
		select {
		case p = <-outgoing:
		default:
			select {
			case p = <-outgoing:
			case <-c.pollChan:
			case <-pollTimer.C:
				pollTimerExpired = true
			}
		}

		batchPkts = append(batchPkts[:0], p)
		if len(p) > 0 {
			select {
			case <-c.pollChan:
			default:
			}
			for len(batchPkts) < maxTxBatch {
				select {
				case next := <-outgoing:
					batchPkts = append(batchPkts, next)
					select {
					case <-c.pollChan:
					default:
					}
				default:
					goto drained
				}
			}
		} else if !pollTimerExpired {
			for len(batchPkts) < maxTxBatch {
				select {
				case <-c.pollChan:
					batchPkts = append(batchPkts, nil)
				default:
					goto drained
				}
			}
		}
	drained:

		if pollTimerExpired {
			pollDelay = time.Duration(float64(pollDelay) * pollDelayMultiplier)
			if pollDelay > c.pollCfg.MaxPollDelay {
				pollDelay = c.pollCfg.MaxPollDelay
			}
		} else {
			if !pollTimer.Stop() {
				select {
				case <-pollTimer.C:
				default:
				}
			}
			pollDelay = c.pollCfg.InitPollDelay
		}
		pollTimer.Reset(pollDelay)

		rp := c.resolvers.Load()
		if rp == nil {
			for i := 0; i < 16; i++ {
				until := c.backoffUntil.Load()
				if until <= 0 {
					break
				}
				rem := time.Until(time.Unix(0, until))
				if rem <= 0 {
					break
				}
				if rem > 25*time.Millisecond {
					rem = 25 * time.Millisecond
				}
				time.Sleep(rem)
			}
		}

		batchBufs = batchBufs[:0]
		batchAddrs = batchAddrs[:0]
		batchData = batchData[:0]
		var maxWait time.Duration
		nowNano := time.Now().UnixNano()
		for _, pkt := range batchPkts {
			buf, id, err := c.buildQuery(pkt)
			if err != nil {
				log.Printf("send: %v", err)
				continue
			}
			var dst *net.UDPAddr
			if rp != nil {
				sr, w := rp.pick(nowNano)
				dst = sr.addr
				if w > maxWait {
					maxWait = w
				}
			} else if u, ok := addr.(*net.UDPAddr); ok {
				dst = u
			}
			batchBufs = append(batchBufs, buf)
			batchAddrs = append(batchAddrs, dst)
			batchData = append(batchData, len(pkt) > 0)
			c.recordRTT(id)
		}
		if maxWait > 0 {
			time.Sleep(maxWait)
		}
		err := c.writePackets(transport, batchBufs, batchAddrs, batchData, addr)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			log.Printf("send: %v", err)
			continue
		}
	}
}

func (c *DNSPacketConn) statLoop(done <-chan struct{}) {
	ticker := time.NewTicker(4 * time.Second)
	defer ticker.Stop()
	var pTX, pTXD, pRX, pData, pBytes, pRC2, pRCE, pTXErr, pSkip, pMiss uint64
	pRDrop := MultiUDPRecvDrops.Load()
	pSnmp := kcp.DefaultSnmp.Copy()
	delta := func(cur, prev uint64) uint64 {
		if cur >= prev { return cur - prev }
		return cur
	}
	for {
		select {
		case <-done:
			return
		case <-ticker.C:
			tx, txd := c.statTX.Load(), c.statTXData.Load()
			rx, data, rxB := c.statRX.Load(), c.statRXData.Load(), c.statRXBytes.Load()
			rc2, rce, txe := c.statRC2.Load(), c.statRCE.Load(), c.statTXErr.Load()
			skip, miss, rdrop := c.statRttSkip.Load(), c.statRttMiss.Load(), MultiUDPRecvDrops.Load()
			sn := kcp.DefaultSnmp.Copy()
			dTX, dTXD := tx-pTX, txd-pTXD
			dRX, dData, dBytes := rx-pRX, data-pData, rxB-pBytes
			dRC2, dRCE, dTXErr := rc2-pRC2, rce-pRCE, txe-pTXErr
			dSkip, dMiss, dRDrop := skip-pSkip, miss-pMiss, rdrop-pRDrop
			dKIn, dKOut := delta(sn.InSegs, pSnmp.InSegs), delta(sn.OutSegs, pSnmp.OutSegs)
			dKRep := delta(sn.RepeatSegs, pSnmp.RepeatSegs)
			dKRet, dKFast := delta(sn.RetransSegs, pSnmp.RetransSegs), delta(sn.FastRetransSegs, pSnmp.FastRetransSegs)
			dKBR, dKIB := delta(sn.BytesReceived, pSnmp.BytesReceived), delta(sn.InBytes, pSnmp.InBytes)
			pTX, pTXD, pRX, pData, pBytes = tx, txd, rx, data, rxB
			pRC2, pRCE, pTXErr = rc2, rce, txe
			pSkip, pMiss, pRDrop, pSnmp = skip, miss, rdrop, sn
			if dTX == 0 && dRX == 0 && dRDrop == 0 && dTXErr == 0 && dRCE == 0 {
				continue
			}
			srtt, minRTT, _ := c.upWin.Stats()
			adj := int(c.dynAdj.Load())
			burst := c.pollCfg.BurstPoll
			if c.pollCfg.DynamicPoll {
				burst += adj / 512
				if burst > 8 { burst = 8 }
			}
			var boMs int64
			if rp := c.resolvers.Load(); rp != nil {
				boMs = rp.maxBackoffMs()
			} else if u := c.backoffUntil.Load(); u > 0 {
				if rem := time.Until(time.Unix(0, u)); rem > 0 { boMs = rem.Milliseconds() }
			}
			rpSuffix := ""
			if rp := c.resolvers.Load(); rp != nil {
				if s := rp.evalSilentAndFormat(time.Now().UnixNano()); s != "" {
					rpSuffix = " rp=" + s
				}
			}
			log.Printf("dnstt stat tx=%d txd=%d rx=%d data=%d rxKB=%.0f rc2=%d rce=%d rdrop=%d txerr=%d srtt=%dms min=%dms adj=%d burst=%d pq=%d skip=%d miss=%d bo=%dms kin=%d kout=%d krep=%d kret=%d kfast=%d kbrKB=%.0f kibKB=%.0f%s",
				dTX, dTXD, dRX, dData, float64(dBytes)/1024.0, dRC2, dRCE, dRDrop, dTXErr,
				srtt.Milliseconds(), minRTT.Milliseconds(), adj, burst, len(c.pollChan), dSkip, dMiss, boMs,
				dKIn, dKOut, dKRep, dKRet, dKFast, float64(dKBR)/1024.0, float64(dKIB)/1024.0, rpSuffix)		}
	}
}
