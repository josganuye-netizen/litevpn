package dnstt

import (
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

const (
	rxBatchSize = 16
	maxTxBatch  = 16
)

type batchWriter interface {
	WriteBatch(pkts [][]byte, addrs []*net.UDPAddr) (int, error)
}

type batchConn struct {
	isV4 bool
	p4   *ipv4.PacketConn
	p6   *ipv6.PacketConn
}

var (
	batchConnCache           sync.Map
	writeBatchDisabled       atomic.Bool
	readBatchFallbackLogged  atomic.Bool
	writeBatchFallbackLogged atomic.Bool
	globalResolvers          sync.Map

	txMsg4Pool = sync.Pool{
		New: func() any {
			s := make([]ipv4.Message, maxTxBatch)
			for i := range s {
				s[i].Buffers = make([][]byte, 1)
			}
			return &s
		},
	}
	txMsg6Pool = sync.Pool{
		New: func() any {
			s := make([]ipv6.Message, maxTxBatch)
			for i := range s {
				s[i].Buffers = make([][]byte, 1)
			}
			return &s
		},
	}
)

func getBatchConn(c *net.UDPConn) *batchConn {
	if v, ok := batchConnCache.Load(c); ok {
		return v.(*batchConn)
	}
	isV4 := false
	if la, ok := c.LocalAddr().(*net.UDPAddr); ok && la != nil && la.IP.To4() != nil {
		isV4 = true
	}
	bc := &batchConn{isV4: isV4}
	if isV4 {
		bc.p4 = ipv4.NewPacketConn(c)
	} else {
		bc.p6 = ipv6.NewPacketConn(c)
	}
	actual, _ := batchConnCache.LoadOrStore(c, bc)
	return actual.(*batchConn)
}

func deleteBatchConn(c *net.UDPConn) {
	batchConnCache.Delete(c)
}

func isBatchUnsupported(err error) bool {
	return errors.Is(err, syscall.ENOSYS) ||
		errors.Is(err, syscall.ENOTSUP) ||
		errors.Is(err, syscall.EOPNOTSUPP) ||
		errors.Is(err, syscall.EINVAL) ||
		errors.Is(err, syscall.EPERM) ||
		errors.Is(err, syscall.EACCES)
}

func normalizeUDPAddr(a net.Addr) *net.UDPAddr {
	ua, ok := a.(*net.UDPAddr)
	if !ok || ua == nil {
		return nil
	}
	if len(ua.IP) == net.IPv6len {
		if ip4 := ua.IP.To4(); ip4 != nil {
			ua.IP = ip4
		}
	}
	return ua
}

func (m *MultiUDPConn) enqueueOrPut(bp *[4096]byte, n int, addr net.Addr) {
	ua := normalizeUDPAddr(addr)
	select {
	case m.recvCh <- udpPacket{data: bp[:n], addr: ua}:
	default:
		udpBufPool.Put(bp)
		MultiUDPRecvDrops.Add(1)
	}
}

func (m *MultiUDPConn) readLoopSingle(c *net.UDPConn) {
	for {
		bp := udpBufPool.Get().(*[4096]byte)
		n, addr, err := c.ReadFromUDP(bp[:])
		if err != nil {
			udpBufPool.Put(bp)
			if m.closed.Load() {
				return
			}
			continue
		}
		m.enqueueOrPut(bp, n, addr)
	}
}

func (m *MultiUDPConn) readLoopBatched(c *net.UDPConn) {
	defer deleteBatchConn(c)
	bc := getBatchConn(c)
	if bc.isV4 {
		m.readLoopBatchV4(c, bc.p4)
		return
	}
	m.readLoopBatchV6(c, bc.p6)
}

func (m *MultiUDPConn) readLoopBatchV4(c *net.UDPConn, pc *ipv4.PacketConn) {
	msgs := make([]ipv4.Message, rxBatchSize)
	bps := make([]*[4096]byte, rxBatchSize)
	for i := range msgs {
		bps[i] = udpBufPool.Get().(*[4096]byte)
		msgs[i].Buffers = [][]byte{bps[i][:]}
	}
	putAll := func() {
		for i := range bps {
			if bps[i] != nil {
				udpBufPool.Put(bps[i])
				bps[i] = nil
			}
		}
	}
	consecErr := 0
	for {
		nMsgs, err := pc.ReadBatch(msgs, 0)
		for i := 0; i < nMsgs; i++ {
			bp := bps[i]
			n := msgs[i].N
			addr := msgs[i].Addr
			msgs[i].N = 0
			msgs[i].Addr = nil
			if n <= 0 {
				udpBufPool.Put(bp)
			} else {
				m.enqueueOrPut(bp, n, addr)
			}
			next := udpBufPool.Get().(*[4096]byte)
			bps[i] = next
			msgs[i].Buffers[0] = next[:]
		}
		if err != nil {
			if m.closed.Load() {
				putAll()
				return
			}
			if errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) {
				continue
			}
			consecErr++
			if isBatchUnsupported(err) || consecErr >= 3 {
				if readBatchFallbackLogged.CompareAndSwap(false, true) {
					log.Printf("ReadBatch v4 fallback ke ReadFromUDP: %v", err)
				}
				putAll()
				m.readLoopSingle(c)
				return
			}
			continue
		}
		consecErr = 0
	}
}

func (m *MultiUDPConn) readLoopBatchV6(c *net.UDPConn, pc *ipv6.PacketConn) {
	msgs := make([]ipv6.Message, rxBatchSize)
	bps := make([]*[4096]byte, rxBatchSize)
	for i := range msgs {
		bps[i] = udpBufPool.Get().(*[4096]byte)
		msgs[i].Buffers = [][]byte{bps[i][:]}
	}
	putAll := func() {
		for i := range bps {
			if bps[i] != nil {
				udpBufPool.Put(bps[i])
				bps[i] = nil
			}
		}
	}
	consecErr := 0
	for {
		nMsgs, err := pc.ReadBatch(msgs, 0)
		for i := 0; i < nMsgs; i++ {
			bp := bps[i]
			n := msgs[i].N
			addr := msgs[i].Addr
			msgs[i].N = 0
			msgs[i].Addr = nil
			if n <= 0 {
				udpBufPool.Put(bp)
			} else {
				m.enqueueOrPut(bp, n, addr)
			}
			next := udpBufPool.Get().(*[4096]byte)
			bps[i] = next
			msgs[i].Buffers[0] = next[:]
		}
		if err != nil {
			if m.closed.Load() {
				putAll()
				return
			}
			if errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) {
				continue
			}
			consecErr++
			if isBatchUnsupported(err) || consecErr >= 3 {
				if readBatchFallbackLogged.CompareAndSwap(false, true) {
					log.Printf("ReadBatch v6 fallback ke ReadFromUDP: %v", err)
				}
				putAll()
				m.readLoopSingle(c)
				return
			}
			continue
		}
		consecErr = 0
	}
}

func writeFallbackUDP(c *net.UDPConn, pkts [][]byte, addrs []*net.UDPAddr) (int, error) {
	sent := 0
	for i := range pkts {
		if _, err := c.WriteToUDP(pkts[i], addrs[i]); err != nil {
			return sent, err
		}
		sent++
	}
	return sent, nil
}

func finishWriteBatch(c *net.UDPConn, pkts [][]byte, addrs []*net.UDPAddr, written int, err error) (int, error) {
	if err != nil {
		if isBatchUnsupported(err) {
			writeBatchDisabled.Store(true)
			if writeBatchFallbackLogged.CompareAndSwap(false, true) {
				log.Printf("WriteBatch fallback ke WriteToUDP: %v", err)
			}
			rem, rerr := writeFallbackUDP(c, pkts[written:], addrs[written:])
			return written + rem, rerr
		}
		return written, err
	}
	if written < len(pkts) {
		rem, rerr := writeFallbackUDP(c, pkts[written:], addrs[written:])
		return written + rem, rerr
	}
	return written, nil
}

func (m *MultiUDPConn) WriteBatch(pkts [][]byte, addrs []*net.UDPAddr) (int, error) {
	if len(pkts) == 0 {
		return 0, nil
	}
	nConns := len(m.conns)
	if nConns == 0 {
		return 0, net.ErrClosed
	}
	idx := atomic.AddUint64(&m.rr, 1) % uint64(nConns)
	c := m.conns[idx]
	if len(pkts) == 1 || len(pkts) > maxTxBatch || writeBatchDisabled.Load() {
		return writeFallbackUDP(c, pkts, addrs)
	}
	bc := getBatchConn(c)
	if bc.isV4 {
		for _, a := range addrs {
			if a == nil || a.IP.To4() == nil {
				return writeFallbackUDP(c, pkts, addrs)
			}
		}
		mp := txMsg4Pool.Get().(*[]ipv4.Message)
		msgs := (*mp)[:len(pkts)]
		for i := range pkts {
			msgs[i].Buffers[0] = pkts[i]
			msgs[i].Addr = addrs[i]
			msgs[i].N = 0
			msgs[i].OOB = nil
			msgs[i].Flags = 0
		}
		written, err := bc.p4.WriteBatch(msgs, 0)
		for i := range msgs {
			msgs[i].Buffers[0] = nil
			msgs[i].Addr = nil
		}
		txMsg4Pool.Put(mp)
		return finishWriteBatch(c, pkts, addrs, written, err)
	}
	mp := txMsg6Pool.Get().(*[]ipv6.Message)
	msgs := (*mp)[:len(pkts)]
	for i := range pkts {
		msgs[i].Buffers[0] = pkts[i]
		msgs[i].Addr = addrs[i]
		msgs[i].N = 0
		msgs[i].OOB = nil
		msgs[i].Flags = 0
	}
	written, err := bc.p6.WriteBatch(msgs, 0)
	for i := range msgs {
		msgs[i].Buffers[0] = nil
		msgs[i].Addr = nil
	}
	txMsg6Pool.Put(mp)
	return finishWriteBatch(c, pkts, addrs, written, err)
}

// --- Multi-Resolver & Smart QPS Sharing ---

type sharedResolver struct {
	addr         *net.UDPAddr
	key          string
	refCount     atomic.Int32
	errStreak    atomic.Int64
	backoffUntil atomic.Int64
	okSinceLimit atomic.Int64

	mu              sync.Mutex
	limitQPS        float64
	nextAllowNano   int64
	rateWindowStart int64
	rateWindowCount int64
	lastRateQPS     float64
}

func getSharedResolver(ua *net.UDPAddr) *sharedResolver {
	key := ua.String()
	if v, ok := globalResolvers.Load(key); ok {
		return v.(*sharedResolver)
	}
	sr := &sharedResolver{
		addr: ua,
		key:  key,
	}
	actual, _ := globalResolvers.LoadOrStore(key, sr)
	return actual.(*sharedResolver)
}

func (r *sharedResolver) reserveQPS(nowNano int64) time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.rateWindowStart == 0 || nowNano-r.rateWindowStart >= int64(time.Second) {
		if r.rateWindowStart != 0 && r.rateWindowCount > 0 {
			elapsed := float64(nowNano-r.rateWindowStart) / float64(time.Second)
			if elapsed > 0 {
				r.lastRateQPS = float64(r.rateWindowCount) / elapsed
			}
		}
		r.rateWindowStart = nowNano
		r.rateWindowCount = 0
	}
	r.rateWindowCount++

	if r.limitQPS <= 0 {
		return 0
	}
	interval := int64(float64(time.Second) / r.limitQPS)
	if r.nextAllowNano < nowNano {
		r.nextAllowNano = nowNano + interval
		return 0
	}
	wait := time.Duration(r.nextAllowNano - nowNano)
	r.nextAllowNano += interval
	if wait > 250*time.Millisecond {
		wait = 250 * time.Millisecond
	}
	return wait
}

func (r *sharedResolver) onRcode2(nowNano int64) (int64, time.Duration) {
	streak := r.errStreak.Add(1)
	shift := streak - 1
	if shift > 3 {
		shift = 3
	}
	delay := time.Duration(50<<shift) * time.Millisecond
	if delay > 400*time.Millisecond {
		delay = 400 * time.Millisecond
	}
	r.backoffUntil.Store(nowNano + int64(delay))

	if streak == 3 || streak%15 == 0 {
		r.okSinceLimit.Store(0)
		r.mu.Lock()
		base := r.limitQPS
		if base <= 0 {
			base = r.lastRateQPS
		}
		if base < 200 {
			base = 200
		}
		nextLimit := base * 0.85
		if nextLimit < 150 {
			nextLimit = 150
		}
		r.limitQPS = nextLimit
		r.mu.Unlock()
	}
	return streak, delay
}

func (r *sharedResolver) onSuccess() {
	if r.errStreak.Swap(0) > 0 {
		r.backoffUntil.Store(0)
	}
	if r.okSinceLimit.Add(1) >= 50 {
		r.okSinceLimit.Store(0)
		r.mu.Lock()
		if r.limitQPS > 0 {
			r.limitQPS *= 1.20
			if r.limitQPS > 1500 {
				r.limitQPS = 0
			}
		}
		r.mu.Unlock()
	}
}

const (
	silentMinPackets  = 12
	silentRatioDenom  = 10
	silentBaseBackoff = 15 * time.Second
	silentMaxBackoff  = 60 * time.Second
)

type resolverStat struct {
	txWin        atomic.Int64
	rxWin        atomic.Int64
	silentStreak atomic.Int64
	silentUntil  atomic.Int64
}

func silentBackoffDur(streak int64) time.Duration {
	if streak < 1 {
		streak = 1
	}
	shift := streak - 1
	if shift > 2 {
		shift = 2
	}
	d := silentBaseBackoff << shift
	if d > silentMaxBackoff {
		d = silentMaxBackoff
	}
	return d
}

type resolverPool struct {
	primary *net.UDPAddr
	items   []*sharedResolver
	stats   []resolverStat
	byKey   map[string]*sharedResolver
	idxKey  map[string]int
	rr      uint64
}

func parseResolvers(raw string) ([]*net.UDPAddr, error) {
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(raw, "[") {
		if i := strings.Index(raw, "]"); i > 0 && strings.ContainsAny(raw[1:i], ",; \t\n") {
			raw = raw[1:i]
		}
	}
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n'
	})
	if len(parts) == 0 {
		return nil, fmt.Errorf("resolver kosong")
	}
	seen := make(map[string]struct{}, len(parts))
	out := make([]*net.UDPAddr, 0, len(parts))
	var lastErr error
	for _, tok := range parts {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(tok); err != nil {
			tok = net.JoinHostPort(strings.Trim(tok, "[]"), "53")
		}
		ua, err := net.ResolveUDPAddr("udp", tok)
		if err != nil {
			lastErr = err
			continue
		}
		ua = normalizeUDPAddr(ua)
		key := ua.String()
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, ua)
	}
	if len(out) == 0 {
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, fmt.Errorf("resolver tidak valid")
	}
	return out, nil
}

func newResolverPool(addrs []*net.UDPAddr) *resolverPool {
	items := make([]*sharedResolver, 0, len(addrs))
	byKey := make(map[string]*sharedResolver, len(addrs))
	idxKey := make(map[string]int, len(addrs))
	keys := make([]string, 0, len(addrs))
	for _, ua := range addrs {
		sr := getSharedResolver(ua)
		refs := sr.refCount.Add(1)
		if refs > 1 {
			log.Printf("Smart QPS Sharing: %d sesi berbagi resolver %s", refs, sr.key)
		}
		idxKey[sr.key] = len(items)
		items = append(items, sr)
		byKey[sr.key] = sr
		keys = append(keys, sr.key)
	}
	log.Printf("Resolver pool aktif (stage2, %d DNS): %s", len(items), strings.Join(keys, ", "))
	return &resolverPool{
		primary: addrs[0],
		items:   items,
		stats:   make([]resolverStat, len(items)),
		byKey:   byKey,
		idxKey:  idxKey,
	}
}

func (p *resolverPool) release() {
	for _, sr := range p.items {
		if sr.refCount.Add(-1) < 0 {
			sr.refCount.Store(0)
		}
	}
}

func (p *resolverPool) pick(nowNano int64) (*sharedResolver, time.Duration) {
	n := len(p.items)
	if n == 1 {
		sr := p.items[0]
		if until := sr.backoffUntil.Load(); until > nowNano {
			return sr, time.Duration(until - nowNano)
		}
		return sr, sr.reserveQPS(nowNano)
	}
	start := int(atomic.AddUint64(&p.rr, 1) % uint64(n))
	best := p.items[start]
	minUntil := best.backoffUntil.Load()
	if su := p.stats[start].silentUntil.Load(); su > minUntil {
		minUntil = su
	}
	for i := 0; i < n; i++ {
		idx := (start + i) % n
		sr := p.items[idx]
		st := &p.stats[idx]
		until := sr.backoffUntil.Load()
		sUntil := st.silentUntil.Load()
		if sUntil > until {
			until = sUntil
		}
		if until <= nowNano {
			if st.silentStreak.Load() > 0 {
				nextUntil := nowNano + int64(silentBaseBackoff)
				if st.silentUntil.CompareAndSwap(sUntil, nextUntil) {
					return sr, sr.reserveQPS(nowNano)
				}
				if nextUntil < minUntil {
					minUntil = nextUntil
					best = sr
				}
				continue
			}
			return sr, sr.reserveQPS(nowNano)
		}
		if until < minUntil {
			minUntil = until
			best = sr
		}
	}
	return best, time.Duration(minUntil - nowNano)
}

func (p *resolverPool) lookup(addr net.Addr) *sharedResolver {
	ua := normalizeUDPAddr(addr)
	if ua != nil {
		if sr, ok := p.byKey[ua.String()]; ok {
			return sr
		}
	}
	if len(p.items) == 1 {
		return p.items[0]
	}
	return nil
}

func (p *resolverPool) onRcode2(addr net.Addr) (int64, time.Duration) {
	sr := p.lookup(addr)
	if sr == nil {
		return 1, 150 * time.Millisecond
	}
	return sr.onRcode2(time.Now().UnixNano())
}

func (p *resolverPool) maxBackoffMs() int64 {
	now := time.Now().UnixNano()
	var maxRem int64
	for _, sr := range p.items {
		if rem := sr.backoffUntil.Load() - now; rem > maxRem {
			maxRem = rem
		}
	}
	return maxRem / int64(time.Millisecond)
}

func (p *resolverPool) lookupIdx(addr net.Addr) int {
	ua := normalizeUDPAddr(addr)
	if ua != nil {
		if idx, ok := p.idxKey[ua.String()]; ok {
			return idx
		}
	}
	if len(p.items) == 1 {
		return 0
	}
	return -1
}

func (p *resolverPool) onTX(addr net.Addr) {
	if addr == nil {
		return
	}
	if idx := p.lookupIdx(addr); idx >= 0 {
		p.stats[idx].txWin.Add(1)
	}
}

func (p *resolverPool) onSuccess(addr net.Addr) {
	idx := p.lookupIdx(addr)
	if idx < 0 {
		return
	}
	p.items[idx].onSuccess()
	st := &p.stats[idx]
	st.rxWin.Add(1)
	if st.silentUntil.Load() != 0 {
		st.silentUntil.Store(0)
	}
	if st.silentStreak.Load() != 0 {
		st.silentStreak.Store(0)
	}
}

func (p *resolverPool) evalSilentAndFormat(nowNano int64) string {
	n := len(p.items)
	if n == 0 {
		return ""
	}
	txs := make([]int64, n)
	rxs := make([]int64, n)
	var totalTX, totalRX int64
	anyAlive := false
	for i := 0; i < n; i++ {
		tx := p.stats[i].txWin.Swap(0)
		rx := p.stats[i].rxWin.Swap(0)
		txs[i] = tx
		rxs[i] = rx
		totalTX += tx
		totalRX += rx
		if rx > 0 {
			anyAlive = true
		}
	}
	if n >= 2 {
		if anyAlive {
			for i := 0; i < n; i++ {
				if txs[i] >= silentMinPackets && (rxs[i] == 0 || rxs[i]*silentRatioDenom < txs[i]) {
					st := &p.stats[i]
					streak := st.silentStreak.Add(1)
					dur := silentBackoffDur(streak)
					until := nowNano + int64(dur)
					if prev := st.silentUntil.Load(); until > prev {
						st.silentUntil.Store(until)
					}
					log.Printf("dnstt silent resolver=%s tx=%d rx=%d streak=%d skip=%v", p.items[i].key, txs[i], rxs[i], streak, dur)
				}
			}
		} else if totalTX >= silentMinPackets && totalRX == 0 {
			for i := 0; i < n; i++ {
				st := &p.stats[i]
				if st.silentUntil.Load() != 0 {
					st.silentUntil.Store(0)
				}
				if st.silentStreak.Load() != 0 {
					st.silentStreak.Store(0)
				}
			}
		}
	}
	parts := make([]string, 0, n)
	for i := 0; i < n; i++ {
		label := strings.TrimSuffix(p.items[i].key, ":53")
		if rem := p.stats[i].silentUntil.Load() - nowNano; rem > 0 {
			parts = append(parts, fmt.Sprintf("%s:%d/%d*%ds", label, txs[i], rxs[i], (rem+int64(time.Second)-1)/int64(time.Second)))
		} else {
			parts = append(parts, fmt.Sprintf("%s:%d/%d", label, txs[i], rxs[i]))
		}
	}
	return strings.Join(parts, ",")
}

func (c *DNSPacketConn) setResolvers(addrs []*net.UDPAddr) {
	if len(addrs) == 0 {
		return
	}
	c.resolvers.Store(newResolverPool(addrs))
}

func (c *DNSPacketConn) releaseResolvers() {
	if rp := c.resolvers.Swap(nil); rp != nil {
		rp.release()
	}
}
