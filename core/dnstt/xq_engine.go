package dnstt

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// --- 1. Pemetaan 14 DNS Record Mode (sesuai main.chooseRecordType) ---

var RecordTypes = map[string]uint16{
	"1F":    64, // SVCB
	"1FT2":  65, // HTTPS
	"1FT3":  52, // TLSA
	"1FT4":  61, // OPENPGPKEY
	"1FT5":  16, // TXT
	"1FT6":  10, // NULL
	"1FT7":  2,  // NS
	"1FT8":  5,  // CNAME
	"1FT9":  15, // MX
	"1FT10": 33, // SRV
	"1FT11": 1,  // A
	"1FT12": 28, // AAAA
	"FORCR": 44, // SSHFP
	"AMY":   37, // CERT
}

// Urutan probe AUTO internal (TXT -> NULL), timeout 5s
var AutoProbeOrder = []uint16{16, 10}

// Urutan rotasi eksplisit UI 1FTunnel (Otomatis)
var ExplicitAutoOrder = []uint16{64, 28, 10, 16}

const AutoProbeTimeout = 5 * time.Second

func ResolveRecordType(mode string) (uint16, error) {
	key := strings.ToUpper(strings.TrimSpace(mode))
	if qt, ok := RecordTypes[key]; ok {
		return qt, nil
	}
	return 0, errors.New("unsupported DNS record mode: " + mode)
}

// --- 2. Konfigurasi & Normalisasi (sesuai xq.Config.norm) ---

type XqConfig struct {
	Sockets      int           // default 8 (1..16)
	Window       int           // default 2048 (16..8192)
	MaxOut       int           // default 512 (1..4096)
	AddrNameMax  int           // default 240 (64..255), khusus qtype=28 (AAAA)
	SendBufBytes int           // default 262144 (256 KiB)
	RecvBufBytes int           // default 262144 (256 KiB)
	MinRTO       time.Duration // default 300ms
	MaxRTO       time.Duration // default 3000ms
	ProbeEvery   time.Duration // default 1000ms
	QType        uint16
}

func (c *XqConfig) Norm() {
	c.Sockets = clamp(defaultIfZero(c.Sockets, 8), 1, 16)
	c.Window = clamp(defaultIfZero(c.Window, 2048), 16, 8192)
	c.MaxOut = clamp(defaultIfZero(c.MaxOut, 512), 1, 4096)
	c.AddrNameMax = clamp(defaultIfZero(c.AddrNameMax, 240), 64, 255)
	if c.SendBufBytes <= 0 {
		c.SendBufBytes = 256 * 1024
	}
	if c.RecvBufBytes <= 0 {
		c.RecvBufBytes = 256 * 1024
	}
	if c.MinRTO <= 0 {
		c.MinRTO = 300 * time.Millisecond
	}
	if c.MaxRTO <= 0 {
		c.MaxRTO = 3000 * time.Millisecond
	}
	if c.MaxRTO < c.MinRTO {
		c.MaxRTO = c.MinRTO
	}
	if c.ProbeEvery <= 0 {
		c.ProbeEvery = 1000 * time.Millisecond
	}
}

func defaultIfZero(v, def int) int {
	if v <= 0 {
		return def
	}
	return v
}

func clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// --- 3. Rumus Kapasitas Uplink (sesuai main.xqUpCapacity) ---

var Base32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// XqUpCapacity menghitung maksimum byte payload mentah per kueri DNS.
// Overhead: 9 byte header sebelum Base32 + 1 byte panjang label per 63 char.
func XqUpCapacity(domain string, qtype uint16, addrNameMax int, noPadding bool) int {
	maxNameLen := 255
	if qtype == 28 { // AAAA / 1FT12
		maxNameLen = clamp(defaultIfZero(addrNameMax, 240), 64, 255)
	}

	labels := strings.Split(strings.Trim(domain, "."), ".")
	rem := maxNameLen - 3
	for _, lbl := range labels {
		rem -= len(lbl) + 1
	}

	best := 0
	for n := 1; n < 255; n++ {
		rawLen := n + 9
		var enc int
		if noPadding {
			enc = Base32NoPad.EncodedLen(rawLen)
		} else {
			enc = ((rawLen + 4) / 5) * 8
		}
		wire := enc + (enc+62)/63
		if wire <= rem {
			best = n
		} else {
			break
		}
	}
	return best
}

// --- 4. Dynamic Upload Window + EWMA SRTT (sesuai xqUploadWindow.reply) ---

type XqUploadWindow struct {
	mu     sync.Mutex
	start  time.Time
	count  int
	adj    int           // rentang 0..1536, langkah ±256
	srtt   time.Duration // EWMA alpha = 1/8
	minRTT time.Duration
	minAt  time.Time
	nextMin time.Duration
	active bool
}

func NewXqUploadWindow(active bool) *XqUploadWindow {
	return &XqUploadWindow{active: active}
}

func (w *XqUploadWindow) RecordRTT(rtt time.Duration) time.Duration {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.srtt == 0 {
		w.srtt = rtt
	} else {
		w.srtt = (7*w.srtt + rtt) / 8
	}
	return w.srtt
}

func (w *XqUploadWindow) Reply(now time.Time, rtt time.Duration) int {
	if !w.active {
		return 0
	}
	if rtt < 20*time.Millisecond {
		return w.CurrentAdj()
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.srtt == 0 {
		w.srtt = rtt
	} else {
		w.srtt = (7*w.srtt + rtt) / 8
	}
	if w.minRTT == 0 || rtt < w.minRTT {
		w.minRTT, w.nextMin, w.minAt = rtt, 0, now
	} else {
		if w.nextMin == 0 || rtt < w.nextMin { w.nextMin = rtt }
		if now.Sub(w.minAt) > 60*time.Second {
			w.minRTT, w.nextMin, w.minAt = w.nextMin, 0, now
		}
	}
	if w.count == 0 {
		w.start = now
	}
	w.count++
	if w.count < 64 || now.Sub(w.start) < 200*time.Millisecond {
		return w.adj
	}

	up := (w.minRTT * 5) / 4   // <= 125% minRTT: jalur masih lega
	down := (w.minRTT * 3) / 2 // > 150% minRTT: mulai antre, turunkan burst
	if w.srtt <= up {
		w.adj += 256
		if w.adj > 1536 {
			w.adj = 1536
		}
	} else if w.srtt > down {
		w.adj -= 256
		if w.adj < 0 {
			w.adj = 0
		}
	}
	w.count = 0
	w.start = now
	return w.adj
}

func (w *XqUploadWindow) CurrentAdj() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.adj
}

func (w *XqUploadWindow) Stats() (srtt, minRTT time.Duration, adj int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.srtt, w.minRTT, w.adj
}

// --- 5. SplitMix64 Masking (sesuai xq.Mask & xq.AppendMasked) ---

func XqMask(seed uint64, b []byte) {
	z := seed
	next := func() uint64 {
		z += 0x9e3779b97f4a7c15
		k := (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
		k = (k ^ (k >> 27)) * 0x94d049bb133111eb
		return k ^ (k >> 31)
	}
	for len(b) >= 8 {
		v := binary.LittleEndian.Uint64(b) ^ next()
		binary.LittleEndian.PutUint64(b, v)
		b = b[8:]
	}
	if len(b) > 0 {
		k := next()
		for i := range b {
			b[i] ^= byte(k >> (8 * i))
		}
	}
}

// AppendMasked menaruh 1 byte seed mentah di depan, lalu me-mask payload.
func AppendMasked(dst []byte, seed byte, payload []byte) []byte {
	start := len(dst)
	dst = append(dst, seed)
	dst = append(dst, payload...)
	XqMask(uint64(seed), dst[start+1:])
	return dst
}

// Unmask membalik AppendMasked dari paket yang diterima.
func Unmask(packet []byte) ([]byte, error) {
	if len(packet) < 1 {
		return nil, errors.New("xq: packet terlalu pendek")
	}
	out := make([]byte, len(packet)-1)
	copy(out, packet[1:])
	XqMask(uint64(packet[0]), out)
	return out, nil
}

// --- 6. Multi-Socket UDP Pool (sesuai main.newMultiUDPConn) ---

type udpPacket struct {
	data []byte
	addr *net.UDPAddr
}

type MultiUDPConn struct {
	conns  []*net.UDPConn
	rr     uint64
	recvCh chan udpPacket
	closed atomic.Bool
	wg     sync.WaitGroup
}

func NewMultiUDPConn(n int) (*MultiUDPConn, error) {
	return NewMultiUDPConnBuf(n, 256*1024, 512)
}

func NewMultiUDPConnBuf(n, bufBytes, recvQueue int) (*MultiUDPConn, error) {
	n = clamp(defaultIfZero(n, 8), 1, 16)
	if bufBytes <= 0 {
		bufBytes = 256 * 1024
	}
	if recvQueue < 256 {
		recvQueue = 512
	}
	m := &MultiUDPConn{
		conns:  make([]*net.UDPConn, 0, n),
		recvCh: make(chan udpPacket, recvQueue),
	}
	for i := 0; i < n; i++ {
		c, err := net.ListenUDP("udp", nil)
		if err != nil {
			_ = m.Close()
			return nil, err
		}
		_ = c.SetReadBuffer(bufBytes)
		_ = c.SetWriteBuffer(bufBytes)
		m.conns = append(m.conns, c)
		m.wg.Add(1)
		go m.readLoop(c)
	}
	return m, nil
}

// MultiUDPRecvDrops menghitung paket UDP masuk yang terbuang saat recvCh penuh.
var MultiUDPRecvDrops atomic.Uint64

var udpBufPool = sync.Pool{
	New: func() any { return new([4096]byte) },
}

func (m *MultiUDPConn) readLoop(c *net.UDPConn) {
	defer m.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, addr, err := c.ReadFromUDP(buf)
		if err != nil {
			if m.closed.Load() {
				return
			}
			continue
		}
		bp := udpBufPool.Get().(*[4096]byte)
		copy(bp[:n], buf[:n])
		select {
		case m.recvCh <- udpPacket{data: bp[:n], addr: addr}:
		default:
			udpBufPool.Put(bp)
			MultiUDPRecvDrops.Add(1)
		}
	}
}

func (m *MultiUDPConn) WriteTo(b []byte, addr *net.UDPAddr) (int, error) {
	idx := atomic.AddUint64(&m.rr, 1) % uint64(len(m.conns))
	return m.conns[idx].WriteToUDP(b, addr)
}

func (m *MultiUDPConn) ReadPacket() ([]byte, *net.UDPAddr, bool) {
	pkt, ok := <-m.recvCh
	if !ok {
		return nil, nil, false
	}
	return pkt.data, pkt.addr, true
}

func (m *MultiUDPConn) Close() error {
	if !m.closed.CompareAndSwap(false, true) {
		return nil
	}
	for _, c := range m.conns {
		_ = c.Close()
	}
	m.wg.Wait()
	close(m.recvCh)
	return nil
}

// RandomSeed menghasilkan 1 byte seed untuk AppendMasked.
func RandomSeed() byte {
	var b [1]byte
	_, _ = rand.Read(b[:])
	return b[0]
}

// multiUDPPacketConn mengadaptasi *MultiUDPConn agar memenuhi net.PacketConn.
type multiUDPPacketConn struct {
	*MultiUDPConn
}

func (w multiUDPPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	data, addr, ok := w.MultiUDPConn.ReadPacket()
	if !ok {
		return 0, nil, io.EOF
	}
	n := copy(p, data)
	if cap(data) == 4096 {
		udpBufPool.Put((*[4096]byte)(data[:4096]))
	}
	return n, addr, nil
}

func (w multiUDPPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	ua, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, errors.New("multiUDPPacketConn: alamat bukan *net.UDPAddr")
	}
	return w.MultiUDPConn.WriteTo(p, ua)
}

func (w multiUDPPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{}
}

func (w multiUDPPacketConn) SetDeadline(t time.Time) error      { return nil }
func (w multiUDPPacketConn) SetReadDeadline(t time.Time) error  { return nil }
func (w multiUDPPacketConn) SetWriteDeadline(t time.Time) error { return nil }
