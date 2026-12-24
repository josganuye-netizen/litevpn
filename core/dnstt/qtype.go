package dnstt

import (
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"

	"www.bamsoftware.com/git/dnstt.git/dns"
)

var configuredQType atomic.Uint32

var qtypeByName = map[string]uint16{
	"A":          1,
	"NS":         2,
	"CNAME":      5,
	"SOA":        6,
	"NULL":       10,
	"PTR":        12,
	"MX":         15,
	"TXT":        16,
	"AAAA":       28,
	"SRV":        33,
	"SSHFP":      44,
	"TLSA":       52,
	"OPENPGPKEY": 61,
	"SVCB":       64,
	"HTTPS":      65,
	"ANY":        255,
	"CAA":        257,
}

func ParseQType(spec string) (uint16, string, error) {
	s := strings.ToUpper(strings.TrimSpace(spec))
	if s == "" {
		return dns.RRTypeTXT, "TXT", nil
	}
	if code, ok := qtypeByName[s]; ok {
		return code, s, nil
	}
	if code, ok := RecordTypes[s]; ok {
		return code, s, nil
	}
	numStr := strings.TrimPrefix(s, "TYPE")
	v, err := strconv.Atoi(numStr)
	if err != nil || v < 1 || v > 65535 {
		return 0, "", fmt.Errorf("qtype tidak dikenal %q", spec)
	}
	return uint16(v), fmt.Sprintf("TYPE%d", v), nil
}

func SetQType(spec string) (uint16, string, error) {
	code, label, err := ParseQType(spec)
	if err != nil {
		return 0, "", err
	}
	configuredQType.Store(uint32(code))
	return code, label, nil
}

func GetQType() uint16 {
	v := configuredQType.Load()
	if v == 0 {
		return dns.RRTypeTXT
	}
	return uint16(v)
}

func decodeSVCB(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, nil
	}
	if len(data) < 3 {
		return nil, fmt.Errorf("svcb terlalu pendek: %d", len(data))
	}
	// Lewati 2 byte SvcPriority
	off := 2
	// Lewati TargetName (DNS wire format tanpa kompresi)
	for {
		if off >= len(data) {
			return nil, fmt.Errorf("svcb target name terpotong")
		}
		labelLen := int(data[off])
		off++
		if labelLen == 0 {
			break
		}
		if labelLen > 63 || off+labelLen > len(data) {
			return nil, fmt.Errorf("svcb label tidak valid: %d", labelLen)
		}
		off += labelLen
	}
	if off == len(data) {
		return nil, nil
	}
	var out []byte
	for off < len(data) {
		if off+4 > len(data) {
			return nil, fmt.Errorf("svcb param header terpotong (%d/%d)", off, len(data))
		}
		valLen := int(binary.BigEndian.Uint16(data[off+2 : off+4]))
		off += 4
		if off+valLen > len(data) {
			return nil, fmt.Errorf("svcb param value terpotong (butuh %d sisa %d)", valLen, len(data)-off)
		}
		if valLen > 0 {
			out = append(out, data[off:off+valLen]...)
		}
		off += valLen
	}
	return out, nil
}

func DecodeRDataForQType(rrType uint16, data []byte) ([]byte, error) {
	switch rrType {
	case dns.RRTypeTXT:
		return dns.DecodeRDataTXT(data)
	case 64, 65: // SVCB, HTTPS (RFC 9460)
		return decodeSVCB(data)
	default:
		return data, nil
	}
}
