package dnstt

import (
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"

	"www.bamsoftware.com/git/dnstt.git/dns"
)

var configuredQType atomic.Uint32

var qtypeByName = map[string]uint16{
	"A":     1,
	"NS":    2,
	"CNAME": 5,
	"SOA":   6,
	"NULL":  10,
	"PTR":   12,
	"MX":    15,
	"TXT":   16,
	"AAAA":  28,
	"SRV":   33,
	"SVCB":  64,
	"HTTPS": 65,
	"ANY":   255,
	"CAA":   257,
}

func ParseQType(spec string) (uint16, string, error) {
	s := strings.ToUpper(strings.TrimSpace(spec))
	if s == "" {
		return dns.RRTypeTXT, "TXT", nil
	}
	if code, ok := qtypeByName[s]; ok {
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

func DecodeRDataForQType(rrType uint16, data []byte) ([]byte, error) {
	if rrType == dns.RRTypeTXT {
		return dns.DecodeRDataTXT(data)
	}
	return data, nil
}
