package svcbutil

import (
	"strconv"
	"strings"

	"codeberg.org/miekg/dns/svcb"
)

const key = "key"

// StringToKey is the reverse of KeyToString and takes keyXXXX into account.
func StringToKey(s string) uint16 {
	if k, ok := svcb.StringToKey[s]; ok {
		return k
	}
	if !strings.HasPrefix(s, key) {
		return svcb.KeyReserved
	}
	k, err := strconv.Atoi(s[3:])
	if err != nil {
		return svcb.KeyReserved
	}
	return uint16(k)
}

// KeyToString return the string representation for k.  For KeyReserved the empty string is returned. For
// unknown keys "key"+value is returned, see section 2.1 of RFC 9460.
func KeyToString(k uint16) string {
	if k == svcb.KeyReserved {
		return ""
	}
	if s, ok := svcb.KeyToString[k]; ok {
		return s
	}
	return key + strconv.Itoa(int(k))
}

// KeyToPair converts the key value to a Pair constructor function.
func KeyToPair(k uint16) func() svcb.Pair {
	fn, ok := svcb.KeyToPair[k]
	if ok {
		return fn
	}
	if k == svcb.KeyReserved {
		return nil
	}
	return func() svcb.Pair { return &svcb.LOCAL{KeyCode: k} }
}

// PairToKey is the reverse of KeyToPair.
func PairToKey(p svcb.Pair) uint16 {
	switch p := p.(type) {
	case *svcb.MANDATORY:
		return svcb.KeyMandatory
	case *svcb.ALPN:
		return svcb.KeyAlpn
	case *svcb.NODEFAULTALPN:
		return svcb.KeyNoDefaultALPN
	case *svcb.PORT:
		return svcb.KeyPort
	case *svcb.IPV4HINT:
		return svcb.KeyIPv4Hint
	case *svcb.ECHCONFIG:
		return svcb.KeyEchConfig
	case *svcb.IPV6HINT:
		return svcb.KeyIPv6Hint
	case *svcb.DOHPATH:
		return svcb.KeyDohPath
	case *svcb.OHTTP:
		return svcb.KeyOhttp
	case *svcb.LOCAL:
		return p.KeyCode
	}
	if x, ok := p.(svcb.Typer); ok {
		return x.Type()
	}
	return svcb.KeyReserved
}
