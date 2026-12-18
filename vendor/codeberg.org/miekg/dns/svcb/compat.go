package svcb

import (
	"strconv"
	"strings"
)

// These functions are duplicates of the ones in svcbutil - they should probably be generated.
// Anyway: keep these in sync.

// keyToString return the string representation for k.  For KeyReserved the empty string is returned. For
// unknown keys "key"+value is returned, see section 2.1 of RFC 9460.
func keyToString(k uint16) string {
	if k == KeyReserved {
		return ""
	}
	if s, ok := KeyToString[k]; ok {
		return s
	}
	return key + strconv.Itoa(int(k))
}

// stringtoKey is the reverse of KeyToString and takes keyXXXX into account.
// Idential type svcbutil.StringToKey, but not exported, and we can use it because of cyclic deps.
func stringToKey(s string) uint16 {
	if k, ok := StringToKey[s]; ok {
		return k
	}
	if !strings.HasPrefix(s, key) {
		return KeyReserved
	}
	k, err := strconv.Atoi(s[3:])
	if err != nil {
		return KeyReserved
	}
	return uint16(k)
}

// keyToPair converts the key value to a Pair constructor function.
func keyToPair(k uint16) func() Pair {
	fn, ok := KeyToPair[k]
	if ok {
		return fn
	}
	if k == KeyReserved {
		return nil
	}
	return func() Pair { return &LOCAL{KeyCode: k} }
}

// pairToKey is the reverse of KeyToPair.
func pairToKey(p Pair) uint16 {
	switch p := p.(type) {
	case *MANDATORY:
		return KeyMandatory
	case *ALPN:
		return KeyAlpn
	case *NODEFAULTALPN:
		return KeyNoDefaultALPN
	case *PORT:
		return KeyPort
	case *IPV4HINT:
		return KeyIPv4Hint
	case *ECHCONFIG:
		return KeyEchConfig
	case *IPV6HINT:
		return KeyIPv6Hint
	case *DOHPATH:
		return KeyDohPath
	case *OHTTP:
		return KeyOhttp
	case *LOCAL:
		return p.KeyCode
	}
	if x, ok := p.(Typer); ok {
		return x.Type()
	}
	return KeyReserved
}
