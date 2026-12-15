package delegutil

import (
	"strconv"
	"strings"

	deleg "codeberg.org/miekg/dns/deleg"
)

const key = "key"

// StringtoKey is the reverse of KeyToString and takes keyXXXX into account.
func StringToKey(s string) uint16 {
	if k, ok := deleg.StringToKey[s]; ok {
		return k
	}
	if !strings.HasPrefix(s, key) {
		return deleg.KeyReserved
	}

	k, err := strconv.Atoi(s[3:])
	if err != nil {
		return deleg.KeyReserved
	}
	return uint16(k)
}

// KeyToString return the string representation for k.  For KeyReserved the empty string is returned. For
// unknown keys "key"+value is returned, see section 2.1 of RFC 9460.
func KeyToString(k uint16) string {
	if k == deleg.KeyReserved {
		return ""
	}
	if s, ok := deleg.KeyToString[k]; ok {
		return s
	}
	return key + strconv.Itoa(int(k))
}

// KeyToInfo convert the key value to a Info.
func KeyToInfo(k uint16) func() deleg.Info {
	fn, ok := deleg.KeyToInfo[k]
	if ok {
		return fn
	}
	return nil
}

// InfoToKey is the reverse of KeyToInfo.
func InfoToKey(i deleg.Info) uint16 {
	switch i.(type) {
	case *deleg.MANDATORY:
		return deleg.KeyMandatory
	case *deleg.SERVERIPV4:
		return deleg.KeyServerIPv4
	case *deleg.SERVERIPV6:
		return deleg.KeyServerIPv6
	case *deleg.SERVERNAME:
		return deleg.KeyServerName
	case *deleg.INCLUDEDELEGPARAM:
		return deleg.KeyIncludeDelegParam
	}
	if x, ok := i.(deleg.Typer); ok {
		return x.Type()
	}
	return deleg.KeyReserved
}
