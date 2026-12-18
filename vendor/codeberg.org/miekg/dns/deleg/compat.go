package deleg

import (
	"strconv"
	"strings"
)

// These functions are duplicates of the ones in delegutil - they should probably be generated.
// Anyway: keep these in sync.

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

func keyToString(k uint16) string {
	if k == KeyReserved {
		return ""
	}
	if s, ok := KeyToString[k]; ok {
		return s
	}
	return key + strconv.Itoa(int(k))
}

func keyToInfo(k uint16) func() Info {
	fn, ok := KeyToInfo[k]
	if ok {
		return fn
	}
	return nil
}

func infoToKey(i Info) uint16 {
	switch i.(type) {
	case *MANDATORY:
		return KeyMandatory
	case *SERVERIPV4:
		return KeyServerIPv4
	case *SERVERIPV6:
		return KeyServerIPv6
	case *SERVERNAME:
		return KeyServerName
	case *INCLUDEDELEGPARAM:
		return KeyIncludeDelegParam
	}
	if x, ok := i.(Typer); ok {
		return x.Type()
	}
	return KeyReserved
}
