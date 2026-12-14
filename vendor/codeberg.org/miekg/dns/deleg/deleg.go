// Package deleg deals with all the intricacies of the DELEG RR. All the sub-types ([Info]) used in the RR are defined here.
// As DELEG is derived from the SVCB RR so there are a lot of similarities. This implements draft version -07 and higher.
//
// As with SVCB the infos must be in ascending key order, also in a zone file, this package does not sort them.
package deleg

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"codeberg.org/miekg/dns/internal/reverse"
)

// Keys as defined in the DELEG draft.
const (
	KeyMandatory uint16 = iota
	KeyServerIPv4
	KeyServerIPv6
	KeyServerName
	KeyIncludeDelegParam

	KeyReserved uint16 = 65535
)

// Info defines a key=value pair for the DELEG/DELEGPARAM RR type. A DELEG RR can have multiple infos appended to it.
// The numerical key code is derived from the type, see [InfoToKey].
type Info interface {
	String() string // String returns the string representation of the value.
	Len() int       // Len returns the length of value in the wire format.
	Clone() Info    // Clone returns a deep copy of the Info.
}

// KeyToString return the string representation for k.  For KeyReserved the empty string is returned. For
// unknown keys "key"+value is returned, see section 2.1 of RFC 9460.
func KeyToString(k uint16) string {
	if k == KeyReserved {
		return ""
	}
	if s, ok := keyToString[k]; ok {
		return s
	}
	return "key" + strconv.Itoa(int(k))
}

var keyToString = map[uint16]string{
	KeyMandatory:         "mandatory",
	KeyServerIPv4:        "server-ipv4",
	KeyServerIPv6:        "server-ipv6",
	KeyServerName:        "server-name",
	KeyIncludeDelegParam: "include-delegparam",
}

// StringtoKey is the reverse of KeyToString and takes keyXXXX into account.
func StringToKey(s string) uint16 {
	if k, ok := stringToKey[s]; ok {
		return k
	}
	if !strings.HasPrefix(s, "key") {
		return KeyReserved
	}

	k, err := strconv.Atoi(s[3:])
	if err != nil {
		return KeyReserved
	}
	return uint16(k)
}

var stringToKey = reverse.Map(keyToString)

// KeyToInfo convert the key value to a Info.
func KeyToInfo(k uint16) func() Info {
	switch k {
	case KeyMandatory:
		return func() Info { return new(MANDATORY) }
	case KeyServerIPv4:
		return func() Info { return new(SERVERIPV4) }
	case KeyServerIPv6:
		return func() Info { return new(SERVERIPV6) }
	case KeyServerName:
		return func() Info { return new(SERVERNAME) }
	case KeyIncludeDelegParam:
		return func() Info { return new(INCLUDEDELEGPARAM) }
	default:
		return nil
	}
}

// InfoToKey is the reverse of KeyToInfo.
func InfoToKey(i Info) uint16 {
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
	return KeyReserved
}

// MANDATORY info adds to required keys that must be interpreted for the RR
// to be functional. See Section 2.
type MANDATORY struct {
	Key []uint16
}

func (s *MANDATORY) String() string {
	str := make([]string, len(s.Key))
	for i, e := range s.Key {
		str[i] = KeyToString(e)
	}
	return strings.Join(str, ",")
}

func (s *MANDATORY) Len() int { return tlv + 2*len(s.Key) }

// SERVERNAME info add nameserver hosts names to the DELEG RR.
type SERVERNAME struct {
	Hostnames []string `dns:"name"`
}

func (s *SERVERNAME) String() string { return strings.Join(s.Hostnames, ",") }

func (s *SERVERNAME) Len() int {
	l := tlv
	for i := range s.Hostnames {
		l += len(s.Hostnames[i]) + dnsutilIsRoot(s.Hostnames[i])
	}
	return l
}

// INCLUDEDELEGPARAM info adds DELEGPARAM domains to the DELEG RR.
type INCLUDEDELEGPARAM struct {
	Domains []string `dns:"name"`
}

func (s *INCLUDEDELEGPARAM) String() string { return strings.Join(s.Domains, ",") }

func (s *INCLUDEDELEGPARAM) Len() int {
	l := tlv
	for i := range s.Domains {
		l += len(s.Domains[i]) + dnsutilIsRoot(s.Domains[i])
	}
	return l
}

// SERVERIPV4 info adds IPv4 addresses to the DELEG RR.
type SERVERIPV4 struct {
	IPs []netip.Addr
}

func (s *SERVERIPV4) Len() int { return tlv + 4*len(s.IPs) }

func (s *SERVERIPV4) String() string {
	str := make([]string, len(s.IPs))
	for i, e := range s.IPs {
		str[i] = e.String()
	}
	return strings.Join(str, ",")
}

// SERVERIPV6 info adds IPv6 addresses to the DELEG RR.
type SERVERIPV6 struct {
	IPs []netip.Addr
}

func (s *SERVERIPV6) Len() int { return tlv + 16*len(s.IPs) }

func (s *SERVERIPV6) String() string {
	str := make([]string, len(s.IPs))
	for i, e := range s.IPs {
		str[i] = e.String()
	}
	return strings.Join(str, ",")
}

const tlv = 4

func (s *MANDATORY) Clone() Info         { return &MANDATORY{slices.Clone(s.Key)} }
func (s *SERVERIPV4) Clone() Info        { return &SERVERIPV4{slices.Clone(s.IPs)} }
func (s *SERVERIPV6) Clone() Info        { return &SERVERIPV6{slices.Clone(s.IPs)} }
func (s *SERVERNAME) Clone() Info        { return &SERVERNAME{slices.Clone(s.Hostnames)} }
func (s *INCLUDEDELEGPARAM) Clone() Info { return &INCLUDEDELEGPARAM{slices.Clone(s.Domains)} }
