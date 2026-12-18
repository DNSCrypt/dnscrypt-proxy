// Package deleg deals with all the intricacies of the DELEG RR. All the sub-types ([Info]) used in the RR are defined here.
// As DELEG is derived from the SVCB RR so there are a lot of similarities. This implements draft version -07 and higher.
//
// As with SVCB the infos must be in ascending key order, also in a zone file, this package does not sort them.
package deleg

import (
	"net/netip"
	"slices"
	"strings"

	"codeberg.org/miekg/dns/internal/reverse"
	"codeberg.org/miekg/dns/pkg/dnsnet"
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

const key = "key"

// The Packer interface defines the Pack and Unpack methods to convert to and from wire-format. This identical
// to the [codeberg.org/miekg/dns.Packer] interface for RRs.
type Packer interface {
	Pack([]byte, int) (int, error)
	Unpack(*dnsnet.String) error
}

// Parser is used for custom DELEG [Info] that are parsed from their text presentation. Note this interface is
// kept identical to [codeberg.org/miekg/Parser], but tokens will only have a single token in token[0] and
// origin is currently unused, even for all currently defined keys.
type Parser interface {
	Parse(tokens []string, origin string) error
}

// Type is used to implement private [Info] for DELEG records.
type Typer interface {
	Type() uint16
}

// KeyToString converts the key value to it's text presentation. See delegutil.KeyToString for a convience
// function.
var KeyToString = map[uint16]string{
	KeyMandatory:         "mandatory",
	KeyServerIPv4:        "server-ipv4",
	KeyServerIPv6:        "server-ipv6",
	KeyServerName:        "server-name",
	KeyIncludeDelegParam: "include-delegparam",
}

// StringToKey is the reverse of KeyToString.
var StringToKey = reverse.Map(KeyToString)

// KeyToInfo converts the key value to a Info.
var KeyToInfo = map[uint16]func() Info{
	KeyMandatory:         func() Info { return new(MANDATORY) },
	KeyServerIPv4:        func() Info { return new(SERVERIPV4) },
	KeyServerIPv6:        func() Info { return new(SERVERIPV6) },
	KeyServerName:        func() Info { return new(SERVERNAME) },
	KeyIncludeDelegParam: func() Info { return new(INCLUDEDELEGPARAM) },
}

// InfoToKey is the reverse of KeyToInfo.
var InfoToKey = map[Info]uint16{
	&MANDATORY{}:         KeyMandatory,
	&SERVERIPV4{}:        KeyServerIPv4,
	&SERVERIPV6{}:        KeyServerIPv6,
	&SERVERNAME{}:        KeyServerName,
	&INCLUDEDELEGPARAM{}: KeyIncludeDelegParam,
}

// MANDATORY info adds to required keys that must be interpreted for the RR
// to be functional. See Section 2.
type MANDATORY struct {
	Key []uint16
}

func (s *MANDATORY) String() string {
	str := make([]string, len(s.Key))
	for i, e := range s.Key {
		str[i] = keyToString(e)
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
