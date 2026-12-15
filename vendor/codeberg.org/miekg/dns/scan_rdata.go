package dns

import (
	"encoding/base64"
	"strconv"
	"strings"

	"codeberg.org/miekg/dns/deleg"
	"codeberg.org/miekg/dns/deleg/delegutil"
	"codeberg.org/miekg/dns/internal/dnslex"
	"codeberg.org/miekg/dns/internal/dnsstring"
	"codeberg.org/miekg/dns/rdata"
	"codeberg.org/miekg/dns/svcb"
	"codeberg.org/miekg/dns/svcb/svcbutil"
)

func parseHINFO(rd *rdata.HINFO, c *dnslex.Lexer, _ string) error {
	chunks, err := remainderSlice(c, "bad HINFO fields")
	if err != nil {
		return err
	}

	if ln := len(chunks); ln == 0 {
		return nil
	} else if ln == 1 {
		// Can we split it?
		if out := strings.Fields(chunks[0]); len(out) > 1 {
			chunks = out
		} else {
			chunks = append(chunks, "")
		}
	}

	rd.Cpu = chunks[0]
	rd.Os = strings.Join(chunks[1:], " ")
	return nil
}

// according to RFC 1183 the parsing is identical to HINFO, so just use that code.
func parseISDN(rd *rdata.ISDN, c *dnslex.Lexer, _ string) error {
	chunks, err := remainderSlice(c, "bad ISDN fields")
	if err != nil {
		return err
	}

	if ln := len(chunks); ln == 0 {
		return nil
	} else if ln == 1 {
		// Can we split it?
		if out := strings.Fields(chunks[0]); len(out) > 1 {
			chunks = out
		} else {
			chunks = append(chunks, "")
		}
	}

	rd.Address = chunks[0]
	rd.SubAddress = strings.Join(chunks[1:], " ")
	return nil
}

func parseNAPTR(rd *rdata.NAPTR, c *dnslex.Lexer, o string) error {
	var err error
	l, _ := c.Next()
	rd.Order, err = dnsstring.AtoiUint16(l.Token)
	if err != nil || l.Value == dnslex.Error {
		return &ParseError{err: "bad NAPTR Order", lex: l}
	}

	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad NAPTR Order", lex: l}
	}
	l, _ = c.Next() // dnslex.String
	rd.Preference, err = dnsstring.AtoiUint16(l.Token)
	if err != nil || l.Value == dnslex.Error {
		return &ParseError{err: "bad NAPTR Preference", lex: l}
	}

	// Flags
	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad NAPTR Preference", lex: l}
	}
	l, _ = c.Next() // dnslex.Quote
	if l.Value != dnslex.Quote {
		return &ParseError{err: "bad NAPTR Flags", lex: l}
	}
	l, _ = c.Next() // Either String or Quote
	switch l.Value {
	case dnslex.String:
		rd.Flags = l.Token
		l, _ = c.Next() // dnslex.Quote
		if l.Value != dnslex.Quote {
			return &ParseError{err: "bad NAPTR Flags", lex: l}
		}
	case dnslex.Quote:
		rd.Flags = ""
	default:
		return &ParseError{err: "bad NAPTR Flags", lex: l}
	}

	// Service
	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad NAPTR Flags", lex: l}
	}
	l, _ = c.Next() // dnslex.Quote
	if l.Value != dnslex.Quote {
		return &ParseError{err: "bad NAPTR Service", lex: l}
	}
	l, _ = c.Next() // Either String or Quote
	switch l.Value {
	case dnslex.String:
		rd.Service = l.Token
		l, _ = c.Next() // dnslex.Quote
		if l.Value != dnslex.Quote {
			return &ParseError{err: "bad NAPTR Service", lex: l}
		}
	case dnslex.Quote:
		rd.Service = ""
	default:
		return &ParseError{err: "bad NAPTR Service", lex: l}
	}

	// Regexp
	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad NAPTR Service", lex: l}
	}
	l, _ = c.Next() // dnslex.Quote
	if l.Value != dnslex.Quote {
		return &ParseError{err: "bad NAPTR Regexp", lex: l}
	}
	l, _ = c.Next() // Either String or Quote
	switch l.Value {
	case dnslex.String:
		rd.Regexp = l.Token
		l, _ = c.Next() // _dnslex.Quote
		if l.Value != dnslex.Quote {
			return &ParseError{err: "bad NAPTR Regexp", lex: l}
		}
	case dnslex.Quote:
		rd.Regexp = ""
	default:
		return &ParseError{err: "bad NAPTR Regexp", lex: l}
	}

	// After quote no space??
	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad NAPTR Regexp", lex: l}
	}
	l, _ = c.Next() // dnslex.String
	rd.Replacement = dnsutilAbsolute(l.Token, o)
	if l.Value == dnslex.Error || rd.Replacement == "" {
		return &ParseError{err: "bad NAPTR Replacement", lex: l}
	}
	return toParseError(dnslex.Discard(c))
}

func parseLOC(rd *rdata.LOC, c *dnslex.Lexer, _ string) error {
	var err error
	// Non zero defaults for LOC record, see RFC 1876, Section 3.
	rd.Size = 0x12     // 1e2 cm (1m)
	rd.HorizPre = 0x16 // 1e6 cm (10000m)
	rd.VertPre = 0x13  // 1e3 cm (10m)
	ok := false

	// North
	l, _ := c.Next()
	rd.Latitude, err = dnsstring.AtoiUint32(l.Token)
	if err != nil || l.Value == dnslex.Error || rd.Latitude > 90 {
		return &ParseError{err: "bad LOC Latitude", lex: l}
	}
	rd.Latitude = rd.Latitude * 1000 * 60 * 60

	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad LOC Latitude", lex: l}
	}
	// Either number, 'N' or 'S'
	l, _ = c.Next()
	if rd.Latitude, ok = locCheckNorth(l.Token, rd.Latitude); ok {
		goto East
	}
	if i, err := dnsstring.AtoiUint32(l.Token); err != nil || l.Value == dnslex.Error || i > 59 {
		return &ParseError{err: "bad LOC Latitude minutes", lex: l}
	} else {
		rd.Latitude += 1000 * 60 * uint32(i)
	}

	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad LOC Latitude minutes", lex: l}
	}
	l, _ = c.Next()
	if i, err := strconv.ParseFloat(l.Token, 64); err != nil || l.Value == dnslex.Error || i < 0 || i >= 60 {
		return &ParseError{err: "bad LOC Latitude seconds", lex: l}
	} else {
		rd.Latitude += uint32(1000*i + 0.5)
	}
	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad LOC Latitude seconds", lex: l}
	}
	// Either number, 'N' or 'S'
	l, _ = c.Next()
	if rd.Latitude, ok = locCheckNorth(l.Token, rd.Latitude); ok {
		goto East
	}
	// If still alive, flag an error
	return &ParseError{err: "bad LOC Latitude North/South", lex: l}

East:
	// East
	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad LOC Longitude", lex: l}
	}
	l, _ = c.Next()
	if i, err := dnsstring.AtoiUint32(l.Token); err != nil || l.Value == dnslex.Error || i > 180 {
		return &ParseError{err: "bad LOC Longitude", lex: l}
	} else {
		rd.Longitude = 1000 * 60 * 60 * uint32(i)
	}
	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad LOC Longitude", lex: l}
	}
	// Either number, 'E' or 'W'
	l, _ = c.Next()
	if rd.Longitude, ok = locCheckEast(l.Token, rd.Longitude); ok {
		goto Altitude
	}
	if i, err := dnsstring.AtoiUint32(l.Token); err != nil || l.Value == dnslex.Error || i > 59 {
		return &ParseError{err: "bad LOC Longitude minutes", lex: l}
	} else {
		rd.Longitude += 1000 * 60 * uint32(i)
	}
	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad LOC Longitude minutes", lex: l}
	}
	l, _ = c.Next()
	if i, err := strconv.ParseFloat(l.Token, 64); err != nil || l.Value == dnslex.Error || i < 0 || i >= 60 {
		return &ParseError{err: "bad LOC Longitude seconds", lex: l}
	} else {
		rd.Longitude += uint32(1000*i + 0.5)
	}
	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad LOC Longitude seconds", lex: l}
	}
	// Either number, 'E' or 'W'
	l, _ = c.Next()
	if rd.Longitude, ok = locCheckEast(l.Token, rd.Longitude); ok {
		goto Altitude
	}
	// If still alive, flag an error
	return &ParseError{err: "bad LOC Longitude East/West", lex: l}

Altitude:
	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad LOC Altitude", lex: l}
	}
	l, _ = c.Next()
	if l.Token == "" || l.Value == dnslex.Error {
		return &ParseError{err: "bad LOC Altitude", lex: l}
	}
	if l.Token[len(l.Token)-1] == 'M' || l.Token[len(l.Token)-1] == 'm' {
		l.Token = l.Token[0 : len(l.Token)-1]
	}
	if i, err := strconv.ParseFloat(l.Token, 64); err != nil {
		return &ParseError{err: "bad LOC Altitude", lex: l}
	} else {
		rd.Altitude = uint32(i*100.0 + 10000000.0 + 0.5)
	}

	// And now optionally the other values
	l, _ = c.Next()
	count := 0
	for l.Value != dnslex.Newline && l.Value != dnslex.EOF {
		switch l.Value {
		case dnslex.String:
			switch count {
			case 0: // Size
				exp, m, ok := stringToCm(l.Token)
				if !ok {
					return &ParseError{err: "bad LOC Size", lex: l}
				}
				rd.Size = exp&0x0F | m<<4&0xF0
			case 1: // HorizPre
				exp, m, ok := stringToCm(l.Token)
				if !ok {
					return &ParseError{err: "bad LOC HorizPre", lex: l}
				}
				rd.HorizPre = exp&0x0F | m<<4&0xF0
			case 2: // VertPre
				exp, m, ok := stringToCm(l.Token)
				if !ok {
					return &ParseError{err: "bad LOC VertPre", lex: l}
				}
				rd.VertPre = exp&0x0F | m<<4&0xF0
			}
			count++
		case dnslex.Blank:
			// Ok
		default:
			return &ParseError{err: "bad LOC Size, HorizPre or VertPre", lex: l}
		}
		l, _ = c.Next()
	}
	return nil
}

func parseHIP(rd *rdata.HIP, c *dnslex.Lexer, o string) error {
	var err error
	// HitLength is not represented
	l, _ := c.Next()
	rd.PublicKeyAlgorithm, err = dnsstring.AtoiUint8(l.Token)
	if err != nil || l.Value == dnslex.Error {
		return &ParseError{err: "bad HIP PublicKeyAlgorithm", lex: l}
	}

	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad HIP PublicKeyAlgorithm", lex: l}
	}
	l, _ = c.Next() // dnslex.String
	if l.Token == "" || l.Value == dnslex.Error {
		return &ParseError{err: "bad HIP Hit", lex: l}
	}
	rd.Hit = l.Token // This can not contain spaces, see RFC 5205 Section 6.
	rd.HitLength = uint8(len(rd.Hit) / 2)

	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad HIP Hit", lex: l}
	}
	l, _ = c.Next() // dnslex.String
	if l.Token == "" || l.Value == dnslex.Error {
		return &ParseError{err: "bad HIP PublicKey", lex: l}
	}
	rd.PublicKey = l.Token // This cannot contain spaces
	// The length on the wire is that of the decoded key, DecodedLen also counts the padding.
	pk, err := base64.StdEncoding.DecodeString(rd.PublicKey)
	if err != nil {
		return &ParseError{err: "bad HIP PublicKey", lex: l}
	}
	rd.PublicKeyLength = uint16(len(pk))

	// RendezvousServers (if any)
	l, _ = c.Next()
	var xs []string
	for l.Value != dnslex.Newline && l.Value != dnslex.EOF {
		switch l.Value {
		case dnslex.String:
			name := dnsutilAbsolute(l.Token, o)
			if l.Value == dnslex.Error || name == "" {
				return &ParseError{err: "bad HIP RendezvousServers", lex: l}
			}
			xs = append(xs, name)
		case dnslex.Blank:
			// Ok
		default:
			return &ParseError{err: "bad HIP RendezvousServers", lex: l}
		}
		l, _ = c.Next()
	}

	rd.RendezvousServers = xs
	return nil
}

func parseCERT(rd *rdata.CERT, c *dnslex.Lexer, o string) (err error) {
	l, _ := c.Next()
	certTypeOk := true
	rd.Type, err = dnsstring.AtoiUint16(l.Token)
	if l.Value == dnslex.Error || err != nil {
		rd.Type, certTypeOk = upperLookup(l.Token, StringToCertType)
	}
	if !certTypeOk {
		return &ParseError{err: "bad CERT Type", lex: l}
	}

	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad CERT Type", lex: l}
	}

	l, _ = c.Next()
	rd.KeyTag, err = dnsstring.AtoiUint16(l.Token)
	if l.Value == dnslex.Error || err != nil {
		return &ParseError{err: "bad CERT KeyTag", lex: l}
	}

	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad CERT KeyTag", lex: l}
	}

	l, _ = c.Next()
	algOk := true
	rd.Algorithm, err = dnsstring.AtoiUint8(l.Token)
	if l.Value == dnslex.Error || err != nil {
		rd.Algorithm, algOk = upperLookup(l.Token, StringToAlgorithm)
	}
	if !algOk {
		return &ParseError{err: "bad CERT Algorithm", lex: l}
	}

	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad CERT Algorithm", lex: l}
	}

	rd.Certificate, err = remainder(c, "bad CERT Certificate")
	return err
}

func parseCSYNC(rd *rdata.CSYNC, c *dnslex.Lexer, _ string) error {
	var err error
	l, _ := c.Next()
	rd.Serial, err = dnsstring.AtoiUint32(l.Token)
	if err != nil {
		return &ParseError{err: "bad CSYNC Serial", lex: l}
	}

	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad CSYNC Serial", lex: l}
	}
	l, _ = c.Next()
	rd.Flags, err = dnsstring.AtoiUint16(l.Token)
	if err != nil {
		return &ParseError{err: "bad CSYNC Flags", lex: l}
	}

	var ok bool
	if rd.TypeBitMap, ok = typeBitMap(c); !ok {
		return &ParseError{err: "bad CSYNC TypeBitMap", lex: l}
	}
	return nil
}

func parseRRSIG(rd *rdata.RRSIG, c *dnslex.Lexer, o string) error {
	var err error
	var ok bool
	l, _ := c.Next()
	rd.TypeCovered, ok = StringToType[l.Token]
	if !ok {
		if !strings.HasPrefix(l.Token, "TYPE") {
			return &ParseError{err: "bad RRSIG TypeCovered", lex: l}
		}
		if rd.TypeCovered, ok = dnslex.TypeToInt(l.Token); !ok {
			return &ParseError{err: "bad RRSIG TypeCovered", lex: l}
		}
	}

	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad RRSIG TypeCovered", lex: l}
	}
	l, _ = c.Next()
	if l.Value == dnslex.Error {
		return &ParseError{err: "bad RRSIG Algorithm", lex: l}
	}
	rd.Algorithm, err = dnsstring.AtoiUint8(l.Token)
	if err != nil {
		if rd.Algorithm, ok = upperLookup(l.Token, StringToAlgorithm); !ok {
			return &ParseError{err: "bad RRSIG Algorithm", lex: l}
		}
	}

	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad RRSIG Algorithm", lex: l}
	}
	l, _ = c.Next()
	rd.Labels, err = dnsstring.AtoiUint8(l.Token)
	if err != nil || l.Value == dnslex.Error {
		return &ParseError{err: "bad RRSIG Labels", lex: l}
	}

	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad RRSIG Labels", lex: l}
	}
	l, _ = c.Next()
	rd.OrigTTL, err = dnsstring.AtoiUint32(l.Token)
	if err != nil || l.Value == dnslex.Error {
		return &ParseError{err: "bad RRSIG OrigTTL", lex: l}
	}

	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad RRSIG OrigTTL", lex: l}
	}
	l, _ = c.Next()
	rd.Expiration, err = dnsutilStringToTime(l.Token)
	if err != nil {
		rd.Expiration, err = dnsstring.AtoiUint32(l.Token) // Try to see if all numeric and use it as epoch.
		if err != nil {
			return &ParseError{err: "bad RRSIG Expiration", lex: l}
		}
	}

	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad RRSIG Expiration", lex: l}
	}
	l, _ = c.Next()
	rd.Inception, err = dnsutilStringToTime(l.Token)
	if err != nil {
		rd.Inception, err = dnsstring.AtoiUint32(l.Token)
		if err != nil {
			return &ParseError{err: "bad RRSIG Inception", lex: l}
		}
	}

	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad RRSIG Inception", lex: l}
	}
	l, _ = c.Next()
	rd.KeyTag, err = dnsstring.AtoiUint16(l.Token)
	if err != nil {
		return &ParseError{err: "bad RRSIG KeyTag", lex: l}
	}

	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad RRSIG KeyTag", lex: l}
	}
	l, _ = c.Next()
	rd.SignerName = dnsutilAbsolute(l.Token, o)
	if l.Value == dnslex.Error || rd.SignerName == "" {
		return &ParseError{err: "bad RRSIG SignerName", lex: l}
	}

	rd.Signature, err = remainder(c, "bad RRSIG Signature")
	return err
}

func parseNSEC(rd *rdata.NSEC, c *dnslex.Lexer, o string) error {
	l, _ := c.Next()
	rd.NextDomain = dnsutilAbsolute(l.Token, o)
	if l.Value == dnslex.Error || rd.NextDomain == "" {
		return &ParseError{err: "bad NSEC NextDomain", lex: l}
	}

	var ok bool
	if rd.TypeBitMap, ok = typeBitMap(c); !ok {
		return &ParseError{err: "bad NSEC TypeBitMap", lex: l}
	}
	return nil
}

func parseNSEC3(rd *rdata.NSEC3, c *dnslex.Lexer, _ string) error {
	var err error
	l, _ := c.Next()
	rd.Hash, err = dnsstring.AtoiUint8(l.Token)
	if err != nil || l.Value == dnslex.Error {
		return &ParseError{err: "bad NSEC3 Hash", lex: l}
	}

	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad NSEC Hash", lex: l}
	}
	l, _ = c.Next()
	rd.Flags, err = dnsstring.AtoiUint8(l.Token)
	if err != nil || l.Value == dnslex.Error {
		return &ParseError{err: "bad NSEC3 Flags", lex: l}
	}

	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad NSEC3 Flags", lex: l}
	}
	l, _ = c.Next()
	rd.Iterations, err = dnsstring.AtoiUint16(l.Token)
	if err != nil || l.Value == dnslex.Error {
		return &ParseError{err: "bad NSEC3 Iterations", lex: l}
	}

	c.Next()
	l, _ = c.Next()
	if l.Token == "" || l.Value == dnslex.Error {
		return &ParseError{err: "bad NSEC3 Salt", lex: l}
	}
	if l.Token != "-" {
		rd.SaltLength = uint8(len(l.Token) / 2)
		rd.Salt = l.Token
	}

	c.Next()
	l, _ = c.Next()
	rd.NextDomain = l.Token // do not append origin, this is a hashed name
	if l.Value == dnslex.Error || rd.NextDomain == "" {
		return &ParseError{err: "bad NSEC3 NextDomain", lex: l}
	}
	rd.HashLength = 20 // Fix for NSEC3 (sha1 160 bits)

	var ok bool
	if rd.TypeBitMap, ok = typeBitMap(c); !ok {
		return &ParseError{err: "bad NSEC3 TypeBitMap", lex: l}
	}
	return nil
}

func parseNSEC3PARAM(rd *rdata.NSEC3PARAM, c *dnslex.Lexer, _ string) error {
	var err error
	l, _ := c.Next()
	rd.Hash, err = dnsstring.AtoiUint8(l.Token)
	if err != nil || l.Value == dnslex.Error {
		return &ParseError{err: "bad NSEC3PARAM Hash", lex: l}
	}

	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad NSEC3PARAM Hash", lex: l}
	}
	l, _ = c.Next()
	rd.Flags, err = dnsstring.AtoiUint8(l.Token)
	if err != nil || l.Value == dnslex.Error {
		return &ParseError{err: "bad NSEC3PARAM Flags", lex: l}
	}

	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad NSEC3PARAM Flags", lex: l}
	}
	l, _ = c.Next()
	rd.Iterations, err = dnsstring.AtoiUint16(l.Token)
	if err != nil || l.Value == dnslex.Error {
		return &ParseError{err: "bad NSEC3PARAM Iterations", lex: l}
	}

	c.Next()
	l, _ = c.Next()
	if l.Token != "-" {
		rd.SaltLength = uint8(len(l.Token) / 2)
		rd.Salt = l.Token
	}
	return toParseError(dnslex.Discard(c))
}

func parseEUI48(rd *rdata.EUI48, c *dnslex.Lexer, _ string) error {
	l, _ := c.Next()
	if len(l.Token) != 17 || l.Value == dnslex.Error {
		return &ParseError{err: "bad EUI48 Address", lex: l}
	}
	addr := make([]byte, 12)
	dash := 0
	for i := 0; i < 10; i += 2 {
		addr[i] = l.Token[i+dash]
		addr[i+1] = l.Token[i+1+dash]
		dash++
		if l.Token[i+1+dash] != '-' {
			return &ParseError{err: "bad EUI48 Address", lex: l}
		}
	}
	addr[10] = l.Token[15]
	addr[11] = l.Token[16]

	i, err := strconv.ParseUint(string(addr), 16, 48)
	if err != nil {
		return &ParseError{err: "bad EUI48 Address", lex: l}
	}
	rd.Address = i
	return toParseError(dnslex.Discard(c))
}

func parseEUI64(rd *rdata.EUI64, c *dnslex.Lexer, _ string) error {
	l, _ := c.Next()
	if len(l.Token) != 23 || l.Value == dnslex.Error {
		return &ParseError{err: "bad EUI64 Address", lex: l}
	}
	addr := make([]byte, 16)
	dash := 0
	for i := 0; i < 14; i += 2 {
		addr[i] = l.Token[i+dash]
		addr[i+1] = l.Token[i+1+dash]
		dash++
		if l.Token[i+1+dash] != '-' {
			return &ParseError{err: "bad EUI64 Address", lex: l}
		}
	}
	addr[14] = l.Token[21]
	addr[15] = l.Token[22]

	i, err := strconv.ParseUint(string(addr), 16, 64)
	if err != nil {
		return &ParseError{err: "bad EUI68 Address", lex: l}
	}
	rd.Address = i
	return toParseError(dnslex.Discard(c))
}

func parseGPOS(rd *rdata.GPOS, c *dnslex.Lexer, _ string) error {
	var err error
	l, _ := c.Next()
	if _, err = strconv.ParseFloat(l.Token, 64); err != nil || l.Value == dnslex.Error {
		return &ParseError{err: "bad GPOS Longitude", lex: l}
	}
	rd.Longitude = l.Token

	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad GPOS Longitude", lex: l}
	}
	l, _ = c.Next()
	if _, err = strconv.ParseFloat(l.Token, 64); err != nil || l.Value == dnslex.Error {
		return &ParseError{err: "bad GPOS Latitude", lex: l}
	}
	rd.Latitude = l.Token

	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad GPOS Latitude", lex: l}
	}
	l, _ = c.Next()
	if _, err = strconv.ParseFloat(l.Token, 64); err != nil || l.Value == dnslex.Error {
		return &ParseError{err: "bad GPOS Altitude", lex: l}
	}
	rd.Altitude = l.Token
	return toParseError(dnslex.Discard(c))
}

func parseRFC3597(rd *rdata.RFC3597, c *dnslex.Lexer, _ string) error {
	l, _ := c.Next()
	if l.Token != "\\#" {
		return &ParseError{err: "bad RFC3597 Rdata", lex: l}
	}

	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad RFC3597 Rdata", lex: l}
	}
	l, _ = c.Next()
	rdlength, err := strconv.ParseUint(l.Token, 10, 16)
	if err != nil || l.Value == dnslex.Error {
		return &ParseError{err: "bad RFC3597 Rdata ", lex: l}
	}

	rd.Data, err = remainder(c, "bad RFC3597 Rdata")
	if int(rdlength)*2 != len(rd.Data) {
		return &ParseError{err: "bad RFC3597 Rdata", lex: l}
	}
	return err
}

func parseTXT(rd *rdata.TXT, c *dnslex.Lexer, _ string) error {
	var err error
	// no dnslex.Blank reading here, because all this rdata is TXT
	rd.Txt, err = remainderSlice(c, "bad TXT Txt")
	return err
}

// identical to setTXT
func parseNINFO(rd *rdata.NINFO, c *dnslex.Lexer, _ string) error {
	var err error
	rd.ZSData, err = remainderSlice(c, "bad NINFO ZSData")
	return err
}

func parseURI(rd *rdata.URI, c *dnslex.Lexer, _ string) error {
	var err error
	l, _ := c.Next()
	rd.Priority, err = dnsstring.AtoiUint16(l.Token)
	if err != nil || l.Value == dnslex.Error {
		return &ParseError{err: "bad URI Priority", lex: l}
	}

	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad URI Priority", lex: l}
	}
	l, _ = c.Next()
	rd.Weight, err = dnsstring.AtoiUint16(l.Token)
	if err != nil || l.Value == dnslex.Error {
		return &ParseError{err: "bad URI Weight", lex: l}
	}

	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad URI Weight", lex: l}
	}
	s, err := remainderSlice(c, "bad URI Target")
	if err != nil {
		return err
	}
	if len(s) != 1 {
		return &ParseError{err: "bad URI Target", lex: l}
	}
	rd.Target = s[0]
	return nil
}

func parseUINFO(rd *rdata.UINFO, c *dnslex.Lexer, _ string) error {
	s, err := remainderSlice(c, "bad UINFO Uinfo")
	if err != nil {
		return err
	}
	if len(s) != 1 {
		return nil // TODO(miek): ?
	}
	rd.Uinfo = s[0] // silently discard anything after the first character-string
	return nil
}

func parseCAA(rd *rdata.CAA, c *dnslex.Lexer, _ string) error {
	var err error
	l, _ := c.Next()
	rd.Flag, err = dnsstring.AtoiUint8(l.Token)
	if err != nil || l.Value == dnslex.Error {
		return &ParseError{err: "bad CAA Flag", lex: l}
	}

	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad CAA Flag", lex: l}
	}
	l, _ = c.Next()
	if l.Value != dnslex.String {
		return &ParseError{err: "bad CAA Tag", lex: l}
	}
	rd.Tag = l.Token

	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad CAA Tag", lex: l}
	}
	s, err := remainderSlice(c, "bad CAA Value")
	if err != nil {
		return err
	}
	if len(s) != 1 {
		return &ParseError{err: "bad CAA Value", lex: l}
	}
	rd.Value = s[0]
	return nil
}

func parseTKEY(rd *rdata.TKEY, c *dnslex.Lexer, _ string) error {
	var err error
	l, _ := c.Next()

	// Algorithm
	if l.Value != dnslex.String {
		return &ParseError{err: "bad TKEY Algorithm", lex: l}
	}
	rd.Algorithm = l.Token
	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad TKEY Algorithm", lex: l}
	}

	// Get the key length and key values
	l, _ = c.Next()
	rd.KeySize, err = dnsstring.AtoiUint16(l.Token)
	if err != nil || l.Value == dnslex.Error {
		return &ParseError{err: "bad TKEY KeySize", lex: l}
	}

	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad TKEY KeySize", lex: l}
	}
	l, _ = c.Next()
	if l.Value != dnslex.String {
		return &ParseError{err: "bad TKEY Key", lex: l}
	}
	rd.Key = l.Token
	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad TKEY Key", lex: l}
	}

	// Get the otherdata length and string data
	l, _ = c.Next()
	rd.OtherLen, err = dnsstring.AtoiUint16(l.Token)
	if err != nil || l.Value == dnslex.Error {
		return &ParseError{err: "bad TKEY OtherLen", lex: l}
	}

	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad TKEY OtherLen", lex: l}
	}
	l, _ = c.Next()
	if l.Value != dnslex.String {
		return &ParseError{err: "bad TKEY OtherData", lex: l}
	}
	rd.OtherData = l.Token
	return nil
}

func parseSVCB(rd *rdata.SVCB, c *dnslex.Lexer, o string) error {
	var err error
	l, _ := c.Next()
	rd.Priority, err = dnsstring.AtoiUint16(l.Token)
	if err != nil || l.Value == dnslex.Error {
		return &ParseError{file: l.Token, err: "bad SVCB Priority", lex: l}
	}

	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{file: l.Token, err: "bad SVCB Target", lex: l}
	}

	l, _ = c.Next()
	if l.Value != dnslex.String {
		return &ParseError{file: l.Token, err: "bad SVCB Target", lex: l}
	}

	rd.Target = l.Token
	rd.Target = dnsutilAbsolute(l.Token, o)
	if l.Value == dnslex.Error || rd.Target == "" {
		return &ParseError{file: l.Token, err: "bad SVCB Target", lex: l}
	}

	// Values (if any)
	var xs []svcb.Pair

	canHaveNextKey := true
	l, _ = c.Next()
	for l.Value != dnslex.Newline && l.Value != dnslex.EOF {
		switch l.Value {
		case dnslex.String:
			if !canHaveNextKey {
				// The key we can now read was probably meant to be a part of the last value.
				return &ParseError{file: l.Token, err: "bad SVCB value quotation", lex: l}
			}

			key, value, err := parsekeyvalue(c, l, &canHaveNextKey)
			if err != nil {
				return &ParseError{wrappedErr: err, err: "bad SVCB Pairs", lex: l}
			}
			pairFn := svcbutil.KeyToPair(svcbutil.StringToKey(key))
			if pairFn == nil {
				return &ParseError{file: l.Token, err: "bad SVCB Key", lex: l}
			}
			pair := pairFn()
			if err := svcb.Parse(pair, value, o); err != nil {
				return &ParseError{file: l.Token, wrappedErr: err, lex: l}
			}

			xs = append(xs, pair)
		case dnslex.Quote:
			return &ParseError{file: l.Token, err: "SVCB Key can't contain double quotes", lex: l}
		case dnslex.Blank:
			canHaveNextKey = true
		default:
			return &ParseError{file: l.Token, err: "bad SVCB Pairs", lex: l}
		}
		l, _ = c.Next()
	}

	// "In AliasMode, records SHOULD NOT include any SvcParams, and recipients MUST ignore any SvcParams that are present."
	// However, we don't check rd.Priority == 0 && len(xs) > 0 here
	// It is the responsibility of the user of the library to check this.
	// This is to encourage the fixing of the source of this error.

	rd.Value = xs
	return nil
}

func parseDELEG(rd *rdata.DELEG, c *dnslex.Lexer, o string) error {
	var xs []deleg.Info

	canHaveNextKey := true
	l, _ := c.Next()
	for l.Value != dnslex.Newline && l.Value != dnslex.EOF {
		switch l.Value {
		case dnslex.String:
			if !canHaveNextKey {
				// The key we can now read was probably meant to be a part of the last value.
				return &ParseError{file: l.Token, err: "bad DELEG value quotation", lex: l}
			}

			key, value, err := parsekeyvalue(c, l, &canHaveNextKey)
			if err != nil {
				return &ParseError{wrappedErr: err, err: "bad DELEG Infos", lex: l}
			}

			infoFn := delegutil.KeyToInfo(delegutil.StringToKey(key))
			if infoFn == nil {
				return &ParseError{file: l.Token, err: "bad DELEG Key", lex: l}
			}
			info := infoFn()
			if err := deleg.Parse(info, value, o); err != nil {
				return &ParseError{file: l.Token, wrappedErr: err, lex: l}
			}

			xs = append(xs, info)
		case dnslex.Quote:
			return &ParseError{file: l.Token, err: "DELEG Key can't contain double quotes", lex: l}
		case dnslex.Blank:
			canHaveNextKey = true
		default:
			return &ParseError{file: l.Token, err: "bad DELEG Infos", lex: l}
		}
		l, _ = c.Next()
	}
	rd.Value = xs
	return nil
}

func parsekeyvalue(c *dnslex.Lexer, l dnslex.Lex, canHaveNextKey *bool) (key, value string, err error) {
	// In key=value infos, value does not have to be quoted unless value
	// contains whitespace. And keys don't need to have values.
	// Similarly, keys with an equality signs after them don't need values.
	// l.Token includes at least up to the first equality sign.
	idx := strings.IndexByte(l.Token, '=')
	switch {
	case idx < 0:
		// Key with no value and no equality sign
		key = l.Token
	case idx == 0:
		return "", "", &ParseError{file: l.Token, err: "bad Key", lex: l}
	default:
		key, value = l.Token[:idx], l.Token[idx+1:]

		if value != "" {
			return key, value, nil
		}

		// We have a key and an equality sign. Maybe we have nothing after "=" or we have a double quote. Only
		// the quote belongs to this key, so peek.
		if c.Peek().Value == dnslex.Quote {
			c.Next()
			// Only needed when value ends with double quotes. Any value starting with dnslex.Quote ends with it.
			*canHaveNextKey = false

			l, _ = c.Next()
			switch l.Value {
			case dnslex.String: // We have a value in double quotes.
				value = l.Token
				l, _ = c.Next()
				if l.Value != dnslex.Quote {
					return "", "", &ParseError{file: l.Token, err: "unterminated value", lex: l}
				}
			case dnslex.Quote: // There's nothing in double quotes.
			default:
				return "", "", &ParseError{file: l.Token, err: "bad Key/value", lex: l}
			}
		}
	}
	return key, value, nil
}

func parseDSYNC(rd *rdata.DSYNC, c *dnslex.Lexer, o string) error {
	var err error
	var ok bool
	l, _ := c.Next()
	rd.Type, ok = StringToType[l.Token]
	if !ok {
		if !strings.HasPrefix(l.Token, "TYPE") {
			return &ParseError{err: "bad DSYNC Type", lex: l}
		}
		if rd.Type, ok = dnslex.TypeToInt(l.Token); !ok {
			return &ParseError{err: "bad DSYNC Type", lex: l}
		}
	}

	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad DSYNC Type", lex: l}
	}
	l, _ = c.Next()
	if strings.ToUpper(l.Token) == "NOTIFY" || l.Token == "1" {
		rd.Scheme = 1
	} else {
		return &ParseError{err: "bad DSYNC Scheme"}
	}

	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad DSYNC Scheme", lex: l}
	}
	l, _ = c.Next() // dnslex.String
	rd.Port, err = dnsstring.AtoiUint16(l.Token)
	if err != nil {
		return &ParseError{err: "bad DSYNC Port"}
	}

	l, _ = c.Next()
	if l.Value != dnslex.Blank {
		return &ParseError{err: "bad DSYNC Port", lex: l}
	}
	l, _ = c.Next() // dnslex.String
	rd.Target = dnsutilAbsolute(l.Token, o)
	if l.Value == dnslex.Error || rd.Target == "" {
		return &ParseError{err: "bad DSYNC Target", lex: l}
	}
	return toParseError(dnslex.Discard(c))
}

// upperLookup will defer strings.ToUpper in the map lookup, until after the lookup has occurred and nothing
// was found.
func upperLookup[V uint8 | uint16](s string, m map[string]V) (V, bool) {
	// Duplicated in dnsex/lex.go
	if t, ok := m[s]; ok {
		return t, true
	}
	t, ok := m[strings.ToUpper(s)]
	return t, ok
}

func typeBitMap(c *dnslex.Lexer) (bitmap []uint16, ok bool) {
	bitmap = make([]uint16, 0, 3)
	var k uint16
	l, _ := c.Next()
	for l.Value != dnslex.Newline && l.Value != dnslex.EOF {
		switch l.Value {
		case dnslex.Blank:
			// Ok
		case dnslex.String:
			k, ok = StringToType[l.Token]
			if !ok {
				if !strings.HasPrefix(l.Token, "TYPE") {
					return bitmap, false
				}
				if k, ok = dnslex.TypeToInt(l.Token); !ok {
					return bitmap, false
				}
			}
			bitmap = append(bitmap, k)
		default:
			return bitmap, false
		}
		l, _ = c.Next()
	}
	return bitmap, true
}
