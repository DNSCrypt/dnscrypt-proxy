package dns

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"iter"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strconv"

	"codeberg.org/miekg/dns/internal/pack"
	"codeberg.org/miekg/dns/internal/udpoob"
	"codeberg.org/miekg/dns/internal/unpack"
	"codeberg.org/miekg/dns/pkg/dnsnet"
	"codeberg.org/miekg/dns/pkg/pool"
	"codeberg.org/miekg/dns/rdata"
)

// ID by default returns a 16-bit random number to be used as a message ID. The
// number is drawn from a cryptographically secure random number generator.
// This being a variable the function can be reassigned to a custom function.
// For instance, to make it return a static value for testing:
//
//	dns.ID = func() uint16 { return 3 }
var ID = id

// id returns a 16 bits random number to be used as a message id. The random provided should be good enough.
func id() uint16 {
	var b [2]byte
	_, err := rand.Read(b[:])
	if err != nil {
		panic("dns: reading random ID failed: " + err.Error())
	}
	return uint16(b[0])<<8 | uint16(b[1])
}

// ClassToString is a maps Classes to strings for each CLASS wire type.
var ClassToString = map[uint16]string{
	ClassINET:   "IN",
	ClassCSNET:  "CS",
	ClassCHAOS:  "CH",
	ClassHESIOD: "HS",
	ClassNONE:   "NONE",
	ClassANY:    "ANY",
}

// OpcodeToString maps Opcodes to strings.
var OpcodeToString = map[uint8]string{
	OpcodeQuery:    "QUERY",
	OpcodeIQuery:   "IQUERY",
	OpcodeStatus:   "STATUS",
	OpcodeNotify:   "NOTIFY",
	OpcodeUpdate:   "UPDATE",
	OpcodeStateful: "STATEFUL",
}

// RcodeToString maps Rcodes to strings.
var RcodeToString = map[uint16]string{
	RcodeSuccess:                "NOERROR",
	RcodeFormatError:            "FORMERR",
	RcodeServerFailure:          "SERVFAIL",
	RcodeNameError:              "NXDOMAIN",
	RcodeNotImplemented:         "NOTIMPL",
	RcodeRefused:                "REFUSED",
	RcodeYXDomain:               "YXDOMAIN", // See RFC 2136.
	RcodeYXRrset:                "YXRRSET",
	RcodeNXRrset:                "NXRRSET",
	RcodeNotAuth:                "NOTAUTH",
	RcodeNotZone:                "NOTZONE",
	RcodeBadVers:                "BADVERS", // Also known as RcodeBadVers "BADSIG", see RFC 6891.
	RcodeStatefulNotImplemented: "DSOTYPENI",
	RcodeBadKey:                 "BADKEY",
	RcodeBadTime:                "BADTIME",
	RcodeBadMode:                "BADMODE",
	RcodeBadName:                "BADNAME",
	RcodeBadAlg:                 "BADALG",
	RcodeBadTrunc:               "BADTRUNC",
	RcodeBadCookie:              "BADCOOKIE",
}

// packQuestion packs an RR into a question section.
func packQuestion(rr RR, msg []byte, off int, compression map[string]uint16) (off1 int, err error) {
	off, err = pack.Name(rr.Header().Name, msg, off, compression, false)
	if err != nil {
		return len(msg), err
	}
	rrtype := RRToType(rr)
	off, err = pack.Uint16(rrtype, msg, off)
	if err != nil {
		return len(msg), err
	}

	off, err = pack.Uint16(rr.Header().Class, msg, off)
	if err != nil {
		return len(msg), err
	}
	return off, nil
}

// isZeroData reports whether rr, that has class ANY or NONE, has no rdata and must be packed without it. This is
// for dynamic updates, RFC 2136, where such an RR can have an RDLENGTH of zero.
func isZeroData(rr RR) bool {
	data := rr.Data()
	if data == nil { // For meta RRs this is so, return false for these, and pack them normally.
		return false
	}
	// this test is only done in specific case when the class is indicating a dynamic update removal
	return reflect.ValueOf(data).IsZero()
}

func packRR(rr RR, msg []byte, off int, compression map[string]uint16) (headerEnd int, off1 int, err error) {
	rrtype := RRToType(rr)
	hdr := rr.Header()
	headerEnd, err = hdr.packHeader(msg, off, rrtype, compression)
	if err != nil {
		return headerEnd, len(msg), err
	}
	if (hdr.Class == ClassANY || hdr.Class == ClassNONE) && isZeroData(rr) { // isZeroData is slow because reflection, but not used in the normal hot path
		binary.BigEndian.PutUint16(msg[headerEnd-2:], 0) // Set RDLENGTH to 0.
		return headerEnd, headerEnd, nil
	}
	off1, err = zpack(rr, msg, headerEnd, compression)
	if err != nil {
		return headerEnd, len(msg), err
	}

	rdlength := off1 - headerEnd
	if rdlength <= MaxMsgSize { // overflow
		binary.BigEndian.PutUint16(msg[headerEnd-2:], uint16(rdlength)) // The RDLENGTH field is the last field in the header and we set it here.
		return headerEnd, off1, nil
	}

	return headerEnd, len(msg), pack.Errorf("inconsistent rdata length")
}

func unpackRR(msg *dnsnet.String, msgBuf []byte) (RR, error) {
	h := &Header{}
	typ, rdlength, err := unpackHeader(h, msg, msgBuf)
	if err != nil {
		return nil, err
	}

	if len(msg.String) < int(rdlength) {
		return nil, unpack.ErrTruncatedMessage
	}
	// Narrow msg to the rdata while it is unpacked.
	rest := msg.String[rdlength:]
	msg.String = msg.String[:rdlength]
	msgBuf = msgBuf[:unpack.Offset(rest, msgBuf)]

	rr := newRR(typ)
	if rr != nil {
		*rr.Header() = *h
	} else {
		rr = &RFC3597{Hdr: *h, RRType: typ}
	}

	if rdlength > 0 {
		err = zunpack(rr, msg, msgBuf)
	}
	msg.String = rest
	return rr, err
}

// Reset resets the message's answer, ns, extra and pseudo sections to a zero length slice, thereby emptying
// them, but keeping the capacity.
func (m *Msg) Reset() {
	m.Answer, m.Ns, m.Extra, m.Pseudo = m.Answer[:0], m.Ns[:0], m.Extra[:0], m.Pseudo[:0]
}

// Packs packs the message m into m.Data, with the length of the message in front of it, see [Msg.Data].
func (m *Msg) Pack() error {
	if l := m.Len() + MsgPrefixSize; cap(m.Data) < l {
		m.Data = make([]byte, l)
	} else {
		m.Data = m.Data[:l]
	}

	off, err := pack.Uint16(m.ID, m.Data[MsgPrefixSize:], 0)
	if err != nil {
		return pack.Errorf(": %s", "MsgHeader ID")
	}

	bits := uint16(m.Opcode)<<11 | uint16(m.Rcode&0xF)
	if m.Response {
		bits |= _QR
	}
	if m.Authoritative {
		bits |= _AA
	}
	if m.Truncated {
		bits |= _TC
	}
	if m.RecursionDesired {
		bits |= _RD
	}
	if m.RecursionAvailable {
		bits |= _RA
	}
	if m.Zero {
		bits |= _Z
	}
	if m.AuthenticatedData {
		bits |= _AD
	}
	if m.CheckingDisabled {
		bits |= _CD
	}

	off, err = pack.Uint16(bits, m.Data[MsgPrefixSize:], off)
	if err != nil {
		return pack.Errorf(": %s", "MsgHeader bits")
	}

	isPseudo := m.isPseudo()
	counts := uint64(len(m.Question))<<48 |
		uint64(len(m.Answer))<<32 |
		uint64(len(m.Ns))<<16 |
		uint64(len(m.Extra)+isPseudo)

	off, err = pack.Uint64(counts, m.Data[MsgPrefixSize:], off)
	if err != nil {
		return pack.Errorf(": %s", "MsgHeader")
	}

	var compression map[string]uint16
	if m.Options&MsgOptionPackExpand != MsgOptionPackExpand {
		compression = compressionPool.Get()
	}

	for i := range m.Question {
		if off, err = packQuestion(m.Question[i], m.Data[MsgPrefixSize:], off, compression); err != nil {
			compressionPool.Put(compression)
			return err
		}
	}

	for i := range m.Answer {
		if _, off, err = packRR(m.Answer[i], m.Data[MsgPrefixSize:], off, compression); err != nil {
			compressionPool.Put(compression)
			return err
		}
	}
	for i := range m.Ns {
		if _, off, err = packRR(m.Ns[i], m.Data[MsgPrefixSize:], off, compression); err != nil {
			compressionPool.Put(compression)
			return err
		}
	}
	for i := range m.Extra {
		if _, off, err = packRR(m.Extra[i], m.Data[MsgPrefixSize:], off, compression); err != nil {
			compressionPool.Put(compression)
			return err
		}
	}

	// The OPT RR, and its options, are kept on the stack: opt must not be used as an RR and the options not be
	// put in it, as that makes them escape to the heap.
	var (
		opt     *OPT
		optrr   = OPT{Hdr: Header{Name: "."}}
		buf     [2]EDNS0
		options = buf[:0]
	)
	if isFlags(m) {
		opt = &optrr
	}
	if m.Rcode > 0xF {
		opt.setRcode(m.Rcode) // we leave m.Rcode as packing/unpacking will set the correct bits there.
	}
	if m.UDPSize > MinMsgSize {
		opt.setUDPSize(m.UDPSize)
	}
	if m.Security {
		opt.setSecurity(true)
	}
	if m.CompactAnswers {
		opt.setCompactAnswers(true)
	}
	if m.Delegation {
		opt.setDelegation(true)
	}
	if m.Version > 0 {
		opt.setVersion(m.Version)
	}
	if m.Flags > 0 {
		opt.setFlags(m.Flags)
	}

	tsigOrsig0 := false
	for i := range m.Pseudo {
		switch x := m.Pseudo[i].(type) {
		case EDNS0:
			opt = &optrr
			options = append(options, x)
		default:
			tsigOrsig0 = true
		}
	}
	// Only pack opt if something has been put into it, otherwise we may have a TSIG/SIG0.
	// Pack it here so we don't add it the m.Extra, as the options (only) should be available in pseudo.
	// Also OPT may be anywhere in m.Extra, here it will be first.
	if opt != nil {
		// What packRR does, without making an RR of opt.
		var headerEnd int
		if headerEnd, err = opt.Hdr.packHeader(m.Data[MsgPrefixSize:], off, TypeOPT, nil); err == nil {
			off, err = packOPT(options, m.Data[MsgPrefixSize:], headerEnd)
		}
		if err == nil && off-headerEnd > MaxMsgSize {
			err = pack.Errorf("inconsistent rdata length")
		}
		if err != nil {
			compressionPool.Put(compression)
			return err
		}
		binary.BigEndian.PutUint16(m.Data[MsgPrefixSize+headerEnd-2:], uint16(off-headerEnd)) // RDLENGTH
	}

	// records that really need to be last, TSIG or SGI0. "Checked" above, we just assume it is the last.
	if tsigOrsig0 {
		if _, off, err = packRR(m.Pseudo[len(m.Pseudo)-1], m.Data[MsgPrefixSize:], off, compression); err != nil {
			compressionPool.Put(compression)
			return err
		}
	}
	compressionPool.Put(compression)
	m.Data = m.Data[:MsgPrefixSize+off]
	binary.BigEndian.PutUint16(m.Data, uint16(off))
	return nil
}

// We only allow a single question in the question section.
func (m *Msg) unpackQuestion(msg *dnsnet.String, msgBuf []byte) (RR, error) {
	name, err := unpack.Name(msg, msgBuf)
	if err != nil {
		return nil, err
	}
	if msg.Empty() || !msg.ReadUint16(&m.qtype) {
		return nil, unpack.Errorf("overflow %s", "Question type")
	}
	if msg.Empty() || !msg.ReadUint16(&m.qclass) {
		return nil, unpack.Errorf("overflow %s", "Question class")
	}

	rr := newRR(m.qtype)
	if rr != nil {
		*rr.Header() = Header{Name: name, Class: m.qclass}
	} else {
		rr = &RFC3597{Header{Name: name, Class: m.qclass}, rdata.RFC3597{RRType: m.qtype}}
	}
	return rr, nil
}

func (m *Msg) unpackQuestions(cnt uint16, msg *dnsnet.String, msgBuf []byte) ([]RR, error) {
	// We don't preallocate dst according to cnt as that value may be attacker
	// controlled. A malicious adversary could send us as 12-byte packet
	// containing only the header that claims to contain 65535 questions. As
	// Question takes 24-bytes, we'd end up allocating more than 1.5MiB from a
	// mere 12-byte packet.
	dst := make([]RR, 0, 1)
	for i := 0; i < int(cnt); i++ {
		r, err := m.unpackQuestion(msg, msgBuf)
		if err != nil {
			return dst, err
		}
		dst = append(dst, r)
	}
	return dst, nil
}

func unpackRRs(cnt uint16, msg *dnsnet.String, msgBuf []byte) ([]RR, error) {
	if cnt == 0 {
		return nil, nil
	}
	// See unpackQuestions for why we don't pre-allocate on cnt alone. An RR is at least 11 octets: the root
	// name, type, class, TTL and rdlength, so what is left of the message bounds how many there can be.
	dst := make([]RR, 0, min(int(cnt), len(msg.String)/11))
	for i := 0; i < int(cnt); i++ {
		r, err := unpackRR(msg, msgBuf)
		if err != nil {
			return dst, err
		}
		dst = append(dst, r)
	}

	return dst, nil
}

// Unpack unpacks a binary message that sits in m.Data to a Msg structure. The message starts after the length,
// at m.Data[MsgPrefixSize:], see [Msg.Data]. The length itself is not looked at.
func (m *Msg) Unpack() (err error) {
	if len(m.Data) < MsgPrefixSize+MsgHeaderSize {
		return fmt.Errorf("dns: message size can not be smaller than %d", MsgHeaderSize)
	}
	s := dnsnet.New(m.Data[MsgPrefixSize:])
	var (
		counts uint64 // read all counters into 64 bits and slice the 16 bits values out of it
		bits   uint16
	)
	if !s.ReadUint16(&m.ID) || !s.ReadUint16(&bits) || !s.ReadUint64(&counts) {
		return unpack.Errorf("overflow %s", "MsgHeader")
	}
	m.Response = bits&_QR != 0
	m.Opcode = uint8(bits>>11) & 0xF
	m.Authoritative = bits&_AA != 0
	m.Truncated = bits&_TC != 0
	m.RecursionDesired = bits&_RD != 0
	m.RecursionAvailable = bits&_RA != 0
	m.Zero = bits&_Z != 0 // _Z covers the zero bit, which should be zero; not sure why we set it to the opposite.
	m.AuthenticatedData = bits&_AD != 0
	m.CheckingDisabled = bits&_CD != 0
	m.Rcode = bits & 0xF

	if m.Options > 0 && m.Options <= MsgOptionUnpackHeader {
		return nil
	}

	if m.offset > MsgHeaderSize {
		if !s.Skip(int(m.offset - MsgHeaderSize)) {
			return unpack.Errorf("overflow %s", "MsgHeader")
		}
		goto Rest
	}

	if m.Question, err = m.unpackQuestions(uint16((counts>>48)&0xFFFF), &s, m.Data[MsgPrefixSize:]); err != nil {
		return err
	}
	if m.Options > 0 && m.Options <= MsgOptionUnpackQuestion {
		m.offset = uint16(len(m.Data[MsgPrefixSize:]) - len(s.String))
		return nil
	}

Rest:
	m.offset = 0 // reset offset here, as it has done its purpose
	if m.Answer, err = unpackRRs(uint16((counts>>32)&0xFFFF), &s, m.Data[MsgPrefixSize:]); err != nil {
		return err
	}
	if m.Options > 0 && m.Options <= MsgOptionUnpackAnswer {
		return nil
	}

	if m.Ns, err = unpackRRs(uint16((counts>>16)&0xFFFF), &s, m.Data[MsgPrefixSize:]); err != nil {
		return err
	}

	if m.Extra, err = unpackRRs(uint16(counts&0xFFFF), &s, m.Data[MsgPrefixSize:]); err != nil {
		return err
	}

	// Check for the OPT/TSIG/SIG RR and move it to the Pseudo section.
	m.Pseudo = m.Pseudo[:0] // Reset pseudo as we need to fill it from the Extra section.
	counts = 0              // reuse counts, use the two 32 bit halves
	// An error from here on must not return, as the nil sentinels put in m.Extra are deleted after the loop.
Pseudo:
	for i := len(m.Extra) - 1; i >= 0; i-- {

		switch opt := m.Extra[i].(type) {
		case *OPT:
			if uint32(counts) > 0 {
				err = unpack.Errorf("multiple OPT RRs")
				break Pseudo
			}

			m.Security = opt.security()
			m.CompactAnswers = opt.compactAnswers()
			m.Delegation = opt.delegation()
			m.Flags = opt.flags()
			m.Rcode += opt.rcode() // See TestMsgExtendedRcode.
			m.Version = opt.version()
			// RFC 6891 mandates that the payload size in an OPT record less than 512 (MinMsgSize) bytes must be treated as equal to 512 bytes.
			m.UDPSize = max(opt.udpSize(), MinMsgSize)

			// We are travelling backwards through the options, so add them in reverse too, i.e. in front.
			// Make space for len(opt.Options) RRs to be put there. This avoids having to: make([]RR, len(opt.Options)).
			m.Pseudo = append(m.Pseudo[:0], append(make([]RR, len(opt.Options)), m.Pseudo[0:]...)...)
			for j := range opt.Options {
				m.Pseudo[j] = RR(opt.Options[j])
			}
			m.Extra[i] = nil // sentinel value, deleted after the loop

			counts = counts&^0xFFFFFFFF | 1

		case *TSIG, *SIG:
			if uint32(counts>>32) > 0 {
				err = unpack.Errorf("multiple TSIG/SIG RRs")
				break Pseudo
			}

			m.Pseudo = append([]RR{m.Extra[i]}, m.Pseudo...)
			m.Extra[i] = nil // sentinel

			counts += 1 << 32
		}
	}
	if err == nil && !s.Empty() {
		err = unpack.Errorf("%d more octets", len(s.String))
	}

	// TODO(miek): might it be possible, to do this in the loop - I've tried, but switching elements while
	// looping remained problematic. For now, another loop over m.Extra.
	m.Extra = slices.DeleteFunc(m.Extra, func(rr RR) bool { return rr == nil })

	return err
}

// Convert a complete message to a string with dig-like output. String also looks at the [Msg.Options] and
// only prints up to that point, i.e. options set to [MsgOptionUnpackHeader] means String will only return the
// header. The string format isn't fixed and can change in future releases.
func (m *Msg) String() string {
	if m == nil {
		return "<nil> Msg"
	}
	sb := builderPool.Get()

	sb.WriteString(m.MsgHeader.String())
	// if core EDNS flags are set, we print this (flags are already handled in MsgHeader)
	if isFlags(m) {
		sb.WriteString(";; EDNS, version: ")
		sb.WriteString(strconv.Itoa(int(m.Version)))
		sb.WriteString(", udp: ")
		sb.WriteString(strconv.Itoa(int(m.UDPSize)))
		sb.WriteByte('\n')
	}

	sections := [5]string{"QUESTION", "PSEUDO", "ANSWER", "AUTHORITY", "ADDITIONAL"}
	const (
		Question = iota
		Pseudo
		Answer
		Authority
		Additional
		// Stateful
	)
	sb.WriteString(";; ")
	sb.WriteString(sections[Question])
	sb.WriteString(": ")
	sb.WriteString(strconv.Itoa(len(m.Question)))
	sb.WriteString(", ")

	sb.WriteString(sections[Pseudo])
	sb.WriteString(": ")
	sb.WriteString(strconv.Itoa(len(m.Pseudo)))
	sb.WriteString(", ")

	sb.WriteString(sections[Answer])
	sb.WriteString(": ")
	sb.WriteString(strconv.Itoa(len(m.Answer)))
	sb.WriteString(", ")

	sb.WriteString(sections[Authority])
	sb.WriteString(": ")
	sb.WriteString(strconv.Itoa(len(m.Ns)))
	sb.WriteString(", ")

	sb.WriteString(sections[Additional])
	sb.WriteString(": ")
	sb.WriteString(strconv.Itoa(len(m.Extra)))
	sb.WriteString(", ")

	sb.WriteString("DATA SIZE: ")
	sb.WriteString(strconv.Itoa(max(len(m.Data)-MsgPrefixSize, 0)))
	sb.WriteByte('\n')

	if m.Options > 0 && m.Options <= MsgOptionUnpackHeader {
		return sb.String()
	}

	if len(m.Question) > 0 {
		sb.WriteString("\n;; ")
		sb.WriteString(sections[Question])
		sb.WriteString(" SECTION:\n")
		for _, r := range m.Question {
			// as we fake RRs to be present in the question section, just manual unpack print the header without the TTL here.
			sb.WriteString(r.Header().Name)
			sb.WriteByte('\t')
			sb.WriteByte('\t')
			sb.WriteString(classToString(r.Header().Class))
			sb.WriteByte('\t')
			rrtype := RRToType(r)
			if rrtype == 0 {
				if r1, ok := r.(*RFC3597); ok {
					rrtype = r1.RRType
				}
			}
			sb.WriteString(typeToString(rrtype))
			sb.WriteByte('\n')
		}
	}
	if m.Options > 0 && m.Options <= MsgOptionUnpackQuestion {
		return sb.String()
	}
	if len(m.Pseudo) > 0 {
		sb.WriteString("\n;; ")
		sb.WriteString(sections[Pseudo])
		sb.WriteString(" SECTION:\n")
		for _, r := range m.Pseudo {
			sb.WriteString(r.String())
			sb.WriteByte('\n')
		}
	}
	if len(m.Answer) > 0 {
		sb.WriteString("\n;; ")
		sb.WriteString(sections[Answer])
		sb.WriteString(" SECTION:\n")
		for _, r := range m.Answer {
			sb.WriteString(r.String())
			sb.WriteByte('\n')
		}
	}
	if m.Options > 0 && m.Options <= MsgOptionUnpackAnswer {
		return sb.String()
	}
	if len(m.Ns) > 0 {
		sb.WriteString("\n;; ")
		sb.WriteString(sections[Authority])
		sb.WriteString(" SECTION:\n")
		for _, r := range m.Ns {
			sb.WriteString(r.String())
			sb.WriteByte('\n')
		}
	}
	if len(m.Extra) > 0 {
		sb.WriteString("\n;; ")
		sb.WriteString(sections[Additional])
		sb.WriteString(" SECTION:\n")
		for _, r := range m.Extra {
			sb.WriteString(r.String())
			sb.WriteByte('\n')
		}
	}
	s := sb.String()
	builderPool.Put(sb)
	return s
}

// isFlags is dnsutil.IsFlags.
func isFlags(m *Msg) bool {
	return m.UDPSize > MinMsgSize || m.Security || m.CompactAnswers || m.Delegation || m.Flags > 0 || m.Rcode > 0xF || m.Version > 0
}

// isPseudo returns (1 or 2) if we should have a pseudo section in this message, or not (0). It returns an
// int becuse we need that number of the Extra section sizing.
func (m *Msg) isPseudo() int {
	n := 0
	if isFlags(m) {
		n = 1
	}
	lp := len(m.Pseudo)
	if lp > 0 {
		switch m.Pseudo[lp-1].(type) {
		case *TSIG:
			n++
		case *SIG:
			n++
		default:
			if n == 0 { // not any of the message options are set
				n = 1
			}
		}
	}
	return n
}

// Len returns the message length when in uncompressed wire format.
func (m *Msg) Len() int {
	l := MsgHeaderSize

	for i := range m.Question {
		// 4 is for the type and class
		l += len(m.Question[i].Header().Name) + dnsutilIsRoot(m.Question[i].Header().Name) + 4
		break
	}
	for i := range m.Answer {
		l += m.Answer[i].Len()
	}
	for i := range m.Ns {
		l += m.Ns[i].Len()
	}
	for i := range m.Extra {
		l += m.Extra[i].Len()
	}
	for i := range m.Pseudo {
		l += m.Pseudo[i].Len()
	}

	// Smallest possible RR header where the name is the root label. This should actually be 11, but we return
	// len(name) +1 for all domain names, which is not correct for the root which is just 1.
	const minHeaderSize = 12

	// isPseudo call is basically already done in the above loop where we get the length, only things left
	// are the extra checks we do here. See [isPseudo] and keep in sync.
	if len(m.Pseudo) > 0 || isFlags(m) {
		// If we find things in pseudo we get an OPT RR (fix length) plus the length of the option. OPT is always 11, 10 + "." (root label)
		// In case of only a TSIG/SIG0 we overestimate, but because of speed we don't want to the full i.Pseudo check.
		l += minHeaderSize
	}

	return min(l, MaxMsgSize)
}

// Hijack allows user hijacking the allocation in m.Data; this means that when the message is written through
// the default ResponseWriter its buffer is not returned the message pool. This is only applicable when the
// message was created by the default server.
func (m *Msg) Hijack() { m.hijacked.Store(true) }

// io.Reader and io.Writer interfaces implementation.

// Write writes the buffer p to the m.Data. If m's Data buffer is empty [Msg.Pack] is called.
func (m *Msg) Write(p []byte) (n int, err error) {
	if len(m.Data) == 0 {
		if err := m.Pack(); err != nil {
			return 0, err
		}
	}
	n = copy(m.Data, p)
	return n, nil
}

// Read reads the data from m.Data into p. If m's Data buffer is empty [Msg.Pack] is called.
func (m *Msg) Read(p []byte) (n int, err error) {
	// TODO(miek): pool allocation here?
	if len(m.Data) == 0 {
		if err := m.Pack(); err != nil {
			return 0, err
		}
	}
	n = copy(p, m.Data)
	if len(p) > len(m.Data) {
		return n, io.EOF
	}
	return n, nil
}

// WriteTo writes the message to w. w must be a [ResponseWriter], when w is _not_ a *net.UDPConn m.Data is
// written as-is, i.e. with the length in front, otherwise only the message, m.Data[MsgPrefixSize:]. If w is a
// [ResponseController] a write timeout is applied.
//
// If the message has not be hijacked, and m was create by the server, the Data buffer is returned
// to the server's pool and zeroed out in m.
func (m *Msg) WriteTo(w io.Writer) (int64, error) {
	if len(m.Data) == 0 {
		if err := m.Pack(); err != nil {
			return 0, err
		}
	}

	r := w.(ResponseWriter) // panic if wrong, saves an if here, assume this always to be true

	if sock, ok := r.Conn().(*net.UDPConn); ok {
		sess := r.Session()
		if sess != nil {
			if sess.writer != nil && sess.writer.write(sess, m.Data[MsgPrefixSize:]) {
				n := len(m.Data) - MsgPrefixSize
				msgPut(m)
				return int64(n), nil
			}
			oob := udpoob.Source(sess.OOB)
			ap := sess.Addr.AddrPort()
			ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
			n, _, err := sock.WriteMsgUDPAddrPort(m.Data[MsgPrefixSize:], oob, ap)
			msgPut(m)
			return int64(n), err
		}

		n, err := r.Conn().Write(m.Data[MsgPrefixSize:])
		msgPut(m)
		return int64(n), err
	}

	if rc, ok := w.(ResponseController); ok {
		rc.SetWriteDeadline()
	}

	n, err := r.Write(m.Data)
	msgPut(m)
	if err != nil { // hit deadline or other troubles, close this conn.
		r.Close()
	}
	return int64(n), err
}

// setLen puts the length of the message in front of it in m.Data, for when m.Data was changed after Pack.
func (m *Msg) setLen() { binary.BigEndian.PutUint16(m.Data, uint16(len(m.Data)-MsgPrefixSize)) }

// msgPut puts the message's buffer back in the pool, if desired.
func msgPut(m *Msg) {
	if m.msgPool == nil {
		return
	}
	if m.hijacked.Load() {
		return
	}
	m.msgPool.Put(m.Data)
	m.Data, m.msgPool = nil, nil
}

// ReadFrom reads from r. When r is a *net.TCPConn, first 2 bytes of length are read, then m.Data is *resized*
// to fit this length and the data is read. Otherwise the data is read into m.Data[MsgPrefixSize:] and the
// length is put in front. It is expected any deadlines
// are set if there is an underlying socket. No read timeouts are applied.
func (m *Msg) ReadFrom(r io.Reader) (int64, error) {
	if len(m.Data) < MsgPrefixSize {
		if err := m.Pack(); err != nil {
			return 0, err
		}
	}

	if sock, ok := r.(*net.UDPConn); ok {
		n, err := sock.Read(m.Data[MsgPrefixSize:])
		m.Data = m.Data[:MsgPrefixSize+n]
		binary.BigEndian.PutUint16(m.Data, uint16(n))
		return int64(n), err
	}

	if n, err := io.ReadFull(r, m.Data[:MsgPrefixSize]); err != nil {
		return int64(n), err
	}
	ln := int(binary.BigEndian.Uint16(m.Data))

	if l := MsgPrefixSize + ln; len(m.Data) < l {
		m.Data = append(m.Data, make([]byte, l-len(m.Data))...)
	} else {
		m.Data = m.Data[:l]
	}
	n, err := io.ReadFull(r, m.Data[MsgPrefixSize:])
	m.Data = m.Data[:MsgPrefixSize+n]
	if err == nil && n != ln {
		return int64(n), fmt.Errorf("dns: message size %d does not match prefix %d", ln, n)
	}
	return int64(n), err
}

// All allows ranging over the RRs of all the sections in m. This includes the question, pseudo and stateful
// sections. See [ZoneParser.RRs] also.
func (m *Msg) All() iter.Seq[RR] {
	return func(yield func(RR) bool) {
		for i := range m.Question {
			if !yield(m.Question[i]) {
				return
			}
		}
		for i := range m.Answer {
			if !yield(m.Answer[i]) {
				return
			}
		}
		for i := range m.Ns {
			if !yield(m.Ns[i]) {
				return
			}
		}
		for i := range m.Extra {
			if !yield(m.Extra[i]) {
				return
			}
		}
		for i := range m.Pseudo {
			if !yield(m.Pseudo[i]) {
				return
			}
		}
	}
}

// Copy returns a shallow copy of the message, specifically the RR contained in the message are copied by
// reference, not via a deep copy. If m was hijacked via [Msg.Hijack] the returned Msg will not be hijacked.
// The msgPool of m will not be copied, meaning the new message's buffer will not be returned to the pool, but
// be garbage collected.
func (m *Msg) Copy() *Msg {
	return &Msg{
		MsgHeader: m.MsgHeader,
		Question:  m.Question,
		Answer:    m.Answer,
		Ns:        m.Ns,
		Extra:     m.Extra,
		Pseudo:    m.Pseudo,
		Data:      m.Data,
	}
}

// NewMsg returns a new message with the question section sets to z (z is made fully qualified) and the type t. If the type isn't know nil
// is returned, the recursion desired bit is set. If c is given it is used as the class.
func NewMsg(z string, t uint16, c ...uint16) *Msg {
	rr := newRR(t)
	if rr == nil {
		return nil
	}
	rr.Header().Name = dnsutilFqdn(z)
	rr.Header().Class = ClassINET
	if len(c) > 0 {
		rr.Header().Class = c[0]
	}
	m := new(Msg)
	m.ID = ID()
	m.RecursionDesired = true
	m.Question = []RR{rr}
	return m
}

var compressionPool = pool.NewCompression()
