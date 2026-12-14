package dns

import (
	"encoding/binary"

	"codeberg.org/miekg/dns/internal/pack"
	"codeberg.org/miekg/dns/internal/unpack"
	"codeberg.org/miekg/dns/pkg/dnsnet"
)

// helper functions called from the generated zmsg.go - among others
// all need to move to internal/pack or internal/unpack

// unpackHeader unpacks an RR header advancing msg.
func unpackHeader(h *Header, msg *dnsnet.String, msgBuf []byte) (typ, rdlength uint16, err error) {
	h.Name, err = unpack.Name(msg, msgBuf)
	if err != nil {
		return 0, 0, err
	}
	// One check for the fixed part of the header, instead of one for each of its four fields.
	b := msg.String
	if len(b) < rrHeaderSize {
		return 0, 0, unpack.ErrTruncatedMessage
	}
	typ = binary.BigEndian.Uint16(b)
	h.Class = binary.BigEndian.Uint16(b[2:])
	h.TTL = binary.BigEndian.Uint32(b[4:])
	rdlength = binary.BigEndian.Uint16(b[8:])
	msg.String = b[rrHeaderSize:]
	return typ, rdlength, nil
}

const rrHeaderSize = 10 // RR's header size: 2 (type) + 2 (class) + 4 (ttl) + 2 (rdlength)

// packHeader packs an RR header, returning the off to the end of the header.
// See [pack.Name] for documentation about the compression.
func (h Header) packHeader(msg []byte, off int, rrtype uint16, compress map[string]uint16) (int, error) {
	off, err := pack.Name(h.Name, msg, off, compress, true)
	if err != nil {
		return len(msg), err
	}
	if len(msg)-off < rrHeaderSize {
		return len(msg), &pack.Error{Err: "overflow RR header"}
	}
	_ = msg[off+rrHeaderSize-1] // preempt oob check

	off, _ = pack.Uint16(rrtype, msg, off)
	off, _ = pack.Uint16(h.Class, msg, off)
	off, _ = pack.Uint32(h.TTL, msg, off)
	off += 2 // rdlength is written latter
	return off, nil
}
