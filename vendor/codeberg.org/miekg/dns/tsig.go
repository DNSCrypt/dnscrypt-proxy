package dns

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"time"

	"codeberg.org/miekg/dns/internal/jump"
	"codeberg.org/miekg/dns/internal/pack"
)

// HMAC hashing codes. These are transmitted as domain names and as such need a closing dot.
const (
	HmacSHA1   = "hmac-sha1."
	HmacSHA224 = "hmac-sha224."
	HmacSHA256 = "hmac-sha256."
	HmacSHA384 = "hmac-sha384."
	HmacSHA512 = "hmac-sha512."

	HmacMD5 = "hmac-md5.sig-alg.reg.int." // Deprecated: HmacMD5 is no longer supported.
)

// TSIGSign fills out the TSIG record in m.Pseudo. This should be a "stub" TSIG RR (see [NewTSIG]) with the algorithm, key name
// (owner name of the RR), time fudge (defaults to 300 seconds, if zero).
// When Sign is called for the first time: options.RequestMAC should be empty and options.TimersOnly should be false.
// When this function returns options.RequestMAC will have the MAC as calculated.
// If the Data buffer in m is empty, TSIGSign calls m.Pack().
func TSIGSign(m *Msg, k TSIGSigner, options *TSIGOption) error {
	if len(m.Data) == 0 {
		if err := m.Pack(); err != nil {
			return err
		}
	}

	t := isTSIG(m)
	if t == nil {
		return fmt.Errorf("%w: %s", ErrNoTSIG, "sign")
	}

	arcount := setArcount(m)
	if arcount == -1 {
		return fmt.Errorf("%w: %s", ErrNoTSIG, "sign")
	}

	macbuf, err := t.mac(m, *options)
	if err != nil {
		return err
	}

	mac, err := k.Sign(t, macbuf, *options)
	macbufs.Put(macbuf)
	if err != nil {
		return err
	}

	t.OrigID = m.ID
	t.MAC = hex.EncodeToString(mac)
	t.MACSize = uint16(len(t.MAC) / 2)
	if t.TimeSigned == 0 {
		t.TimeSigned = uint64(time.Now().Unix())
	}

	tbuf := make([]byte, t.Len())
	_, off, err := packRR(t, tbuf, 0, nil)
	if err != nil {
		return err
	}
	tbuf = tbuf[:off]

	m.Data = append(m.Data, tbuf...)
	m.setLen()
	options.RequestMAC = t.MAC

	pack.Uint16(uint16(arcount+1), m.Data[MsgPrefixSize:], msgArcount) // and +1 after we done for the new and improved TSIG that is added
	return nil
}

// TSIGVerify verifies the TSIG on a message. On success a nil error is returned. The TSIG record is removed
// from m.Data, but left in the unpacked message m.
// When this function returns options.RequestMAC will have the MAC seen on the TSIG.
func TSIGVerify(m *Msg, k TSIGSigner, options *TSIGOption) error {
	if len(m.Data) == 0 {
		if err := m.Pack(); err != nil {
			return err
		}
	}

	t := isTSIG(m)
	if t == nil {
		return fmt.Errorf("%w: %s", ErrNoTSIG, "verify")
	}

	// Sign unless there is a key or MAC validation error (RFC 8945 5.3.2).
	if t.Error == RcodeBadKey {
		return ErrKey
	}
	if t.Error == RcodeBadSig {
		return ErrSig
	}

	arcount := setArcount(m)
	if arcount == -1 {
		return fmt.Errorf("%w: %s", ErrNoTSIG, "verify")
	}

	// restore msg ID, as the origID is used to calculate hash, and set in m.Data.
	pack.Uint16(t.OrigID, m.Data[MsgPrefixSize:], 0)
	defer func() {
		pack.Uint16(m.ID, m.Data[MsgPrefixSize:], 0)
	}()

	macbuf, err := t.mac(m, *options)
	if err != nil {
		return err
	}
	err = k.Verify(t, macbuf, *options)
	macbufs.Put(macbuf)
	if err != nil {
		return err
	}

	now := uint64(time.Now().Unix())
	// Fudge factor works both ways. A message can arrive before it was signed because of clock skew.
	// We check this after verifying the signature, following draft-ietf-dnsop-rfc2845bis
	// instead of RFC2845, in order to prevent a security vulnerability as reported in CVE-2017-3142/3143.
	fudge := now - t.TimeSigned
	if now < t.TimeSigned {
		fudge = t.TimeSigned - now
	}
	if uint64(t.Fudge) < fudge {
		return ErrTime
	}
	pack.Uint16(uint16(arcount+1), m.Data[MsgPrefixSize:], msgArcount) // restore arcount
	options.RequestMAC = t.MAC
	return nil
}

// TSIGOption are options that are given to the signer and verifier.
type TSIGOption struct {
	TimersOnly bool   // Only use the timer information to create the TSIG.
	RequestMAC string // The RequestMAC is the previous MAC to use in this TSIG calculation.
}

// TSIGigner defines an interface that allows for pluggeable signers and verifiers.
type TSIGSigner interface {
	// Sign is passed the to-be-signed binary data extracted from the DNS message in p. It should return the signature or an error.
	// The data in p is only valid until Sign returns as this sync.Pooled internally.
	Sign(t *TSIG, p []byte, options TSIGOption) ([]byte, error)
	// Verify is passed the binary data with the TSIG octets and the TSIG RR. If the signature is valid it will return nil, otherwise an error.
	// The data in p is only valid until Verify returns as this sync.Pooled internally.
	Verify(t *TSIG, p []byte, options TSIGOption) error
	// Key returns the key to sign or verify with.
	Key() []byte
}

// isTSIG should be dnsutil.IsTSIG, but creates cyclic import.
func isTSIG(m *Msg) *TSIG {
	for i := 0; i < len(m.Pseudo); i++ {
		if _, ok := m.Pseudo[i].(*TSIG); ok {
			return m.Pseudo[i].(*TSIG)
		}
	}
	return nil
}

// setArcount cuts the last RR, the TSIG/SIG, from m.Data. Where that RR starts is taken from the counts in m.Data, and
// not from the unpacked message, as what was unpacked says nothing about the order of the RRs in m.Data.
func setArcount(m *Msg) int {
	if len(m.Data) < MsgPrefixSize+MsgHeaderSize {
		return -1
	}
	msg := m.Data[MsgPrefixSize:]
	arcount := int(binary.BigEndian.Uint16(msg[msgArcount:])) - 1
	if arcount < 0 {
		return -1
	}
	last := int(binary.BigEndian.Uint16(msg[6:])) + int(binary.BigEndian.Uint16(msg[8:])) + arcount
	off := jump.To(last, msg) // skip question as 0th, is the first after question
	if off == 0 {
		return -1
	}

	m.Data = m.Data[:MsgPrefixSize+off]
	m.setLen()
	pack.Uint16(uint16(arcount), msg, msgArcount) // decrease additional section count, because we removed the TSIG/SIG
	return arcount
}
