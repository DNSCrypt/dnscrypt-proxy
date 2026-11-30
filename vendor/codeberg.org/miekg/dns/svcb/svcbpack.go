package svcb

import (
	"codeberg.org/miekg/dns/internal/pack"
	"codeberg.org/miekg/dns/internal/unpack"
	"codeberg.org/miekg/dns/pkg/dnsnet"
)

func Unpack(s *dnsnet.String) ([]Pair, error) {
	var pairs []Pair
	key := uint16(0)
	for !s.Empty() {
		var data dnsnet.String
		if !s.ReadUint16(&key) || !s.ReadUint16LengthPrefixed(&data.String) {
			return nil, unpack.ErrOverflow
		}
		pairFn := KeyToPair(key)
		if pairFn == nil {
			return nil, unpack.Errorf("bad SVCB key")
		}
		pair := pairFn()
		if err := _unpack(pair, &data); err != nil {
			return nil, err
		}
		if !data.Empty() {
			return nil, unpack.ErrTrailingData
		}
		pairs = append(pairs, pair)
	}
	return pairs, nil
}

func Pack(pairs []Pair, msg []byte, off int) (off1 int, err error) {
	prev := KeyMandatory // 0
	for _, pair := range pairs {
		key := PairToKey(pair)
		if key < prev {
			return len(msg), pack.Errorf("SVCB pairs must be in ascending order")
		}

		prev = key
		off, err = _pack(pair, msg, off)
		if err != nil {
			return len(msg), err
		}
	}
	return off, nil
}
