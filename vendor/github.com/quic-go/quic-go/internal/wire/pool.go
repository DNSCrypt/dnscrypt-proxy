package wire

import (
	"sync"

	"github.com/quic-go/quic-go/internal/protocol"
)

// MinStreamFrameBufferSize is the minimum data length of a received STREAM frame, or of
// the remainder of a STREAM frame split for retransmission, that we use a pooled buffer for.
// This protects against a DoS where an attacker would make us hold many very small
// STREAM frames to consume a lot of memory.
const MinStreamFrameBufferSize = 128

var pool sync.Pool

func init() {
	pool.New = func() any {
		return &StreamFrame{
			Data:     make([]byte, 0, protocol.MaxPacketBufferSize),
			fromPool: true,
		}
	}
}

func GetStreamFrame() *StreamFrame {
	f := pool.Get().(*StreamFrame)
	return f
}

func putStreamFrame(f *StreamFrame) {
	if !f.fromPool {
		return
	}
	if protocol.ByteCount(cap(f.Data)) != protocol.MaxPacketBufferSize {
		panic("wire.PutStreamFrame called with packet of wrong size!")
	}
	pool.Put(f)
}
