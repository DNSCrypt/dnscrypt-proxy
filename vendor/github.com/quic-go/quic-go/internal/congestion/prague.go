package congestion

import (
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
)

// Prague parameters, from draft-briscoe-iccrg-prague-congestion-control-04
const (
	pragueG          = 1.0 / 16 // gain of the alpha EWMA
	pragueRTTVirtMin = 25 * time.Millisecond
	pragueD          = 500 // rounds before Prague reduces its RTT dependence
)

// prague is Prague's response to ECN feedback (draft-briscoe-iccrg-prague-congestion-control-04).
// The response to loss is left to the Reno sender.
type prague struct {
	rttStats *utils.RTTStats

	// moving average of the fraction of CE-marked packets
	alpha float64
	// start of the current alpha update period, zero until the first CE mark
	alphaStamp monotime.Time
	// packets acknowledged and CE-marked since alphaStamp
	ackedPackets  int64
	markedPackets int64

	// time of the last ECN reduction, zero before the first
	lastReduction monotime.Time
	// CE marks of the latest ACK frame with new marks that weren't yet attributed to an acknowledged packet
	unattributedMarks int64

	rounds   int
	roundEnd protocol.PacketNumber
}

func newPrague(rttStats *utils.RTTStats) *prague {
	return &prague{
		rttStats: rttStats,
		roundEnd: protocol.InvalidPacketNumber,
	}
}

// OnPacketAcked returns the bytes that count towards additive increase:
// Prague only increases for packets acknowledged without ECN feedback (Section 2.4.3).
func (p *prague) OnPacketAcked(
	pn protocol.PacketNumber,
	ackedBytes protocol.ByteCount,
	largestSent protocol.PacketNumber,
	now monotime.Time,
) protocol.ByteCount {
	if pn > p.roundEnd {
		p.rounds++
		p.roundEnd = largestSent
	}
	p.maybeUpdateAlpha(now)
	p.ackedPackets++
	if p.unattributedMarks > 0 {
		p.unattributedMarks--
		return 0
	}
	return ackedBytes
}

// OnCongestionMarks is called when an ACK frame reports newly CE-marked packets,
// before OnPacketAcked for the packets acknowledged by that ACK frame.
// It returns the fraction by which to reduce the congestion window (Section 2.4.2),
// or 0 if the last reduction was less than rtt_virt ago, or during loss recovery (Section 2.4.1).
func (p *prague) OnCongestionMarks(newECNCE int64, now monotime.Time, inLossRecovery bool) float64 {
	// Section 2.3.2: alpha is initialized to 1 at the first CE mark
	if p.alphaStamp.IsZero() {
		p.alpha = 1
		p.alphaStamp = now
		p.ackedPackets = 0
	}
	p.maybeUpdateAlpha(now)
	p.markedPackets += newECNCE
	// Marks are attributed to the packets acknowledged by the same ACK frame (Section 2.4.3).
	// Surplus marks (e.g. on ACK-only packets) don't accumulate.
	p.unattributedMarks = newECNCE

	if inLossRecovery {
		return 0
	}
	if !p.lastReduction.IsZero() && now.Sub(p.lastReduction) < p.rttVirt() {
		return 0
	}
	p.lastReduction = now
	return p.alpha / 2
}

// maybeUpdateAlpha updates alpha once per rtt_virt (Section 2.3.2).
func (p *prague) maybeUpdateAlpha(now monotime.Time) {
	if p.alphaStamp.IsZero() || now.Sub(p.alphaStamp) < p.rttVirt() {
		return
	}
	if p.ackedPackets > 0 {
		// CE marks on packets that don't count as acknowledged (e.g. ACK-only packets) can push frac above 1
		frac := min(float64(p.markedPackets)/float64(p.ackedPackets), 1)
		p.alpha += pragueG * (frac - p.alpha)
	}
	p.alphaStamp = now
	p.ackedPackets = 0
	p.markedPackets = 0
}

// BytesPerIncrease returns how many bytes need to be acknowledged
// to increase the congestion window by one packet.
// Prague increases by (1/M²) * (1/cwnd) per packet, with M = rtt_virt/srtt (Section 2.4.4).
func (p *prague) BytesPerIncrease(cwnd protocol.ByteCount) protocol.ByteCount {
	srtt := p.rttStats.SmoothedRTT()
	rttVirt := p.rttVirt()
	if rttVirt == srtt {
		return cwnd
	}
	m := float64(rttVirt) / float64(srtt)
	return protocol.ByteCount(float64(cwnd) * m * m)
}

// rttVirt is the virtual RTT (Section 2.4.4).
// It only differs from the smoothed RTT after D rounds.
func (p *prague) rttVirt() time.Duration {
	srtt := p.rttStats.SmoothedRTT()
	if p.rounds <= pragueD {
		return srtt
	}
	return max(srtt, pragueRTTVirtMin)
}
