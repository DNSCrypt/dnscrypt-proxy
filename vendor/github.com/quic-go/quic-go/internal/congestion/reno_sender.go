package congestion

import (
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
)

const (
	// maxDatagramSize is the default maximum packet size used in the Linux TCP implementation.
	// Used in QUIC for congestion window computations in bytes.
	initialMaxDatagramSize     = protocol.ByteCount(protocol.InitialPacketSize)
	maxBurstPackets            = 3
	renoBeta                   = 0.7 // Reno backoff factor.
	minCongestionWindowPackets = 2
	initialCongestionWindow    = 32
)

// renoUndoState saves Reno's state before the latest cutback.
type renoUndoState struct {
	congestionWindow   protocol.ByteCount
	slowStartThreshold protocol.ByteCount
	bytesAcked         protocol.ByteCount
	// Previous cutback's boundary; renoSender holds the current boundary.
	largestSentAtLastCutback protocol.PacketNumber
	// Includes ECN events, which cannot be undone by spurious-loss reports.
	numCongestionEvents uint64
}

func (s *renoUndoState) IsActive() bool {
	return s.numCongestionEvents > 0
}

func (s *renoUndoState) Reset() {
	*s = renoUndoState{}
}

// ReduceWindow applies an ECN reduction to the saved window,
// so that undoing the loss keeps the ECN reduction.
func (s *renoUndoState) ReduceWindow(reduction float64) {
	s.congestionWindow = protocol.ByteCount(float64(s.congestionWindow) * (1 - reduction))
	s.slowStartThreshold = s.congestionWindow
}

type renoSender struct {
	hybridSlowStart hybridSlowStart
	rttStats        *utils.RTTStats
	pacer           *pacer

	// Track the largest packet that has been sent.
	largestSent protocol.PacketNumber

	// Track the largest packet that has been acked.
	largestAcked protocol.PacketNumber

	// Largest packet number sent when the latest CWND cutback occurred.
	largestSentAtLastCutback protocol.PacketNumber

	// Congestion window in bytes.
	congestionWindow protocol.ByteCount

	// Slow start congestion window in bytes, aka ssthresh.
	slowStartThreshold protocol.ByteCount

	// Bytes acked in congestion avoidance that haven't increased the window yet.
	bytesAcked protocol.ByteCount

	// Retained after recovery, since spurious losses can be reported later.
	undoState renoUndoState

	maxDatagramSize protocol.ByteCount

	// nil unless the sender responds to ECN like Prague
	prague *prague

	lastState qlog.CongestionState
	qlogger   qlogwriter.Recorder
}

var _ SendAlgorithm = &renoSender{}

// NewRenoSender makes a new Reno sender.
// With prague, it responds to ECN like Prague, and to loss like Reno.
func NewRenoSender(
	rttStats *utils.RTTStats,
	initialMaxDatagramSize protocol.ByteCount,
	prague bool,
	qlogger qlogwriter.Recorder,
) *renoSender {
	return newRenoSender(
		rttStats,
		initialMaxDatagramSize,
		initialCongestionWindow*initialMaxDatagramSize,
		prague,
		qlogger,
	)
}

func newRenoSender(
	rttStats *utils.RTTStats,
	initialMaxDatagramSize,
	initialCongestionWindow protocol.ByteCount,
	prague bool,
	qlogger qlogwriter.Recorder,
) *renoSender {
	c := &renoSender{
		rttStats:                 rttStats,
		largestSent:              protocol.InvalidPacketNumber,
		largestAcked:             protocol.InvalidPacketNumber,
		largestSentAtLastCutback: protocol.InvalidPacketNumber,
		congestionWindow:         initialCongestionWindow,
		slowStartThreshold:       protocol.MaxByteCount,
		pacer:                    newPacer(initialMaxDatagramSize),
		qlogger:                  qlogger,
		maxDatagramSize:          initialMaxDatagramSize,
	}
	if prague {
		c.prague = newPrague(rttStats)
	}
	if c.qlogger != nil {
		c.lastState = qlog.CongestionStateSlowStart
		c.qlogger.RecordEvent(qlog.CongestionStateUpdated{
			State: qlog.CongestionStateSlowStart,
		})
	}
	return c
}

// TimeUntilSend returns when the next packet should be sent.
func (c *renoSender) TimeUntilSend() monotime.Time {
	return c.pacer.TimeUntilSend(c.pacingRate())
}

func (c *renoSender) HasPacingBudget(now monotime.Time) bool {
	return c.pacer.Budget(now, c.pacingRate()) >= c.maxDatagramSize
}

func (c *renoSender) maxCongestionWindow() protocol.ByteCount {
	return c.maxDatagramSize * protocol.MaxCongestionWindowPackets
}

func (c *renoSender) minCongestionWindow() protocol.ByteCount {
	return c.maxDatagramSize * minCongestionWindowPackets
}

func (c *renoSender) OnPacketSent(
	sentTime monotime.Time,
	pn protocol.PacketNumber,
	bytes protocol.ByteCount,
	isRetransmittable bool,
) {
	c.pacer.SentPacket(sentTime, bytes, c.pacingRate())
	if !isRetransmittable {
		return
	}
	c.largestSent = pn
	c.hybridSlowStart.OnPacketSent(pn)
}

func (c *renoSender) CanSend(bytesInFlight protocol.ByteCount) bool {
	return bytesInFlight < c.congestionWindow
}

func (c *renoSender) inRecovery() bool {
	return c.largestAcked != protocol.InvalidPacketNumber && c.largestAcked <= c.largestSentAtLastCutback
}

func (c *renoSender) inSlowStart() bool {
	return c.congestionWindow < c.slowStartThreshold
}

func (c *renoSender) GetCongestionWindow() protocol.ByteCount {
	return c.congestionWindow
}

func (c *renoSender) MaybeExitSlowStart() {
	if c.inSlowStart() &&
		c.hybridSlowStart.ShouldExitSlowStart(c.rttStats.LatestRTT(), c.rttStats.MinRTT(), c.congestionWindow/c.maxDatagramSize) {
		// exit slow start
		c.slowStartThreshold = c.congestionWindow
		c.maybeQlogStateChange(qlog.CongestionStateCongestionAvoidance, "")
	}
}

func (c *renoSender) OnPacketAcked(pn protocol.PacketNumber, ackedBytes, priorInFlight protocol.ByteCount, eventTime monotime.Time) {
	c.largestAcked = max(pn, c.largestAcked)
	if c.prague != nil {
		ackedBytes = c.prague.OnPacketAcked(pn, ackedBytes, c.largestSent, eventTime)
	}
	if c.inRecovery() {
		return
	}
	c.maybeIncreaseCwnd(ackedBytes, priorInFlight)
	if c.inSlowStart() {
		c.hybridSlowStart.OnPacketAcked(pn)
	}
}

func (c *renoSender) OnCongestionEvent(pn protocol.PacketNumber) {
	c.onCongestionEvent(pn, "packet_loss")
}

func (c *renoSender) OnECNCongestionEvent(largestAcked protocol.PacketNumber, newECNCE int64, now monotime.Time) {
	if c.prague == nil {
		c.onCongestionEvent(largestAcked, "ecn_ce")
		return
	}

	// c.largestAcked doesn't include this ACK frame yet.
	reduction := c.prague.OnCongestionMarks(newECNCE, now, largestAcked <= c.largestSentAtLastCutback)
	if reduction == 0 {
		return
	}
	c.congestionWindow = max(
		protocol.ByteCount(float64(c.congestionWindow)*(1-reduction)),
		c.minCongestionWindow(),
	)
	c.slowStartThreshold = c.congestionWindow
	c.undoState.ReduceWindow(reduction)
	c.maybeQlogStateChange(qlog.CongestionStateCongestionAvoidance, "ecn_ce")
}

func (c *renoSender) onCongestionEvent(pn protocol.PacketNumber, trigger string) {
	// TCP NewReno (RFC6582) says that once a loss occurs, any losses in packets
	// already sent should be treated as a single loss event, since it's expected.
	if pn <= c.largestSentAtLastCutback {
		// Older events are already accounted for in the saved congestion window.
		if c.undoState.IsActive() && pn > c.undoState.largestSentAtLastCutback {
			c.undoState.numCongestionEvents++
		}
		return
	}
	c.undoState = renoUndoState{
		congestionWindow:         c.congestionWindow,
		slowStartThreshold:       c.slowStartThreshold,
		bytesAcked:               c.bytesAcked,
		largestSentAtLastCutback: c.largestSentAtLastCutback,
		numCongestionEvents:      1,
	}

	c.maybeQlogStateChange(qlog.CongestionStateRecovery, trigger)

	c.congestionWindow = protocol.ByteCount(float64(c.congestionWindow) * renoBeta)
	if minCwnd := c.minCongestionWindow(); c.congestionWindow < minCwnd {
		c.congestionWindow = minCwnd
	}
	c.slowStartThreshold = c.congestionWindow
	c.largestSentAtLastCutback = c.largestSent
	c.bytesAcked = 0
}

func (c *renoSender) OnSpuriousLoss(pn protocol.PacketNumber) {
	if !c.undoState.IsActive() {
		return
	}
	// only losses counted for this cutback can undo it
	if pn <= c.undoState.largestSentAtLastCutback || pn > c.largestSentAtLastCutback {
		return
	}
	c.undoState.numCongestionEvents--
	if c.undoState.numCongestionEvents > 0 {
		return
	}

	state := c.undoState
	c.undoState.Reset()
	// Regaining the old window usually takes multiple RTTs, making a spurious-loss report this late unlikely.
	if c.congestionWindow > state.congestionWindow {
		return
	}
	c.congestionWindow = state.congestionWindow
	c.slowStartThreshold = state.slowStartThreshold
	c.bytesAcked = state.bytesAcked
	c.largestSentAtLastCutback = state.largestSentAtLastCutback
	switch {
	case c.inRecovery():
		c.maybeQlogStateChange(qlog.CongestionStateRecovery, "spurious_loss")
	case c.inSlowStart():
		c.maybeQlogStateChange(qlog.CongestionStateSlowStart, "spurious_loss")
	default:
		c.maybeQlogStateChange(qlog.CongestionStateCongestionAvoidance, "spurious_loss")
	}
}

// Called when we receive an ack. Normal TCP tracks how many packets one ack
// represents, but quic has a separate ack for each packet.
func (c *renoSender) maybeIncreaseCwnd(ackedBytes, priorInFlight protocol.ByteCount) {
	// Do not increase the congestion window unless the sender is close to using
	// the current window.
	if !c.isCwndLimited(priorInFlight) {
		c.maybeQlogStateChange(qlog.CongestionStateApplicationLimited, "")
		return
	}
	if c.congestionWindow >= c.maxCongestionWindow() {
		return
	}
	if c.inSlowStart() {
		c.congestionWindow += ackedBytes
		c.maybeQlogStateChange(qlog.CongestionStateSlowStart, "")
		return
	}
	// Congestion avoidance
	c.maybeQlogStateChange(qlog.CongestionStateCongestionAvoidance, "")
	// Count bytes, since maxDatagramSize * ackedBytes / congestionWindow can truncate to 0.
	c.bytesAcked += ackedBytes
	bytesPerIncrease := c.congestionWindow
	if c.prague != nil {
		bytesPerIncrease = c.prague.BytesPerIncrease(c.congestionWindow)
	}
	if c.bytesAcked >= bytesPerIncrease {
		c.bytesAcked -= bytesPerIncrease
		c.congestionWindow += c.maxDatagramSize
	}
}

func (c *renoSender) isCwndLimited(bytesInFlight protocol.ByteCount) bool {
	if bytesInFlight >= c.congestionWindow {
		return true
	}
	availableBytes := c.congestionWindow - bytesInFlight
	slowStartLimited := c.inSlowStart() && bytesInFlight > c.congestionWindow/2
	return slowStartLimited || availableBytes <= maxBurstPackets*c.maxDatagramSize
}

// bandwidthEstimate returns the current bandwidth estimate
func (c *renoSender) bandwidthEstimate() bandwidth {
	srtt := c.rttStats.SmoothedRTT()
	if srtt == 0 {
		// This should never happen, but if it does, avoid division by zero.
		srtt = protocol.TimerGranularity
	}
	return bandwidthFromDelta(c.congestionWindow, srtt)
}

func (c *renoSender) pacingRate() bandwidth {
	// Section 2.5.1 of draft-briscoe-iccrg-prague-congestion-control-04
	if c.prague != nil {
		if c.congestionWindow < c.slowStartThreshold/2 {
			return 2 * c.bandwidthEstimate()
		}
		return c.bandwidthEstimate()
	}

	if c.inSlowStart() {
		// Allow slow start to double the sending rate every RTT.
		return 2 * c.bandwidthEstimate()
	}
	// Allow for RTT variations when filling the congestion window.
	return c.bandwidthEstimate() * 5 / 4
}

func (c *renoSender) maybeQlogStateChange(new qlog.CongestionState, trigger string) {
	if c.qlogger == nil || new == c.lastState {
		return
	}
	c.qlogger.RecordEvent(qlog.CongestionStateUpdated{State: new, Trigger: trigger})
	c.lastState = new
}

func (c *renoSender) SetMaxDatagramSize(s protocol.ByteCount) {
	cwndIsMinCwnd := c.congestionWindow == c.minCongestionWindow()
	c.maxDatagramSize = s
	if cwndIsMinCwnd {
		c.congestionWindow = c.minCongestionWindow()
	}
	c.pacer.SetMaxDatagramSize(s)
}
