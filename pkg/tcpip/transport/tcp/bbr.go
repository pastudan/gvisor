// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package tcp

import (
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
)

// BBR congestion control: a model-based sender that paces at its estimate
// of the path's bottleneck bandwidth and keeps about one bandwidth-delay
// product in flight, instead of treating every lost packet as congestion.
// On long paths with a little random loss (home Wi-Fi, a busy ISP, a tunnel)
// loss-based reno and CUBIC fall to a few percent of the path's capacity;
// BBR does not.
//
// This follows BBR version 1 as described in "BBR: Congestion-Based
// Congestion Control" (Cardwell et al., ACM Queue 2016) and
// draft-cardwell-iccrg-bbr-congestion-control-00, which is what Linux's
// tcp_bbr module implements: Startup, Drain, ProbeBW with an eight-phase
// gain cycle, and ProbeRTT. Delivery rate samples come from rate.go.
//
// Not yet: BBRv2/v3's loss and ECN response (inflight_hi/lo), ACK
// aggregation compensation, and long-term (policer) bandwidth sampling.

const (
	// bbrHighGain is the Startup pacing and cwnd gain, 2/ln(2): the
	// smallest gain that doubles the sending rate every round trip.
	bbrHighGain = 2.885

	// bbrDrainGain drains, in about one round trip, the queue Startup
	// built.
	bbrDrainGain = 1 / bbrHighGain

	// bbrCwndGain is the ProbeBW cwnd gain: two bandwidth-delay products
	// in flight tolerate delayed and stretched ACKs.
	bbrCwndGain = 2.0

	// bbrPacingMargin paces slightly below the estimated bandwidth, so
	// that a queue does not build at the bottleneck.
	bbrPacingMargin = 0.01

	// bbrBWRounds is the length, in round trips, of the max bandwidth
	// filter window.
	bbrBWRounds = 10

	// bbrMinRTTWindow is how long a min_rtt estimate stays valid before
	// ProbeRTT refreshes it.
	bbrMinRTTWindow = 10 * time.Second

	// bbrProbeRTTTime is how long ProbeRTT holds inflight at
	// bbrMinCwnd.
	bbrProbeRTTTime = 200 * time.Millisecond

	// bbrMinCwnd is the smallest cwnd BBR uses, in packets.
	bbrMinCwnd = 4

	// bbrFullBWThresh and bbrFullBWRounds: Startup ends when the
	// bandwidth did not grow by 25% in three non-application-limited
	// rounds.
	bbrFullBWThresh = 1.25
	bbrFullBWRounds = 3

	// bbrStartupCwndGain is the Startup cwnd gain. BBRv1 used the pacing
	// gain (2.885); BBRv2 and v3 use 2, which overshoots a shallow
	// bottleneck queue by much less.
	bbrStartupCwndGain = 2.0

	// Startup also ends, as in BBRv2/v3, after a round in which more than
	// bbrStartupLossThresh of the packets sent were lost (and at least
	// bbrStartupLossMin): the pipe is full and the queue is overflowing.
	bbrStartupLossThresh = 0.02
	bbrStartupLossMin    = 8
)

// bbrCycleGains are the ProbeBW pacing gains, one phase per min_rtt: probe
// for more bandwidth, drain the queue that made, then cruise.
var bbrCycleGains = [...]float64{1.25, 0.75, 1, 1, 1, 1, 1, 1}

type bbrMode int

const (
	bbrStartup bbrMode = iota
	bbrDrain
	bbrProbeBW
	bbrProbeRTT
)

// bbrState is the state of the BBR congestion control for one sender.
type bbrState struct {
	s    *sender
	mode bbrMode

	// Round-trip counting: a round ends when a packet sent after the
	// round began is delivered.
	nextRoundDelivered uint64
	roundStart         bool
	roundCount         uint64

	// Max bandwidth filter, in packets per second: the maximum delivery
	// rate sample in each of the last bbrBWRounds rounds.
	bwMax   [bbrBWRounds]float64
	bwRound [bbrBWRounds]uint64

	// minRTT is the smallest RTT seen in the last bbrMinRTTWindow; 0
	// until the first sample.
	minRTT      time.Duration
	minRTTStamp tcpip.MonotonicTime

	// ProbeRTT state.
	probeRTTDone      tcpip.MonotonicTime
	probeRTTRoundDone bool
	idleRestart       bool

	pacingGain float64
	cwndGain   float64

	// Startup exit: the bandwidth plateau.
	fullBW        float64
	fullBWCount   int
	fullBWReached bool

	// sender.lostPackets and sender.delivered at the start of the current
	// round, for the per-round loss rate.
	roundLost      uint64
	roundDelivered uint64

	// ProbeBW gain cycle.
	cycleIdx   int
	cycleStamp tcpip.MonotonicTime

	// Loss recovery: the cwnd before it, restored after; packet
	// conservation in its first round.
	priorCwnd          int
	prevRecovering     bool
	packetConservation bool
}

var _ rateCongestionControl = (*bbrState)(nil)

func newBBRCC(s *sender) *bbrState {
	b := &bbrState{s: s}
	b.minRTTStamp = s.ep.stack.Clock().NowMonotonic()
	b.nextRoundDelivered = 0
	b.enterStartup()
	return b
}

func (b *bbrState) enterStartup() {
	b.mode = bbrStartup
	b.pacingGain = bbrHighGain
	b.cwndGain = bbrStartupCwndGain
}

// checkStartupHighLoss runs at the end of each round trip.
func (b *bbrState) checkStartupHighLoss() {
	lost := b.s.lostPackets - b.roundLost
	delivered := b.s.delivered - b.roundDelivered
	b.roundLost, b.roundDelivered = b.s.lostPackets, b.s.delivered
	if b.fullBWReached || b.mode != bbrStartup {
		return
	}
	if lost >= bbrStartupLossMin && float64(lost) > bbrStartupLossThresh*float64(lost+delivered) {
		b.fullBWReached = true
	}
}

// bw is the bottleneck bandwidth estimate, in packets per second.
func (b *bbrState) bw() float64 {
	var m float64
	for i := range b.bwMax {
		if b.roundCount-b.bwRound[i] < bbrBWRounds && b.bwMax[i] > m {
			m = b.bwMax[i]
		}
	}
	return m
}

func (b *bbrState) updateBWFilter(bw float64) {
	i := b.roundCount % bbrBWRounds
	if b.bwRound[i] != b.roundCount || b.bwMax[i] == 0 {
		b.bwRound[i] = b.roundCount
		b.bwMax[i] = bw
	} else if bw > b.bwMax[i] {
		b.bwMax[i] = bw
	}
}

// bdp is gain times the bandwidth-delay product, in packets.
func (b *bbrState) bdp(bw, gain float64) int {
	if b.minRTT == 0 || bw == 0 {
		return InitialCwnd
	}
	return int(math.Ceil(bw * b.minRTT.Seconds() * gain))
}

// quantumPackets is the number of packets the pacer sends in one burst.
func (b *bbrState) quantumPackets() int {
	mss := float64(b.s.MaxPayloadSize)
	q := int(b.s.pacingRate * paceSlack.Seconds() / mss)
	return min(max(q, 2), 64)
}

// targetCwnd is the cwnd BBR aims for at the given gain.
func (b *bbrState) targetCwnd(bw, gain float64) int {
	c := b.bdp(bw, gain) + 3*b.quantumPackets()
	c = (c + 1) &^ 1 // even, so delayed ACKs (one per two packets) keep it full
	if b.mode == bbrProbeBW && b.cycleIdx == 0 {
		c += 2 // room for the probe
	}
	return c
}

// HandleLossDetected implements congestionControl.HandleLossDetected. BBR
// does not cut its rate on loss; it only remembers the cwnd for after
// recovery. Ssthresh keeps the sender's recovery entry arithmetic sane.
func (b *bbrState) HandleLossDetected() {
	b.saveCwnd()
	b.s.Ssthresh = max(b.s.SndCwnd, bbrMinCwnd)
}

// HandleRTOExpired implements congestionControl.HandleRTOExpired.
func (b *bbrState) HandleRTOExpired() {
	b.saveCwnd()
	b.s.Ssthresh = max(b.s.SndCwnd, bbrMinCwnd)
	b.s.SndCwnd = 1
	// Measure the bandwidth plateau afresh: the path may have changed.
	b.fullBW = 0
	b.fullBWCount = 0
	b.roundStart = true
	// As in Linux's Loss state: no packet conservation, cwnd grows by
	// what is delivered, and the saved cwnd comes back when it ends.
	b.prevRecovering = true
	b.packetConservation = false
}

// Update implements congestionControl.Update. BBR does its work in OnAck.
func (b *bbrState) Update(int, time.Duration, tcpip.MonotonicTime) {}

// PostRecovery implements congestionControl.PostRecovery. The cwnd is
// restored in OnAck.
func (b *bbrState) PostRecovery() {}

// OnTxStart implements rateCongestionControl.OnTxStart.
func (b *bbrState) OnTxStart() {
	if b.s.appLimited == 0 {
		return
	}
	b.idleRestart = true
	switch b.mode {
	case bbrProbeBW:
		// Restart at the estimated bandwidth: no burst, no slow start.
		b.setPacingRate(b.bw(), 1)
	case bbrProbeRTT:
		b.checkProbeRTTDone(b.s.ep.stack.Clock().NowMonotonic())
	}
}

func (b *bbrState) saveCwnd() {
	if !b.prevRecovering && b.mode != bbrProbeRTT {
		b.priorCwnd = b.s.SndCwnd
	} else {
		b.priorCwnd = max(b.priorCwnd, b.s.SndCwnd)
	}
}

// OnAck implements rateCongestionControl.OnAck.
func (b *bbrState) OnAck(rs *rateSample) {
	now := b.s.ep.stack.Clock().NowMonotonic()
	b.updateBW(rs)
	b.updateCyclePhase(rs, now)
	b.checkFullBWReached(rs)
	b.checkDrain(now)
	b.updateMinRTT(rs, now)

	bw := b.bw()
	b.setPacingRate(bw, b.pacingGain)
	b.setCwnd(rs, bw)
	if bbrTrace {
		b.trace(now)
	}
}

// LAB ONLY (remove before upstreaming): GVISOR_BBR_TRACE=1 prints the BBR
// and sender state every 50ms to stderr.
var bbrTrace = os.Getenv("GVISOR_BBR_TRACE") != ""

var (
	bbrTraceStart tcpip.MonotonicTime
	bbrTraceLast  tcpip.MonotonicTime
)

func (b *bbrState) trace(now tcpip.MonotonicTime) {
	if bbrTraceStart == (tcpip.MonotonicTime{}) {
		bbrTraceStart = now
	}
	if now.Sub(bbrTraceLast) < 50*time.Millisecond {
		return
	}
	bbrTraceLast = now
	s := b.s
	mss := float64(s.MaxPayloadSize)
	st := s.ep.stack.Stats().TCP
	// Window room: how far SND.NXT may still go under the receiver's window.
	rwndLeft := int64(s.SndUna.Add(s.SndWnd)) - int64(s.SndNxt)
	// What the flight is made of, segment by segment.
	var nSeg, nSacked, nLostMark, nRangeLost, nRtx, nAckedFlag int
	for seg := s.writeList.Front(); seg != nil && seg != s.writeNext && seg.xmitCount > 0; seg = seg.Next() {
		nSeg++
		sb := seg.sackBlock()
		if s.ep.scoreboard.IsSACKED(sb) {
			nSacked++
			continue
		}
		if seg.lost {
			nLostMark++
		}
		if s.ep.scoreboard.IsRangeLost(sb) {
			nRangeLost++
		}
		if seg.xmitCount > 1 {
			nRtx++
		}
		if seg.acked {
			nAckedFlag++
		}
	}
	fmt.Fprintf(os.Stderr, "  flight: segs=%d sacked=%d unsacked=%d lostMark=%d rangeLost=%d rtx=%d ackedFlag=%d SackedOut=%d HighRxt-Una=%d maxSACKed-Una=%d\n",
		nSeg, nSacked, nSeg-nSacked, nLostMark, nRangeLost, nRtx, nAckedFlag, s.SackedOut,
		int64(s.FastRecovery.HighRxt)-int64(s.SndUna), int64(s.ep.scoreboard.MaxSACKED())-int64(s.SndUna))
	fmt.Fprintf(os.Stderr, "bbr t=%6.2f mode=%d gain=%.2f bw=%6.1f pace=%6.1f cwnd=%5d out=%5d rec=%v st=%d rtx=%d rto=%d round=%d rwnd=%.2fMB rwndLeft=%dkB flightMB=%.2f paceAhead=%.1fms sacked=%.2fMB applim=%v\n",
		now.Sub(bbrTraceStart).Seconds(), b.mode, b.pacingGain,
		b.bw()*mss*8/1e6, s.pacingRate*8/1e6,
		s.SndCwnd, s.Outstanding, s.FastRecovery.Active, s.state,
		st.Retransmits.Value(), st.Timeouts.Value(), b.roundCount,
		float64(s.SndWnd)/1e6, rwndLeft/1000, float64(s.SndUna.Size(s.SndNxt))/1e6,
		float64(s.paceNext.Sub(now).Microseconds())/1000,
		float64(s.ep.scoreboard.Sacked())/1e6, s.appLimited != 0)
}

func (b *bbrState) updateBW(rs *rateSample) {
	b.roundStart = false
	if rs.delivered < 0 || rs.interval <= 0 {
		return
	}
	if rs.priorDelivered >= b.nextRoundDelivered {
		b.nextRoundDelivered = b.s.delivered
		b.roundCount++
		b.roundStart = true
		b.packetConservation = false
		b.checkStartupHighLoss()
	}
	bw := float64(rs.delivered) / rs.interval.Seconds()
	// An application-limited sample says nothing about the path unless it
	// is higher than what we know.
	if !rs.isAppLimited || bw >= b.bw() {
		b.updateBWFilter(bw)
	}
}

func (b *bbrState) updateCyclePhase(rs *rateSample, now tcpip.MonotonicTime) {
	if b.mode != bbrProbeBW || !b.shouldAdvanceCycle(rs, now) {
		return
	}
	b.cycleIdx = (b.cycleIdx + 1) % len(bbrCycleGains)
	b.cycleStamp = now
	b.pacingGain = bbrCycleGains[b.cycleIdx]
}

func (b *bbrState) shouldAdvanceCycle(rs *rateSample, now tcpip.MonotonicTime) bool {
	fullLength := now.Sub(b.cycleStamp) > b.minRTT
	inflight := rs.priorInFlight
	switch {
	case b.pacingGain == 1:
		return fullLength
	case b.pacingGain > 1:
		// Probe until there is enough in flight to fill the larger
		// pipe, or packets are being lost.
		return fullLength && (rs.losses > 0 || inflight >= b.bdp(b.bw(), b.pacingGain))
	default:
		// Drain until the queue is gone, or for one min_rtt.
		return fullLength || inflight <= b.bdp(b.bw(), 1)
	}
}

func (b *bbrState) checkFullBWReached(rs *rateSample) {
	if b.fullBWReached || !b.roundStart || rs.isAppLimited {
		return
	}
	if bw := b.bw(); bw >= b.fullBW*bbrFullBWThresh {
		b.fullBW = bw
		b.fullBWCount = 0
		return
	}
	b.fullBWCount++
	b.fullBWReached = b.fullBWCount >= bbrFullBWRounds
}

func (b *bbrState) checkDrain(now tcpip.MonotonicTime) {
	if b.mode == bbrStartup && b.fullBWReached {
		b.mode = bbrDrain
		b.pacingGain = bbrDrainGain
		b.cwndGain = bbrStartupCwndGain
	}
	if b.mode == bbrDrain && b.s.Outstanding <= b.bdp(b.bw(), 1) {
		b.enterProbeBW(now)
	}
}

func (b *bbrState) enterProbeBW(now tcpip.MonotonicTime) {
	b.mode = bbrProbeBW
	b.cwndGain = bbrCwndGain
	// Start at a random phase other than the drain phase, so that flows
	// sharing a bottleneck do not probe in step.
	b.cycleIdx = len(bbrCycleGains) - 1 - rand.IntN(len(bbrCycleGains)-1)
	b.cycleStamp = now
	b.cycleIdx = (b.cycleIdx + 1) % len(bbrCycleGains)
	b.pacingGain = bbrCycleGains[b.cycleIdx]
}

func (b *bbrState) updateMinRTT(rs *rateSample, now tcpip.MonotonicTime) {
	expired := now.Sub(b.minRTTStamp) > bbrMinRTTWindow
	if rs.rtt > 0 && (b.minRTT == 0 || rs.rtt < b.minRTT || expired) {
		b.minRTT = rs.rtt
		b.minRTTStamp = now
	}
	if expired && !b.idleRestart && b.mode != bbrProbeRTT {
		b.mode = bbrProbeRTT
		b.pacingGain = 1
		b.cwndGain = 1
		b.saveCwnd()
		b.probeRTTDone = tcpip.MonotonicTime{}
	}
	if b.mode == bbrProbeRTT {
		// The pipe is deliberately not full: don't let that lower the
		// bandwidth estimate.
		b.s.appLimited = max(b.s.delivered+uint64(b.s.Outstanding), 1)
		if b.probeRTTDone == (tcpip.MonotonicTime{}) && b.s.Outstanding <= bbrMinCwnd {
			b.probeRTTDone = now.Add(bbrProbeRTTTime)
			b.probeRTTRoundDone = false
			b.nextRoundDelivered = b.s.delivered
		} else if b.probeRTTDone != (tcpip.MonotonicTime{}) {
			if b.roundStart {
				b.probeRTTRoundDone = true
			}
			if b.probeRTTRoundDone {
				b.checkProbeRTTDone(now)
			}
		}
	}
	if rs.delivered > 0 {
		b.idleRestart = false
	}
}

func (b *bbrState) checkProbeRTTDone(now tcpip.MonotonicTime) {
	if b.probeRTTDone == (tcpip.MonotonicTime{}) || now.Before(b.probeRTTDone) {
		return
	}
	b.minRTTStamp = now
	b.s.SndCwnd = max(b.s.SndCwnd, b.priorCwnd)
	if b.fullBWReached {
		b.enterProbeBW(now)
	} else {
		b.enterStartup()
	}
}

func (b *bbrState) setPacingRate(bw, gain float64) {
	mss := float64(b.s.MaxPayloadSize)
	var rate float64
	if bw == 0 {
		// No bandwidth sample yet: pace the initial window over the
		// smoothed RTT (or 1ms before there is one).
		b.s.rtt.Lock()
		srtt := b.s.rtt.TCPRTTState.SRTT
		b.s.rtt.Unlock()
		if srtt <= 0 {
			srtt = time.Millisecond
		}
		rate = bbrHighGain * float64(b.s.SndCwnd) * mss / srtt.Seconds()
	} else {
		rate = bw * mss * gain * (1 - bbrPacingMargin)
	}
	// Only lower the rate once Startup has found the bandwidth.
	if b.fullBWReached || rate > b.s.pacingRate {
		b.s.pacingRate = rate
	}
}

func (b *bbrState) setCwnd(rs *rateSample, bw float64) {
	s := b.s
	acked := rs.ackedSacked
	cwnd := s.SndCwnd
	if acked > 0 && !b.recoverOrRestore(rs, &cwnd) {
		target := b.targetCwnd(bw, b.cwndGain)
		if b.fullBWReached {
			cwnd = min(cwnd+acked, target)
		} else if cwnd < target || s.delivered < InitialCwnd {
			cwnd += acked
		}
		cwnd = max(cwnd, bbrMinCwnd)
	}
	if b.mode == bbrProbeRTT {
		cwnd = min(cwnd, bbrMinCwnd)
	}
	s.SndCwnd = max(cwnd, 1)
}

// recoverOrRestore applies loss recovery's limits to cwnd: packet
// conservation in the first round of a recovery, and the saved cwnd when it
// ends. It reports whether packet conservation set cwnd.
func (b *bbrState) recoverOrRestore(rs *rateSample, cwnd *int) bool {
	s := b.s
	recovering := s.FastRecovery.Active || s.state == tcpip.RTORecovery
	inflight := s.Outstanding
	if rs.losses > 0 {
		*cwnd = max(*cwnd-rs.losses, 1)
	}
	switch {
	case recovering && !b.prevRecovering:
		// First round of recovery: send one packet per packet
		// delivered, and drop cwnd the application did not use.
		b.packetConservation = true
		b.nextRoundDelivered = s.delivered
		*cwnd = inflight + rs.ackedSacked
	case !recovering && b.prevRecovering:
		*cwnd = max(*cwnd, b.priorCwnd)
		b.packetConservation = false
	}
	b.prevRecovering = recovering
	if b.packetConservation {
		*cwnd = max(*cwnd, inflight+rs.ackedSacked)
		return true
	}
	return false
}
