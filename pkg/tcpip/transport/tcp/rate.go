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
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
)

// This file holds what a rate-based congestion control (BBR) needs from the
// sender and loss-based ones (reno, CUBIC) do not use:
//
//   - delivery rate estimation, as in
//     https://datatracker.ietf.org/doc/html/draft-cheng-iccrg-delivery-rate-estimation
//     and Linux net/ipv4/tcp_rate.c: every ACK yields a sample of how many
//     packets were delivered over how long;
//   - transmit pacing: data leaves at the congestion control's pacing rate
//     instead of in window-sized bursts.
//
// None of it runs unless the congestion control implements
// rateCongestionControl, so reno and CUBIC behave exactly as before.

// rateCongestionControl is implemented by congestion control algorithms that
// work from delivery rate samples and pace their transmissions.
type rateCongestionControl interface {
	congestionControl

	// OnAck is invoked for every ACK that is processed, including during
	// loss recovery, with the delivery rate sample for that ACK. It sets
	// the sender's congestion window and pacing rate.
	OnAck(rs *rateSample)

	// OnTxStart is invoked when the sender transmits data while nothing is
	// in flight (it was idle).
	OnTxStart()
}

// rateSample is the delivery rate sample built while processing one ACK.
type rateSample struct {
	// priorDelivered is sender.delivered when the most recently sent of
	// the packets this ACK delivered was transmitted.
	priorDelivered uint64

	// priorTime is sender.deliveredTime at that transmission.
	priorTime tcpip.MonotonicTime

	// hasPrior is set once any packet was delivered by this ACK.
	hasPrior bool

	// sendElapsed is how long the flight that packet belonged to took
	// to send (first send to its send).
	sendElapsed time.Duration

	// interval is the duration the sample covers; zero or negative means
	// there is no valid sample.
	interval time.Duration

	// delivered is the number of packets delivered over interval.
	delivered int64

	// ackedSacked is the number of packets newly delivered (cumulatively
	// or selectively acknowledged) by this ACK.
	ackedSacked int

	// losses is the number of packets newly marked lost by this ACK. This
	// implementation does not count them yet; it is always 0.
	losses int

	// priorInFlight is sender.Outstanding before this ACK.
	priorInFlight int

	// rtt is the smallest round-trip time of a packet this ACK delivered
	// that was transmitted once; negative when there is none.
	rtt time.Duration

	// isAppLimited is set if the sample is from a period in which the
	// application, not the network, limited the sending rate.
	isAppLimited bool
}

// paceSlack is how far ahead of the pacing schedule the sender may
// transmit. It sets the size of the bursts the pacer allows (about half a
// millisecond of data) and so how often the pacing timer fires, which is
// far less often than once a packet.
const paceSlack = 500 * time.Microsecond

// rateOnSend stamps seg with the delivery state at its transmission.
//
// +checklocks:s.ep.mu
func (s *sender) rateOnSend(seg *segment, now tcpip.MonotonicTime) {
	if s.SndUna == s.SndNxt {
		// Nothing in flight: start a new flight.
		s.firstSentTime = now
		s.deliveredTime = now
	}
	seg.rateDelivered = s.delivered
	seg.rateDeliveredTime = s.deliveredTime
	seg.rateFirstSentTime = s.firstSentTime
	seg.rateAppLimited = s.appLimited != 0
	seg.rateCounted = false
}

// rateOnDelivered records that packets of seg were delivered by the ACK
// being processed.
//
// +checklocks:s.ep.mu
func (s *sender) rateOnDelivered(seg *segment, packets int, now tcpip.MonotonicTime) {
	if packets <= 0 {
		return
	}
	s.delivered += uint64(packets)
	rs := &s.rs
	rs.ackedSacked += packets
	if !rs.hasPrior || seg.rateDelivered > rs.priorDelivered {
		rs.hasPrior = true
		rs.priorDelivered = seg.rateDelivered
		rs.priorTime = seg.rateDeliveredTime
		rs.isAppLimited = seg.rateAppLimited
		rs.sendElapsed = seg.xmitTime.Sub(seg.rateFirstSentTime)
		// The next flight's send time is measured from this packet.
		s.firstSentTime = seg.xmitTime
	}
	if seg.xmitCount == 1 {
		if rtt := now.Sub(seg.xmitTime); rs.rtt < 0 || rtt < rs.rtt {
			rs.rtt = rtt
		}
	}
}

// rateMarkSACKed counts the packets newly selectively acknowledged by sb.
// Only segments that lie entirely inside the block count. The walk starts at
// the most recently sent segment, where new SACK blocks usually are, so it
// is short.
//
// +checklocks:s.ep.mu
func (s *sender) rateMarkSACKed(sb header.SACKBlock, now tcpip.MonotonicTime) {
	last := s.writeList.Back()
	if s.writeNext != nil {
		last = s.writeNext.Prev()
	}
	for seg := last; seg != nil; seg = seg.Prev() {
		if seg.sequenceNumber.LessThan(sb.Start) {
			break
		}
		if seg.xmitCount == 0 || seg.rateCounted {
			continue
		}
		end := seg.sequenceNumber.Add(seqnum.Size(seg.payloadSize()))
		if sb.End.LessThan(end) {
			continue
		}
		seg.rateCounted = true
		pc := s.pCount(seg, s.MaxPayloadSize)
		s.rateOnDelivered(seg, pc, now)
		// A selectively acknowledged packet has left the network. In
		// recovery SetPipe accounts for it; otherwise the sender used to
		// keep counting it as in flight until the cumulative ACK, which
		// (as that ACK skips SACKed segments) never uncounted it.
		if s.state == tcpip.Open || s.state == tcpip.Disorder {
			s.Outstanding = max(s.Outstanding-pc, 0)
		}
	}
}

// rateGen completes the sample for the ACK being processed.
//
// +checklocks:s.ep.mu
func (s *sender) rateGen(now tcpip.MonotonicTime) {
	rs := &s.rs
	if s.appLimited != 0 && s.delivered > s.appLimited {
		s.appLimited = 0
	}
	if rs.ackedSacked > 0 {
		s.deliveredTime = now
	}
	if rs.rtt > 0 && (s.rateMinRTT == 0 || rs.rtt < s.rateMinRTT) {
		s.rateMinRTT = rs.rtt
	}
	if !rs.hasPrior {
		rs.interval = -1
		rs.delivered = -1
		return
	}
	rs.delivered = int64(s.delivered - rs.priorDelivered)
	// The sample covers the longer of the send and ACK phases, so that
	// neither a burst of sends nor a burst of ACKs (ACK compression)
	// inflates it.
	rs.interval = max(rs.sendElapsed, now.Sub(rs.priorTime))
	// Shorter than a round trip cannot be a real rate.
	if s.rateMinRTT > 0 && rs.interval < s.rateMinRTT {
		rs.interval = -1
	}
}

// rateCheckAppLimited is called when the application writes. If, at that
// moment, all queued data was already sent, the window is not full and no
// loss is being repaired, the application (not the network) was what limited
// the sending rate, and rate samples until the data now in flight is
// delivered say so (Linux: tcp_rate_check_app_limited).
//
// +checklocks:s.ep.mu
func (s *sender) rateCheckAppLimited() {
	if s.writeNext == nil && s.Outstanding < s.SndCwnd && !s.inRecovery() {
		s.appLimited = max(s.delivered+uint64(s.Outstanding), 1)
	}
}

// paceGate reports whether the sender may transmit now. If it may not, it
// arms the pacing timer, which resumes sending.
//
// +checklocks:s.ep.mu
func (s *sender) paceGate() bool {
	if s.pacingRate <= 0 {
		return true
	}
	wait := s.paceNext.Sub(s.ep.stack.Clock().NowMonotonic()) - paceSlack
	if wait <= 0 {
		return true
	}
	if !s.paceTimer.enabled() {
		s.paceTimer.enable(wait)
	}
	return false
}

// paceCharge accounts for bytes just transmitted.
//
// +checklocks:s.ep.mu
func (s *sender) paceCharge(bytes int, now tcpip.MonotonicTime) {
	if s.pacingRate <= 0 || bytes <= 0 {
		return
	}
	// Unused time does not accumulate: after a pause, at most paceSlack
	// worth of data goes out at once.
	if floor := now.Add(-paceSlack); s.paceNext.Before(floor) {
		s.paceNext = floor
	}
	s.paceNext = s.paceNext.Add(time.Duration(float64(bytes) / s.pacingRate * float64(time.Second)))
}

// paceTimerExpired resumes sending that the pacer held back.
//
// +checklocks:s.ep.mu
// +checklocksexclude:s.rtt.rttMutex
func (s *sender) paceTimerExpired() tcpip.Error {
	if s.paceTimer.isUninitialized() || !s.paceTimer.checkExpiration() {
		return nil
	}
	// Resume what an ACK would have done: repairs first, then new data.
	if s.FastRecovery.Active && s.ep.SACKPermitted {
		if s.ep.tcpRecovery&tcpip.TCPRACKLossDetection != 0 {
			// RACK repairs only the segments it marked lost; new
			// data still goes out through sendData below.
			s.rc.DoRecovery(nil, false)
		} else if sr, ok := s.lr.(*sackRecovery); ok {
			// RFC 6675 recovery sends both repairs and new data.
			dataSent := sr.handleSACKRecovery(s.MaxPayloadSize, s.SndUna.Add(s.SndWnd))
			s.postXmit(dataSent, true /* shouldScheduleProbe */)
			return nil
		}
	}
	s.sendData()
	return nil
}
