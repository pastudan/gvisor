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
	"math/rand"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
)

// TestSACKWalkMatchesScoreboard checks that a sequential walk answers exactly
// what IsSACKED and IsRangeLost answer, for random scoreboards (including
// sequence number wraparound) and random segment layouts.
func TestSACKWalkMatchesScoreboard(t *testing.T) {
	const smss = 1420
	rng := rand.New(rand.NewSource(1))
	var w sackWalk
	for iter := 0; iter < 3000; iter++ {
		// Start near the wrap point half of the time.
		base := seqnum.Value(rng.Uint32())
		if iter%2 == 0 {
			base = seqnum.Value(0xffffffff - uint32(rng.Intn(200*smss)))
		}
		s := NewSACKScoreboard(smss, base)
		span := 400 * smss
		for n := rng.Intn(60); n > 0; n-- {
			start := base.Add(seqnum.Size(rng.Intn(span)))
			s.Insert(header.SACKBlock{Start: start, End: start.Add(seqnum.Size(1 + rng.Intn(8*smss)))})
		}
		if rng.Intn(4) == 0 {
			s.Delete(base.Add(seqnum.Size(rng.Intn(span / 2))))
		}
		s.startWalk(&w)
		seq := base
		for seq.LessThan(base.Add(seqnum.Size(span + 10*smss))) {
			size := seqnum.Size(1 + rng.Intn(3*smss))
			r := header.SACKBlock{Start: seq, End: seq.Add(size)}
			gotSacked, gotLost := w.check(r)
			wantSacked := s.IsSACKED(r)
			if gotSacked != wantSacked {
				t.Fatalf("iter %d: check(%v) sacked = %v, IsSACKED = %v; scoreboard %v", iter, r, gotSacked, wantSacked, s)
			}
			if !wantSacked {
				if wantLost := s.IsRangeLost(r); gotLost != wantLost {
					t.Fatalf("iter %d: check(%v) lost = %v, IsRangeLost = %v; scoreboard %v", iter, r, gotLost, wantLost, s)
				}
			}
			// Mostly contiguous segments, sometimes a gap.
			seq = r.End
			if rng.Intn(10) == 0 {
				seq = seq.Add(seqnum.Size(rng.Intn(4 * smss)))
			}
		}
	}
}
