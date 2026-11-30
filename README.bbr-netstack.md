# bbr-netstack: BBR and loss-recovery work for gVisor netstack

This branch is an experiment, not a proposed merge. It is the patched netstack
that the Diode media server ships in its Tailscale (tsnet) gateway, published
so others can test it.

- Base: `a6f909f08a72`, the gVisor that tailscale.com v1.104.7 pins.
- Only `pkg/tcpip/transport/tcp` changes. Reno and CUBIC behave as before
  unless noted; the BBR paths run only when the congestion control is `bbr`.

## What it adds

- `rate.go`: delivery rate sampling per ACK and transmit pacing, used only by
  a rate-based congestion control.
- `bbr.go`: BBR (v1 state machine, with the BBRv2/v3 Startup cwnd gain and
  loss-based Startup exit). Select it with
  `tcpip.CongestionControlOption("bbr")`.
- Sender hooks: BBR sees every ACK, including in recovery; no cwnd reset after
  idle with BBR; SACK information kept across an RTO with BBR.
- `sack_scoreboard.go`: the scoreboard cap goes from 100 blocks to 65536
  (affects every congestion control).
- Upstream fixes carried (non-test parts): gvisor/gvisor#16081, #15432, #17113.
- Later commits: SACK walk work done once per ACK, RACK loss scan stops at the
  first segment sent after RACK.xmit_ts (compare #17682), SACK blocks walked
  in ascending order and only in-window blocks (compare #17662), and ACK work
  batched per pass with BBR.

## Measurements

Real path, Ashburn VA server to a San Francisco home, about 80 ms, one TCP
connection through a tsnet gateway, Mbit/s. Measured with commit 678cd4f of
this branch (before the later SACK-walk and batching commits):

| Gateway sender | Per connection |
| --- | --- |
| netstack CUBIC (Tailscale default) | 11-19 |
| this branch, BBR | 117-208 |
| this branch, BBR with RACK | 203-243 |
| kernel TCP with BBR (kernel TUN) | 246-280 |

Lab (Linux netem, 80 ms, 300 Mbit/s bottleneck, BBR with RACK and GSO, 4 runs,
median Mbit/s, measured with commit 12ad746): 0% loss 257-265, 0.1% 198-250,
1% 151-183, against kernel BBR 265 / 266-277 / 250-276 on the same path. The
range in each cell is the 6 MiB and 16 MiB send buffer cases.

## Limits

- No unit tests for the BBR and rate-sampling code yet.
- Tested on Linux senders over one real path and one lab; not tested in runsc.
- The SACK cap value is a backstop, not a tuned bound.

Questions and results from other paths are welcome in issues on this fork.
