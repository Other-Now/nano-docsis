# Results

All numbers come from one laptop: WSL2 Ubuntu 24.04 with 4 vCPUs, g++ 13.3 `-O2`, loopback UDP, unless a section says otherwise. "Virtual time" means the `nd_sim` harness. It runs the same CMTS and CM code with no sockets, one 250 µs step at a time, and is deterministic for a given seed.

Common settings, unless a section says otherwise:
- minislot 25 µs and 32 B;
- MAP of 80 minislots (2 ms), sent 2 ms ahead;
- one 8-minislot initial-maintenance opportunity per MAP;
- request region of at least 16 minislots;
- T3 = 200 ms;
- data backoff [1,6].

Modems start with a random timing error of ±2000 (units of 6.25 µs/64) and a random power error of ±5 dB. They need one initial ranging plus at least one station ranging.

## 1. Registration time, 1000 modems (UDP)

```
./build/cmts --port 7000 --expect 1000 --rng-bo 6,10 --duration-s 60 --pcap run1000.pcap
4 x ./build/cm_sim --cmts 127.0.0.1:7000 --cms 250 --node N --seed 1
```

The raw output is in `udp/reg1000_*`.

| | value |
|---|---|
| all 1000 registered (CMTS: first node attached → 1000th REG-ACK) | **9.628 s** |
| per-node "all 250 registered" | 8.65 / 9.73 / 9.09 / 8.97 s |
| per-modem power-on → REG-ACK, p50 (per node) | 3.38 / 4.09 / 4.30 / 4.38 s |
| per-modem p99 / max | 8.0–8.8 s / 9.73 s |
| initial-maintenance bursts / collisions | 5,587 / 4,587 (exactly 1,000 succeeded) |
| contention REQ bursts / collisions | 2,752 / 752 |
| late, bad-slot, oversize, decode errors, UDP send errors | 0, 0, 0, 0, 0 |
| MAC re-inits (16 T3 timeouts) | 0 |

The virtual-time prediction for the same settings is 9.35 s (seed 1), 9.20 s (seed 2) and 9.39 s (seed 3).

## 2. Ranging backoff sweep (virtual time, 1000 modems, all powered on at t=0)

Source: `reg_sweep.jsonl`, from `tools/sweeps.sh`.

| Ranging Backoff [start,end] | all registered (seeds 1/2/3) | per-modem p50 | IM collisions | MAC re-inits |
|---|---|---|---|---|
| [0,4]  | 27.3 / 27.6 / 27.2 s | 16.1 s | 71k | 3,652 |
| [2,6]  | 95.5 / 79.6 / 77.1 s | 74.0 s | 252k | 14,369 |
| [4,8]  | 13.8 / 14.1 / 14.4 s | 10.5 s | 22k | 748 |
| [6,10] | **9.35 / 9.20 / 9.39 s** | 4.0 s | 5.0k | 0 |
| [8,12] | 18.9 / 17.9 / 14.5 s | 3.5 s | 2.6k | 0 |

This is the median of 3 seeds where a single value is shown.

How to read it: a modem that collides waits T3 (200 ms = 100 IM opportunities) and then backs off a uniform 0..2^w opportunities. The offered load is therefore about N_active / (100 + 2^w/2) bursts per opportunity.
- **[6,10]** starts near G≈1.6, close to the slotted-ALOHA optimum of 1, so it is fastest.
- **[8,12]** starts at G≈0.5. Collisions are fewest, but modems sit through windows of up to 4,096 opportunities (8 s), so the tail grows.
- **[0,4] and [2,6]** both run at G≈8, where almost every opportunity is a collision.

I have **not** explained why [2,6] is *worse* than [0,4] at that operating point.
- The MAC re-init after 16 retries is not the cause. With re-init disabled, it is still 67 s vs 24 s.
- Re-init does make it worse (95 s vs 67 s), because the window restarts at Ranging Backoff Start and re-floods the opportunities.
- My guess is synchronised retry waves in the transient, but I have not tested it.

## 3. Scheduler fairness (virtual time)

Setup: 100 modems. Ten are always backlogged: 5 send 1500 B frames (48 minislots per request) and 5 send 256 B frames (9 minislots). The other 90 send 128 B frames as Poisson traffic with a 100 ms mean gap. Traffic starts once all 100 are registered and runs for 20 s. Data PDUs carry a piggybacked request when more is queued. Source: `fairness_sweep.jsonl`, 3 seeds; the spread is under 0.005 in Jain.

| policy | Jain (10 backlogged) | bytes 1500 B : 256 B senders | light grant latency p50 / p99 | light access delay p50 / p99 | heavy grant p50 |
|---|---|---|---|---|---|
| FCFS                | 0.666 | 5.86 : 1 | 24 / 28 ms | 33 / 72 ms | 18 ms |
| DRR quantum 8       | 0.843 | 2.52 : 1 | 12 / 18 ms | 20 / 60 ms | 12 ms |
| **DRR quantum 16**  | **0.899** | **2.01 : 1** | 14 / 18 ms | 23 / 61 ms | 8 ms |
| DRR quantum 32      | 0.803 | 2.96 : 1 | 16 / 20 ms | 25 / 64 ms | 10 ms |
| DRR quantum 64      | 0.666 | 5.86 : 1 | 24 / 28 ms | 33 / 72 ms | 18 ms |

Definitions:
- **Grant latency:** from the moment the successful request was sent (contention REQ or piggyback) to the MAP carrying the grant.
- **Access delay:** from the frame being queued to it being granted. Grant times are in whole 2 ms MAPs.

Findings:
- **FCFS is per-packet round robin here.** Each modem has one outstanding request, so bytes follow packet size: 1500/256 ≈ 5.86.
- **DRR with quantum ≥ the largest request (48) is exactly FCFS.** Quantum 64 gives byte-identical results. A unit test, `fcfs_equals_drr_with_quantum_above_largest_request`, pins this down.
- **DRR plateaus at ~0.9.** A modem gets at most one packet per request–grant cycle (~14–24 ms), so the 256 B senders cannot use their share of the quantum. Real DOCSIS closes this gap with concatenation and queue-depth-based requests (3.1), neither of which is implemented here.

### UDP confirmation

A single node of 100 modems ran the same mix, except all 10 heavy modems send 1500 B. 15 s of traffic, DRR quantum 16. The raw output is in `udp/traffic_*`.

| policy | light grant p50 / p99 | light access p50 / p99 | heavy grant p50 / p99 |
|---|---|---|---|
| FCFS | 34.2 / 42.1 ms | 46.8 / 111.2 ms | 30.0 / 36.0 ms |
| DRR q16 | **16.0 / 22.1 ms** | **25.7 / 63.7 ms** | 29.9 / 37.9 ms |

Both runs had 0 late, 0 bad-slot and 0 decode errors.

## 4. Wireshark DOCSIS dissector

The check uses tshark 4.2.2 (`docsis` dissector). Script: `tools/wireshark_check.sh`; full output: `wireshark.txt`.

| capture | frames | malformed | expert errors | bad HCS |
|---|---|---|---|---|
| 1000-modem registration | 51,238 | 0 | 0 | 0 |
| traffic, FCFS | 50,463 | 0 | 0 | 0 |
| traffic, DRR | 57,375 | 0 | 0 | 0 |
| **total** | **159,076** | **0** | **0** | **0** |

The captures cover:
- MMM types 1, 2, 3, 4, 5, 14, 33, 44 and 45 (SYNC, UCD, MAP, RNG-REQ, RNG-RSP, REG-ACK, MDD, REG-REQ-MP, REG-RSP-MP);
- 41,822 REQ frames;
- 36,945 Packet PDUs, 18,414 of them with an EHDR Request element.

**Control:** a 12-frame capture with one bad HCS, one flipped TLV bit and one truncated REG-REQ-MP gives `malformed=1 expert_errors=2 bad_hcs=1`, so the check does detect problems. The flipped TLV bit is not flagged, because Wireshark does not verify the MMM CRC-32. The decoder here does verify it, and rejects that frame.

## 5. Fuzzing

The target is `fuzz/fuzz_codec.cpp`, built with clang 20, libFuzzer, ASan and UBSan. It checks one property: if `decode` accepts an input, then `decode(encode(x))` must equal x, and re-encoding must give the same bytes.

| run | execs | edges | features | corpus | crashes |
|---|---|---|---|---|---|
| checksums verified (production decoder), 45 s | 19.4 M | 647 | 804 | 30 | 0 |
| checksum bypass (`FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION`), 60 s | 12.3 M | 776 | 1,792 | 218 | 0 |
| checksum bypass, 600 s | FUZZ_EXECS | FUZZ_COV | FUZZ_FT | FUZZ_CORP | 0 |

## 6. Tests

`unit_tests` has 17 tests and 19,989 checks, all passing. It also passes under `-fsanitize=address,undefined`, where the run takes 22 s. The tests cover:
- CRC check values;
- round trip of every message;
- HCS byte order;
- rejection of every truncation of every message;
- detection of every single-bit flip of every message;
- semantic rejections: element count, backoff above 15, version, LLC, unknown type, message length, TLV overrun, wrong FC;
- MAP IE bit packing;
- the scheduler: FCFS head-of-line, DRR overtake, oversize refusal, re-request, drop;
- whole-system virtual-time runs: 50 modems clean, determinism, the backoff-collision relationship, the traffic phase, and FCFS ≡ DRR(q ≥ max).

## 7. Kubernetes (kind, GitHub Actions only)

This box has no Docker, so the kind job runs only in CI: [`.github/workflows/ci.yml`](../.github/workflows/ci.yml), job `kind-e2e`. It runs the CMTS as a Deployment with a UDP Service, and 4 `cm_sim` pods as an Indexed Job (250 modems each). See the CI run linked from the README for the numbers. None are quoted here until that run exists.
