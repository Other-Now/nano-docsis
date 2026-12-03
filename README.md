# nano-docsis

A DOCSIS MAC-layer emulator in C++20. It has one CMTS and up to thousands of simulated cable modems (CMs). They exchange real DOCSIS MAC frames over UDP. Wireshark's DOCSIS dissector decodes every frame without errors.

What it implements (MULPI v3.1, the DOCSIS 3.0-style single-channel subset):

| Piece | Where |
|---|---|
| MAC header + HCS (CRC-CCITT/X.25), MMM header (LLC, type, version), CRC-32 | [src/mmm.cpp](src/mmm.cpp) |
| Codecs: SYNC, UCD (type 2), MAP v1, MDD, RNG-REQ, RNG-RSP, REG-REQ-MP, REG-RSP-MP, REG-ACK, REQ frame, Packet PDU + EHDR piggyback request | [include/docsis/mmm.hpp](include/docsis/mmm.hpp) |
| CM state machine: wait for SYNC/UCD/MDD → initial ranging (broadcast IM, truncated binary exponential backoff, T3) → station ranging → REG-REQ-MP → REG-RSP-MP → REG-ACK | [src/cm.cpp](src/cm.cpp) |
| CM request engine: contention REQ with data backoff, collision inference from MAP Ack Time, grant-pending IEs, piggybacked requests | [src/cm.cpp](src/cm.cpp) |
| CMTS: MAP builder (IM, station maintenance, grants, request region, Null IE, grant-pending), contention resolution (≥2 bursts in one opportunity = collision), ranging, registration | [src/cmts.cpp](src/cmts.cpp) |
| Upstream scheduler: FCFS vs deficit round robin | [src/scheduler.cpp](src/scheduler.cpp) |
| UDP binaries: `cmts`, `cm_sim` (one process = one optical node with N modems) | [apps/](apps/) |
| Virtual-time harness: the same cores with no sockets, deterministic per seed; used for tests and sweeps | [src/sim.cpp](src/sim.cpp) |
| Kubernetes: CMTS Deployment + UDP Service, modems as an Indexed Job, run on kind in CI | [deploy/](deploy/), [tools/kind_e2e.sh](tools/kind_e2e.sh) |

## The emulated PHY

Each UDP datagram is a 16-byte shim followed by exactly one DOCSIS MAC frame ([include/docsis/shim.hpp](include/docsis/shim.hpp)). The shim carries the information a real RF PHY hands the MAC:
- the minislot an upstream burst occupied;
- the burst's residual timing and power error.

With that, the CMTS can:
- **detect collisions.** Two bursts in the same contention opportunity destroy each other.
- **reject bursts** that land in slots nobody was granted, or that arrive after the slot plus a tolerance.
- **range modems.** RNG-RSP carries Timing Adjust = −error and Power Adjust = −error.

Downstream frames go once to each node, because the downstream is a broadcast medium. Each node demultiplexes by destination MAC.

The timebase is 25 µs minislots (UCD minislot size = 4 ticks of 6.25 µs). Each MAP covers 2 ms (80 minislots) and is sent one MAP-length ahead. A minislot carries 32 bytes.

## Results

Full tables and the commands that produce them: [results/SUMMARY.md](results/SUMMARY.md).

- **Registration, 1000 modems on Kubernetes (kind, GitHub Actions):** the CMTS pod plus 4 node pods × 250 modems. All 1000 were registered **9.35 s** after power-on, with 0 MAC re-inits.
- **Registration, 1000 modems over UDP:** 4 `cm_sim` processes × 250 modems, all powered on at once, all 1000 registered in **9.63 s**. Per-modem p50 is 3.4–4.4 s and max 9.7 s. 4,587 initial-ranging collisions, 0 late bursts, 0 bad-slot bursts, 0 decode errors. The virtual-time model predicts 9.35 s for the same settings.
- **Ranging backoff matters more than anything else.** The time to register 1000 modems is U-shaped in the Ranging Backoff window:

  | Backoff | Time |
  |---|---|
  | [0,4] | 27 s |
  | [2,6] | 77–95 s |
  | [4,8] | 14 s |
  | [6,10] | 9.2–9.4 s |
  | [8,12] | 14–19 s |

  With small windows, T3 (200 ms = 100 opportunities), not the window, sets the retry rate. The plant then sits at ~8 transmissions per opportunity.
- **Scheduler fairness (virtual time):** 10 backlogged modems (5 sending 1500 B packets, 5 sending 256 B) and 90 light modems.

  | Policy | Jain index | 1500 B : 256 B bytes | Light-modem grant latency p50 |
  |---|---|---|---|
  | FCFS | 0.67 | 5.9 : 1 | 24 ms |
  | DRR, quantum 16 minislots | 0.90 | 2.0 : 1 | 14 ms |

  Over UDP, light-modem grant latency p50 falls from 34 ms to 16 ms.
- **Wireshark:** 159,076 frames from three captures (registration plus two traffic runs) through tshark 4.2.2's DOCSIS dissector. **0 malformed, 0 expert errors, 0 bad HCS.** That covers all 9 MMM types, REQ frames, Packet PDUs and EHDR piggyback requests. A planted-corruption control capture confirms the check catches bad HCS and truncation.
- **Fuzzing:** a libFuzzer + ASan + UBSan target on the decoder checks a round-trip property: decode → encode → decode must be equal. 118.4M executions in 10 minutes, 0 crashes.
- **Tests:** 17 unit and integration tests (~20k checks), also run under ASan + UBSan.

### Things that went wrong, and what found them

1. **HCS byte order.** The first build wrote the HCS big-endian. Wireshark flagged every frame: "Bad checksum [should be 0x9e05]". An X.25 FCS is transmitted low byte first, and the spec only says "CRC-CCITT as defined in X.25". My own round-trip test passed, because encoder and decoder shared the mistake.
2. **Head-of-line deadlock.** With 16 B per minislot, a 1500 B frame needs 96 minislots, but a 2 ms MAP has only ~56 for data. The scheduler kept that request at the head forever (FCFS blocks behind it; DRR keeps its turn), and 57 of 100 modems never finished registering. The fix has two parts:
   - a realistic 32 B per minislot;
   - the scheduler now refuses any request larger than one MAP could ever hold. It is counted, and a unit test covers it.
3. **The fuzzer was stuck at the checksum wall.** 19M executions produced only 647 edges and a 30-input corpus: random mutations never carry a valid HCS + CRC-32. Building with `FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION` skips checksum verification in fuzz builds only. The same 1-minute budget then reached 776 edges, 1,792 features and 218 corpus inputs.
4. **My DRR unit test asserted something false.** With two SIDs and one outstanding request each, DRR and FCFS give the same long-run byte split: DRR is work-conserving and the small flow cannot use more. The fairness gain only appears when the request–grant loop binds, which needs many SIDs. The test now checks the real mechanism instead: small requests overtake an earlier big one.

## Build and run

Linux (WSL works). Needs g++ ≥ 11 and CMake.

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j
./build/unit_tests

# 1000 modems over UDP: one CMTS, four nodes of 250
./build/cmts --port 7000 --expect 1000 --rng-bo 6,10 --duration-s 40 --pcap reg.pcap > cmts.json &
for n in 1 2 3 4; do ./build/cm_sim --cmts 127.0.0.1:7000 --cms 250 --node $n & done; wait

# Wireshark dissector check
TSHARK=tshark bash tools/wireshark_check.sh reg.pcap

# virtual-time sweeps (deterministic)
SIM=./build/nd_sim bash tools/sweeps.sh

# Kubernetes (needs docker + kind): CMTS Deployment + 4-pod Indexed Job
bash tools/kind_e2e.sh
```

CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs four things:
- the unit tests, plain and under ASan + UBSan;
- the 1000-modem UDP run and the traffic runs, each followed by the tshark check;
- 120 s of fuzzing;
- the kind end-to-end run.

## What this is not

- **No PHY.** No RF, no SC-QAM or OFDM(A), no FEC; "collision" means two bursts in the same minislot. Timing and power errors are numbers in the shim.
- **One downstream and one upstream channel.** No channel bonding, no MDD-driven channel selection, no DBC/DCC, no OFDMA (MAP v5).
- **No DHCP, ToD, TFTP config file, CMTS MIC or BPI+.** After ranging, a CM sends a built-in REG-REQ-MP. No service flows or QoS classes beyond a single SID per modem.
- **No concatenation, fragmentation or queue-depth requests.** That is why a modem gets one packet per request–grant cycle. It is also why DRR plateaus at a Jain index of ~0.9.
- **Where the numbers come from.** All local numbers come from one laptop: WSL2, 4 vCPUs, loopback UDP. The kind numbers come only from GitHub Actions (run 47113179371).

The spec, CM-SP-MULPIv3.1-I12, is available from CableLabs. It is not included here.
