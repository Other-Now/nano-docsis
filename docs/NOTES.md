# nano-docsis: study sheet

This is meant to be learnable in a day. Read in order: the DOCSIS basics, the code walk, the five stories, then the Q&A.

## 1. DOCSIS in ten minutes

- **The plant.** A cable network is a tree. One **CMTS** port feeds a fiber node, which feeds coax to hundreds of **CMs**.
  - **Downstream** (CMTS→CMs) is broadcast: every CM hears everything and filters by destination MAC.
  - **Upstream** (CMs→CMTS) is a shared medium. Two CMs transmitting at the same time collide, so upstream time must be scheduled.
- **Minislots.** The upstream is divided into minislots. Here a minislot is 25 µs, set by the UCD "minislot size" of 4 ticks × 6.25 µs. Every CM must agree on *when* minislot N is, so:
  - the CMTS sends **SYNC** (a 10.24 MHz timestamp);
  - each CM is **ranged**: told how much to advance its transmit timing to make up for its distance.
- **MAP.** The CMTS says who may transmit when, in a **MAP** message. Each MAP covers a range of minislots (here 2 ms) and is sent ahead of time. It is a list of 32-bit **Information Elements**: SID (14 bits) | IUC (4 bits) | offset (14 bits). The IUC says what the interval is for:
  - **IUC 3, Initial Maintenance:** broadcast contention, where new CMs send RNG-REQ.
  - **IUC 4, Station Maintenance:** a unicast ranging slot for one SID.
  - **IUC 1, Request:** broadcast contention, where CMs send 6-byte REQ frames asking for bandwidth.
  - **IUC 5/6, data grant:** unicast, to one SID. A zero-length grant (after the Null IE) means **grant pending**: "I have your request, wait".
  - **IUC 7, Null IE:** ends the list. Its offset is the MAP length.
  - **Ack Time:** "I've processed everything up to minislot X". A CM whose REQ was before X and who sees neither a grant nor a pending grant concludes that it **collided**.
- **Contention resolution** uses truncated binary exponential backoff. The MAP carries `Ranging Backoff Start/End` and `Data Backoff Start/End` as powers of two. The CM picks a random k in [0, 2^w) and skips k opportunities. On each failure, w goes up by 1, up to End. After 16 retries, the CM gives up (and for ranging, re-initializes the MAC).
- **Bringing a CM up:**
  1. Lock onto downstream and wait for SYNC + UCD (upstream parameters) + MDD (which channels exist).
  2. **Initial ranging:** send RNG-REQ with SID 0 in an IM slot, after backoff. Wait T3 (200 ms) for a RNG-RSP addressed to its MAC.
  3. The RNG-RSP assigns a **temporary SID**, timing and power adjustments, and status *continue*.
  4. **Station ranging:** the CMTS gives a unicast IUC 4 slot. The CM sends RNG-REQ(SID), and repeats until status is *success*.
  5. (A real CM now does DHCP, ToD and the TFTP config file. Not emulated here.)
  6. **Registration:** the CM sends REG-REQ-MP (config TLVs plus modem capabilities). It needs a data grant for that, so it first sends a REQ. The CMTS answers with REG-RSP-MP, and the CM sends REG-ACK. The CM is now operational.
- **Requesting bandwidth.** A CM requests in minislots, either with a contention REQ frame or **piggybacked** inside a data frame's extended header (EHDR type 1: minislots + SID). Piggybacking needs no contention, so a backlogged CM keeps requesting for free.
- **Frame format:**
  - MAC header: FC (type/parm/EHDR_ON) | MAC_PARM | LEN (or SID for REQ) | [EHDR] | **HCS**. The HCS is CRC-CCITT per X.25, *sent low byte first*.
  - MAC management messages add DA | SA | msg-len | LLC (DSAP 0, SSAP 0, control 0x03) | version | type | reserved | body | CRC-32.
  - Message type and version are a pair: MAP is 3/1, REG-REQ-MP is 44/4, MDD is 33/4, REG-ACK is 14/2.

## 2. Code walk (≈2,400 lines of C++, plus ≈300 of tests)

| File | What to know |
|---|---|
| `include/docsis/bytes.hpp` | `Reader`: every read is bounds-checked and sticky-fails. That is why the fuzzer finds no OOB. |
| `src/mmm.cpp` | `encode()` per message plus one strict `decode()`. Decode checks, in order: HCS → LEN → EHDR rules → CRC-32 → msg length → LLC → FC matches type → body → version. TLV walking is `walk_tlvs`. |
| `src/scheduler.cpp` | FCFS: strict FIFO, the head blocks. DRR: add the quantum once per turn; serve when deficit ≥ request; if it doesn't fit in this MAP, keep the turn. Refuses requests bigger than any MAP could hold. |
| `src/cmts.cpp` | `build_map`: IM → up to 8 station-maintenance slots → scheduler grants → request region fills the rest → Null → grant-pending IEs. `on_burst`: validate the slot against the issued MAPs, drop late or oversize bursts, queue contention bursts per opportunity. `resolve_contention`: once an opportunity is past the late window, exactly 1 burst means process it and ≥2 means a collision; then set Ack Time. `range`: initial → continue + schedule SM; SM within tolerance → success. |
| `src/cm.cpp` | `on_map` is the heart: IM backoff counting, answering IUC 4, then the request engine (grants → collision inference from Ack Time → start contention → pick a REQ slot). `transmit` attaches a piggyback when more is queued. `tick` handles timers (T3, T6, piggyback timeout) and traffic generation. |
| `src/sim.cpp` | The virtual-time loop. Bytes go through encode/decode on every hop, so the codec is exercised exactly as on the wire. |
| `apps/cmts_main.cpp`, `apps/cm_sim_main.cpp` | The same cores over UDP. Each datagram is a 16-byte shim plus one MAC frame. |

Why pure cores with `on_*` and `tick(now)`?
- One implementation runs in deterministic virtual time (tests, sweeps) and over UDP (the real-time run, kind).
- No mocks are needed.
- Seeded runs are byte-for-byte reproducible, and there is a test for that.

## 3. The stories (each one actually happened)

1. **Wireshark caught my HCS byte order.**
   - What happened: I wrote the CRC big-endian, and tshark said "Bad checksum [should be 0x9e05]" on every frame. My round-trip test passed, because encoder and decoder shared the bug.
   - Why: X.25 transmits the FCS low-order byte first. The spec just says "as defined in X.25".
   - Lesson: self-consistency tests can't catch shared misreadings of a spec; an independent implementation can.
2. **A head-of-line deadlock on the upstream.**
   - What happened: at 16 B per minislot, a 1500 B frame needs 96 minislots, but a 2 ms MAP had only ~56 for data. The scheduler kept that request at the head forever (FCFS blocks; DRR "keeps the turn"). 57 of 100 modems never finished registering, because their REG-REQ-MP sat behind it.
   - Fix: realistic minislot capacity, plus refusing any request larger than a MAP can ever hold.
   - Real-world parallel: DOCSIS limits burst sizes with UCD max-burst and supports fragmentation for exactly this.
3. **Registration time is a slotted-ALOHA problem.**
   - What happened: 1000 modems take 9.3 s with ranging backoff [6,10], 14 s with [4,8], 27 s with [0,4], and 77–95 s with [2,6].
   - Model: retries come every T3 + backoff, so the load is about N/(100 + 2^w/2) per opportunity. [6,10] puts the plant near G≈1, the ALOHA optimum.
   - What I don't know: why [2,6] is worse than [0,4]. Resets aren't the cause (I tested by disabling them).
   - Operator takeaway: after a power outage the whole node re-ranges at once, so Ranging Backoff is the knob that matters.
4. **Fairness: DRR helps, but the request loop caps it.**
   - FCFS gives backlogged 1500 B vs 256 B senders a 5.9:1 byte split (Jain 0.67). DRR with quantum 16 gives 2.0:1 (Jain 0.90) and halves light-modem grant latency (24 → 14 ms in virtual time, 34 → 16 ms over UDP).
   - Quantum ≥ the largest request (64) makes DRR identical to FCFS, and a test pins that.
   - Why not 1.0: each modem has one outstanding request, so it gets one packet per ~15–25 ms cycle. Fixing that needs concatenation or queue-depth requests.
   - I also wrote a unit test claiming DRR equalizes two flows. It was false, because with two flows the loop never binds.
5. **The fuzzer hit the checksum wall.**
   - What happened: 19M execs but 647 edges, because random inputs never pass HCS + CRC-32.
   - Fix: `FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION` skips verification in fuzz builds only, and the edge count went up (see SUMMARY).
   - Property checked: decode → encode → decode is identity.
   - Result: 0 crashes. Honest framing: the hand-written truncation and bit-flip tests already covered the obvious failure modes.

## 4. Likely questions

- **Why UDP and a shim instead of raw Ethernet?** It runs unprivileged in a container, and the shim gives the CMTS what the PHY would: burst slot, and timing and power error. Without that, collisions and ranging can't be emulated.
- **How does the CMTS detect a collision?** It buffers contention bursts by opportunity start slot. Once the opportunity plus a 4 ms late window has passed, more than one burst means all are discarded and counted. In real life, the bursts would corrupt each other on the wire.
- **How does a CM know it collided?** By MAP Ack Time: if Ack Time ≥ its REQ slot and the MAP has neither a grant nor a grant-pending IE for its SID, it assumes a collision.
- **Why does the initial RNG-RSP always say "continue"?** A real CMTS always follows initial ranging with unicast station maintenance to fine-tune. "Success" is only given in SM, when the residual error is within ±32 units (~3 µs) and ±1 dB.
- **What would change for DOCSIS 3.1?** OFDMA upstream (UCD type 51, MAP v5, probes), queue-depth-based requests instead of REQ frames, B-INIT-RNG-REQ or O-INIT-RNG-REQ, and multiple channels with bonding.
- **Why DRR rather than WFQ or strict priority?** DRR is O(1) per grant, easy to reason about, and fair in bytes for backlogged flows. Real CMTSes layer QoS classes on top (UGS for voice, rtPS, BE). Here every modem is best effort on one SID.
- **What's the CMTS's per-MAP cost?** Station-maintenance selection scans all CM records (fine at 1000). Slot validation scans the last ≤64 issued MAPs. At 1000 modems the CMTS is far from CPU-bound: one process keeps up with 500 MAPs/s fanned out to 4 nodes, with 0 late bursts.
- **How is it tested?** Five layers:
  - unit tests (CRC vectors, round trip, every truncation, every bit flip, semantic rejections);
  - whole-system virtual-time tests, including a determinism test;
  - Wireshark as an independent decoder;
  - libFuzzer with a round-trip property;
  - ASan + UBSan on all of the above.
- **Kubernetes?** The CMTS is a Deployment behind a UDP Service. The modems are an Indexed Job, where `JOB_COMPLETION_INDEX` becomes the node ID and so gives unique MACs. Each pod exits 0 when all its modems register, so `kubectl wait --for=condition=complete` is the pass criterion. It runs on kind in GitHub Actions only, because there is no Docker on the dev laptop.

## 5. Limits to state up front

- There is no PHY.
- One channel each way.
- No DHCP, TFTP, BPI+, service flows or QoS classes.
- No concatenation or fragmentation.
- Spec subset: MULPI I12 (2017), 3.0-style messages.
- All numbers are from a 4-vCPU WSL2 laptop over loopback.
