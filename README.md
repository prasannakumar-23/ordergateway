# ordergateway

A small C++17 order-entry gateway: it accepts FIX 4.2 sessions over TCP, enforces sequence numbers and
pre-trade risk limits, forwards accepted orders to a mock exchange and reports back with execution reports.
It is the sending side of a trading platform; its sibling project `feedhandler` is the receiving side.

```
client ──FIX 4.2 / TCP──▶ Session (logon, seq numbers, heartbeat, resend)
                              │
                              ▼
                          Gateway ──▶ RiskEngine ──▶ MockExchange
                              │  (validate)  (limits)     (acks, fills, cancels)
                              ▼
                       ExecutionReport / OrderCancelReject / Reject
```

| Piece | File | What it shows |
|---|---|---|
| FIX parser and builder | `include/fix.h` | strict framing, BodyLength and CheckSum validation, no allocation, fixed-buffer builder |
| Session layer | `include/session.h` | logon, heartbeat and TestRequest timing, gap detection, ResendRequest served from a ring of sent messages, PossDup replays, GapFill |
| Pre-trade risk | `include/risk.h` | unknown symbol, quantity, notional, price band, duplicate ClOrdID, open-order cap, token-bucket rate limit |
| Gateway | `include/gateway.h` | NewOrderSingle and cancel handling, field validation, per-order state |
| Mock exchange | `include/mock_exchange.h` | deterministic acks, fills at a reference price, partial fills, cancel and too-late cancel |
| TCP server | `include/server.h` | poll() loop, non-blocking sockets, per-connection output buffering |

## Build and run
```
make && make check            # 2,529 checks
make asan && make tsan        # tests under AddressSanitizer+UBSan and ThreadSanitizer
make fuzz-asan                # mutation fuzzer under sanitizers
./gateway_server --console    # listens on 9878; type "move AAA 98.5" to move a reference price
./fix_client                  # scripted session against it, prints both directions
```

## What is tested
* Wire layer: round trips, every strict prefix reports "incomplete", each error class, and the property that
  flipping any single bit of a valid message is always detected (checked exhaustively on several messages).
* Parsing and building perform zero heap allocations (measured over 100,000 iterations by overriding `operator new`).
* Session: logon validation, too-low and too-high sequence numbers, PossDup replays, serving a resend (including
  ranges that end in administrative messages), gap fill and reset, heartbeat and TestRequest timing, corrupt frames,
  byte-at-a-time delivery.
* Risk limits at their exact boundaries (exactly 5% from the reference is allowed, 5.0001% is not).
* TCP end to end: two sessions reusing the same ClOrdID, a 50-order burst in one write, a garbage client that must
  not disturb others.
* Fuzzing (`tests/fuzz.cpp`): mutated messages at the parser, and whole sessions fed corrupted, gapped and
  re-chunked streams. Invariants: every byte the gateway emits is a valid FIX message, outbound sequence numbers
  are consecutive, inbound sequence never moves backwards, the risk engine's open-order count equals the
  gateway's tracked open orders.
* Mutation check of the tests: 19 deliberate bugs were injected one at a time. All 19 are caught; the first
  run missed one (a gap-fill range ending in administrative messages) and a test was added.

## Bugs the fuzzer and sanitizers found in the first version
1. The parser accepted a message in which the checksum field overlapped another field's value.
2. A TestRequest without a TestReqID made the session echo a Heartbeat containing an empty field, which is invalid FIX.
3. (ASan) The server read past its poll array when a connection was accepted during the same loop iteration.
4. (TSan) The connection count was read from another thread without synchronisation.
Each has a regression test.

## Design choices and limits
* Time is passed in, never read from a clock, so heartbeat and timeout behaviour is deterministic in tests.
* Logon must carry MsgSeqNum 1; sequence numbers are not persisted across restarts; one ResendRequest is
  outstanding at a time; messages received during a gap are dropped and refilled by the replay.
* The venue is a stand-in, not a matching engine: no order book or price-time priority. Orders left open when a
  client disconnects stay open (no cancel-on-disconnect).
* No TLS, no authentication beyond an allow-list of CompIDs, one reference price per symbol.
* The risk checks are simple limits. They are not a substitute for a firm's real pre-trade controls.

MIT licence.
