# eLISC Secure Radio Datalink — Wiring Reference

## What you need (per node)
| Part | Quantity |
|------|----------|
| Microcontroller (3×3 or larger) | 1 |
| Radio Transmitter | 1 |
| Radio Receiver | 1 |
| 1×1 Monitor | 1 |
| Number Input (dial/keypad) | 3 (ID, Key, Target) |

---

## Microcontroller Composite Layout

### Inputs
| Slot | Source | Purpose |
|------|--------|---------|
| n[1] | Number Input | **Node ID** — unique per node (1–253) |
| n[2] | Number Input | **Shared Secret Key** — identical on both nodes |
| n[3] | Number Input | **Target Node ID** — `0` = accept any peer |
| n[4–12] | Your logic | TX data payload (9 values) |
| n[13–27] | Radio Receiver → composite out | Incoming radio packet |
| b[1] | Button / logic | Send trigger (rising edge transmits) |
| b[2] | Button | Reset (drops link, re-beacons) |

### Outputs
| Slot | Destination | Purpose |
|------|-------------|---------|
| n[1–15] | Radio Transmitter ← composite in | Outgoing radio packet |
| n[16–24] | Your logic | Received data payload (9 values) |
| b[1] | Indicator / logic | **Connected** — high while link is up |
| b[2] | Indicator / logic | **Data Received** — 1-tick pulse on new data |

---

## Radio Setup
- Set **both** radios (TX and RX on each node) to the **same frequency**.
- Frequency choice doesn't matter for protocol security — the shared secret handles that.

---

## Status Display Colours

| Colour | Label | Meaning |
|--------|-------|---------|
| Dark grey | `OFF` | Node ID not configured yet |
| Yellow | `BCN` | Broadcasting beacon, waiting for peer |
| Orange | `HSK` | Handshake in progress |
| Green | `CON` | Connected and idle |
| Cyan blink | `RX!` | Receiving a data packet |
| Orange blink | `TX!` | Transmitting a data packet |
| Orange | `RST` | Resetting (b[2] held high) |
| Red | `DIS` | Peer sent disconnect |
| Red | `TO!` | Timeout — no packets for 10 s, reconnecting |

---

## Protocol Overview

```
Node A (initiator)          Node B (responder)
      │                           │
      │──── BEACON ──────────────>│  broadcast every 0.5 s
      │                           │
      │<─── HELLO (token_B) ──────│  B picks a random token
      │                           │
      │  session_key = lcg(secret + token_B)
      │                           │
      │──── ACK ─────────────────>│  confirms session key
      │                           │  (B derives same key)
      │                           │
      │<══ DATA (encrypted) ══════│  payload XOR-shifted
      │══ DATA (encrypted) ══════>│  with keystream from
      │         ...               │  session_key + seq_num
```

- **Anti-replay**: sequence numbers are monotonically increasing; old packets are dropped.
- **Keepalive**: if no valid packet arrives for 10 s the node drops back to beaconing.
- **Re-keying**: every reset generates a new session key.

---

## Quick Start (two nodes, Node A → Node B)

1. Node A: ID = `1`, Secret = `12345`, Target = `2`
2. Node B: ID = `2`, Secret = `12345`, Target = `0` (accept any)
3. Power both on — they will auto-connect within ~1 second.
4. Wire data values into A's `n[4–12]`, pulse `b[1]` to send.
5. Read received data from B's `n[16–24]`.
