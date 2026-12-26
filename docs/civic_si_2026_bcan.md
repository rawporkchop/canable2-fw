# CAN bus reverse-engineering notes

Read-only captures made with `canable_safe_sniffer.py` on the CANable 2.0 running
`42d5066-silentfix-RO`. Every session was verified as `MODE=SILENT RO=1 HW=MON`,
so the adapter never ACKs or transmits.

## Goals

Signals to identify (others, such as hazards and horn, are out of scope):

| Target | Status | Best candidate |
|---|---|---|
| **Lock state, per door** | **Found** | Driver `0x12F83130` b0 (`04` locked / `08` unlocked). Passenger `0x12F83230` b0 (`00`/`08`). Rear-left `0x12F84118` b0, rear-right `0x12F84218` b0 (`00`/`80`). All four doors confirmed individually (S4–S8) |
| Lock command | Found | `0x0EF81218` = `01 00` (fob). `0x0EF82018` = `80`/`88` 600 ms pulse (all doors) |
| Unlock command | Found | `0x0EF81218` = `04 20` (fob 1st press: driver), `02 20` (fob 2nd press: all). `0x0EF82018` = `40` 600 ms pulse on unlock-all |
| Security (alarm) state | Bonus | `0x12F81018` byte1: `00` disarmed / `80` arming / `40` armed |
| **Door open / closed (per door)** | **Found (all 4 doors)** | Bit7 = driver, bit6 = passenger, bit5 = rear-left, bit4 = rear-right. Left-side bits in `0x12F83018` b0, right-side bits in `0x12F84018` b0. Trunk: TBD |
| **Power mode** | **Found** | `0x0EF88318` byte3: `00` = OFF, `07` = ACC, `08` = ON (engine off), `0A` = cranking, `09` = engine running |
| **Accessory on** | **Found** | Power mode ∈ {`07`, `08`, `09`}. (`0x0EF82318` b0.7 is **not** accessory power: it stays off with the engine running, see S14) |
| **Ignition on** | **Found** | Power mode ∈ {`08`, `0A`, `09`}, or `0x12F89018` byte3 bit2 (`0x04`). Set in ON, cranking and running |
| Engine RPM | Bonus | `0x12F85050` bytes 1–2, big-endian, in rpm (10 Hz) |

## Setup

| Item | Value |
|---|---|
| Vehicle | 2026 Honda Civic Si |
| Connection point | Direct tap on the **B-CAN (body) bus wires**, bypassing the OBD-II gateway. These are the same wires the **Karr security system** taps into |
| Other nodes of note | Karr aftermarket security module is on this bus. Some IDs or traffic may come from it rather than from Honda modules |
| CANable termination | Must be **OFF** on the car. The bus already has its own termination, and adding 120 Ω changes the bus load |
| Bitrate | 125 kbit/s (`S4`) |
| ID format | 29-bit extended (fits a Honda body/comfort CAN bus) |
| Background traffic | Awake: ~410–420 frames/s, ~102–118 IDs. Asleep: 0 frames/s, so the bus sleeps when the car is left alone (see S2) |
| Adapter firmware | `42d5066-silentfix-RO` (github.com/rawporkchop/canable2-fw) |

### How to read the sniffer output

The sniffer learns which bits change on their own during the baseline period
(the "notch"). After that it prints only frames where a bit that stayed quiet
during the baseline changes. In the output:

- **Bytes are numbered 0–7.**
- **Bits are numbered 0–7**, with 0 as the least significant (`0x01`) and 7 as
  the most significant (`0x80`).
- **`A->B`** shows the full byte value before and after. Only the listed bits
  are new. Other bits in that byte may also have changed, but they were already
  noisy during the baseline, so they aren't listed.

---

## Door open bitmap

The two door-ajar IDs share one bit layout. ORing them gives a single door mask:

```
door_mask = byte0(0x12F83018) | byte0(0x12F84018)

  bit7 0x80  driver (front-left)      from 0x12F83018
  bit6 0x40  passenger (front-right)  from 0x12F84018
  bit5 0x20  rear-left                from 0x12F83018
  bit4 0x10  rear-right               from 0x12F84018
  bit3..0    unused so far (trunk? hood?)

door_mask == 0x00  ->  all doors closed
```

## Signal summary (current best understanding)

Times are measured from the rising edge of `0x0EF82018` byte0 bit7 ("t0").

| ID | Byte.bit | Meaning (hypothesis) | Duration | Confidence | Evidence |
|---|---|---|---|---|---|
| **`0x12F83130`** | **byte0** | **Driver door lock state (level).** `0x04` = locked, `0x08` = unlocked (`0x00` for ~5 ms while locking). Changes ~120 ms after the fob command and holds | Level | High | S4, S5 |
| **`0x12F83230`** | **byte0** (1-byte frame) | **Front passenger door lock state.** `0x00` = locked, `0x08` = unlocked | Level | High | S5, S8 (6/6 knob moves) |
| **`0x12F84118`** | **byte0** | **Rear LEFT door lock state.** `0x00` = locked, `0x80` = unlocked | Level | High | S5, S6 (8/8 knob moves) |
| **`0x12F84218`** | **byte0** | **Rear RIGHT door lock state.** `0x00` = locked, `0x80` = unlocked | Level | High | S5, S7 (6/6 knob moves) |
| **`0x12F83018`** | **byte0**, 1-byte frame | **Left-side door open (ajar) bits.** Bit7 `0x80` = **driver** open (S9 3/3). Bit5 `0x20` = **rear-left** open (S6, S10 3/3). `0x00` = both closed | Level | High | S6, S9, S10 |
| **`0x12F84018`** | **byte0**, 1-byte frame | **Right-side door open (ajar) bits.** Bit6 `0x40` = **passenger** open (S12 3/3). Bit4 `0x10` = **rear-right** open (S11 3/3). `0x00` = both closed | Level | High | S11, S12 |
| `0x12F85450` | byte6 high nibble | **Driver door only** (no change for rear-left, S10). Changes on every driver-door edge: `1x` before the first open, then `2x` = open, `3x` = closed. Maybe a door-event state in another module | Level | Low | S9 |
| `0x12F83130` | byte0 bit4 (`0x10`) | Momentary "locking" flag. Set for ~120 ms when locking an already-locked car from the interior switch | ~120 ms | Medium | S1 |
| `0x12F83130` | byte6 / byte7 | **byte6 = rolling counter** (+1 per frame, ~0.3 s period). **byte7 = checksum: all 8 bytes sum to `0x00` mod 256.** 35 of 80 IDs use the same checksum | – | High | S4 (all frames) |
| **`0x0EF81218`** | byte0–1 | **Fob command, sent only on events.** `04 20` = unlock (1st press, driver), `02 20` = unlock (2nd press, all doors), `01 00` = lock | Event | High | S3, S4, S5 |
| **`0x12F81018`** | **byte1** | **Security system state (level).** `0x40` = armed, `0x00` = disarmed (at unlock), `0x80` = arming (at lock). Goes `80 → 40` ~10 s after lock | Level | Medium–high | S3, S4 |
| `0x12F99150` | byte2 bit7 (`0x80`) | **Red security LED on the dash** (blinks 1 s on / 1 s off after lock) | 1 Hz | Medium | S4 |
| **`0x0EF88318`** | **byte3** | **Power mode.** `00` = OFF, `07` = ACC, `08` = ON (engine off), `0A` = cranking (~1.6–1.8 s), `09` = engine running. ON/running → OFF passes through `07` for ~180–260 ms | Level | High | S13 3/3, S14 3/3 |
| **`0x12F85050`** | **bytes 1–2** (BE u16) | **Engine RPM**, in rpm with no scaling. 10 Hz. `0` with the engine off | 10 Hz | High | S14 |
| `0x12F89018` | byte3 bit2 (`0x04`) | **Ignition on** (ON, cranking, running; not ACC) | Level | High | S13, S14 |
| `0x0EF82318` | byte0 bit7 (`0x80`) | Set in **ACC and ON with the engine off only.** Never set with the engine running, even though accessories work. So **not** the accessory relay. Maybe a "power on, engine off" auto-off timer flag. Byte0 bit0 = `1` always | Level | Medium | S13, S14 |
| `0x12F84430` | byte0 bits 7,6 | `0x21` before the first ON, `0xA1` while ON, `0xE1` after OFF. Some ignition-history state | Level | Low | S13 |
| `0x0EF82018` | byte0 bit6 (`0x40`) | **Unlock-all actuator drive** (passenger + rears). Not sent for the driver-only unlock | 600 ms | High | S5 |
| `0x0EF82018` | byte0 bit7 (`0x80`) | **Door-lock actuator drive / lock command.** Seen on every press, whatever the source. Matches the observed lock motor run of ~0.6–0.7 s | 600 ms, fixed | High | S1 4/4, S2 4/4, timed by hand |
| `0x0EF82018` | byte0 bit3 (`0x08`) | Set with fob **lock** (`0x88`), but not with fob unlock-all (`0x40`) or the S1 lock (`0x80`). So maybe "lock + arm security" rather than "from fob" | 600 ms | Medium | S1, S2, S4, S5 |
| `0x12F81018` *(out of scope)* | byte2 bits 3,4 (`0x18`) | **Answer-back: hazard flash or horn chirp** (both happened). Starts at t0+2 ms | ~350 ms | Medium | S2 4/4 |
| `0x12F81018` *(out of scope)* | byte6 bits 1,2 (`0x06`) | Answer-back related: horn? second phase? Starts at t0+2 ms | ~700 ms | Low | S2 4/4 |
| `0x12F99050` *(out of scope)* | byte0 bits 6,7 (`0xC0`) | **Left + right turn lamps (hazard flash)?** Two bits = two sides. Starts at t0+13 ms | ~350 ms | Medium | S2 4/4, hazards flashed |
| `0x0AF8D07A` / `0x0AF8D17B` *(out of scope)* | byte0 bit3 (`0x08`) | Matching pair of modules: driver/passenger door, or the two mirrors? Starts at t0+28 ms | ~840 ms | Low | S2 4/4 |
| `0x12F85450` | byte0 bit7 (`0x80`) | On 140 ms after the 1st fob press, off 5 s later (before the 3rd press). Maybe "fob/RF session active" or an awake flag | ~5 s | Low | S2 1× |
| `0x12F85450` | byte7 | Counter: +4 at each visible step (53, 54, 58, 5C … 78) | – | Medium (noise) | S2 |

---

## Sessions

### S1: Lock button ×4

- **State:** car locked, ignition off, bus awake (~410 frames/s). The baseline (10 s) was learned in this state.
- **Action:** pressed the lock button 4 times. _Source unconfirmed. S2 (key fob) looks
  different: no `0x12F83130` b0.4, `0x0EF82018` = `0x88` instead of `0x80`, and lights
  flash. So S1 was probably the **in-car / door lock switch**. TBD._
- **Command:** `canable_safe_sniffer.py <port> --speed 125000` (default 10 s baseline)

<details>
<summary>Raw output</summary>

```
✓ Opened serial port /dev/cu.usbmodem20A3318946531
✓ CANable responded: 42d5066-silentfix-RO github.com:rawporkchop/canable2-fw.git
✓ M1  confirmed -> silent / bus-monitoring mode (no ACKs, no error frames)
✓ S4  confirmed -> 125000 bps
✓ Board reports MODE=SILENT RO=1 BITRATE=S4
✓ Channel open. Controller reports HW=MON (bus monitoring: no ACKs, no error frames)
✓ This program never sends transmit commands

Learning background traffic for 10 s - DON'T touch anything...
   [status]   410.7 frames/s  102 IDs  total 2054  mode HW=MON
✓ Baseline done: 102 IDs seen, background bits ignored.
   Now open/close doors, lock/unlock, switch lights - changes appear below.

   [status]   415.0 frames/s  102 IDs  total 4129  mode HW=MON
   11.945  0x16F97D55  byte6: 1D->20 (bit 3,4,5)
   12.428  0x12F83130  byte0: 04->14 (bit 4)  byte7: C9->B8 (bit 6)
   12.451  0x0EF82018  byte0: 00->80 (bit 7)
   12.554  0x12F83130  byte0: 14->04 (bit 4)  byte7: B8->C7 (bit 6)
   13.051  0x0EF82018  byte0: 80->00 (bit 7)
   13.464  0x12F8A230  byte6: BF->C0 (bit 6)
   13.868  0x12F83130  byte0: 04->14 (bit 4)  byte7: C3->B2 (bit 6)
   13.891  0x0EF82018  byte0: 00->80 (bit 7)
   13.984  0x12F83130  byte0: 14->04 (bit 4)  byte7: B2->C1 (bit 6)
   14.491  0x0EF82018  byte0: 80->00 (bit 7)
   14.581  0x12F83130  byte7: C0->BF (bit 6)
   [status]   417.3 frames/s  104 IDs  total 6216  mode HW=MON
   15.187  0x12F83130  byte0: 04->14 (bit 4)
   15.222  0x0EF82018  byte0: 00->80 (bit 7)
   15.328  0x12F83130  byte0: 14->04 (bit 4)  byte6: 3F->40 (bit 6)
   15.822  0x0EF82018  byte0: 80->00 (bit 7)
   16.819  0x12F83130  byte0: 04->14 (bit 4)
   16.840  0x0EF82018  byte0: 00->80 (bit 7)
   16.940  0x12F83130  byte0: 14->04 (bit 4)
   17.440  0x0EF82018  byte0: 80->00 (bit 7)
   19.851  0x0EF87372  byte5: 60->5C (bit 3,4,5)
   [status]   411.0 frames/s  104 IDs  total 8271  mode HW=MON
   20.151  0x0EF87372  byte5: 5C->60 (bit 3,4,5)
   20.982  0x12F8A230  byte7: 80->7F (bit 7)
```

</details>

#### Press timeline

| Press | `0x12F83130` b0.4 on → off | Held | `0x0EF82018` b0.7 on → off | Delay after button | Pulse |
|---|---|---|---|---|---|
| 1 | 12.428 → 12.554 | 126 ms | 12.451 → 13.051 | 23 ms | 600 ms |
| 2 | 13.868 → 13.984 | 116 ms | 13.891 → 14.491 | 23 ms | 600 ms |
| 3 | 15.187 → 15.328 | 141 ms | 15.222 → 15.822 | 35 ms | 600 ms |
| 4 | 16.819 → 16.940 | 121 ms | 16.840 → 17.440 | 21 ms | 600 ms |

#### Observations

- **Button signal:** `0x12F83130` byte0 bit4 follows the button. It goes `0x04 → 0x14` on press
  and back on release, with a variable hold time of 116–141 ms, which fits a human press.
  The rest of byte0 (`0x04`) stays the same.
- **Command signal:** `0x0EF82018` byte0 bit7 follows every press ~20–35 ms later. It always
  lasts exactly **600 ms**, however long the button was held. That looks like a timed output
  from a module: a lock-motor drive request, a "locked" broadcast, or an indicator flash
  request. It's probably *sent by a different module* that reacts to `0x12F83130`.
- **Byte7 of `0x12F83130` moves with the button.** It drops by exactly `0x11` when bit4
  sets (`C9→B8`, `C3→B2`) and rises again on release (`B8→C7`, `B2→C1`). It also drifts
  slowly downward on its own (`C9 … C7 … C3 … C1 … C0 → BF`). That pattern fits a
  checksum that includes byte0 plus a rolling counter.
  - Only bit6 got printed because the other bits of byte7 were already changing during
    the baseline.
  - Presses 3 and 4 show no byte7 line because bit6 didn't flip there.
  - Confirming this needs the full frames (see next steps).
- **Two new IDs appeared** (102 → 104) between 12 s and 15 s. Modules may have woken up or
  started sending because of the lock presses. The sniffer doesn't say which IDs were new.
- **Probably unrelated (slow values crossing a bit boundary):**
  - `0x16F97D55` byte6 `1D→20`, at 11.945, before the first press
  - `0x12F8A230` byte6 `BF→C0` and byte7 `80→7F`
  - `0x12F83130` byte6 `3F→40`
  - `0x0EF87372` byte5 `60→5C→60`, 2.5 s after the last press

  These are typical of analog or counter values that didn't cross that boundary during
  the 10 s baseline. Treat them as noise unless they line up with an action later.

---

### S2: Key fob lock ×4

- **State:** car locked (with the fob), ignition off.
- **Action:** pressed lock on the key fob 4 times, ~2.7–3 s apart.
- **Command:** `canable_safe_sniffer.py <port> --speed 125000` (default 10 s baseline)
- **Bus went to sleep after the baseline.** Traffic was 260 frames/s during the baseline,
  then **0 frames/s** before the first press. The first press woke the bus, and the number
  of IDs jumped **92 → 118**. This matters for reading the output:
  - The sniffer skips the first frame of each new ID, so some "on" edges at press 1 are
    missing (e.g. `0x12F99050` only shows its "off" at 13.125).
  - The 26 IDs that weren't in the baseline have no noise mask, so *every* change in them
    gets reported. Some of the noise below comes from that.
  - Press 1 also includes wake-up activity: `0x0EF87372` bytes 1–2 dropped to `00` and
    came back after ~145 ms.

<details>
<summary>Raw output</summary>

```
=== CANable silent-mode sniffer ===

✓ Opened serial port /dev/cu.usbmodem20A3318946531
✓ CANable responded: 42d5066-silentfix-RO github.com:rawporkchop/canable2-fw.git
✓ M1  confirmed -> silent / bus-monitoring mode (no ACKs, no error frames)
✓ S4  confirmed -> 125000 bps
✓ Board reports MODE=SILENT RO=1 BITRATE=S4
✓ Channel open. Controller reports HW=MON (bus monitoring: no ACKs, no error frames)
✓ This program never sends transmit commands

Learning background traffic for 10 s - DON'T touch anything...
   [status]   260.1 frames/s  92 IDs  total 1311  mode HW=MON
✓ Baseline done: 92 IDs seen, background bits ignored.
   Now open/close doors, lock/unlock, switch lights - changes appear below.

   [status]     0.0 frames/s  92 IDs  total 1311  mode HW=MON
   12.745  0x0EF87372  byte0: 07->03 (bit 2)  byte1: 69->00 (bit 3,5,6)  byte2: C5->00 (bit 0,2,6,7)
   12.763  0x12F85450  byte7: 7E->53 (bit 2,3,5)
   12.765  0x0EF82018  byte0: 00->88 (bit 3,7)
   12.766  0x12F8A230  byte6: 4F->50 (bit 4)
   12.774  0x12F81018  byte2: 00->18 (bit 3,4)  byte6: 00->06 (bit 1,2)
   12.793  0x0AF8D07A  byte0: 00->08 (bit 3)
   12.794  0x0AF8D17B  byte0: 00->08 (bit 3)
   12.890  0x0EF87372  byte0: 03->07 (bit 2)  byte1: 00->66 (bit 2,5,6)  byte2: 00->C4 (bit 2,6,7)  byte3: 00->40 (bit 6)
   12.905  0x12F85450  byte0: 15->95 (bit 7)
   12.955  0x12F85450  byte7: 53->54 (bit 2)
   13.113  0x12F81018  byte2: 18->00 (bit 3,4)
   13.125  0x12F99050  byte0: C0->00 (bit 6,7)
   13.155  0x12F85450  byte7: 57->58 (bit 2,3)
   13.364  0x0EF82018  byte0: 88->00 (bit 3,7)
   13.463  0x12F81018  byte6: 06->00 (bit 1,2)
   13.476  0x12F85450  byte7: 5B->5C (bit 2)
   13.632  0x0AF8D07A  byte0: 08->00 (bit 3)
   13.633  0x0AF8D17B  byte0: 08->00 (bit 3)
   13.835  0x12F85450  byte7: 5F->60 (bit 2,3,4,5)
   14.355  0x12F85450  byte7: 63->64 (bit 2)
   14.998  0x12F85450  byte7: 67->68 (bit 2,3)
   [status]   209.3 frames/s  118 IDs  total 2358  mode HW=MON
   15.257  0x12F8A230  byte7: 00->FF (bit 5,6,7)
   15.590  0x0EF87372  byte3: 40->00 (bit 6)
   15.632  0x0EF82018  byte0: 00->88 (bit 3,7)
   15.634  0x12F81018  byte2: 00->18 (bit 3,4)  byte6: 00->06 (bit 1,2)
   15.645  0x12F99050  byte0: 00->C0 (bit 6,7)
   15.662  0x0AF8D07A  byte0: 00->08 (bit 3)
   15.663  0x0AF8D17B  byte0: 00->08 (bit 3)
   15.732  0x12F83130  byte7: 20->1F (bit 5)
   15.876  0x12F85450  byte7: 6B->6C (bit 2)
   15.983  0x12F81018  byte2: 18->00 (bit 3,4)
   15.999  0x12F99050  byte0: C0->00 (bit 6,7)
   16.232  0x0EF82018  byte0: 88->00 (bit 3,7)
   16.333  0x12F81018  byte6: 06->00 (bit 1,2)
   16.502  0x0AF8D07A  byte0: 08->00 (bit 3)
   16.503  0x0AF8D17B  byte0: 08->00 (bit 3)
   16.925  0x12F83130  byte6: DF->E0 (bit 5)
   17.155  0x12F85450  byte7: 6F->70 (bit 2,3,4)
   17.424  0x16F97D55  byte6: 8F->90 (bit 4)
   17.764  0x12F8A230  byte6: 5F->60 (bit 4,5)
   17.881  0x12F85450  byte0: 95->15 (bit 7)
   18.372  0x0EF82018  byte0: 00->88 (bit 3,7)
   18.374  0x12F81018  byte2: 00->18 (bit 3,4)  byte6: 00->06 (bit 1,2)
   18.387  0x12F99050  byte0: 00->C0 (bit 6,7)
   18.402  0x0AF8D07A  byte0: 00->08 (bit 3)
   18.403  0x0AF8D17B  byte0: 00->08 (bit 3)
   18.723  0x12F81018  byte2: 18->00 (bit 3,4)
   18.736  0x12F99050  byte0: C0->00 (bit 6,7)
   18.972  0x0EF82018  byte0: 88->00 (bit 3,7)
   19.035  0x12F85450  byte7: 73->74 (bit 2)
   19.075  0x12F81018  byte6: 06->00 (bit 1,2)
   19.241  0x0AF8D07A  byte0: 08->00 (bit 3)
   19.243  0x0AF8D17B  byte0: 08->00 (bit 3)
   19.490  0x0EF87372  byte2: C4->C3 (bit 0,1,2)  byte3: 00->C0 (bit 6,7)
   [status]   421.4 frames/s  118 IDs  total 4465  mode HW=MON
   21.352  0x0EF82018  byte0: 00->88 (bit 3,7)
   21.354  0x12F81018  byte2: 00->18 (bit 3,4)  byte6: 00->06 (bit 1,2)
   21.366  0x12F99050  byte0: 00->C0 (bit 6,7)
   21.381  0x0AF8D07A  byte0: 00->08 (bit 3)
   21.383  0x0AF8D17B  byte0: 00->08 (bit 3)
   21.703  0x12F81018  byte2: 18->00 (bit 3,4)
   21.716  0x12F99050  byte0: C0->00 (bit 6,7)
   21.952  0x0EF82018  byte0: 88->00 (bit 3,7)
   22.068  0x12F81018  byte6: 06->00 (bit 1,2)
   22.080  0x12F85450  byte7: 77->78 (bit 2,3)
   22.223  0x0AF8D17B  byte0: 08->00 (bit 3)
   22.225  0x0AF8D07A  byte0: 08->00 (bit 3)
   22.775  0x12F8A230  byte6: 6F->70 (bit 4)
   23.091  0x0EF87372  byte3: C0->80 (bit 6)
   23.991  0x0EF87372  byte1: 64->63 (bit 2)
```

</details>

#### Press timeline (all times relative to t0 = `0x0EF82018` going `00→88`)

| Press | t0 (s) | `0x0EF82018` b0 `0x88` | `0x12F81018` b2 `0x18` | `0x12F81018` b6 `0x06` | `0x12F99050` b0 `0xC0` | `0x0AF8D07A`/`D17B` b0 `0x08` |
|---|---|---|---|---|---|---|
| 1 | 12.765 | 0 → +599 ms | +9 → +348 | +9 → +698 | (missed) → +360 | +28 → +867 |
| 2 | 15.632 | 0 → +600 | +2 → +351 | +2 → +701 | +13 → +367 | +30 → +870 |
| 3 | 18.372 | 0 → +600 | +2 → +351 | +2 → +703 | +15 → +364 | +30 → +869 |
| 4 | 21.352 | 0 → +600 | +2 → +351 | +2 → +716 | +14 → +364 | +29 → +871 |

The same sequence repeats within a few ms on all four presses (only the `0x12F81018`
byte6 release varies, 698–716 ms). So these are module outputs on timers, not a human
pressing a switch.

#### Observations

- **`0x0EF82018` byte0 is the common lock signal.** Bit7 is set for exactly 600 ms on every
  lock, as in S1. With the fob, **bit3 is set as well** (`0x88` vs `0x80`). Bit3 is
  probably the lock source (remote/keyless vs. interior switch).
- **The door locks ran for ~0.6–0.7 s** by hand timer on each fob press. That matches
  `0x0EF82018` bit7 (exactly 600 ms). This bit also appeared in S1, so it's most likely the
  lock actuator drive or lock command, with bit3 marking the fob as the source. A hand timer
  can't rule out `0x12F81018` byte6 (~700 ms), but that one never appeared in S1, where the
  doors also locked.
- **The answer-back appears as two related messages.** `0x12F81018` byte2 `0x18` and
  `0x12F99050` byte0 `0xC0` are both two-bit values lasting ~350 ms.
  - **Observed in the car:** on each fob lock press the **hazards flashed** and the
    **horn chirped**, and the red security LED on the dash was flashing (armed).
  - Both outputs happened together, so this capture alone can't say which signal is which.
  - Best guess: `0x12F99050` `0xC0` = left + right lamps (hazards use both turn signals,
    hence two bits).
  - The horn could be `0x12F81018` byte2 or byte6, or it may not use CAN at all if the
    body module drives the horn relay directly.
  - See the next captures for separating the two.
  - S1 had none of these signals, which fits an interior/door switch that gives no answer-back.
- **The red flashing security LED** is a steady blink while armed, not tied to each press,
  so it shouldn't appear as a per-press edge. It may be one of the slowly toggling bits
  that the baseline masked, or it may be driven directly by a module without using CAN.
- **The `0x0AF8D07A` / `0x0AF8D17B` pair:** two IDs that differ only in the middle byte
  (`D0`/`D1`) and the last byte (`7A`/`7B`) carry the same bit within 2 ms of each other,
  for ~840 ms. Likely two matching modules (left/right door or mirror modules), e.g.
  lock-actuator drive or puddle/mirror lights.
- **`0x12F83130` byte0 bit4 did not appear**, so that bit isn't "lock requested" in general.
  It's specific to whatever was pressed in S1.
- **Noise / slow values (ignore for now):**
  - `0x12F85450` byte7 (counter, +4 per step) and byte0 bit7 (on ~5 s after the 1st press)
  - `0x12F8A230` bytes 6–7 (slow ramp)
  - `0x12F83130` bytes 6–7 (slow drift)
  - `0x16F97D55` byte6
  - `0x0EF87372` bytes 1–3. It dropped to `00` on wake, then settled near `66 C4` /
    `63 C3` with small drifts. Possibly an analog measurement such as battery voltage.

---

### S3: Fob unlock from sleep (CSV since overwritten by S4)

- **State:** car locked, bus asleep. The fob unlock woke the bus at 19.28 s (130 IDs came up).
- **Findings** (all later confirmed by S4):
  - `0x0EF81218` = `04 20` at unlock.
  - Unlock answer-back = two flashes. Lock = one.
  - **Wake-up burst:** zero-length frames from `0x1E12FF18`, `0x1E12FF42` and `0x1610FFxx`,
    probably network management (wake/keep-alive), followed by every module's first frame.
- Two lock events followed (`0x0EF81218` = `01 00` at 22.82 and 28.46 s). The source was
  not noted at the time.
- `0x12F81018` byte1 went `80 → 40` at 38.49 s, **10.0 s after the last lock**, which fits
  arming completing.

### S4: Fob unlock → fob lock (`logs/from_locked-unlock.csv`)

- **State:** car locked, ignition off. **The bus was awake for the whole capture**
  (~400 frames/s, 110 IDs).
- **Actions:** fob unlock ×1 (22.15 s), fob lock ×1 (24.02 s).
- **Method:** analyzed from the CSV. Bits that changed in the first 21.5 s (before any
  action) were treated as noise.

#### Timeline

| Time (s) | Unlock (t = 22.149) | | Time (s) | Lock (t = 24.021) |
|---|---|---|---|---|
| 22.149 | `0x0EF81218` = `04 20` (fob unlock command) | | 24.021 | `0x0EF81218` = `01 00` (fob lock command) |
| 22.156 | `0x12F81018` b1 `40→00` (disarmed), answer-back on | | 24.024 | `0x0EF82018` = `88` for 600 ms |
| 22.169 | `0x12F99050` = `C0` (flash 1) | | 24.158 | **`0x12F83130` b0 `08→04` (locked)** |
| 22.182 | `0x0AF8D07A/D17B` = `08` for 1.55 s | | 24.685 | `0x12F81018` b1 `00→80` (arming), answer-back on |
| **22.267** | **`0x12F83130` b0 `04→08` (unlocked)** | | 24.695 | `0x12F99050` = `C0` (one flash) |
| 22.867 | `0x12F99050` = `C0` (flash 2) | | 24.697 | `0x12F99150` b2.7 starts blinking at 1 Hz (security LED) |
| | | | 24.719 | `0x0AF8D07A/D17B` = `08` for 0.84 s |

#### Observations

- **`0x12F83130` byte0 is the lock state.** It was `0x04` for the 22 s while the car was
  locked, switched to `0x08` 118 ms after the unlock command, and back to `0x04` 137 ms
  after the lock command. This is the signal to use for "locked / unlocked".
- **`0x12F83130` byte6 is a counter and byte7 a checksum.** Byte6 goes up by 1 per frame,
  and byte7 makes all 8 bytes sum to `0x00` mod 256. This explains the "byte7 drops by
  `0x11`" pattern in S1: +`0x10` in byte0 plus +1 in the counter. **35 of the 80 IDs**
  follow the same rule.
- **The fob command is `0x0EF81218`.** It's only sent when something happens. Byte0 = `04`
  for unlock and `01` for lock.
- **There's no unlock pulse in `0x0EF82018`.** That message fires on lock only (the 600 ms
  pulse). The unlock actuator either isn't commanded over B-CAN, or it's commanded inside
  another message, possibly `0x0AF8D07A/D17B`, whose pulse length differs between unlock
  (1.55 s) and lock (0.84 s).
- **`0x12F81018` byte1 tracks the security system:** `40` = armed, `00` at unlock, `80` at
  lock. In S3 it changed `80 → 40` exactly 10 s after locking, so `80` probably means
  "arming" and `40` "armed".
- **`0x12F99150` byte2 bit7** started blinking 1 s on / 1 s off right after lock. That
  matches the red security LED flashing on the dash.

### S5: Fob unlock → unlock → lock (`logs/from_locked-unlock-unlock.csv`)

- **State:** car locked, armed, ignition off, bus awake the whole time (~415 frames/s, 110 IDs).
- **Actions (all fob):** unlock (24.50 s), unlock again (26.11 s), lock (28.19 s).
- The Honda two-stage unlock: the 1st press unlocks the driver door only, the 2nd unlocks all.

#### Timeline

| Time (s) | Event |
|---|---|
| 6.48 | `0x12F81018` b1 `80 → 40`. The previous lock was before the capture started; this fits arming finishing |
| **24.505** | `0x0EF81218` = **`04 20`** (fob unlock, 1st press) |
| 24.511 | `0x12F81018` b1 `40 → 00` (disarmed) + answer-back, 2 flashes |
| **24.624** | **`0x12F83130` b0 `04 → 08`: driver door unlocked** |
| **26.115** | `0x0EF81218` = **`02 20`** (fob unlock, 2nd press) |
| 26.121 | **`0x0EF82018` = `40`** for 600 ms (unlock-all actuator pulse) + answer-back, 2 flashes |
| **26.240** | **`0x12F84118` and `0x12F84218` b0 `00 → 80`: rear doors unlocked** |
| **26.306** | **`0x12F83230` b0 `00 → 08`: passenger door unlocked** |
| **28.185** | `0x0EF81218` = **`01 00`** (fob lock) |
| 28.190 | `0x0EF82018` = `88` for 600 ms (lock pulse) |
| **28.317–28.352** | All four doors locked: driver `08 → 00 → 04`, rears `80 → 00`, passenger `08 → 00` |
| 28.871 | `0x12F81018` b1 `00 → 80` (arming) + answer-back, 1 flash |

#### Observations

- **Each door has its own lock-status message.** The driver door changed at the 1st unlock.
  The passenger and rear doors changed only at the 2nd unlock, when `0x0EF82018` sent the
  `0x40` pulse.
- **Which rear is which isn't known yet.** `0x12F84118` vs `0x12F84218` could be
  rear-left/rear-right in either order. They moved together here.
  - Locking or unlocking one rear door by hand (with the door open, using the interior
    knob) would tell them apart.
  - The same check would confirm that `0x12F83230` is the passenger door.
- **The driver door is driven differently.** The driver-only unlock produced no
  `0x0EF82018` pulse, so the driver door's actuator is probably commanded another way
  (its own module, or a message not on this bus).
- **Lock state values differ by door.** Driver: `0x04` locked / `0x08` unlocked, with a
  brief `0x00` in between. Others: `0x00` locked / non-zero unlocked. When reading the lock
  state, compare against the "unlocked" value, not the "locked" one.
- **`0x0EF87372` byte2 bit0 toggled** around the 2nd unlock (25.7–26.6 s). Probably noise,
  since that ID drifts constantly.

### S6: Rear-left door lock knob (`logs/rear_left_knob.csv`)

- **State:** car unlocked, awake (~415 frames/s, 104 IDs), 58 s capture. Doors closed
  during the knob test (operated from inside).
- **Action:** moved the rear-left door's interior lock knob back and forth, 4 times each
  way. Then opened and shut the rear-left door once.

| Lock (`0x12F84118` → `00`) | Unlock (`0x12F84118` → `80`) |
|---|---|
| 30.548 s | 36.663 s |
| 39.318 s | 41.887 s |
| 44.377 s | 47.017 s |
| 49.697 s | 52.598 s |

- **`0x12F84118` = rear-left door.** Every knob move showed up, and no other lock-state
  ID changed (`0x12F84218`, `0x12F83230` and `0x12F83130` all stayed unlocked). So
  `0x12F84218` = rear-right.
- **No lock command was sent.** `0x0EF81218` was absent and `0x0EF82018` stayed `00`. A
  manual knob move only changes that door's status message, which fits these being
  **actual latch-position sensors**.
- **Door open/close at the end:** the rear-left door was opened and shut once after the
  knob test. The only other change in the whole capture was `0x12F83018` byte0
  `00 → 20` at 54.32 s and `20 → 00` at 55.60 s. So this is most likely the **rear-left
  door-ajar bit** (open ~1.3 s).
  - The ID fits the pattern: the door-lock IDs are `0x12F83130`/`0x12F83230`, and this
    one is `0x12F83018`.
  - Prediction: the other doors use other bits of the same byte. C3/C4 will test that.

### S7: Rear-right door lock knob (`logs/rear_right_knob.csv`)

- **State:** car unlocked, awake (~414 frames/s, 103 IDs), 41.5 s capture. **All doors
  closed.** The knob was operated from inside the car.
- **Action:** rear-right interior lock knob, 3 times each way.

| Lock (`0x12F84218` → `00`) | Unlock (`0x12F84218` → `80`) |
|---|---|
| 25.818 s | 28.419 s |
| 31.058 s | 33.648 s |
| 36.488 s | 39.198 s |

- **`0x12F84218` = rear-right door** (confirmed). It was the only ID in the whole capture
  whose payload changed, apart from counters and checksums.
- **`0x12F83018` stayed `00` throughout,** as expected with all doors closed. This
  supports `0x12F83018` = door-ajar: it stays `00` while every door is shut, even when the
  lock knobs move.

### S8: Front-passenger door lock knob (`logs/passenger_front_knob.csv`)

- **State:** car unlocked, awake (~414 frames/s, 103 IDs), 37.8 s capture. All doors
  closed. The knob was operated from inside.
- **Action:** passenger door's interior lock knob, 3 times each way.

| Lock (`0x12F83230` → `00`) | Unlock (`0x12F83230` → `08`) |
|---|---|
| 25.329 s | 27.525 s |
| 29.714 s | 31.907 s |
| 34.054 s | 35.848 s |

- **`0x12F83230` = front-passenger door** (confirmed). It was the only ID whose payload
  changed, apart from counters and checksums.
- `0x12F83018` stayed `00` (all doors closed), and there was no lock command.

### S9: Driver door open/close ×3 (`logs/driver_door.csv`)

- **State:** car unlocked, awake (~417 frames/s), 47 s capture. All doors closed at the start.
- **Action:** driver door open → ~4 s → close, 3 times.
- **Method:** CSV analysis. Bits that changed during the first 8 s were treated as noise.

| Cycle | Open (`0x12F83018` b0 `00→80`) | Closed (`80→00`) | Open for |
|---|---|---|---|
| 1 | 22.047 s | 26.517 s | 4.47 s |
| 2 | 31.696 s | 35.818 s | 4.12 s |
| 3 | 39.836 s | 43.496 s | 3.66 s |

#### Observations

- **`0x12F83018` byte0 bit7 = driver door open.** It's set for the whole time the door is
  open and cleared on close, every time. Together with S6 (bit5 = rear-left), this byte is
  the **door-ajar bitfield**.
- **`0x12F85450` byte6** changes ~7 ms after every door edge (high nibble `1 → 2` open,
  `2 → 3` closed, `3 → 2` open …). It's a secondary signal from another module. The
  `0x12F83018` bit is the cleaner one to use.
- **The driver lock state stayed `0x08` (unlocked)** throughout. Opening the door doesn't
  change the lock-state message.
- **The first door opening woke the infotainment/telematics side.** About 30 new IDs
  appeared at 22.0–24.8 s: the `0x1610FFxx`/`0x163155xx` network-management frames and a
  burst of `0x12F8Exx55` / `0x12FA2xx55` messages.
  - **`0x12FA2255`** is a **multi-frame text message**: byte0 = sequence number 1, 2, 3,
    then ASCII. It contains the paired **phone's Bluetooth name**. Keep this in mind
    before sharing the CSV logs, since they contain the phone name.
  - None of these are needed for the door signals.
- **Noise:** `0x0EF87372` byte3 bit6 toggles every 0.3–3 s (slow value), and
  `0x12F83130` byte6 is the counter.

### S10: Rear-left door open/close ×3 (`logs/rear_left_door.csv`)

- **State:** car unlocked, awake (~414 frames/s), 42.6 s capture. All doors closed at the start.

| Cycle | Open (`0x12F83018` b0 `00→20`) | Closed (`20→00`) | Open for |
|---|---|---|---|
| 1 | 22.484 s | 25.524 s | 3.04 s |
| 2 | 29.324 s | 32.595 s | 3.27 s |
| 3 | 36.264 s | 39.714 s | 3.45 s |

- **`0x12F83018` byte0 bit5 = rear-left door open** (confirmed, 3/3). It holds for the whole
  time the door is open.
- `0x12F85450` byte6 did **not** change, so that signal is driver-door specific.
- The lock states (`0x12F84118` = `80`, `0x12F83130` = `08`) were unchanged.

### S11: Rear-right door open/close ×3 (`logs/rear_right_door.csv`)

- **State:** car unlocked, awake (~414 frames/s, 103 IDs), 38.4 s capture. All doors closed at the start.

| Cycle | Open (`0x12F84018` b0 `00→10`) | Closed (`10→00`) | Open for |
|---|---|---|---|
| 1 | 22.396 s | 24.896 s | 2.50 s |
| 2 | 27.406 s | 30.626 s | 3.22 s |
| 3 | 33.146 s | 35.826 s | 2.68 s |

- **`0x12F84018` byte0 bit4 = rear-right door open** (confirmed, 3/3). It's in a
  **different ID** from the driver and rear-left doors: `0x12F83018` didn't change.
- **The IDs seem to be split by side:** `0x12F830xx`/`0x12F831xx` for the left (driver)
  side and `0x12F840xx`/`0x12F842xx` for the right. But the rear-left lock is `0x12F84118`
  and the passenger lock is `0x12F83230`, so the split isn't perfectly clean.
- No other ID followed the door (only counters/slow values changed).

### S12: Passenger door open/close ×3 (`logs/passenger_door.csv`)

- **State:** car unlocked, awake (~415 frames/s), 37.7 s capture. All doors closed at the start.

| Cycle | Open (`0x12F84018` b0 `00→40`) | Closed (`40→00`) | Open for |
|---|---|---|---|
| 1 | 22.560 s | 25.337 s | 2.78 s |
| 2 | 27.969 s | 30.578 s | 2.61 s |
| 3 | 33.197 s | 35.737 s | 2.54 s |

- **`0x12F84018` byte0 bit6 = passenger door open** (confirmed, 3/3). This matches the
  prediction from S11, and completes the door bitmap above.
- Nothing else followed the door (only `0x0EF87372` slow values, counters and checksums).

### S13: Power modes OFF → ACC → ON → OFF ×3 (`logs/acc_ign.csv`)

- **State:** car off, doors closed, driver seated, bus awake (~415 frames/s at OFF), 78 s capture.
- **Action:** pressed START without the brake: ACC, ON, OFF. The full cycle was done 3 times.
- **Bus load:** ~415 frames/s / ~95 IDs in OFF and ACC, rising to ~500–550 frames/s and
  ~135 IDs in ON (cluster, infotainment and other modules wake up). 168 IDs in total.

#### Timeline (`0x0EF88318` byte3)

| Cycle | ACC (`00→07`) | ON (`07→08`) | OFF (`08→07→00`) |
|---|---|---|---|
| 1 | 25.469 s | 31.760 s | 36.308 → 36.488 s |
| 2 | 41.119 s | 45.688 s | 52.138 → 52.319 s |
| 3 | 58.288 s | 64.758 s | 72.610 → 72.788 s |

#### `0x0EF82318` byte0 (set in ACC/ON with the engine off; see S14)

| Cycle | ACC: `01→81` | ACC→ON dip: `81→01→81` | OFF: `81→01` |
|---|---|---|---|
| 1 | 25.621 s | 31.661 → 31.900 s | 36.211 s |
| 2 | 41.270 s | 45.590 → 45.830 s | 52.040 s |
| 3 | 58.442 s | 64.662 → 64.900 s | 72.510 s |

#### Observations

- **`0x0EF88318` byte3 is the power-mode enum:** `00` OFF, `07` ACC, `08` ON. It's the
  first signal to change at each press and holds until the next. Going ON → OFF it passes
  through `07` for ~180 ms. The rest of the frame stays `00`.
- **`0x0EF82318` byte0 bit7 = accessory power** (the ACC relay). It's set ~150 ms after
  entering ACC and stays set through ON, except for a ~240 ms dip at the ACC → ON step.
  It's cleared ~100 ms *before* the OFF mode change, probably because ACC power is cut
  first. ~~For "is accessory power on?", this bit is the direct answer.~~ **Corrected by
  S14:** it stays off with the engine running, so it isn't the accessory relay. Use the
  power-mode byte instead.
- **ON-only signals:** these change at ON and revert at OFF, but not at ACC.
  `0x12F89018` byte3 bit2 is the simplest (`0x04` = ignition on). About 30 other IDs
  behave the same way, e.g. `0x12F97650`, `0x12F9CE50`, `0x0EF99550`, `0x12F96150`.
  - Most of these are cluster/display data that only becomes valid in ON (values change
    from `FF…` to real data).
- **Doors and locks were unchanged** throughout (driver unlocked, all doors closed).
- **Not power-mode signals:** `0x12FA2055` and `0x12F8E055` toggle at ACC (41.2, 58.4 s)
  and at other times, probably infotainment/telematics state. `0x12F85450` byte1 bit6 is
  set for ~4–6 s after each OFF, maybe a retained-accessory-power timer.

### S14: Engine start → idle → off ×3 (`logs/engine_start.csv`)

- **State:** car off, parked, doors closed, driver seated, bus awake (~415 frames/s at OFF), 99 s capture.
- **Action:** brake + START (engine starts), idle ~10 s, START (engine off). Done 3 times.
  Each start went **directly from OFF**, without stopping at ACC or ON.
- **Bus load:** ~500 frames/s while running. 61 IDs appear only with the engine on
  (e.g. `0x12F9FF42`, `0x12F8BE9F`, `0x12F8BFA7`, `0x12F8AC9F`, `0x0EF8C59F`, `0x12F85351`,
  `0x0EF97B51`). Several of them are probably gatewayed powertrain data.

#### Power mode (`0x0EF88318` byte3)

| Start | Cranking (`00→0A`) | Running (`0A→09`) | Crank time | Off (`09→07→00`) |
|---|---|---|---|---|
| 1 | 26.095 s | 27.727 s | 1.63 s | 39.275 → 39.536 s |
| 2 | 51.725 s | 53.456 s | 1.73 s | 63.675 → 63.925 s |
| 3 | 77.606 s | 79.447 s | 1.84 s | 90.625 → 90.886 s |

#### Engine RPM (`0x12F85050` bytes 1–2), start 1

| t (s) | 26.6 | 27.0 | 27.4 | 28–32 | 33.0 | 34.2 | 35.4 | 36.6 | 37–39 | 39.4 |
|---|---|---|---|---|---|---|---|---|---|---|
| rpm | 34 | 1255 | 1337 | ~1300 | 1201 | 1076 | 948 | 839 | ~845 | 0 |

The RPM is non-zero ~1 s *before* power mode changes to `09`. Mode `09` follows the engine
catching. The usual fast-idle (~1300) then decay to warm idle (~840) shows on all 3 starts.

#### Observations

- **The power mode holds with the engine on:** two more values, `0A` = cranking and
  `09` = running. So the full enum is `00` OFF, `07` ACC, `08` ON, `0A` cranking,
  `09` running.
- **The ignition bit `0x12F89018` byte3 bit2** was set from the start of cranking until
  engine off, all 3 times. Ignition = ON/cranking/running.
- **`0x0EF82318` byte0 bit7 never turned on** during any of the 3 runs (it stayed `01`).
  In S13 it was set in ACC and ON. So it means something like "power on with the engine
  off", not accessory power. Use the power-mode byte for "accessory on" instead.
- **Engine RPM found** (see the table). It isn't one of the goals, but it confirms when
  the engine is actually turning.
- **Not checked yet:** what happens while driving, with the transmission out of Park, or
  with remote start.

## Capture plan

Hazards, horn, `0x0AF8D07A/D17B`, the Karr module and the noisy IDs are **out of scope**.
They stay in the session notes only so they can be recognized and ignored.

**For every capture:**
- **Wake the car first** (open and close a door, or press unlock), then start the sniffer
  within a few seconds. The bus goes to sleep when the car is left alone (see S2).
- Use `--baseline 20` and `--log <name>.csv`. The CSV keeps the full frames for checking later.
- **One action type per capture**, repeated 3–4 times with ~3 s gaps. Note the order and
  rough timing.

| # | Capture | Starting state | Action | What it should show |
|---|---|---|---|---|
| ~~C1~~ | ~~**Fob unlock**~~ (done: S4) | Locked, car off | Unlock ×4 on fob. Note whether the 1st press unlocks only the driver door | Unlock bit (maybe next to `0x0EF82018` b0.7). Driver-only vs. all-doors unlock |
| C2 | **Interior lock/unlock switch** | Unlocked, car off, driver door closed | Lock, unlock, lock, unlock on the door switch | Confirms S1 (`0x12F83130` b0.4 = lock switch), finds the unlock switch bit |
| ~~C3~~ | ~~**Driver door**~~ (done: S9) | All doors closed, unlocked | Open → wait 3 s → close, ×3 | Driver-door ajar bit, probably another bit of `0x12F83018` byte0. Should stay set while open |
| C4 | **Trunk** (all four doors done: S9–S12) | All closed | Open trunk → 3 s → close, ×3 | Maybe bit3 of one of the door IDs, or a separate ID |
| ~~C5~~ | ~~**ACC / ignition**~~ (done: S13) | Car off, doors closed, driver seated | Press START **without brake** → ACC, wait 5 s → press again → ON (ignition, engine off), wait 5 s → press again → OFF. Repeat ×2 | Power-mode signal: values for OFF, ACC and ON. Usually a multi-bit field, not separate flags |

**Notes:**
- C3–C5 are **levels, not pulses**. A door bit should stay set the whole time the door is
  open, and the power mode should hold its value until the next press. The sniffer prints a
  line when the value changes and again when it changes back.
- In C3/C4 the interior dome light also turns on, so expect a lamp bit next to the ajar bit.
  The ajar bit changes at the moment the door opens. The light may fade on/off later.
- In C5 several modules wake up when switching to ACC/ON, and new IDs will appear. The
  power-mode field is the one that changes **at each press and holds**.

## Open questions

- [x] Connection: direct B-CAN tap (same wires as the Karr security system).
- [x] Fob lock: horn chirps, hazards flash, doors lock for ~0.6–0.7 s (hand timer).
- [ ] S1: was it the interior/door lock switch? (C2 will confirm. The fob doesn't set `0x12F83130` b0.4.)
- [x] Two-stage unlock: driver = `0x12F83130`, others = `0x12F83230` / `0x12F84118` / `0x12F84218` (S5).
- [x] Rear-left = `0x12F84118` (S6). Rear-right = `0x12F84218` (S7).
- [x] `0x12F83230` = front passenger (S8).
- [ ] Security: confirm `0x12F81018` b1 `80 → 40` (arming → armed) in a capture that runs >15 s after lock.
- [ ] Does `0x0EF82018` still pulse when locking an already-unlocked car? (C2 / the next fob lock.)
- [x] `0x12F83130` byte7 = checksum (sum of all bytes = 0 mod 256), byte6 = counter.
