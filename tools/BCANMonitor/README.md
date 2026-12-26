# Civic B-CAN Monitor (macOS, SwiftUI)

Live, **read-only** view of the 2026 Civic Si body-CAN signals decoded in
[`docs/civic_si_2026_bcan.md`](../../docs/civic_si_2026_bcan.md): power mode
(OFF / ACC / ON / cranking / running), ACC and ignition, engine RPM, door
open/closed and lock state per door, security state and the last fob command.

## Run

```sh
cd tools/BCANMonitor
swift run -c release
```

Pick the CANable's `/dev/cu.usbmodem…` port and press **Connect**. Close any
other program that is using the port first (sniffer, SavvyCAN…).

## Safety

Same rules as `tools/canable_safe_sniffer.py`:

- Requires the `silentfix` firmware (`V`). Stock firmware is refused, since its
  silent mode doesn't work.
- Sends `C`, `M1`, `S4`, each of which must be confirmed with `\r`.
- Before opening, `?` must report `MODE=SILENT RO=1 BITRATE=S4`. After `O`,
  it must report `BUS=OPEN HW=MON`, read from the CAN controller. Otherwise
  the channel is closed.
- While listening, `?` is polled every 2 s. Any non-silent status, or 3
  unanswered polls in a row, closes the channel.
- The link layer refuses to send any transmit command (`t T r R d D b B`).
- On disconnect or quit it sends `C` and `M1`.

"Allow non-RO build" accepts the normal silentfix build. Silent mode is still
required and verified.

## Notes

- 125 kbit/s, 29-bit IDs. Signal IDs are in `Sources/BCANMonitor/CarState.swift`.
- Decoded from a parked car (engine idle at most). Behaviour while driving is
  not verified.
- "ACC" and "IGN" come from the power-mode byte (`0x0EF88318` byte3).
