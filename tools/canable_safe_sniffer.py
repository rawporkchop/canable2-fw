#!/usr/bin/env python3
"""
canable_safe_sniffer.py - silent-mode (read-only) CAN sniffer for a CANable 2.0
running the "silentfix" slcan firmware (github.com/rawporkchop/canable2-fw).

What it guarantees:
  * Every session sends  C -> M1 (silent) -> S<speed> -> O  in that order,
    so the CANable opens in bus-monitoring mode: no ACKs, no error frames.
  * Each command must be confirmed with "\r" by the firmware.
  * Before opening, '?' must report MODE=SILENT and RO=1 (read-only build).
    After opening, '?' must report MODE=SILENT BUS=OPEN HW=MON, read from the
    CAN controller itself. Otherwise the channel is closed and it exits.
  * While running, '?' is polled every few seconds. If the board ever reports
    anything other than silent bus-monitoring mode, it closes and exits.
  * It never sends any transmit command (t/T/r/R/d/D/b/B).
  * On exit (Ctrl-C) it closes the channel (C) and puts the mode back to M1.

What it shows you:
  * A start-up checklist with each step confirmed by the firmware.
  * Live status every few seconds: frames/sec, unique IDs, mode reported by
    the board.
  * "Changes" view: learns the background noise for a few seconds (like
    SavvyCAN's Notch), then prints only bits that change AFTER that -
    open a door and the door bit pops out.

Stock firmware has no '?' command (and its silent mode is broken), so this
script refuses to run on it. Use --allow-non-ro to accept the normal (non-RO)
silentfix build; silent mode is still required and verified.

Install:   python3 -m pip install pyserial
Usage:     python3 canable_safe_sniffer.py /dev/cu.usbmodemXXXX --speed 125000
           python3 canable_safe_sniffer.py /dev/cu.usbmodemXXXX --speed 500000 --baseline 10
           python3 canable_safe_sniffer.py /dev/cu.usbmodemXXXX --all          (print every frame)
           python3 canable_safe_sniffer.py /dev/cu.usbmodemXXXX --log run.csv  (also save to CSV)

Bench check (proves it's silent): connect the CANable to another node that is
sending (e.g. the ESP32 test sender). With this script running you should SEE
the frames, and the sender should report missing ACKs / BUS OFF, because the
CANable is not acknowledging anything.
"""

import argparse
import csv
import sys
import time

try:
    import serial
except ImportError:
    print("pyserial is missing. Install it with:  python3 -m pip install pyserial")
    sys.exit(1)

SPEEDS = {10000: "S0", 20000: "S1", 50000: "S2", 100000: "S3", 125000: "S4",
          250000: "S5", 500000: "S6", 750000: "S7", 1000000: "S8", 83333: "S9"}
FD_LEN = {9: 12, 10: 16, 11: 20, 12: 24, 13: 32, 14: 48, 15: 64}
TX_COMMANDS = set("tTrRdDbB")

OK = "\u2713"     # check mark
BAD = "\u2717"    # cross


def send(ser, text):
    """Send one slcan command. Refuses anything that could transmit on the bus."""
    if text and text[0] in TX_COMMANDS:
        raise RuntimeError(f"Refusing to send transmit command {text!r}")
    ser.write((text + "\r").encode("ascii"))
    ser.flush()


def command(ser, text, wait=1.0):
    """Send one command and return its reply: b"\a", b"\r", or a reply line
    ending in b"\r" (V, ?). Received CAN frame lines are skipped.
    Returns None on timeout."""
    send(ser, text)
    buf = b""
    end = time.time() + wait
    while time.time() < end:
        c = ser.read(1)
        if not c:
            continue
        if c == b"\x07" and not buf:
            return c
        buf += c
        if c == b"\r":
            if buf[:1] in [bytes([x]) for x in b"tTrRdDbB"] and len(buf) > 4:
                buf = b""          # a received frame, not our reply
                continue
            return buf
    return None


def parse_status(reply):
    """Turn b"?MODE=SILENT BUS=OPEN ..." into a dict, or None if not a status line."""
    if not reply or not reply.startswith(b"?"):
        return None
    out = {}
    for part in reply[1:].decode("ascii", "replace").split():
        if "=" in part:
            k, v = part.split("=", 1)
            out[k] = v
    return out


def status_problem(st, need_open, allow_non_ro):
    """Return a description of what is unsafe about a status dict, or None."""
    if st is None:
        return "no valid '?' status reply (stock firmware?)"
    if st.get("MODE") != "SILENT":
        return f"MODE={st.get('MODE')} (expected SILENT)"
    if not allow_non_ro and st.get("RO") != "1":
        return f"RO={st.get('RO')} (expected 1: read-only build)"
    if need_open:
        if st.get("BUS") != "OPEN":
            return f"BUS={st.get('BUS')} (expected OPEN)"
        if st.get("HW") != "MON":
            return f"HW={st.get('HW')} (expected MON: controller not in bus-monitoring mode)"
    return None


def abort(ser, why):
    """Close the channel immediately and exit."""
    try:
        send(ser, "C")
        send(ser, "M1")
        ser.close()
    except Exception:
        pass
    print(f"{BAD} {why}")
    print(f"{BAD} Channel closed. Not sniffing.")
    sys.exit(1)


def read_reply(ser, wait=0.4):
    """Collect whatever comes back for `wait` seconds."""
    end = time.time() + wait
    buf = b""
    while time.time() < end:
        chunk = ser.read(ser.in_waiting or 1)
        if chunk:
            buf += chunk
    return buf


def parse_frame(line):
    """Parse one slcan frame line (without the trailing CR). Returns dict or None."""
    if not line:
        return None
    k = line[0]
    try:
        if k in "tr":          # standard ID classic
            ext, fd, idlen = False, False, 3
        elif k in "TR":        # extended ID classic
            ext, fd, idlen = True, False, 8
        elif k in "db":        # standard ID CAN FD
            ext, fd, idlen = False, True, 3
        elif k in "DB":        # extended ID CAN FD
            ext, fd, idlen = True, True, 8
        else:
            return None
        rtr = k in "rR"
        can_id = int(line[1:1 + idlen], 16)
        dlc_code = int(line[1 + idlen], 16)
        length = FD_LEN.get(dlc_code, dlc_code) if fd else min(dlc_code, 8)
        data = b""
        if not rtr:
            hexdata = line[2 + idlen:2 + idlen + length * 2]
            data = bytes.fromhex(hexdata)
        return {"id": can_id, "ext": ext, "rtr": rtr, "data": data}
    except (ValueError, IndexError):
        return None


def fmt_id(f):
    return f"0x{f['id']:08X}" if f["ext"] else f"0x{f['id']:03X}"


def main():
    ap = argparse.ArgumentParser(description="Silent-mode CAN sniffer for CANable 2.0 (slcan)")
    ap.add_argument("port", help="serial port, e.g. /dev/cu.usbmodem1101")
    ap.add_argument("--speed", type=int, default=125000, help="bus bitrate (default 125000)")
    ap.add_argument("--baseline", type=float, default=10.0,
                    help="seconds to learn background changes before reporting (default 10)")
    ap.add_argument("--all", action="store_true", help="print every frame instead of changes")
    ap.add_argument("--log", help="also write every frame to this CSV file")
    ap.add_argument("--status", type=float, default=5.0, help="status line interval in seconds")
    ap.add_argument("--allow-non-ro", action="store_true",
                    help="accept the normal (non read-only) silentfix build; silent mode is still verified")
    args = ap.parse_args()

    if args.speed not in SPEEDS:
        print(f"{BAD} Unsupported speed {args.speed}. Use one of: "
              + ", ".join(str(s) for s in sorted(SPEEDS)))
        sys.exit(1)

    print("\n=== CANable silent-mode sniffer ===\n")

    # 1. Open the serial port
    try:
        ser = serial.Serial(args.port, 115200, timeout=0.05)
    except serial.SerialException as e:
        print(f"{BAD} Could not open {args.port}: {e}")
        print("   Is another program (SavvyCAN, miniterm, can.viewer) using the port?")
        sys.exit(1)
    print(f"{OK} Opened serial port {args.port}")

    # 2. Make sure the channel is closed and the board is alive
    time.sleep(0.5)                 # let the USB serial link settle after opening
    ser.reset_input_buffer()
    send(ser, "C")
    read_reply(ser, 0.3)
    ser.reset_input_buffer()
    r = command(ser, "V")
    reply = r.decode("ascii", "replace").strip("\r\n\x07 ") if r and r != b"\x07" else ""
    if not reply:
        print(f"{BAD} No reply to the version request (V).")
        print("   Likely causes: wrong port (e.g. the K+DCAN cable's usbserial port),")
        print("   another program holding the port, or the board needs replugging.")
        ser.close()
        sys.exit(1)
    print(f"{OK} CANable responded: {reply}")
    if "silentfix" not in reply:
        print(f"{BAD} This is not the silentfix firmware. Stock firmware cannot do")
        print("   silent mode (it always ACKs). Refusing to continue.")
        ser.close()
        sys.exit(1)

    # 3. Silent mode, speed - each must be confirmed with \r
    for cmd_text, desc in (("M1", "silent / bus-monitoring mode (no ACKs, no error frames)"),
                           (SPEEDS[args.speed], f"{args.speed} bps")):
        r = command(ser, cmd_text)
        if r != b"\r":
            abort(ser, f"{cmd_text} was not confirmed (reply {r!r})")
        print(f"{OK} {cmd_text:<3} confirmed -> {desc}")

    # 4. Verify state before opening
    st = parse_status(command(ser, "?"))
    problem = status_problem(st, need_open=False, allow_non_ro=args.allow_non_ro)
    if problem:
        abort(ser, f"Pre-open check failed: {problem}")
    if st.get("BITRATE") != SPEEDS[args.speed]:
        abort(ser, f"Pre-open check failed: BITRATE={st.get('BITRATE')} "
                   f"(expected {SPEEDS[args.speed]})")
    print(f"{OK} Board reports MODE={st['MODE']} RO={st.get('RO')} BITRATE={st['BITRATE']}")

    # 5. Open, then verify the CAN controller really is in bus-monitoring mode
    ser.reset_input_buffer()
    r = command(ser, "O")
    if r != b"\r":
        abort(ser, f"O was not confirmed (reply {r!r})")
    st = parse_status(command(ser, "?"))
    problem = status_problem(st, need_open=True, allow_non_ro=args.allow_non_ro)
    if problem:
        abort(ser, f"Post-open check failed: {problem}")
    print(f"{OK} Channel open. Controller reports HW={st['HW']} "
          f"(bus monitoring: no ACKs, no error frames)")
    print(f"{OK} This program never sends transmit commands\n")

    if args.all:
        print("Printing every frame. Ctrl-C to stop.\n")
    else:
        print(f"Learning background traffic for {args.baseline:.0f} s - DON'T touch anything...")

    logf = writer = None
    if args.log:
        logf = open(args.log, "w", newline="")
        writer = csv.writer(logf)
        writer.writerow(["time_s", "id", "extended", "rtr", "len", "data_hex"])

    last_data = {}          # id -> bytes
    noisy = {}              # id -> bytearray mask of bits that change during baseline
    counts = {}
    t0 = time.time()
    baseline_done = args.all
    total = last_status_count = 0
    last_status = t0
    bel_count = 0
    last_hw = "MON"
    unanswered = 0          # '?' polls sent without a status reply yet
    buf = b""

    try:
        while True:
            chunk = ser.read(ser.in_waiting or 1)
            now = time.time()
            if chunk:
                buf += chunk
                while True:
                    # BEL (0x07) = firmware error/refusal
                    if b"\x07" in buf:
                        bel_count += buf.count(b"\x07")
                        buf = buf.replace(b"\x07", b"")
                    i = buf.find(b"\r")
                    if i < 0:
                        break
                    line = buf[:i].decode("ascii", "replace").strip()
                    buf = buf[i + 1:]
                    if line.startswith("?"):
                        st = parse_status(line.encode())
                        problem = status_problem(st, need_open=True,
                                                 allow_non_ro=args.allow_non_ro)
                        if problem:
                            abort(ser, f"Status check failed while running: {problem}")
                        last_hw = st.get("HW")
                        unanswered = 0
                        continue
                    f = parse_frame(line)
                    if not f:
                        continue
                    total += 1
                    key = (f["id"], f["ext"])
                    counts[key] = counts.get(key, 0) + 1
                    if writer:
                        writer.writerow([f"{now - t0:.4f}", fmt_id(f), int(f["ext"]),
                                         int(f["rtr"]), len(f["data"]), f["data"].hex()])

                    prev = last_data.get(key)
                    last_data[key] = f["data"]

                    if args.all:
                        print(f"{now - t0:9.3f}  {fmt_id(f)}  [{len(f['data'])}]  "
                              + " ".join(f"{b:02X}" for b in f["data"]))
                        continue

                    if prev is None:
                        noisy.setdefault(key, bytearray(max(len(f["data"]), 64)))
                        continue
                    mask = noisy.setdefault(key, bytearray(max(len(f["data"]), 64)))
                    n = min(len(prev), len(f["data"]))
                    changed = [(b, prev[b] ^ f["data"][b]) for b in range(n)
                               if prev[b] != f["data"][b]]
                    if not changed:
                        continue
                    if not baseline_done:
                        for b, x in changed:
                            mask[b] |= x          # remember noisy bits ("notch")
                        continue
                    # Report only bits that were quiet during the baseline
                    report = [(b, x & ~mask[b] & 0xFF) for b, x in changed]
                    report = [(b, x) for b, x in report if x]
                    if report:
                        parts = []
                        for b, x in report:
                            bits = ",".join(str(bit) for bit in range(8) if x & (1 << bit))
                            parts.append(f"byte{b}: {prev[b]:02X}->{f['data'][b]:02X} (bit {bits})")
                        print(f"{now - t0:9.3f}  {fmt_id(f)}  " + "  ".join(parts))

            if not baseline_done and now - t0 >= args.baseline:
                baseline_done = True
                print(f"{OK} Baseline done: {len(counts)} IDs seen, background bits ignored.")
                print("   Now open/close doors, lock/unlock, switch lights - changes appear below.\n")

            if now - last_status >= args.status:
                rate = (total - last_status_count) / (now - last_status)
                # Read-only status query. The reply is handled in the frame loop
                # above, so no frames are lost while waiting for it.
                if unanswered >= 3:
                    abort(ser, "Board stopped answering status queries; cannot verify silent mode")
                send(ser, "?")
                unanswered += 1
                print(f"   [status] {rate:7.1f} frames/s  {len(counts)} IDs  total {total}"
                      f"  mode HW={last_hw}"
                      f"{'  BEL x' + str(bel_count) if bel_count else ''}")
                if total == 0 and now - t0 > args.status * 2:
                    print("   No frames yet: check ignition is on, wiring (CANH/CANL/GND),"
                          " termination, and try another --speed.")
                last_status, last_status_count = now, total

    except KeyboardInterrupt:
        print("\nStopping...")
    finally:
        try:
            send(ser, "C")
            send(ser, "M1")
            ser.close()
            print(f"{OK} Channel closed. CANable left in silent mode (M1).")
        except Exception:
            pass
        if logf:
            logf.close()
            print(f"{OK} Log saved to {args.log}")


if __name__ == "__main__":
    main()
