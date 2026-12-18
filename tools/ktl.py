#!/usr/bin/env python3
"""Reads a Kaonic telemetry recording (.ktl).

    ktl.py FILE                 a summary: counts, loss, talk bursts, how it ended
    ktl.py FILE --list          one line per record
    ktl.py FILE --json          every record as a JSON line (bytes as hex)
    ktl.py FILE --list --type packet --type event     only some record types

The file: "KTL1", a version byte and three zero bytes, then records of
`type u8 | length u32 | time u64 | body`, little endian, the time in Unix microseconds.
"""

import argparse
import collections
import datetime
import json
import struct
import sys

TYPES = {1: "frame", 2: "packet", 3: "event", 4: "snapshot"}
PACKET_TYPES = ["data", "announce", "link_request", "proof"]
DESTINATION_TYPES = ["single", "group", "plain", "link"]
CONTEXTS = {0x00: "", 0xFA: "keepalive", 0xFB: "link_identify", 0xFC: "link_close", 0xFD: "link_proof", 0xFE: "link_rtt", 0xFF: "link_request_proof", 0x0B: "path_response"}


def records(data):
    """Yields (type name, time in microseconds, body)."""
    if data[:4] != b"KTL1":
        sys.exit("not a Kaonic telemetry file")
    at = 8
    while at + 13 <= len(data):
        kind, length, time = struct.unpack_from("<BIQ", data, at)
        body = data[at + 13 : at + 13 + length]
        if len(body) < length:
            break  # cut off mid-record (downloaded while recording)
        yield TYPES.get(kind, str(kind)), time, body
        at += 13 + length


def frame(body):
    direction, flags, rssi, airtime = struct.unpack_from("<BBbI", body)
    return {"direction": "tx" if direction else "rx", "corrupt": bool(flags & 1), "rssi": None if rssi == 127 else rssi, "airtime_us": airtime, "len": len(body) - 7, "bytes": body[7:].hex()}


def packet(body):
    """The Reticulum header of a serialized packet."""
    raw = body[1:]
    out = {"direction": "tx" if body[0] else "rx", "len": len(raw), "bytes": raw.hex()}
    if len(raw) < 19:
        return out
    flags, hops = raw[0], raw[1]
    two_addresses = bool(flags & 0x40)
    at = 2
    if two_addresses:
        out["transport"] = raw[at : at + 16].hex()
        at += 16
    out.update(
        type=PACKET_TYPES[flags & 3],
        destination_type=DESTINATION_TYPES[(flags >> 2) & 3],
        hops=hops,
        destination=raw[at : at + 16].hex(),
    )
    at += 16
    if at < len(raw):
        out["context"] = CONTEXTS.get(raw[at], hex(raw[at]))
        out["data_len"] = len(raw) - at - 1
    return out


def decoded(kind, body):
    if kind == "frame":
        return frame(body)
    if kind == "packet":
        return packet(body)
    try:
        return json.loads(body)
    except ValueError:
        return {"raw": body.hex()}


def clock(time):
    return datetime.datetime.fromtimestamp(time / 1e6, datetime.timezone.utc).strftime("%H:%M:%S.%f")[:-3]


def line(kind, time, value):
    if kind == "frame":
        what = f"{value['direction']} {value['len']:5} B  rssi {value['rssi']}  {value['airtime_us'] / 1000:.1f} ms{'  CORRUPT' if value['corrupt'] else ''}"
    elif kind == "packet":
        what = f"{value['direction']} {value.get('type', '?'):12} to {value.get('destination_type', '?'):6} {value.get('destination', '')[:8]} hops {value.get('hops')} {value.get('context', '')} {value['len']} B"
    elif kind == "event":
        rest = {key: item for key, item in value.items() if key != "kind"}
        what = f"{value.get('kind')} {json.dumps(rest)[:160]}"
    else:
        what = ", ".join(value.keys())
    return f"{clock(time)} {kind:8} {what}"


def summary(items):
    counts = collections.Counter()
    frames = collections.Counter()
    packets = collections.Counter()
    events = collections.Counter()
    ptt = collections.Counter()
    bursts = []
    adaptation = []
    links = []
    first = last = None
    device = None
    stop = None
    for kind, time, value in items:
        first = first or time
        last = time
        counts[kind] += 1
        if kind == "frame":
            frames[(value["direction"], "corrupt" if value["corrupt"] else "ok")] += 1
        elif kind == "packet":
            packets[(value["direction"], value.get("type"), value.get("destination_type"), value.get("context", ""))] += 1
        elif kind == "event":
            events[value.get("kind")] += 1
            if value.get("kind") in ("ptt.rx", "ptt.tx"):
                ptt[(value["kind"], value.get("outcome"))] += 1
            if value.get("kind") == "ptt.burst":
                bursts.append(value["burst"])
            if value.get("kind") == "telemetry.stop":
                stop = value.get("reason")
            if value.get("kind") == "adapt":
                adaptation.append((time, value.get("entry") or {}))
            if value.get("kind") == "log" and value.get("topic") == "link":
                links.append((time, value.get("text", "")))
        elif kind == "snapshot" and device is None:
            device = (value.get("state") or {}).get("device")
    if first is None:
        print("no records")
        return
    print(f"{clock(first)} to {clock(last)} UTC, {(last - first) / 1e6:.1f} s; ended: {stop or 'still recording when downloaded'}")
    if device:
        print(f"device {device.get('codename')} {device.get('model')} hub {device.get('versions', {}).get('hub')} identity {device.get('identity_hash')}")
    print("records:", dict(counts))
    received = frames[("rx", "ok")] + frames[("rx", "corrupt")]
    if received:
        print(f"frames: sent {frames[('tx', 'ok')]}, received {received}, of them not decoded {frames[('rx', 'corrupt')]} ({100 * frames[('rx', 'corrupt')] / received:.1f} %)")
    for key, count in packets.most_common(12):
        print(f"  packets {count:6}  {' '.join(str(part) for part in key if part)}")
    for key, count in sorted(events.items(), key=lambda item: -item[1]):
        print(f"  events  {count:6}  {key}")
    if ptt:
        print("push-to-talk packets:", {f"{kind} {outcome}": count for (kind, outcome), count in ptt.items()})
    for burst in bursts:
        talker = burst.get("talker") or {}
        total = burst["frames"] + burst["lost_frames"]
        print(f"  burst from {talker.get('codename') or talker.get('id', '?')[:8]}{' (this device)' if talker.get('local') else ''}: {burst['duration_ms'] / 1000:.1f} s, played {burst['frames']}/{total}, audible gaps {burst['audible_gaps']}, longest {burst['longest_gap_ms']} ms, ended {burst['ended']}")
    if adaptation:
        # Adaptation decisions next to link changes, so their effect on links shows.
        print("adaptation and links:")
        timeline = [(time, f"{entry.get('band', '')} {entry.get('outcome', '')}: {entry.get('text', '')}") for time, entry in adaptation]
        timeline += [(time, f"link: {text}") for time, text in links]
        for time, text in sorted(timeline):
            print(f"  {clock(time)}  {text}")


def main():
    parser = argparse.ArgumentParser(description="Reads a Kaonic telemetry recording (.ktl).")
    parser.add_argument("file")
    parser.add_argument("--list", action="store_true", help="one line per record")
    parser.add_argument("--json", action="store_true", help="every record as a JSON line")
    parser.add_argument("--type", action="append", choices=list(TYPES.values()), help="only these record types")
    args = parser.parse_args()
    with open(args.file, "rb") as file:
        data = file.read()
    items = ((kind, time, decoded(kind, body)) for kind, time, body in records(data) if not args.type or kind in args.type)
    if args.json:
        for kind, time, value in items:
            print(json.dumps({"type": kind, "time_us": time, **value}))
    elif args.list:
        for kind, time, value in items:
            print(line(kind, time, value))
    else:
        summary(items)


if __name__ == "__main__":
    main()
