#!/usr/bin/env python3
"""Bench the VPN's UDP and TCP throughput with iperf3.

UDP (the default): for each datagram size, runs `iperf3 -u` tests against a
server across the VPN: it doubles the offered rate until loss goes past
--loss-pct, then bisects between the last good and the first lossy rate until
they are within --precision of each other. The result per size is the highest
good rate.

TCP (--proto tcp): one test per segment size (MSS, `-M`) with no rate limit:
TCP finds its own rate, and the table shows its goodput, retransmits and RTT.
With --tcp-search, runs the same rate search as UDP instead, with `-b`.

    python3 bench-iperf3.py 10.78.188.84                  # iperf3 -s already running there
    python3 bench-iperf3.py 10.78.188.84 --server "ssh root@10.78.188.84"
    python3 bench-iperf3.py 10.78.188.84 --sizes 1472,1024,512 --loss-pct 2 --secs 20
    python3 bench-iperf3.py 10.78.188.84 --proto tcp
    python3 bench-iperf3.py 10.78.188.84 --proto tcp --tcp-search
    python3 bench-iperf3.py 10.78.188.84 --proto tcp --sizes 1460 --tcp-windows 2K,4K,8K,16K
    python3 bench-iperf3.py 10.78.188.84 --dry-run        # show the first commands

The client runs on this machine. The server is either already running
(`iperf3 -s`) or started by the script under --server, a command prefix such as
`ssh [options] [user@]host`; the script stops it at the end. Logins must not
prompt for a password: check with `<ssh command> -o BatchMode=yes true` first.

Sizes: 1472 B is the largest datagram that fits the VPN's 1500 B tunnel MTU
(1900 B VPN packets) after 20 B IPv4 and 8 B UDP headers. Larger ones are sent
as IP fragments, and losing any fragment loses the datagram.

Loss: the larger of what the server reports (gaps in the sequence numbers) and
the share of sent bytes that never arrived. The VPN queues packets, so at
overload some are still in flight when the test ends; the server does not see
those as lost, but they were not delivered at that rate either.

TCP sizes are segment sizes (MSS): each packet is the MSS plus 40 B of IPv4 and
TCP headers, so 1460 is the largest at the 1500 B tunnel MTU (the VPN clamps
connections to it anyway). iperf3's `-l` is only how much it writes to the
socket at a time; TCP cuts the stream into segments itself. It does matter for
the figures: iperf3 counts TCP bytes in whole writes, so the script passes
`-l 1K` (--tcp-length) instead of iperf3's 128 KB, which would round a slow
link's result down to nothing.

TCP figures: goodput is what the server received. Retransmit % is retransmitted
segments against the segments received (bytes / MSS). RTT is the sender's
smoothed RTT (mean and max over the test), from Linux. In --tcp-search, a rate
is good when retransmits stay within --loss-pct and the goodput is within
--loss-pct of the offered rate: paced by -b, TCP slows down to what the link
carries rather than losing much.

TCP windows (--tcp-windows): each MSS is tested with each window, passed to
iperf3 `-w` (the socket buffer sizes on both ends), which caps how much TCP
keeps in flight. Unlimited, TCP keeps far more in flight than the link's
bandwidth x delay (about 1.2 KB at 50 kbit/s and 200 ms): the VPN's queues
fill, the RTT rises, and packets are dropped or retransmitted on timeouts. A
small window can cut retransmits without costing goodput.

Errors: a test that fails with an iperf3 error (e.g. its control connection
timed out on the busy VPN) says nothing about the rate, so it is run again, up
to --retries more times. Only if every attempt fails does the search count the
rate as not good, and the summary then says "error at" that rate.

Rates are in bits per second, decimal (20K = 20000, 1.5M = 1500000).
"""

import argparse
import csv
import json
import queue
import shlex
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

UDP = "udp"
TCP = "tcp"
DEFAULT_SIZES = {UDP: "1472,1024,512", TCP: "1460,1024,512"}

# Allowed beyond --secs for one test: connecting and collecting the server's
# results over a VPN that may be saturated.
TEST_MARGIN_S = 30
# Below --start / this, give up looking for a good rate.
MIN_RATE_DIVISOR = 32


def parse_rate(text):
    """'20K' / '1.5M' / '2G' / '50000' -> bits per second."""
    t = text.strip().upper()
    mult = {"K": 1e3, "M": 1e6, "G": 1e9}.get(t[-1:], 1)
    if mult != 1:
        t = t[:-1]
    try:
        value = float(t) * mult
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a rate: {text!r} (e.g. 20K, 1.5M)")
    if value <= 0:
        raise argparse.ArgumentTypeError(f"rate must be positive: {text!r}")
    return int(value)


def kbps(bps):
    return "" if bps is None else f"{bps / 1000:.1f}"


def fmt(value, spec, unit=""):
    return "" if value is None else f"{value:{spec}}{unit}"


# --- iperf3 ----------------------------------------------------------------------


def with_prefix(prefix, cmd, tty=False):
    """`cmd` run under a command prefix: empty (here) or an ssh command."""
    if not prefix:
        return cmd
    if prefix[0] == "ssh":
        if len(prefix) < 2:
            raise ValueError("--server has no host")
        # Options go before the destination: ssh runs anything after it. A tty
        # makes the remote command get a hangup when ssh is stopped.
        opts = ["-tt" if tty else "-T", "-o", "BatchMode=yes"]
        return [prefix[0]] + opts + prefix[1:] + [shlex.join(cmd)]
    return prefix + cmd


class Server:
    """`iperf3 -s` started under a command prefix, logged to a file."""

    def __init__(self, prefix, port, log_path):
        argv = with_prefix(prefix, ["iperf3", "-s", "-p", str(port), "--forceflush"], tty=True)
        self.log = open(log_path, "w")
        self.log.write("$ " + shlex.join(argv) + "\n")
        self.lines = queue.Queue()
        self.tail = []
        self.proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT, text=True, bufsize=1)
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self.proc.stdout:
            self.log.write(line)
            self.log.flush()
            line = line.rstrip("\r\n")
            self.tail = (self.tail + [line])[-5:]
            self.lines.put(line)
        self.lines.put(None)

    def wait_ready(self, timeout):
        deadline = time.monotonic() + timeout
        while (left := deadline - time.monotonic()) > 0:
            try:
                line = self.lines.get(timeout=left)
            except queue.Empty:
                break
            if line is None:
                break
            if "Server listening" in line:
                return True
        return False

    def why(self):
        last = next((l for l in reversed(self.tail) if l.strip()), "")
        return last.strip() or f"exit code {self.proc.poll()}"

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.log.close()


def udp_argv(args, rate, size):
    return ["iperf3", "-c", args.addr, "-p", str(args.port), "-u", "-b", str(rate), "-l", str(size),
            "-t", str(args.secs), "-J", "--connect-timeout", "5000"]


def tcp_argv(args, size, rate=None, window=None):
    return (["iperf3", "-c", args.addr, "-p", str(args.port), "-M", str(size), "-l", args.tcp_length]
            + (["-w", window] if window else [])
            + (["-b", str(rate)] if rate else [])
            + ["-t", str(args.secs), "-J", "--connect-timeout", "5000"])


def udp_result(report):
    """Figures from an iperf3 -J UDP client report: newer iperf3 has sum_sent and
    sum_received; older ones have one `sum` holding the server's loss figures."""
    end = report.get("end", {})
    sent, recv = end.get("sum_sent"), end.get("sum_received")
    total = end.get("sum") or {}
    secs = (sent or total).get("seconds") or 0
    sent_bytes = (sent or total).get("bytes")
    lost_pct = (recv or total).get("lost_percent")
    jitter = (recv or total).get("jitter_ms")
    if recv and recv.get("bytes") is not None:
        recv_bytes = recv["bytes"]
    elif sent_bytes is not None and lost_pct is not None:
        recv_bytes = sent_bytes * (1 - lost_pct / 100)
    else:
        recv_bytes = None
    loss = lost_pct
    if sent_bytes and recv_bytes is not None:
        undelivered = max(0.0, 100 * (1 - recv_bytes / sent_bytes))
        loss = undelivered if loss is None else max(loss, undelivered)
    rate = lambda b: None if b is None or not secs else b * 8 / secs
    return {
        "sent_bps": rate(sent_bytes),
        "recv_bps": rate(recv_bytes),
        "loss_pct": loss,
        "server_loss_pct": lost_pct,
        "jitter_ms": jitter,
        "packets": (recv or total).get("packets"),
        "lost_packets": (recv or total).get("lost_packets"),
    }


def tcp_result(report, mss):
    """Figures from an iperf3 -J TCP client report (the client is the sender)."""
    end = report.get("end", {})
    sent, recv = end.get("sum_sent") or {}, end.get("sum_received") or {}
    retransmits = sent.get("retransmits")
    recv_bytes = recv.get("bytes")
    retrans_pct = None
    if retransmits is not None and recv_bytes:
        retrans_pct = 100 * retransmits * mss / recv_bytes
    streams = end.get("streams") or [{}]
    sender = streams[0].get("sender") or {}
    ms = lambda us: None if us is None else us / 1000
    return {
        "sent_bps": sent.get("bits_per_second"),
        "recv_bps": recv.get("bits_per_second"),
        "retransmits": retransmits,
        "retrans_pct": retrans_pct,
        "mean_rtt_ms": ms(sender.get("mean_rtt")),
        "max_rtt_ms": ms(sender.get("max_rtt")),
    }


def run_iperf3(argv, timeout, json_path):
    """The parsed JSON report, or (None, error text).

    Logs every test to `json_path` as valid JSON headed by the exact command:
    iperf3's own report with "command" and "exit_code" added in front, or, when
    there is no report, the error and whatever iperf3 printed."""
    log = {"command": shlex.join(argv), "exit_code": None}

    def done(report, error, stdout="", stderr=""):
        if report is not None:
            log.update(report)
        else:
            log.update(error=error, stdout=stdout)
        if stderr:
            log["stderr"] = stderr
        json_path.write_text(json.dumps(log, indent=2) + "\n")
        return report, error

    try:
        p = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as e:
        text = lambda b: (b.decode(errors="replace") if isinstance(b, bytes) else b) or ""
        return done(None, f"no result within {timeout} s", text(e.stdout), text(e.stderr))
    except FileNotFoundError:
        return done(None, f"{argv[0]} not found")
    log["exit_code"] = p.returncode
    try:
        report = json.loads(p.stdout)
    except json.JSONDecodeError:
        last = (p.stderr or p.stdout).strip().splitlines()[-1:] or [f"exit code {p.returncode}"]
        return done(None, last[0], p.stdout, p.stderr)
    if not isinstance(report, dict):
        return done(None, "iperf3 output is not a JSON object", p.stdout, p.stderr)
    done(report, None, stderr=p.stderr)
    return (None, report["error"]) if report.get("error") else (report, None)


# --- rate search -----------------------------------------------------------------


def search(test, start, maximum, precision):
    """Highest good rate per `test(rate) -> row` (row["status"] == "good").

    Doubles from `start` up to the first bad rate (or `maximum`), halving instead
    if `start` itself is bad, then bisects until bad / good < `precision`.
    Returns (best good row or None, bad rate bound or None, rows in run order)."""
    rows, good, bad = [], None, None

    def run(rate):
        row = test(rate)
        rows.append(row)
        return row["status"] == "good"

    rate = start
    if run(rate):
        good = rows[-1]
        while rate < maximum:
            rate = min(rate * 2, maximum)
            if not run(rate):
                bad = rate
                break
            good = rows[-1]
    else:
        bad = rate
        floor = start / MIN_RATE_DIVISOR
        while good is None:
            rate = rate // 2
            if rate < floor or rate < 1:
                return None, bad, rows
            if run(rate):
                good = rows[-1]
            else:
                bad = rate

    while bad is not None and bad / good["rate_bps"] >= precision:
        rate = (good["rate_bps"] + bad) // 2
        if rate in (good["rate_bps"], bad):
            break
        if run(rate):
            good = rows[-1]
        else:
            bad = rate
    return good, bad, rows


def tcp_judge(args, row):
    """--tcp-search: good when retransmits and the shortfall from the offered rate
    are both within --loss-pct."""
    recv, retrans = row["recv_bps"], row["retrans_pct"]
    if recv is None or recv < row["rate_bps"] * (1 - args.loss_pct / 100):
        return "short"
    if retrans is not None and retrans > args.loss_pct:
        return "lossy"
    return "good"


def make_test(args, size, window, out_dir, counter, all_rows):
    """`test(rate) -> row` for one size (and TCP window, or None); rate None is a
    TCP test with no -b. A test ending in an iperf3 error is run again, up to
    --retries more times; every attempt is its own numbered test."""
    def test(rate=None):
        for attempt in range(args.retries + 1):
            row = run_once(rate, attempt)
            if row["status"] != "error":
                break
        return row

    def run_once(rate, attempt):
        counter[0] += 1
        n = counter[0]
        if n > 1 and args.gap:
            time.sleep(args.gap)
        name = f"{n:03d}-{args.proto}-{size}" + (f"-w{window}" if window else "") + (f"-{rate}" if rate else "")
        argv = udp_argv(args, rate, size) if args.proto == UDP else tcp_argv(args, size, rate, window)
        report, error = run_iperf3(argv, args.secs + TEST_MARGIN_S, out_dir / f"{name}.json")
        row = {"test": n, "proto": args.proto, "size": size, "window": window, "rate_bps": rate,
               "attempt": attempt + 1}
        if error:
            row.update(status="error", error=error)
        elif args.proto == UDP:
            row.update(udp_result(report))
            loss = row["loss_pct"]
            row["status"] = "good" if loss is not None and loss <= args.loss_pct else "lossy"
        else:
            row.update(tcp_result(report, size))
            row["status"] = tcp_judge(args, row) if rate else "ok"
        all_rows.append(row)
        offered = f"offered {kbps(rate):>8} kbit/s  " if rate else ""
        if args.proto == UDP:
            figures = (f"loss {fmt(row.get('loss_pct'), '.1f', '%'):>6}"
                       f"  jitter {fmt(row.get('jitter_ms'), '.1f', ' ms'):>9}")
        else:
            figures = (f"retransmits {fmt(row.get('retransmits'), 'd'):>4} ({fmt(row.get('retrans_pct'), '.1f', '%')})"
                       f"  RTT {fmt(row.get('mean_rtt_ms'), '.0f', ' ms'):>7}")
        win = f"w {window:>4}  " if window else ""
        error = ""
        if row.get("error"):
            error = f": {row['error']}"
            if attempt < args.retries:
                error += f" (retrying, {attempt + 1}/{args.retries})"
        print(f"  #{n:<3} {size:>5} B  {win}{offered}received {kbps(row.get('recv_bps')):>8} kbit/s  {figures}"
              f"  {row['status']}{error}", flush=True)
        return row
    return test


# --- output --------------------------------------------------------------------


def table(head, rows):
    widths = [max(len(x) for x in col) for col in zip(head, *rows)]
    fmt_row = lambda r: "  ".join(c.rjust(w) for c, w in zip(r, widths))
    return "\n".join([fmt_row(head), fmt_row(["-" * w for w in widths])] + [fmt_row(r) for r in rows])


def with_window(head, rows, keys, windows):
    """Adds a window column after the first one when windows were swept."""
    if not windows:
        return head, rows
    return ([head[0], "window"] + head[1:],
            [[r[0], w or ""] + r[1:] for r, (_, w) in zip(rows, keys)])


def search_summary(results, args):
    """One row per size (and window) from the rate search: its highest good rate."""
    if args.proto == UDP:
        head = ["size B", "max rate kbit/s", "goodput kbit/s", "loss %", "jitter ms", "tests", "note"]
        figures = lambda r: [fmt(r.get("loss_pct"), ".1f"), fmt(r.get("jitter_ms"), ".1f")]
    else:
        head = ["MSS B", "max rate kbit/s", "goodput kbit/s", "retransmit %", "mean RTT ms", "tests", "note"]
        figures = lambda r: [fmt(r.get("retrans_pct"), ".1f"), fmt(r.get("mean_rtt_ms"), ".0f")]
    rows = []
    for (size, _), (good, bad, runs) in results.items():
        if good is None:
            note = "no rate down to " + kbps(args.start / MIN_RATE_DIVISOR) + " kbit/s was good"
            rows.append([str(size), "-", "-", "-", "-", str(len(runs)), note])
            continue
        if bad is None:
            note = "good up to --max"
        else:
            # Why the bad rate was not good: lossy, short or error.
            why = next((r["status"] for r in reversed(runs) if r["rate_bps"] == bad), "not good")
            note = f"{why} at {kbps(bad)}"
        rows.append([str(size), kbps(good["rate_bps"]), kbps(good["recv_bps"])] + figures(good)
                    + [str(len(runs)), note])
    return table(*with_window(head, rows, results.keys(), args.tcp_windows))


def tcp_sweep_summary(results, args):
    """One row per MSS (and window) from the unlimited TCP tests."""
    head = ["MSS B", "goodput kbit/s", "retransmits", "retransmit %", "mean RTT ms", "max RTT ms", "note"]
    rows = []
    for (size, _), row in results.items():
        if row["status"] == "error":
            rows.append([str(size), "-", "-", "-", "-", "-", row["error"]])
            continue
        rows.append([str(size), kbps(row["recv_bps"]), fmt(row["retransmits"], "d"), fmt(row["retrans_pct"], ".1f"),
                     fmt(row["mean_rtt_ms"], ".0f"), fmt(row["max_rtt_ms"], ".0f"), ""])
    return table(*with_window(head, rows, results.keys(), args.tcp_windows))


def write_csv(path, rows):
    fields = []
    for r in rows:
        fields += [k for k in r if k not in fields]
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


# --- main ----------------------------------------------------------------------


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("addr", help="the iperf3 server's address across the VPN")
    p.add_argument("--proto", choices=[UDP, TCP], default=UDP, help="what to bench (default: %(default)s)")
    p.add_argument("--server", default="",
                   help="start iperf3 -s under this command prefix, e.g. \"ssh root@host\" "
                        "(default: it is already running)")
    p.add_argument("--port", type=int, default=5201, help="iperf3 port (default: %(default)s)")
    p.add_argument("--sizes", help=f"UDP datagram sizes / TCP segment sizes (MSS) in bytes "
                                   f"(default: {DEFAULT_SIZES[UDP]} / {DEFAULT_SIZES[TCP]})")
    p.add_argument("--loss-pct", type=float, default=3,
                   help="highest acceptable loss %% (--tcp-search: retransmits and shortfall) "
                        "(default: %(default)s)")
    p.add_argument("--tcp-search", action="store_true",
                   help="TCP: search for the highest good -b rate per MSS instead of one unlimited test")
    p.add_argument("--tcp-windows", type=lambda s: [w.strip() for w in s.split(",") if w.strip()],
                   help="TCP: window sizes (iperf3 -w) to test each MSS with, e.g. 2K,4K,8K,16K "
                        "(default: no -w)")
    p.add_argument("--tcp-length", default="1K",
                   help="TCP: iperf3 -l, the write size; iperf3 counts TCP bytes in whole writes "
                        "(default: %(default)s)")
    p.add_argument("--secs", type=int, default=20, help="length of each test (default: %(default)s)")
    p.add_argument("--start", type=parse_rate, default=parse_rate("200K"),
                   help="first rate tried (default: 200K)")
    p.add_argument("--max", type=parse_rate, default=parse_rate("4M"), help="highest rate tried (default: 4M)")
    p.add_argument("--precision", type=float, default=1.1,
                   help="stop when the lossy rate is under this times the good one (default: %(default)s)")
    p.add_argument("--retries", type=int, default=3,
                   help="times to run a test again when it fails with an iperf3 error (default: %(default)s)")
    p.add_argument("--gap", type=float, default=3,
                   help="seconds between tests, for the VPN's queues to drain (default: %(default)s)")
    p.add_argument("--out", help="results directory (default: iperf3-<proto>-<date>-<time>)")
    p.add_argument("--dry-run", action="store_true", help="print the first commands per size, run nothing")
    args = p.parse_args()

    try:
        sizes = [int(s) for s in (args.sizes or DEFAULT_SIZES[args.proto]).split(",") if s.strip()]
    except ValueError:
        p.error(f"--sizes must be numbers like {DEFAULT_SIZES[args.proto]}")
    if not sizes or any(not 1 <= s <= 65507 for s in sizes):
        p.error("--sizes must be 1-65507")
    if args.tcp_search and args.proto != TCP:
        p.error("--tcp-search needs --proto tcp")
    if args.tcp_windows is not None and (args.proto != TCP or not args.tcp_windows):
        p.error("--tcp-windows needs --proto tcp and sizes like 2K,4K,8K")
    windows = args.tcp_windows or [None]
    searching = args.proto == UDP or args.tcp_search
    if args.secs < 1:
        p.error("--secs must be at least 1")
    if args.retries < 0:
        p.error("--retries must not be negative")
    if args.precision <= 1:
        p.error("--precision must be above 1")
    if args.start > args.max:
        p.error("--start is above --max")
    if args.loss_pct < 0:
        p.error("--loss-pct must not be negative")
    try:
        server_argv = with_prefix(shlex.split(args.server), ["iperf3", "-s", "-p", str(args.port), "--forceflush"], tty=True) \
            if args.server else None
    except ValueError as e:
        p.error(str(e))

    if args.dry_run:
        if server_argv:
            print("server: " + shlex.join(server_argv))
        argv = (lambda size, rate, window: udp_argv(args, rate, size)) if args.proto == UDP else \
            (lambda size, rate, window: tcp_argv(args, size, rate, window))
        for size, window in [(s, w) for s in sizes for w in windows]:
            if not searching:
                print("  " + shlex.join(argv(size, None, window)))
                continue
            rate = args.start
            print(f"{size} B" + (f", window {window}" if window else "") + ", doubling until not good, then bisecting:")
            while True:
                print("  " + shlex.join(argv(size, rate, window)))
                if rate >= args.max:
                    break
                rate = min(rate * 2, args.max)
        return

    out_dir = Path(args.out or f"iperf3-{args.proto}-{datetime.now():%Y%m%d-%H%M%S}")
    out_dir.mkdir(parents=True, exist_ok=True)
    print(f"Results in {out_dir}/")

    server = None
    if args.server:
        server = Server(shlex.split(args.server), args.port, out_dir / "server.log")
        if not server.wait_ready(30):
            why = server.why()
            server.stop()
            sys.exit(f"iperf3 server did not start: {why}")
        print("Server started.")

    all_rows, results, counter = [], {}, [0]
    try:
        for size, window in [(s, w) for s in sizes for w in windows]:
            print(f"{size} B" + (f", window {window}" if window else "") + ":")
            test = make_test(args, size, window, out_dir, counter, all_rows)
            results[size, window] = search(test, args.start, args.max, args.precision) if searching else test()
    except KeyboardInterrupt:
        print("\nInterrupted; results so far:")
    finally:
        if server:
            server.stop()
        if all_rows:
            write_csv(out_dir / "tests.csv", all_rows)

    if results:
        if not searching:
            title = f"TCP goodput per MSS, no rate limit ({args.secs} s tests):"
            summary = tcp_sweep_summary(results, args)
        elif args.proto == UDP:
            title = f"Max UDP rate with loss <= {args.loss_pct:g}% ({args.secs} s tests):"
            summary = search_summary(results, args)
        else:
            title = (f"Max TCP rate with retransmits and shortfall <= {args.loss_pct:g}% "
                     f"({args.secs} s tests):")
            summary = search_summary(results, args)
        (out_dir / "summary.txt").write_text(title + "\n\n" + summary + "\n")
        print(f"\n{title}\n")
        print(summary)


if __name__ == "__main__":
    main()
