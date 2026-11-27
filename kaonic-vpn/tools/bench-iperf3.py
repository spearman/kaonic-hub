#!/usr/bin/env python3
"""Find the VPN's maximum UDP rate with iperf3.

For each datagram size, runs `iperf3 -u` tests against a server across the VPN:
it doubles the offered rate until loss goes past --loss-pct, then bisects
between the last good and the first lossy rate until they are within
--precision of each other. The result per size is the highest good rate.

    python3 bench-iperf3.py 10.78.188.84                  # iperf3 -s already running there
    python3 bench-iperf3.py 10.78.188.84 --server "ssh root@10.78.188.84"
    python3 bench-iperf3.py 10.78.188.84 --sizes 758,512,256 --loss-pct 2 --secs 20
    python3 bench-iperf3.py 10.78.188.84 --dry-run        # show the first commands

The client runs on this machine. The server is either already running
(`iperf3 -s`) or started by the script under --server, a command prefix such as
`ssh [options] [user@]host`; the script stops it at the end. Logins must not
prompt for a password: check with `<ssh command> -o BatchMode=yes true` first.

Sizes: 758 B is the largest datagram that fits the VPN's 786 B tunnel MTU
(default LDPC build) after 20 B IPv4 and 8 B UDP headers. Larger ones are sent
as IP fragments, and losing any fragment loses the datagram.

Loss: the larger of what the server reports (gaps in the sequence numbers) and
the share of sent bytes that never arrived. The VPN queues packets, so at
overload some are still in flight when the test ends; the server does not see
those as lost, but they were not delivered at that rate either.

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


# --- UDP search ----------------------------------------------------------------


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


def udp_test(args, size, out_dir, counter, all_rows):
    def test(rate):
        counter[0] += 1
        n = counter[0]
        if n > 1 and args.gap:
            time.sleep(args.gap)
        argv = udp_argv(args, rate, size)
        report, error = run_iperf3(argv, args.secs + TEST_MARGIN_S, out_dir / f"{n:03d}-udp-{size}-{rate}.json")
        row = {"test": n, "proto": UDP, "size": size, "rate_bps": rate}
        if error:
            row.update(status="error", error=error)
        else:
            row.update(udp_result(report))
            loss = row["loss_pct"]
            row["status"] = "good" if loss is not None and loss <= args.loss_pct else "lossy"
        all_rows.append(row)
        loss = "" if row.get("loss_pct") is None else f"{row['loss_pct']:.1f}%"
        jitter = "" if row.get("jitter_ms") is None else f"{row['jitter_ms']:.1f} ms"
        print(f"  #{n:<3} {size:>5} B  offered {kbps(rate):>8} kbit/s  received {kbps(row.get('recv_bps')):>8} kbit/s"
              f"  loss {loss:>6}  jitter {jitter:>9}  {row['status']}"
              + (f": {row['error']}" if row.get("error") else ""), flush=True)
        return row
    return test


# --- output --------------------------------------------------------------------


def table(head, rows):
    widths = [max(len(x) for x in col) for col in zip(head, *rows)]
    fmt = lambda r: "  ".join(c.rjust(w) for c, w in zip(r, widths))
    return "\n".join([fmt(head), fmt(["-" * w for w in widths])] + [fmt(r) for r in rows])


def udp_summary(results, args):
    head = ["size B", "max rate kbit/s", "goodput kbit/s", "loss %", "jitter ms", "tests", "note"]
    rows = []
    for size, (good, bad, runs) in results.items():
        if good is None:
            note = "no rate down to " + kbps(args.start / MIN_RATE_DIVISOR) + " kbit/s was good"
            rows.append([str(size), "-", "-", "-", "-", str(len(runs)), note])
            continue
        if bad is None:
            note = "no loss up to --max"
        else:
            note = f"lossy at {kbps(bad)}"
        rows.append([str(size), kbps(good["rate_bps"]), kbps(good["recv_bps"]), f"{good['loss_pct']:.1f}",
                     "" if good.get("jitter_ms") is None else f"{good['jitter_ms']:.1f}", str(len(runs)), note])
    return table(head, rows)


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
    p.add_argument("--proto", choices=[UDP], default=UDP, help="what to bench (default: %(default)s)")
    p.add_argument("--server", default="",
                   help="start iperf3 -s under this command prefix, e.g. \"ssh root@host\" "
                        "(default: it is already running)")
    p.add_argument("--port", type=int, default=5201, help="iperf3 port (default: %(default)s)")
    p.add_argument("--sizes", default="758,512,256", help="UDP datagram sizes in bytes (default: %(default)s)")
    p.add_argument("--loss-pct", type=float, default=3, help="highest acceptable loss %% (default: %(default)s)")
    p.add_argument("--secs", type=int, default=20, help="length of each test (default: %(default)s)")
    p.add_argument("--start", type=parse_rate, default=parse_rate("20K"),
                   help="first rate tried (default: 20K)")
    p.add_argument("--max", type=parse_rate, default=parse_rate("2M"), help="highest rate tried (default: 2M)")
    p.add_argument("--precision", type=float, default=1.1,
                   help="stop when the lossy rate is under this times the good one (default: %(default)s)")
    p.add_argument("--gap", type=float, default=3,
                   help="seconds between tests, for the VPN's queues to drain (default: %(default)s)")
    p.add_argument("--out", help="results directory (default: iperf3-<proto>-<date>-<time>)")
    p.add_argument("--dry-run", action="store_true", help="print the first commands per size, run nothing")
    args = p.parse_args()

    try:
        sizes = [int(s) for s in args.sizes.split(",") if s.strip()]
    except ValueError:
        p.error("--sizes must be numbers like 758,512,256")
    if not sizes or any(not 1 <= s <= 65507 for s in sizes):
        p.error("--sizes must be 1-65507")
    if args.secs < 1:
        p.error("--secs must be at least 1")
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
        for size in sizes:
            rate = args.start
            print(f"{size} B, doubling until lossy, then bisecting:")
            while True:
                print("  " + shlex.join(udp_argv(args, rate, size)))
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
        for size in sizes:
            print(f"{size} B:")
            results[size] = search(udp_test(args, size, out_dir, counter, all_rows),
                                   args.start, args.max, args.precision)
    except KeyboardInterrupt:
        print("\nInterrupted; results so far:")
    finally:
        if server:
            server.stop()
        if all_rows:
            write_csv(out_dir / "tests.csv", all_rows)

    if results:
        summary = udp_summary(results, args)
        (out_dir / "summary.txt").write_text(summary + "\n")
        print(f"\nMax UDP rate with loss <= {args.loss_pct:g}% ({args.secs} s tests):\n")
        print(summary)


if __name__ == "__main__":
    main()
