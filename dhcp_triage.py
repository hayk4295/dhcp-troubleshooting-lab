"""Read a normalized DHCPv4 event export; never contact the network."""
import argparse
import csv
from datetime import datetime, timezone
from ipaddress import IPv4Address, IPv4Network
import json
from pathlib import Path
import re
import sys

FIELDS = "timestamp,client,xid,event,address,lease_seconds".split(",")
EVENTS = {"DISCOVER", "OFFER", "REQUEST", "ACK", "NAK", "RELEASE"}
ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


def read_events(path):
    events = []
    with Path(path).open(encoding="utf-8", newline="") as stream:
        rows = csv.DictReader(stream, strict=True)
        if rows.fieldnames != FIELDS:
            raise ValueError("CSV header must be " + ",".join(FIELDS))
        for row in rows:
            try:
                if None in row or any(value is None for value in row.values()):
                    raise ValueError("wrong number of columns")
                ts = datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00"))
                if ts.tzinfo is None:
                    raise ValueError("timestamp requires a UTC offset")
                client, xid, kind = (row[key] for key in ("client", "xid", "event"))
                if not ID.fullmatch(client) or not ID.fullmatch(xid) or kind not in EVENTS:
                    raise ValueError("invalid client, transaction ID, or event")
                address = IPv4Address(row["address"]) if row["address"] else None
                if kind in {"OFFER", "ACK", "RELEASE"} and address is None:
                    raise ValueError(f"{kind} requires an address")
                lease = None
                if kind == "ACK":
                    lease = int(row["lease_seconds"])
                    if not 0 < lease < 2**32:
                        raise ValueError("lease must be 1–4294967295 seconds")
                elif row["lease_seconds"]:
                    raise ValueError("only ACK includes lease_seconds")
                events.append((ts.astimezone(timezone.utc), rows.line_num, client, xid, kind, address, lease))
            except ValueError as exc:
                raise ValueError(f"line {rows.line_num}: {exc}") from exc
    return sorted(events)


def triage(events, subnet, first, last, timeout):
    if subnet.prefixlen >= 31 or not (
        subnet.network_address < first <= last < subnet.broadcast_address
    ):
        raise ValueError("pool must be ordered and inside usable subnet addresses")
    if timeout < 1:
        raise ValueError("timeout must be positive")
    leases, attempts, issues, seen = {}, {}, [], set()

    def issue(code, stamp, client, xid, **details):
        issues.append({"code": code, "timestamp": stamp.isoformat(), "client": client, "xid": xid, **details})

    for stamp, _, client, xid, kind, address, seconds in events:
        event_key = stamp, client, xid, kind, address, seconds
        if event_key in seen:
            continue
        seen.add(event_key)
        attempt_key = client, xid
        if kind == "DISCOVER":
            attempts.setdefault(attempt_key, (stamp, "discover"))
        elif kind == "OFFER":
            if attempts.get(attempt_key, (None, None))[1] == "discover":
                attempts[attempt_key] = stamp, "offer"
        elif kind == "REQUEST":
            if attempts.get(attempt_key, (None, None))[1] != "request":
                attempts[attempt_key] = stamp, "request"
        elif kind in {"ACK", "NAK"}:
            attempts.pop(attempt_key, None)

        if kind in {"OFFER", "ACK"} and not first <= address <= last:
            issue("outside_pool", stamp, client, xid, address=str(address), event=kind)
        if kind == "NAK":
            issue("server_nak", stamp, client, xid)
        if kind == "ACK":
            previous = leases.get(address)
            if previous is not None and previous[0] != client and previous[1] > stamp.timestamp():
                issue("overlapping_lease", stamp, client, xid, address=str(address), previous_client=previous[0])
            leases[address] = client, stamp.timestamp() + seconds
        elif kind == "RELEASE" and leases.get(address, (None,))[0] == client:
            del leases[address]

    end = events[-1][0] if events else None
    for (client, xid), (stamp, stage) in attempts.items():
        if (end - stamp).total_seconds() >= timeout and stage != "offer":
            issue("no_offer_observed" if stage == "discover" else "no_reply_observed", stamp, client, xid)
    issues.sort(key=lambda item: (datetime.fromisoformat(item["timestamp"]), item["client"], item["code"]))
    return {"events": len(seen), "findings": issues}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv")
    parser.add_argument("--subnet", required=True, type=IPv4Network)
    parser.add_argument("--pool-start", required=True, type=IPv4Address)
    parser.add_argument("--pool-end", required=True, type=IPv4Address)
    parser.add_argument("--timeout", type=int, default=15)
    args = parser.parse_args(argv)
    try:
        report = triage(read_events(args.csv), args.subnet, args.pool_start, args.pool_end, args.timeout)
    except (OSError, ValueError, csv.Error) as exc:
        print(exc, file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return int(bool(report["findings"]))


if __name__ == "__main__":
    sys.exit(main())
