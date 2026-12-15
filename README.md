# DHCP Troubleshooting Lab

Read a normalized DHCPv4 event export and look for symptoms worth investigating: no observed offer or reply, a negative acknowledgement, an address outside the expected pool, or the same address leased to two clients at overlapping times. The tool does not open sockets, read packet captures, or change a DHCP server.

## Try it

Requires Python 3.10+ and no packages. From the project directory:

```sh
python dhcp_triage.py events.csv --subnet 192.0.2.0/24 --pool-start 192.0.2.10 --pool-end 192.0.2.30
python -m unittest -v
```

The fictional export yields five findings: no offer for printer-b, an overlapping lease for laptop-c, an offer outside the pool for kiosk-d, a NAK for laptop-e, and no reply for laptop-f. Laptop-z has no finding because its request sequence is at the end of the observed window. Exit 0 means no findings, 1 means review findings, and 2 means malformed input or configuration.

The CSV header is `timestamp,client,xid,event,address,lease_seconds`. Use ISO 8601 timestamps with offsets, anonymized client labels and transaction IDs, and uppercase DISCOVER, OFFER, REQUEST, ACK, NAK or RELEASE. OFFER, ACK and RELEASE require an IPv4 address; only ACK carries the lease duration in seconds. Group an export by DHCP scope before running this tool. Exact duplicate events are counted once; the report orders out-of-order rows by timestamp and then source row. Unanswered requests use a 15-second observation window by default; time is measured to the last logged event, not the current clock.

Incomplete logs can look like missing replies. An out-of-pool address can be an intentional reservation, and the same address can legitimately be reused after the first lease expires or is released. The overlap check compares successive owners in this export; it is not a reconstruction of the server’s entire lease database. Findings are triage clues, not proof of a misconfiguration.

## Exercise

Make a copy of the CSV. Add a RELEASE for laptop-a at 10:00:15Z using address 192.0.2.11 and a blank lease duration. Rerun the checker and explain why the overlap finding disappears but the printer warning doesn't.
