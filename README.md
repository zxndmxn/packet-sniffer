# packet-sniffer

Terminal packet sniffer with protocol summaries.

**Language:** Rust · **Interface:** CLI only · **Status:** planned

## MVP (v0.1)
- Capture on an interface (libpcap), BPF filter
- Decode Ethernet/IP/TCP/UDP/DNS/HTTP host lines
- Live summary + write pcap

## Rules
- Small, single-purpose, works end to end before it grows.
- Tests for the core logic. No telemetry.
- Use only on systems you own or are authorized to test.
