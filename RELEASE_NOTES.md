# Packet Sniffer v0.1.0

First release of the Rust command-line packet sniffer for Linux.

- Capture on one Ethernet-format interface and narrow the output with a libpcap BPF filter.
- Print short Ethernet, IPv4, IPv6, TCP, UDP, DNS, and plain HTTP Host summaries.
- Read Ethernet pcap or pcapng files and write classic pcap files for Wireshark.
- Open live capture without promiscuous mode and drop elevated privileges before reading packets or creating output files.
- Run the synthetic demo to see DNS, HTTP, and malformed packets without opening an interface.

The decoder works packet by packet. It supports plain HTTP/1.x Host headers and DNS data that fits in a single packet. See the [README](README.md) for source installation on Debian 13 and Ubuntu 24.04 LTS, the demo, and capture limits. Released under the [MIT License](LICENSE).

Only capture on networks you own or have permission to test.
