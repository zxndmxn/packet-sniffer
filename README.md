# packet-sniffer

A Rust command-line packet sniffer for Linux. Version 0.1.0.

Capture on one Ethernet-format interface with libpcap, apply a BPF filter, and print one summary per matching packet. Summaries show Ethernet addresses, VLAN tags, IPv4 or IPv6 addresses, TCP or UDP ports, the first DNS question, and the Host header of a plain HTTP/1.x request.

## Build and test

On Linux Mint, use the existing Rust toolchain and libpcap runtime (`libpcap.so.0.8`, supplied by `libpcap0.8t64`). The build links to that runtime soname directly.

```sh
cargo build --release --locked
cargo test --locked
```

## Synthetic demo

Run from the repo root as your regular user. The example creates two valid packets and two malformed packets using documentation addresses and `example.test`. It opens no network interface. The temporary directory keeps each run separate.

```sh
demo=$(mktemp -d target/demo.XXXXXX)
cargo run --locked --example make-demo -- "$demo/input.pcap"
target/release/packet-sniffer --read "$demo/input.pcap"
target/release/packet-sniffer --read "$demo/input.pcap" --filter 'tcp port 80' --write "$demo/http.pcap"
target/release/packet-sniffer --read "$demo/http.pcap"
wireshark "$demo/http.pcap"
```

The full replay shows a DNS query for `example.test`, an HTTP request for the same host, and two malformed or truncated packet summaries. The filtered file contains just the HTTP packet.

## Live capture

Substitute an interface name as needed. Start from a regular account so `sudo` supplies the user and group to drop to.

```sh
sudo target/release/packet-sniffer --interface lo --filter 'udp port 53 or tcp port 80' --write local.pcap
```

The sniffer opens the capture without promiscuous mode, then drops elevated user and group IDs, supplementary groups acquired through `sudo`, and process capabilities. Any privilege-drop failure stops the run before it reads packets or opens the output file. Use Ctrl+C to finish or `--count N` to stop after N matching packets. Save files contain the captured packet bytes, are created with owner-only permissions, and require a new filename.

`--read` accepts Ethernet pcap and pcapng input. `--write` always produces a classic Ethernet pcap. The decoder works packet by packet. DNS over TCP and HTTP Host extraction require the relevant data in one segment. Fragmented traffic is summarized at the IP layer. HTTPS, encrypted DNS, and streams spanning packets do not expose host names to this decoder.

Exit status is 0 for a completed run or graceful stop, 1 for a capture or file error, and 2 for invalid CLI arguments. Malformed packet contents are summarized and processing continues. A corrupt capture container can stop replay with an error.

Use only on systems you own or are authorized to test. Keep real captures out of Git. The tool sends no telemetry.
