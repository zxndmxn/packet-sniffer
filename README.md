# packet-sniffer

A Rust command-line packet sniffer for Linux. Version 0.1.0.

Capture on one Ethernet-format interface, apply a libpcap BPF filter, and print one summary per matching packet. Summaries show Ethernet addresses, VLAN tags, IPv4 or IPv6 addresses, TCP or UDP ports, DNS questions, and Host headers from plain HTTP/1.x requests.

**Only capture on networks you own or have permission to test.**

## Install from source

On 64-bit Debian 13 or Ubuntu 24.04 LTS, install the build tools and libpcap runtime:

```sh
sudo apt-get update
sudo apt-get install --no-install-recommends build-essential ca-certificates curl git libpcap0.8t64
```

If you need Rust, install the current stable toolchain with [rustup](https://rust-lang.org/install/). Run the installer and Cargo as your regular user.

```sh
curl --proto '=https' --tlsv1.2 -fsSLo rustup-init.sh https://sh.rustup.rs
sh rustup-init.sh -y --profile minimal
rm rustup-init.sh
. "$HOME/.cargo/env"
```

Clone the source, use the checked-in lockfile to build and install, and check the CLI:

```sh
git clone https://github.com/zxndmxn/packet-sniffer.git
cd packet-sniffer
cargo install --locked --path .
packet-sniffer --version
```

The installed binary is at `$HOME/.cargo/bin/packet-sniffer` with the default Cargo setup. Run `cargo test --locked` from the checkout to test the decoder and replay commands.

## Synthetic demo

Run from the checkout as your regular user. The example generates two valid packets and two malformed packets using documentation addresses and `example.test`.

```sh
demo=$(mktemp -d)
cargo run --locked --example make-demo -- "$demo/input.pcap"
packet-sniffer --read "$demo/input.pcap"
packet-sniffer --read "$demo/input.pcap" --filter 'tcp port 80' --write "$demo/http.pcap"
packet-sniffer --read "$demo/http.pcap"
```

The full replay prints four summaries, including a DNS query and an HTTP request for `example.test`. The filtered pcap contains just the HTTP packet. Open it in Wireshark with `wireshark "$demo/http.pcap"` if Wireshark is installed.

## Live capture

Run `ip -br link` to find an interface. The example uses loopback. Run `sudo` from a regular account so it supplies the user and group to drop to.

```sh
sudo "$HOME/.cargo/bin/packet-sniffer" --interface lo --filter 'udp port 53 or tcp port 80' --write local.pcap
```

The sniffer opens the capture without promiscuous mode, then drops elevated user and group IDs, supplementary groups acquired through `sudo`, and process capabilities. A privilege-drop failure stops capture before packet reads or output-file creation. Press Ctrl+C to finish or use `--count N` to stop after N matching packets. Output files require a new filename and contain the captured bytes, including payloads. They are created with owner-only permissions. Keep real captures out of Git.

`--read` accepts Ethernet pcap and pcapng files. `--write` emits classic Ethernet pcap with microsecond timestamps. The decoder works packet by packet. DNS over TCP and HTTP Host extraction require the relevant data in one segment. Fragmented traffic is summarized at the IP layer. HTTPS and encrypted DNS host names are outside the decoder's scope.

Exit status is 0 for a completed run or graceful stop, 1 for an operational error, and 2 for invalid CLI arguments. Malformed packet contents are summarized and processing continues. A corrupt capture container can stop replay with an error.

## License

[MIT](LICENSE)
