# packet-sniffer

**Opens up each packet on a network interface and tells you what is inside, one line each.**

**Only capture on networks you own or have permission to test.**

<img src="docs/hero.svg" width="480" alt="An X-ray belt: one of four packets opened into Ethernet, IPv4, TCP and an HTTP host, example.test">

A Rust packet sniffer for Linux. It shows Ethernet addresses, VLAN tags, IPv4 or IPv6 addresses, TCP or UDP ports, DNS questions, and Host headers from plain HTTP/1.x requests.

## Try it

Four made-up packets, two of them broken on purpose. Run it from the cloned folder as your regular user:

```
demo=$(mktemp -d)
cargo run --locked --example make-demo -- "$demo/input.pcap"
packet-sniffer --read "$demo/input.pcap"
```

```
ETH 02:00:00:00:00:01 > 02:00:00:00:00:02 IPv4 192.0.2.10 > 198.51.100.20 UDP 53000 > 53 DNS query example.test type=1
ETH 02:00:00:00:00:01 > 02:00:00:00:00:02 IPv4 192.0.2.10 > 198.51.100.20 TCP 53001 > 80 HTTP host=example.test
ETH 02:00:00:00:00:01 > 02:00:00:00:00:02 IPv4 192.0.2.10 > 198.51.100.20 UDP 53000 > 53 DNS query [malformed or truncated]
[malformed or truncated]
```

Keep only the web packet, in a file Wireshark can open:

```
packet-sniffer --read "$demo/input.pcap" --filter 'tcp port 80' --write "$demo/http.pcap"
```

## Install

64-bit Debian 13 or Ubuntu 24.04 LTS, with git, a C compiler, libpcap and [Rust](https://rust-lang.org/tools/install/).

```
git clone https://github.com/zxndmxn/packet-sniffer
cd packet-sniffer
cargo install --locked --path .
packet-sniffer --version    # packet-sniffer 0.1.0
```

## Use

```
packet-sniffer --interface NAME [--filter BPF] [--write FILE] [--count N]
packet-sniffer --read FILE [--filter BPF] [--write FILE] [--count N]
```

Live capture needs `sudo`, run from a regular account so there is a user and group to drop to. `ip -br link` lists the interfaces. This one watches loopback:

```
sudo "$HOME/.cargo/bin/packet-sniffer" --interface lo --filter 'udp port 53 or tcp port 80' --write local.pcap
```

Ctrl+C stops it. **Output files hold the captured bytes, including payloads.** Keep real captures out of Git.

Exit `0` done or stopped by you, `1` something failed, `2` bad arguments.

## Limits

- It reads one packet at a time. DNS over TCP and the HTTP Host need their data in one segment.
- Fragmented traffic is summarized at the IP layer only.
- HTTPS and encrypted DNS host names are out of scope.
- One named Ethernet-format interface at a time.

<details>
<summary><b>Setting up a fresh Debian 13 or Ubuntu 24.04</b></summary>

```
sudo apt-get update
sudo apt-get install --no-install-recommends build-essential ca-certificates curl git libpcap0.8t64
```

If you need Rust, install the current stable toolchain with [rustup](https://rust-lang.org/tools/install/). Run the installer and Cargo as your regular user.

```
curl --proto '=https' --tlsv1.2 -fsSLo rustup-init.sh https://sh.rustup.rs
sh rustup-init.sh -y --profile minimal
rm rustup-init.sh
. "$HOME/.cargo/env"
```

The installed binary is at `$HOME/.cargo/bin/packet-sniffer` with the default Cargo setup.

</details>

<details>
<summary><b>How it gives up root</b></summary>

The sniffer opens the capture without promiscuous mode, then drops elevated user and group IDs, supplementary groups acquired through `sudo`, and process capabilities. A privilege-drop failure stops capture before packet reads or output-file creation.

</details>

<details>
<summary><b>Files and broken packets</b></summary>

`--read` accepts Ethernet pcap and pcapng files. `--write` emits classic Ethernet pcap with microsecond timestamps. Output files require a new filename and are created with owner-only permissions. `--count N` stops after N matching packets.

Malformed packet contents are summarized and processing continues. A corrupt capture container can stop replay with an error.

</details>

<details>
<summary><b>Build and test</b></summary>

```
cargo test --locked
```

This covers the decoder and the replay commands. To look at the filtered demo file in Wireshark, if it is installed: `wireshark "$demo/http.pcap"`.

</details>

---

By [zxndmxn](https://github.com/zxndmxn) · [kamas.dev](https://kamas.dev) · [MIT](LICENSE)
