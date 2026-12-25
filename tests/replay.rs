#[path = "../src/decode.rs"]
mod decode;
#[path = "../examples/support/mod.rs"]
mod support;

use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

#[test]
fn reads_saved_and_broken_packets() {
    let fixture = Fixture::new();
    let result = fixture.read(&fixture.input, &[]);
    let output = stdout(&result);
    let lines: Vec<_> = output.lines().collect();
    assert_eq!(lines.len(), 4);
    assert!(lines[0].contains("ETH 02:00:00:00:00:01 > 02:00:00:00:00:02"));
    assert!(
        lines[0].contains(
            "IPv4 192.0.2.10 > 198.51.100.20 UDP 53000 > 53 DNS query example.test type=1"
        )
    );
    assert!(lines[1].contains("TCP 53001 > 80 HTTP host=example.test"));
    assert!(lines[2].ends_with("DNS query [malformed or truncated]"));
    assert_eq!(lines[3], "[malformed or truncated]");
}

#[test]
fn filters_writes_and_reopens_without_overwriting() {
    let fixture = Fixture::new();
    let path = fixture.directory.join("filtered.pcap");
    let result = fixture.read(
        &fixture.input,
        &["--filter", "tcp port 80", "--write", path.to_str().unwrap()],
    );
    let original = stdout(&result);
    assert_eq!(original.lines().count(), 1);
    assert_eq!(stdout(&fixture.read(&path, &[])), original);
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let second = fixture.read(&fixture.input, &["--write", path.to_str().unwrap()]);
    assert_eq!(second.status.code(), Some(1));
    assert_eq!(stdout(&fixture.read(&path, &[])), original);

    let count = fixture.read(&fixture.input, &["--count", "1"]);
    assert_eq!(stdout(&count).lines().count(), 1);
}

#[test]
fn corrupt_capture_and_invalid_filter_exit_cleanly() {
    let fixture = Fixture::new();
    let bad_filter = fixture.read(&fixture.input, &["--filter", "udp and"]);
    assert_eq!(bad_filter.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad_filter.stderr).contains("BPF filter"));

    let bytes = fs::read(&fixture.input).unwrap();
    let broken = fixture.directory.join("broken.pcap");
    fs::write(&broken, &bytes[..bytes.len() - 2]).unwrap();
    let result = fixture.read(&broken, &[]);
    assert_eq!(result.status.code(), Some(1));
    assert_eq!(String::from_utf8_lossy(&result.stdout).lines().count(), 3);
    assert!(String::from_utf8_lossy(&result.stderr).contains("truncated"));

    fs::write(&broken, b"bad file").unwrap();
    assert_eq!(fixture.read(&broken, &[]).status.code(), Some(1));

    let mut cooked = bytes;
    cooked[20..24].copy_from_slice(&113u32.to_le_bytes());
    fs::write(&broken, cooked).unwrap();
    let result = fixture.read(&broken, &[]);
    assert_eq!(result.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&result.stderr).contains("unsupported link type"));
}

#[test]
fn decoder_handles_every_prefix_and_single_byte_mutation() {
    for mut frame in support::demo_frames() {
        for end in 0..frame.len() {
            assert!(
                decode::summarize(&frame[..end])
                    .chars()
                    .all(|ch| !ch.is_control())
            );
        }
        for index in 0..frame.len() {
            let original = frame[index];
            for byte in 0..=255 {
                frame[index] = byte;
                assert!(decode::summarize(&frame).chars().all(|ch| !ch.is_control()));
            }
            frame[index] = original;
        }
    }
}

#[test]
fn tcp_dns_only_decodes_complete_messages() {
    let frames = support::demo_frames();
    let question = &frames[0][42..];
    let mut message = (question.len() as u16).to_be_bytes().to_vec();
    message.extend(question);
    let mut frame = frames[1].clone();
    frame[36..38].copy_from_slice(&53u16.to_be_bytes());

    for end in 0..=message.len() {
        let line = tcp_summary(&frame, &message[..end]);
        assert_eq!(
            line.contains("DNS query example.test"),
            end == message.len()
        );
        assert!(!line.contains("malformed"));
    }
}

#[test]
fn http_ignores_oversized_non_text_and_unsafe_headers() {
    let frames = support::demo_frames();
    let base = &frames[1];
    let tail = b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n";
    let mut bom = b"\xef\xbb\xbf".to_vec();
    bom.extend(tail);
    let mut long = b"GET / HTTP/1.1\r\nX-Long: ".to_vec();
    long.extend(std::iter::repeat_n(b'a', 32 * 1024));
    long.extend(b"\r\nHost: example.test\r\n\r\n");
    for payload in [
        bom.as_slice(),
        long.as_slice(),
        b"GET / HTTP/1.1\r\nX-Binary: \xff\r\nHost: example.test\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: example.test\x1b[0m\r\n\r\n",
    ] {
        let line = tcp_summary(base, payload);
        assert!(!line.contains("HTTP host="));
        assert!(line.chars().all(|character| !character.is_control()));
        assert!(line.len() < 120);
    }
}

fn tcp_summary(base: &[u8], payload: &[u8]) -> String {
    let mut frame = base[..54].to_vec();
    frame[16..18].copy_from_slice(&u16::try_from(40 + payload.len()).unwrap().to_be_bytes());
    frame.extend(payload);
    decode::summarize(&frame)
}

#[test]
fn vlan_ipv6_extensions_and_fragments() {
    let mut frame = vec![0; 12];
    frame.extend([0x81, 0, 0, 42, 0x86, 0xdd]);
    // IPv6 header, destination options header, and an empty UDP datagram.
    let ip = frame.len();
    frame.extend([0; 40]);
    frame[ip] = 0x60;
    frame[ip + 5] = 16;
    frame[ip + 6] = 60;
    frame[ip + 7] = 64;
    frame[ip + 8..ip + 12].copy_from_slice(&[0x20, 1, 0x0d, 0xb8]);
    frame[ip + 23] = 1;
    frame[ip + 24..ip + 28].copy_from_slice(&[0x20, 1, 0x0d, 0xb8]);
    frame[ip + 39] = 2;
    frame.extend([17, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34, 0x16, 0x2e, 0, 8, 0, 0]);
    assert!(
        decode::summarize(&frame)
            .contains("vlan=42 IPv6 2001:db8::1 > 2001:db8::2 UDP 4660 > 5678")
    );
    frame[ip + 6] = 44;
    frame[ip + 43] = 1;
    assert!(decode::summarize(&frame).ends_with("fragment"));
}

fn stdout(result: &Output) -> String {
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    String::from_utf8(result.stdout.clone()).unwrap()
}

struct Fixture {
    directory: PathBuf,
    input: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        // Keep generated captures in the ignored Cargo target directory.
        let binary = Path::new(env!("CARGO_BIN_EXE_packet-sniffer"));
        let directory = binary.parent().unwrap().join(format!(
            "fixture-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&directory).unwrap();
        let input = directory.join("input.pcap");
        support::write_pcap(File::create(&input).unwrap(), &support::demo_frames()).unwrap();
        Self { directory, input }
    }

    fn read(&self, path: &Path, options: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_packet-sniffer"))
            .arg("--read")
            .arg(path)
            .args(options)
            .output()
            .unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}
