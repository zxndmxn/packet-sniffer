use std::io::{self, Write};

const SOURCE: [u8; 4] = [192, 0, 2, 10];
const DESTINATION: [u8; 4] = [198, 51, 100, 20];
const ETH: [u8; 14] = [2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0];

pub fn demo_frames() -> Vec<Vec<u8>> {
    let question =
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x04test\x00\x00\x01\x00\x01";
    let mut udp = vec![0xcf, 0x08, 0, 53, 0, 0, 0, 0];
    udp[4..6].copy_from_slice(&((8 + question.len()) as u16).to_be_bytes());
    udp.extend(question);

    let http = b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n";
    let mut tcp = vec![
        0xcf, 0x09, 0, 80, 0, 0, 0, 1, 0, 0, 0, 1, 0x50, 0x18, 0x20, 0, 0, 0, 0, 0,
    ];
    tcp.extend(http);
    let mut pseudo_header = Vec::from(SOURCE);
    pseudo_header.extend(DESTINATION);
    pseudo_header.extend([0, 6]);
    pseudo_header.extend((tcp.len() as u16).to_be_bytes());
    pseudo_header.extend(&tcp);
    tcp[16..18].copy_from_slice(&checksum(&pseudo_header));

    let mut broken_dns = udp.clone();
    // The first label points back to its own offset.
    broken_dns[20..22].copy_from_slice(&[0xc0, 0x0c]);

    vec![
        ipv4(17, &udp),
        ipv4(6, &tcp),
        ipv4(17, &broken_dns),
        ETH[..7].to_vec(),
    ]
}

fn ipv4(protocol: u8, payload: &[u8]) -> Vec<u8> {
    let mut header = [
        0x45, 0, 0, 0, 0, 1, 0x40, 0, 64, protocol, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    header[2..4].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
    header[12..16].copy_from_slice(&SOURCE);
    header[16..20].copy_from_slice(&DESTINATION);
    let sum = checksum(&header);
    header[10..12].copy_from_slice(&sum);
    let mut frame = Vec::from(ETH);
    frame.extend(header);
    frame.extend(payload);
    frame
}

fn checksum(bytes: &[u8]) -> [u8; 2] {
    let mut sum = 0u32;
    for chunk in bytes.chunks(2) {
        sum += u32::from(u16::from_be_bytes([
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
        ]));
        sum = (sum & 0xffff) + (sum >> 16);
    }
    (!(sum as u16)).to_be_bytes()
}

pub fn write_pcap(mut writer: impl Write, frames: &[Vec<u8>]) -> io::Result<()> {
    // Classic pcap, microsecond resolution, Ethernet, fixed timestamp.
    writer.write_all(&[0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0])?;
    writer.write_all(&[0; 8])?;
    writer.write_all(&65_535u32.to_le_bytes())?;
    writer.write_all(&1u32.to_le_bytes())?;
    for (index, frame) in frames.iter().enumerate() {
        for field in [
            1_700_000_000,
            index as u32,
            frame.len() as u32,
            frame.len() as u32,
        ] {
            writer.write_all(&field.to_le_bytes())?;
        }
        writer.write_all(frame)?;
    }
    writer.flush()
}
