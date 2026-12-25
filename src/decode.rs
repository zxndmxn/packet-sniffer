use std::fmt::Write;
use std::net::{Ipv4Addr, Ipv6Addr};

pub fn summarize(frame: &[u8]) -> String {
    let mut line = String::new();
    if ethernet(frame, &mut line).is_none() {
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str("[malformed or truncated]");
    }
    line
}

fn ethernet(frame: &[u8], line: &mut String) -> Option<()> {
    let header = frame.get(..14)?;
    let mut ethertype = word(&header[12..])?;
    let mut payload = &frame[14..];
    let _ = write!(line, "ETH {} > {}", mac(&header[6..12]), mac(&header[..6]));
    for _ in 0..4 {
        if !matches!(ethertype, 0x8100 | 0x88a8 | 0x9100) {
            break;
        }
        let tag = payload.get(..4)?;
        let _ = write!(line, " vlan={}", word(tag)? & 0x0fff);
        ethertype = word(&tag[2..])?;
        payload = &payload[4..];
    }
    match ethertype {
        0x8100 | 0x88a8 | 0x9100 => {
            line.push_str(" [additional VLAN tags]");
            Some(())
        }
        0x0800 => ipv4(payload, line),
        0x86dd => ipv6(payload, line),
        _ => {
            let _ = write!(line, " type=0x{ethertype:04x}");
            Some(())
        }
    }
}

fn mac(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn ipv4(packet: &[u8], line: &mut String) -> Option<()> {
    let header = packet.get(..20)?;
    let header_len = usize::from(header[0] & 0x0f) * 4;
    let total_len = usize::from(word(&header[2..])?);
    if header[0] >> 4 != 4 || header_len < 20 || total_len < header_len {
        return None;
    }
    let source = Ipv4Addr::from(<[u8; 4]>::try_from(&header[12..16]).ok()?);
    let destination = Ipv4Addr::from(<[u8; 4]>::try_from(&header[16..20]).ok()?);
    let _ = write!(line, " IPv4 {source} > {destination}");
    let payload = packet.get(header_len..total_len.min(packet.len()))?;
    if word(&header[6..])? & 0x3fff != 0 {
        line.push_str(" fragment");
        return Some(());
    }
    transport(header[9], payload, line)?;
    (total_len <= packet.len()).then_some(())
}

fn ipv6(packet: &[u8], line: &mut String) -> Option<()> {
    let header = packet.get(..40)?;
    if header[0] >> 4 != 6 {
        return None;
    }
    let source = Ipv6Addr::from(<[u8; 16]>::try_from(&header[8..24]).ok()?);
    let destination = Ipv6Addr::from(<[u8; 16]>::try_from(&header[24..40]).ok()?);
    let _ = write!(line, " IPv6 {source} > {destination}");
    let total_len = 40 + usize::from(word(&header[4..])?);
    let mut payload = &packet[40..total_len.min(packet.len())];
    let mut next = header[6];
    for _ in 0..16 {
        let extension_len = match next {
            0 | 43 | 60 => (usize::from(*payload.get(1)?) + 1) * 8,
            51 => (usize::from(*payload.get(1)?) + 2) * 4,
            44 => {
                let fragment = payload.get(..8)?;
                if word(&fragment[2..])? & 0xfff9 != 0 {
                    line.push_str(" fragment");
                    return Some(());
                }
                8
            }
            _ => {
                transport(next, payload, line)?;
                return (total_len <= packet.len()).then_some(());
            }
        };
        next = *payload.first()?;
        payload = payload.get(extension_len..)?;
    }
    line.push_str(" [too many IPv6 extension headers]");
    Some(())
}

fn transport(protocol: u8, bytes: &[u8], line: &mut String) -> Option<()> {
    let name = match protocol {
        6 => "TCP",
        17 => "UDP",
        _ => {
            let _ = write!(line, " proto={protocol}");
            return Some(());
        }
    };
    let from_port = word(bytes)?;
    let to_port = word(bytes.get(2..)?)?;
    let _ = write!(line, " {name} {from_port} > {to_port}");
    let dns = from_port == 53 || to_port == 53;

    if protocol == 6 {
        let header = bytes.get(..20)?;
        let header_len = usize::from(header[12] >> 4) * 4;
        if header_len < 20 {
            return None;
        }
        let payload = bytes.get(header_len..)?;
        if dns {
            // A valid DNS-over-TCP message can span multiple segments.
            if let Some(message) = tcp_dns_message(payload) {
                dns_question(message, line)?;
            }
        } else if let Some(host) = http_host(payload) {
            let _ = write!(line, " HTTP host={host}");
        }
    } else {
        let length = usize::from(word(bytes.get(4..)?)?);
        let payload = bytes.get(8..length)?;
        if dns {
            dns_question(payload, line)?;
        }
    }
    Some(())
}

fn tcp_dns_message(payload: &[u8]) -> Option<&[u8]> {
    let length = usize::from(word(payload)?);
    payload.get(2..2 + length)
}

fn dns_question(message: &[u8], line: &mut String) -> Option<()> {
    let header = message.get(..12)?;
    let kind = if header[2] & 0x80 == 0 {
        "query"
    } else {
        "response"
    };
    let _ = write!(line, " DNS {kind}");
    if word(&header[4..])? == 0 {
        return Some(());
    }
    let (name, end) = dns_name(message)?;
    let question = message.get(end..end + 4)?;
    let _ = write!(line, " {name} type={}", word(question)?);
    Some(())
}

fn dns_name(message: &[u8]) -> Option<(String, usize)> {
    let mut cursor = 12;
    let mut question_end = None;
    let mut pointer_limit = message.len();
    let mut name = String::new();
    let mut wire_len = 1;
    for _ in 0..128 {
        let size = *message.get(cursor)?;
        match size {
            0 => {
                if name.is_empty() {
                    name.push('.');
                }
                return Some((name, question_end.unwrap_or(cursor + 1)));
            }
            1..=63 => {
                let size = usize::from(size);
                wire_len += size + 1;
                if wire_len > 255 {
                    return None;
                }
                let label = message.get(cursor + 1..cursor + 1 + size)?;
                if !name.is_empty() {
                    name.push('.');
                }
                for &byte in label {
                    if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_') {
                        name.push(char::from(byte));
                    } else {
                        let _ = write!(name, "\\x{byte:02x}");
                    }
                }
                cursor += size + 1;
            }
            192..=255 => {
                let target = usize::from(word(message.get(cursor..)?)? & 0x3fff);
                if target < 12 || target >= cursor || target >= pointer_limit {
                    return None;
                }
                question_end.get_or_insert(cursor + 2);
                pointer_limit = target;
                cursor = target;
            }
            _ => return None,
        }
    }
    None
}

fn http_host(bytes: &[u8]) -> Option<&str> {
    let bytes = &bytes[..bytes.len().min(16 * 1024)];
    let end = bytes.windows(4).position(|window| window == b"\r\n\r\n")?;
    let headers = std::str::from_utf8(&bytes[..end]).ok()?;
    let mut lines = headers.split("\r\n");
    let mut request = lines.next()?.split(' ');
    let method = request.next()?;
    if !matches!(
        method,
        "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "OPTIONS" | "PATCH" | "CONNECT" | "TRACE"
    ) || request.next()?.is_empty()
        || !matches!(request.next()?, "HTTP/1.0" | "HTTP/1.1")
        || request.next().is_some()
    {
        return None;
    }
    let mut host = None;
    for header in lines {
        let (name, value) = header.split_once(':')?;
        if name.eq_ignore_ascii_case("host") {
            let value = value.trim_matches([' ', '\t']);
            if host.is_some()
                || value.is_empty()
                || value.len() > 261
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-_:[]".contains(&b))
            {
                return None;
            }
            host = Some(value);
        }
    }
    host
}

fn word(bytes: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(bytes.get(..2)?.try_into().ok()?))
}
