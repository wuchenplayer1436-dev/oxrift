use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{Context, Result, bail, ensure};
use tokio::{io::AsyncReadExt, net::TcpStream};

const V1_PREFIX: &[u8; 6] = b"PROXY ";
const V1_MAX_LEN: usize = 107;
const V2_SIGNATURE: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];
const V2_MAX_PAYLOAD: usize = 4096;

/// Reads a HAProxy PROXY protocol v1 or v2 header from `stream` without consuming
/// any trailing application bytes, returning the proxied client address when present.
pub async fn accept(stream: &mut TcpStream) -> Result<Option<SocketAddr>> {
    let mut prefix = [0u8; 12];
    stream
        .read_exact(&mut prefix)
        .await
        .context("read PROXY protocol header prefix")?;

    if prefix == V2_SIGNATURE {
        return accept_v2(stream).await;
    }
    if prefix.starts_with(V1_PREFIX) {
        return accept_v1(stream, &prefix).await;
    }
    bail!("invalid PROXY protocol header signature");
}

async fn accept_v2(stream: &mut TcpStream) -> Result<Option<SocketAddr>> {
    let mut meta = [0u8; 4];
    stream
        .read_exact(&mut meta)
        .await
        .context("read PROXY protocol v2 header")?;
    let ver_cmd = meta[0];
    ensure!(ver_cmd >> 4 == 0x2, "unsupported PROXY protocol v2 version");
    let command = ver_cmd & 0x0F;
    ensure!(
        matches!(command, 0x0 | 0x1),
        "unsupported PROXY protocol v2 command"
    );
    let family = meta[1] >> 4;
    let payload_len = usize::from(u16::from_be_bytes([meta[2], meta[3]]));
    ensure!(
        payload_len <= V2_MAX_PAYLOAD,
        "PROXY protocol v2 payload exceeds limit"
    );

    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        stream
            .read_exact(&mut payload)
            .await
            .context("read PROXY protocol v2 payload")?;
    }

    if command == 0x0 {
        // LOCAL command: keep the transport peer address.
        return Ok(None);
    }

    match family {
        0x0 => Ok(None), // UNSPEC
        0x1 => {
            ensure!(
                payload.len() >= 12,
                "truncated PROXY protocol v2 IPv4 address"
            );
            let ip = Ipv4Addr::new(payload[0], payload[1], payload[2], payload[3]);
            let port = u16::from_be_bytes([payload[8], payload[9]]);
            Ok(Some(SocketAddr::new(IpAddr::V4(ip), port)))
        }
        0x2 => {
            ensure!(
                payload.len() >= 36,
                "truncated PROXY protocol v2 IPv6 address"
            );
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&payload[..16]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([payload[32], payload[33]]);
            Ok(Some(SocketAddr::new(IpAddr::V6(ip), port)))
        }
        0x3 => Ok(None), // AF_UNIX
        _ => bail!("unsupported PROXY protocol v2 address family"),
    }
}

async fn accept_v1(stream: &mut TcpStream, prefix: &[u8; 12]) -> Result<Option<SocketAddr>> {
    ensure!(
        !prefix.iter().any(|&b| matches!(b, b'\r' | b'\n' | 0)),
        "malformed PROXY protocol v1 header prefix"
    );
    let mut header = Vec::with_capacity(V1_MAX_LEN);
    header.extend_from_slice(prefix);

    let mut peek_buf = [0u8; V1_MAX_LEN];
    loop {
        if header.ends_with(b"\r\n") {
            break;
        }
        ensure!(
            header.len() < V1_MAX_LEN,
            "PROXY protocol v1 header exceeds maximum length"
        );
        let peeked = stream
            .peek(&mut peek_buf)
            .await
            .context("peek PROXY protocol v1 header")?;
        ensure!(peeked > 0, "unexpected EOF in PROXY protocol v1 header");

        let take = if header.ends_with(b"\r") && peek_buf[0] == b'\n' {
            1
        } else if let Some(pos) = peek_buf[..peeked].windows(2).position(|w| w == b"\r\n") {
            pos + 2
        } else {
            peeked.min(V1_MAX_LEN - header.len())
        };

        ensure!(
            header.len() + take <= V1_MAX_LEN,
            "PROXY protocol v1 header exceeds maximum length"
        );
        let offset = header.len();
        header.resize(offset + take, 0);
        stream
            .read_exact(&mut header[offset..])
            .await
            .context("read PROXY protocol v1 header")?;
    }

    parse_v1_line(&header[..header.len() - 2])
}

fn parse_v1_line(line: &[u8]) -> Result<Option<SocketAddr>> {
    ensure!(
        !line.iter().any(|&b| matches!(b, b'\r' | b'\n' | 0)),
        "invalid control character in PROXY protocol v1 header"
    );
    let text = std::str::from_utf8(line).context("PROXY protocol v1 header is not UTF-8")?;
    let rest = text
        .strip_prefix("PROXY ")
        .context("missing PROXY protocol v1 prefix")?;
    let mut parts = rest.split(' ');
    let proto = parts
        .next()
        .context("missing PROXY protocol v1 transport")?;
    match proto {
        "UNKNOWN" => Ok(None),
        "TCP4" => {
            let src_ip: Ipv4Addr = parts
                .next()
                .context("missing PROXY v1 source IPv4")?
                .parse()
                .context("invalid PROXY v1 source IPv4")?;
            let _dst_ip: Ipv4Addr = parts
                .next()
                .context("missing PROXY v1 destination IPv4")?
                .parse()
                .context("invalid PROXY v1 destination IPv4")?;
            let src_port: u16 = parts
                .next()
                .context("missing PROXY v1 source port")?
                .parse()
                .context("invalid PROXY v1 source port")?;
            let _dst_port: u16 = parts
                .next()
                .context("missing PROXY v1 destination port")?
                .parse()
                .context("invalid PROXY v1 destination port")?;
            ensure!(
                parts.next().is_none(),
                "unexpected trailing fields in PROXY v1 header"
            );
            Ok(Some(SocketAddr::new(IpAddr::V4(src_ip), src_port)))
        }
        "TCP6" => {
            let src_ip: Ipv6Addr = parts
                .next()
                .context("missing PROXY v1 source IPv6")?
                .parse()
                .context("invalid PROXY v1 source IPv6")?;
            let _dst_ip: Ipv6Addr = parts
                .next()
                .context("missing PROXY v1 destination IPv6")?
                .parse()
                .context("invalid PROXY v1 destination IPv6")?;
            let src_port: u16 = parts
                .next()
                .context("missing PROXY v1 source port")?
                .parse()
                .context("invalid PROXY v1 source port")?;
            let _dst_port: u16 = parts
                .next()
                .context("missing PROXY v1 destination port")?
                .parse()
                .context("invalid PROXY v1 destination port")?;
            ensure!(
                parts.next().is_none(),
                "unexpected trailing fields in PROXY v1 header"
            );
            Ok(Some(SocketAddr::new(IpAddr::V6(src_ip), src_port)))
        }
        _ => bail!("unsupported PROXY protocol v1 transport {proto:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    async fn roundtrip(chunks: &[&[u8]], trailing: &[u8]) -> Result<(Option<SocketAddr>, Vec<u8>)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let chunks: Vec<Vec<u8>> = chunks.iter().map(|c| c.to_vec()).collect();
        let trailing_send = trailing.to_vec();
        let writer = tokio::spawn(async move {
            let mut client = TcpStream::connect(addr).await.unwrap();
            for chunk in chunks {
                client.write_all(&chunk).await.unwrap();
                tokio::task::yield_now().await;
            }
            if !trailing_send.is_empty() {
                client.write_all(&trailing_send).await.unwrap();
            }
            client.shutdown().await.unwrap();
        });
        let (mut server, _) = listener.accept().await?;
        let peer = accept(&mut server).await?;
        let mut rest = Vec::new();
        server.read_to_end(&mut rest).await?;
        writer.await?;
        Ok((peer, rest))
    }

    #[tokio::test]
    async fn parses_v1_tcp4_and_preserves_payload() {
        let (peer, rest) = roundtrip(
            &[b"PROXY TCP4 203.0.113.10 198.51.100.1 54321 443\r\n"],
            b"hello-world",
        )
        .await
        .unwrap();
        assert_eq!(peer, Some("203.0.113.10:54321".parse().unwrap()));
        assert_eq!(rest, b"hello-world");
    }

    #[tokio::test]
    async fn parses_fragmented_v1_tcp6_split_crlf() {
        let (peer, rest) = roundtrip(
            &[
                b"PROXY TCP6 2001:db8::1 ",
                b"2001:db8::2 12345 443\r",
                b"\n",
            ],
            b"payload",
        )
        .await
        .unwrap();
        assert_eq!(peer, Some("[2001:db8::1]:12345".parse().unwrap()));
        assert_eq!(rest, b"payload");
    }

    #[tokio::test]
    async fn parses_v1_unknown() {
        let (peer, rest) = roundtrip(&[b"PROXY UNKNOWN\r\n"], b"abc").await.unwrap();
        assert_eq!(peer, None);
        assert_eq!(rest, b"abc");
    }

    #[tokio::test]
    async fn parses_v2_ipv4_with_tlv() {
        let mut header = Vec::new();
        header.extend_from_slice(&V2_SIGNATURE);
        header.push(0x21); // v2 PROXY
        header.push(0x11); // AF_INET STREAM
        header.extend_from_slice(&15u16.to_be_bytes()); // 12 bytes addr + 3 bytes TLV
        header.extend_from_slice(&[198, 51, 100, 42]); // src
        header.extend_from_slice(&[10, 0, 0, 1]); // dst
        header.extend_from_slice(&40000u16.to_be_bytes()); // src port
        header.extend_from_slice(&443u16.to_be_bytes()); // dst port
        header.extend_from_slice(&[0x01, 0x00, 0x00]); // dummy TLV

        let (peer, rest) = roundtrip(&[&header], b"tls-hello").await.unwrap();
        assert_eq!(peer, Some("198.51.100.42:40000".parse().unwrap()));
        assert_eq!(rest, b"tls-hello");
    }

    #[tokio::test]
    async fn parses_v2_local_command() {
        let mut header = Vec::new();
        header.extend_from_slice(&V2_SIGNATURE);
        header.push(0x20); // v2 LOCAL
        header.push(0x00); // UNSPEC
        header.extend_from_slice(&0u16.to_be_bytes());

        let (peer, rest) = roundtrip(&[&header], b"keep").await.unwrap();
        assert_eq!(peer, None);
        assert_eq!(rest, b"keep");
    }

    #[tokio::test]
    async fn rejects_invalid_header() {
        assert!(roundtrip(&[b"GET / HTTP/1.1\r\n\r\n"], b"").await.is_err());
    }
}
