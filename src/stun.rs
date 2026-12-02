use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;

pub const DEFAULT_STUN_PORT: u16 = 3478;
const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_RESPONSE: u16 = 0x0101;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// Detects the node's primary LAN IPv4 address using the OS routing table
/// (UDP `connect` sends zero packets over the network).
pub fn discover_lan_ip() -> Option<IpAddr> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("1.1.1.1:80").ok()?;
    let ip = sock.local_addr().ok()?.ip();
    if ip.is_loopback() || ip.is_unspecified() {
        None
    } else {
        Some(ip)
    }
}

/// Parses an RFC 5389 STUN Binding Response packet and extracts the reflected client `SocketAddr`.
pub fn parse_stun_binding_response(packet: &[u8], expected_tx_id: &[u8; 12]) -> Option<SocketAddr> {
    if packet.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([packet[0], packet[1]]);
    let msg_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    let magic = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
    if msg_type != BINDING_RESPONSE || magic != STUN_MAGIC_COOKIE || &packet[8..20] != expected_tx_id {
        return None;
    }

    let end = (20 + msg_len).min(packet.len());
    let mut offset = 20;
    while offset + 4 <= end {
        let attr_type = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let attr_len = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]) as usize;
        offset += 4;
        if offset + attr_len > end {
            break;
        }
        let val = &packet[offset..offset + attr_len];
        if attr_type == ATTR_XOR_MAPPED_ADDRESS && val.len() >= 8 {
            let family = val[1];
            let port = u16::from_be_bytes([val[2], val[3]]) ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
            if family == 0x01 && val.len() >= 8 {
                let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
                let ip = Ipv4Addr::new(
                    val[4] ^ cookie[0],
                    val[5] ^ cookie[1],
                    val[6] ^ cookie[2],
                    val[7] ^ cookie[3],
                );
                return Some(SocketAddr::new(IpAddr::V4(ip), port));
            } else if family == 0x02 && val.len() >= 20 {
                let mut xor_key = [0u8; 16];
                xor_key[..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
                xor_key[4..].copy_from_slice(expected_tx_id);
                let mut octets = [0u8; 16];
                for i in 0..16 {
                    octets[i] = val[4 + i] ^ xor_key[i];
                }
                return Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port));
            }
        } else if attr_type == ATTR_MAPPED_ADDRESS && val.len() >= 8 {
            let family = val[1];
            let port = u16::from_be_bytes([val[2], val[3]]);
            if family == 0x01 {
                let ip = Ipv4Addr::new(val[4], val[5], val[6], val[7]);
                return Some(SocketAddr::new(IpAddr::V4(ip), port));
            }
        }
        // STUN attributes are padded to 4-byte boundaries
        let padded = (attr_len + 3) & !3;
        offset += padded;
    }
    None
}

/// Probes configured STUN servers (with a short 1.5s timeout each) to automatically discover
/// this node's public WAN IP address for one-flag `--public` hosting.
pub async fn discover_public_ip(stun_servers: &[String]) -> Option<IpAddr> {
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let tx_id: [u8; 12] = rand::random();

    let mut req = Vec::with_capacity(20);
    req.extend_from_slice(&BINDING_REQUEST.to_be_bytes());
    req.extend_from_slice(&0u16.to_be_bytes());
    req.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    req.extend_from_slice(&tx_id);

    let mut buf = [0u8; 512];
    for server in stun_servers {
        let clean = server
            .trim()
            .trim_start_matches("stun:")
            .trim_start_matches("stun://");
        if clean.is_empty() {
            continue;
        }
        let Ok(Ok(mut addrs)) =
            tokio::time::timeout(Duration::from_millis(1200), tokio::net::lookup_host(clean)).await
        else {
            continue;
        };
        let Some(target) = addrs.find(|a| a.is_ipv4()) else {
            continue;
        };
        if sock.send_to(&req, target).await.is_err() {
            continue;
        }
        if let Ok(Ok((len, _))) =
            tokio::time::timeout(Duration::from_millis(1500), sock.recv_from(&mut buf)).await
        {
            if let Some(reflected) = parse_stun_binding_response(&buf[..len], &tx_id) {
                let ip = reflected.ip();
                if !ip.is_loopback() && !ip.is_unspecified() {
                    return Some(ip);
                }
            }
        }
    }
    None
}

/// Starts a lightweight RFC 5389 STUN reflector on UDP
pub async fn start_stun_server(port: u16) -> Result<u16, Box<dyn std::error::Error + Send + Sync>> {
    let mut current_port = port;
    let socket = loop {
        let bind_addr = format!("0.0.0.0:{}", current_port);
        match UdpSocket::bind(&bind_addr).await {
            Ok(s) => break s,
            Err(_) => {
                current_port += 1;
                if current_port > port + 100 {
                    return Err("Failed to bind STUN server to any port in range".into());
                }
            }
        }
    };

    let bound_port = socket.local_addr()?.port();
    println!(
        "[STUN] Sovereign NAT Traversal reflector active on UDP 0.0.0.0:{}",
        bound_port
    );

    tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        loop {
            match socket.recv_from(&mut buf).await {
                Ok((len, client_addr)) => {
                    if len >= 20 {
                        if let Some(resp) = handle_stun_packet(&buf[..len], client_addr) {
                            let _ = socket.send_to(&resp, client_addr).await;
                        }
                    }
                }
                Err(e) => {
                    eprintln!("[STUN] Socket receive error: {}", e);
                    break;
                }
            }
        }
    });

    Ok(bound_port)
}

fn handle_stun_packet(packet: &[u8], client_addr: SocketAddr) -> Option<Vec<u8>> {
    let msg_type = u16::from_be_bytes([packet[0], packet[1]]);
    let magic = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);

    if msg_type != BINDING_REQUEST || magic != STUN_MAGIC_COOKIE {
        return None;
    }

    let transaction_id = &packet[8..20];

    // Build STUN Binding Success Response
    let mut resp = Vec::with_capacity(32);
    resp.extend_from_slice(&BINDING_RESPONSE.to_be_bytes());

    match client_addr.ip() {
        IpAddr::V4(ipv4) => {
            // RFC 5389 Message Length: 4-byte attribute header + 8-byte XOR-MAPPED-ADDRESS IPv4 value = 12 bytes
            let msg_len: u16 = 12;
            resp.extend_from_slice(&msg_len.to_be_bytes());
            resp.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
            resp.extend_from_slice(transaction_id);

            // Attribute Header
            resp.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
            resp.extend_from_slice(&(8u16).to_be_bytes()); // Attribute value length

            // Attribute Value: 1 byte reserved (0x00), 1 byte family (0x01 = IPv4)
            resp.push(0x00);
            resp.push(0x01);

            // XOR Port
            let xor_port = client_addr.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
            resp.extend_from_slice(&xor_port.to_be_bytes());

            // XOR IPv4 Address
            let ip_bytes = ipv4.octets();
            let cookie_bytes = STUN_MAGIC_COOKIE.to_be_bytes();
            for i in 0..4 {
                resp.push(ip_bytes[i] ^ cookie_bytes[i]);
            }
        }
        IpAddr::V6(ipv6) => {
            // RFC 5389 Message Length: 4-byte attribute header + 20-byte XOR-MAPPED-ADDRESS IPv6 value = 24 bytes
            let msg_len: u16 = 24;
            resp.extend_from_slice(&msg_len.to_be_bytes());
            resp.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
            resp.extend_from_slice(transaction_id);

            resp.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
            resp.extend_from_slice(&(20u16).to_be_bytes());

            resp.push(0x00);
            resp.push(0x02); // Family 0x02 = IPv6

            let xor_port = client_addr.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
            resp.extend_from_slice(&xor_port.to_be_bytes());

            let mut xor_key = [0u8; 16];
            xor_key[..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
            xor_key[4..].copy_from_slice(transaction_id);

            let ip_bytes = ipv6.octets();
            for i in 0..16 {
                resp.push(ip_bytes[i] ^ xor_key[i]);
            }
        }
    }

    Some(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_handle_stun_packet_ipv4() {
        let mut req = Vec::new();
        req.extend_from_slice(&BINDING_REQUEST.to_be_bytes());
        req.extend_from_slice(&(0u16).to_be_bytes()); // length
        req.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        req.extend_from_slice(&[0xaa; 12]); // transaction id

        let client: SocketAddr = "192.168.1.100:12345".parse().unwrap();
        let resp = handle_stun_packet(&req, client).expect("should generate STUN response");

        assert_eq!(&resp[0..2], &BINDING_RESPONSE.to_be_bytes());
        assert_eq!(u16::from_be_bytes([resp[2], resp[3]]), 12);
        assert_eq!(resp.len(), 20 + 12);
        assert_eq!(&resp[4..8], &STUN_MAGIC_COOKIE.to_be_bytes());
        assert_eq!(&resp[8..20], &[0xaa; 12]);
        let decoded_port = u16::from_be_bytes([resp[26], resp[27]]) ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
        assert_eq!(decoded_port, 12345);
    }

    #[test]
    fn test_handle_stun_packet_ipv6() {
        let mut req = Vec::new();
        req.extend_from_slice(&BINDING_REQUEST.to_be_bytes());
        req.extend_from_slice(&(0u16).to_be_bytes());
        req.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        req.extend_from_slice(&[0xbb; 12]);

        let client: SocketAddr = "[2001:db8::1]:54321".parse().unwrap();
        let resp = handle_stun_packet(&req, client).expect("should generate STUN IPv6 response");

        assert_eq!(&resp[0..2], &BINDING_RESPONSE.to_be_bytes());
        assert_eq!(u16::from_be_bytes([resp[2], resp[3]]), 24);
        assert_eq!(resp.len(), 20 + 24);
        assert_eq!(resp[25], 0x02);
    }

    #[test]
    fn test_stun_client_parses_binding_response_ipv4_and_ipv6() {
        let tx_v4 = [0x11u8; 12];
        let mut req_v4 = Vec::new();
        req_v4.extend_from_slice(&BINDING_REQUEST.to_be_bytes());
        req_v4.extend_from_slice(&0u16.to_be_bytes());
        req_v4.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        req_v4.extend_from_slice(&tx_v4);

        let client_v4: SocketAddr = "203.0.113.42:45678".parse().unwrap();
        let resp_v4 = handle_stun_packet(&req_v4, client_v4).unwrap();
        let parsed_v4 = parse_stun_binding_response(&resp_v4, &tx_v4).unwrap();
        assert_eq!(parsed_v4, client_v4);

        // Wrong transaction ID must be rejected
        assert!(parse_stun_binding_response(&resp_v4, &[0x22u8; 12]).is_none());

        let tx_v6 = [0x33u8; 12];
        let mut req_v6 = Vec::new();
        req_v6.extend_from_slice(&BINDING_REQUEST.to_be_bytes());
        req_v6.extend_from_slice(&0u16.to_be_bytes());
        req_v6.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        req_v6.extend_from_slice(&tx_v6);

        let client_v6: SocketAddr = "[2001:db8::99]:54321".parse().unwrap();
        let resp_v6 = handle_stun_packet(&req_v6, client_v6).unwrap();
        let parsed_v6 = parse_stun_binding_response(&resp_v6, &tx_v6).unwrap();
        assert_eq!(parsed_v6, client_v6);
    }
}
