/*
 * IPv4 layer
 * Parse incoming IPv4 packets, build outgoing ones.
 * Minimal: no fragmentation, no options, TTL=64.
 */

const PROTO_ICMP: u8 = 1;
const PROTO_TCP: u8  = 6;
const PROTO_UDP: u8  = 17;

/// Handle an incoming IPv4 packet (Ethernet payload)
pub fn handle_ipv4(data: &[u8]) {
    if data.len() < 20 { return; }

    let version = data[0] >> 4;
    let ihl = (data[0] & 0x0F) as usize;
    if version != 4 || ihl < 5 { return; }

    let header_len = ihl * 4;
    let total_len = u16::from_be_bytes([data[2], data[3]]) as usize;
    if data.len() < total_len || total_len < header_len { return; }

    let protocol = data[9];
    let ttl      = data[8];
    let _src_ip = [data[12], data[13], data[14], data[15]];
    let dst_ip  = [data[16], data[17], data[18], data[19]];

    // Check if this packet is for us
    let our_ip = unsafe { super::OUR_IP };
    // Accept: unicast to our IP, loopback (127/8, only ever produced by
    // `send_ipv4_ttl` below), broadcast (255.255.255.255),
    // or anything when our IP is 0.0.0.0 (DHCP discovery phase)
    if dst_ip != our_ip && dst_ip[0] != 127 && dst_ip != [255, 255, 255, 255] && our_ip != [0, 0, 0, 0] {
        return;
    }

    let payload = &data[header_len..total_len];

    match protocol {
        PROTO_ICMP => super::icmp::handle_icmp(payload, _src_ip, ttl),
        PROTO_TCP  => super::tcp::handle_tcp(payload, _src_ip),
        PROTO_UDP  => super::udp::handle_udp(payload, _src_ip),
        _ => {}
    }
}

/// Check if an IP address points to the local loopback interface or our own NIC.
pub fn is_local(ip: [u8; 4]) -> bool {
    ip[0] == 127 || ip == unsafe { super::OUR_IP }
}

/// Build and send an IPv4 packet with a custom TTL.
/// protocol: IP protocol number, dst_ip: destination, payload: data above IP, ttl: time-to-live
pub fn send_ipv4_ttl(protocol: u8, dst_ip: [u8; 4], payload: &[u8], ttl: u8) {
    let total_len = 20 + payload.len();
    if total_len > 1500 { return; }

    let mut pkt = [0u8; 1500];

    // Version (4) + IHL (5) = 0x45
    pkt[0] = 0x45;
    // DSCP + ECN = 0
    pkt[1] = 0x00;
    // Total length
    let tl = (total_len as u16).to_be_bytes();
    pkt[2] = tl[0];
    pkt[3] = tl[1];
    // Identification (simple counter)
    static mut IP_ID: u16 = 1;
    unsafe {
        let id = IP_ID.to_be_bytes();
        pkt[4] = id[0];
        pkt[5] = id[1];
        IP_ID = IP_ID.wrapping_add(1);
    }
    // Flags + Fragment offset: Don't Fragment
    pkt[6] = 0x40;
    pkt[7] = 0x00;
    // TTL
    pkt[8] = ttl;
    // Protocol
    pkt[9] = protocol;
    // Checksum (0 for now, will compute)
    pkt[10] = 0;
    pkt[11] = 0;
    // Source IP. A packet to 127/8 comes from that address, so the reply
    // goes back over loopback and matches the sender's connection.
    let src = if dst_ip[0] == 127 { dst_ip } else { unsafe { super::OUR_IP } };
    pkt[12..16].copy_from_slice(&src);
    // Destination IP
    pkt[16..20].copy_from_slice(&dst_ip);

    // Compute header checksum
    let cksum = checksum(&pkt[..20]);
    pkt[10] = (cksum >> 8) as u8;
    pkt[11] = (cksum & 0xFF) as u8;

    // Payload
    pkt[20..20 + payload.len()].copy_from_slice(payload);

    // ── Local Loopback ──────────────────────────────────────────────────────
    // Destination 127/8 or our own IP: queue it for the next `poll_rx`.
    // Delivering here, inside the sender, would recurse: TCP answers data
    // with an ACK, the ACK lets the sender send more, and so on, all on one
    // kernel stack.
    if is_local(dst_ip) {
        loopback_push(&pkt[..total_len]);
        return;
    }

    let pkt = &pkt[..total_len];
    let (our_ip, mask) = unsafe { (super::OUR_IP, super::SUBNET_MASK) };
    let local = (0..4).all(|i| dst_ip[i] & mask[i] == our_ip[i] & mask[i]);
    // Everybody on the wire: 255.255.255.255, the subnet's last address, or no address of our own.
    let all = dst_ip == [255; 4] || our_ip == [0; 4] || (local && (0..4).all(|i| dst_ip[i] | mask[i] == 255));
    if all {
        super::ethernet::send_frame([0xFF; 6], super::ethernet::ETHERTYPE_IPV4, pkt);
    } else if local {
        super::arp::send_to(dst_ip, pkt);
    } else {
        // Route via the gateway; its MAC is kept even when the cache entry is old.
        let (gw_ip, gw_mac) = unsafe { (super::GATEWAY_IP, super::GATEWAY_MAC) };
        let mac = super::arp::cache_lookup(gw_ip).unwrap_or(gw_mac);
        super::ethernet::send_frame(mac, super::ethernet::ETHERTYPE_IPV4, pkt);
    }
}

/// Loopback packets not yet delivered. Bounded: a full queue drops, like a NIC ring.
static LOOPBACK: crate::core::sync::IrqSpinLock<alloc::collections::VecDeque<alloc::vec::Vec<u8>>> =
    crate::core::sync::IrqSpinLock::new("net.loopback", crate::core::sync::rank::DEV, alloc::collections::VecDeque::new());
const LOOPBACK_MAX: usize = 256;

fn loopback_push(pkt: &[u8]) {
    let mut q = LOOPBACK.lock();
    if q.len() < LOOPBACK_MAX {
        q.push_back(pkt.to_vec());
    }
}

/// Deliver queued loopback packets (called from `poll_rx`). Bounded per call;
/// packets the deliveries queue in turn wait for the next call.
pub fn drain_loopback() {
    for _ in 0..LOOPBACK_MAX {
        let pkt = LOOPBACK.lock().pop_front();
        match pkt {
            Some(p) => handle_ipv4(&p),
            None => break,
        }
    }
}

/// Build and send an IPv4 packet with the default TTL of 64.
pub fn send_ipv4(protocol: u8, dst_ip: [u8; 4], payload: &[u8]) {
    send_ipv4_ttl(protocol, dst_ip, payload, 64);
}

/// Compute IP checksum (one's complement of one's complement sum of 16-bit words)
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !sum as u16
}
