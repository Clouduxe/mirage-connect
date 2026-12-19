//! IPv4, TCP and UDP header work for the Windows data plane: parse, rewrite an address with an incremental
//! checksum update (RFC 1624), clamp the TCP MSS, recompute checksums, and cut an oversized packet down to the
//! tunnel MTU (IPv4 fragments for UDP, TCP segments for a large-send packet).

use std::net::Ipv4Addr;

pub const TCP: u8 = 6;
pub const UDP: u8 = 17;

pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const PSH: u8 = 0x08;
const CWR: u8 = 0x80;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct L4 {
    pub sport: u16,
    pub dport: u16,
    /// TCP flags; 0 for UDP.
    pub flags: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ip4 {
    pub ihl: usize,
    pub total: usize,
    pub proto: u8,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub id: u16,
    /// In 8-byte units.
    pub frag_offset: u16,
    pub more_fragments: bool,
    pub dont_fragment: bool,
    /// Ports and flags, on an unfragmented packet or a first fragment that holds the whole header.
    pub l4: Option<L4>,
}

impl Ip4 {
    pub fn is_fragment(&self) -> bool {
        self.more_fragments || self.frag_offset != 0
    }
}

fn be16(p: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([p[at], p[at + 1]])
}

fn put16(p: &mut [u8], at: usize, v: u16) {
    p[at..at + 2].copy_from_slice(&v.to_be_bytes());
}

fn addr(p: &[u8], at: usize) -> Ipv4Addr {
    Ipv4Addr::new(p[at], p[at + 1], p[at + 2], p[at + 3])
}

fn tcp_header_len(p: &[u8], ihl: usize) -> usize {
    usize::from(p[ihl + 12] >> 4) * 4
}

pub fn parse(p: &[u8]) -> Option<Ip4> {
    if p.len() < 20 || p[0] >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(p[0] & 0x0f) * 4;
    let total = usize::from(be16(p, 2));
    if ihl < 20 || total < ihl || total > p.len() {
        return None;
    }
    let ff = be16(p, 6);
    let frag_offset = ff & 0x1fff;
    let proto = p[9];
    let seg = &p[ihl..total];
    let l4 = if frag_offset != 0 {
        None
    } else {
        match proto {
            TCP if seg.len() >= 20 && (20..=seg.len()).contains(&tcp_header_len(p, ihl)) => {
                Some(L4 { sport: be16(seg, 0), dport: be16(seg, 2), flags: seg[13] })
            }
            UDP if seg.len() >= 8 => Some(L4 { sport: be16(seg, 0), dport: be16(seg, 2), flags: 0 }),
            _ => None,
        }
    };
    Some(Ip4 {
        ihl,
        total,
        proto,
        src: addr(p, 12),
        dst: addr(p, 16),
        id: be16(p, 4),
        frag_offset,
        more_fragments: ff & 0x2000 != 0,
        dont_fragment: ff & 0x4000 != 0,
        l4,
    })
}

fn sum16(data: &[u8], mut acc: u32) -> u32 {
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        acc += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let [last] = chunks.remainder() {
        acc += u32::from(*last) << 8;
    }
    acc
}

fn fold(mut acc: u32) -> u16 {
    while acc >> 16 != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

/// RFC 1624, eqn. 3: the checksum after 16-bit words `old` became `new`.
fn adjust(check: u16, old: &[u8], new: &[u8]) -> u16 {
    let mut s = u32::from(!check);
    for (o, n) in old.chunks_exact(2).zip(new.chunks_exact(2)) {
        s += u32::from(!u16::from_be_bytes([o[0], o[1]]));
        s += u32::from(u16::from_be_bytes([n[0], n[1]]));
    }
    fold(s)
}

/// Where the TCP or UDP checksum sits, if the packet carries one we may touch.
fn l4_check_at(p: &[u8], ip: &Ip4) -> Option<usize> {
    if ip.frag_offset != 0 {
        return None;
    }
    match ip.proto {
        TCP if ip.total >= ip.ihl + 18 => Some(ip.ihl + 16),
        UDP if ip.total >= ip.ihl + 8 && be16(p, ip.ihl + 6) != 0 => Some(ip.ihl + 6),
        _ => None,
    }
}

/// Rewrites the source or destination address, updating the IPv4 checksum and (on an unfragmented packet or a
/// first fragment) the TCP or UDP checksum incrementally. Correct for a fragment too, since the pseudo-header sum
/// changes by the same amount however the payload is cut. A UDP checksum of 0 (none) stays 0.
pub fn rewrite_addr(p: &mut [u8], destination: bool, new: Ipv4Addr) -> bool {
    let Some(ip) = parse(p) else { return false };
    let at = if destination { 16 } else { 12 };
    let mut old = [0u8; 4];
    old.copy_from_slice(&p[at..at + 4]);
    let new = new.octets();
    p[at..at + 4].copy_from_slice(&new);
    let c = adjust(be16(p, 10), &old, &new);
    put16(p, 10, c);
    if let Some(off) = l4_check_at(p, &ip) {
        let mut c = adjust(be16(p, off), &old, &new);
        if ip.proto == UDP && c == 0 {
            c = 0xffff;
        }
        put16(p, off, c);
    }
    true
}

pub fn ip_checksum(p: &mut [u8]) {
    let ihl = usize::from(p[0] & 0x0f) * 4;
    put16(p, 10, 0);
    let c = fold(sum16(&p[..ihl], 0));
    put16(p, 10, c);
}

/// Recomputes every checksum from scratch: needed on a packet the stack handed over with checksum offload, whose
/// TCP or UDP checksum is not filled in yet. Only for an unfragmented packet.
pub fn recompute(p: &mut [u8]) -> bool {
    let Some(ip) = parse(p) else { return false };
    if ip.is_fragment() {
        return false;
    }
    ip_checksum(p);
    let off = match ip.proto {
        TCP if ip.l4.is_some() => ip.ihl + 16,
        UDP if ip.l4.is_some() => ip.ihl + 6,
        _ => return true,
    };
    let len = ip.total - ip.ihl;
    put16(p, off, 0);
    let mut acc = sum16(&p[12..20], 0);
    acc += u32::from(ip.proto);
    acc += len as u32;
    let mut c = fold(sum16(&p[ip.ihl..ip.total], acc));
    if ip.proto == UDP && c == 0 {
        c = 0xffff;
    }
    put16(p, off, c);
    true
}

/// Clamps the MSS option of a TCP SYN (or SYN-ACK) to `mss`. Returns whether it changed.
pub fn clamp_mss(p: &mut [u8], mss: u16) -> bool {
    let Some(ip) = parse(p) else { return false };
    let Some(l4) = ip.l4 else { return false };
    if ip.proto != TCP || l4.flags & SYN == 0 {
        return false;
    }
    let t = ip.ihl;
    let end = t + tcp_header_len(p, t);
    let mut i = t + 20;
    while i < end {
        match p[i] {
            0 => break,
            1 => i += 1,
            kind => {
                if i + 1 >= end {
                    break;
                }
                let len = usize::from(p[i + 1]);
                if len < 2 || i + len > end {
                    break;
                }
                if kind == 2 && len == 4 {
                    let old = be16(p, i + 2);
                    if old <= mss {
                        return false;
                    }
                    put16(p, i + 2, mss);
                    let c = adjust(be16(p, t + 16), &old.to_be_bytes(), &mss.to_be_bytes());
                    put16(p, t + 16, c);
                    return true;
                }
                i += len;
            }
        }
    }
    false
}

/// Cuts an IPv4 packet into fragments of at most `mtu` bytes. The packet's own checksums must already be right;
/// options are kept on the first fragment only. A packet that already fits comes back as it is.
pub fn fragment(p: &[u8], mtu: usize) -> Vec<Vec<u8>> {
    let Some(ip) = parse(p) else { return Vec::new() };
    if ip.total <= mtu {
        return vec![p[..ip.total].to_vec()];
    }
    let payload = &p[ip.ihl..ip.total];
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < payload.len() {
        let first = pos == 0;
        let hlen = if first { ip.ihl } else { 20 };
        let room = (mtu.saturating_sub(hlen)) & !7;
        if room == 0 {
            return Vec::new();
        }
        let take = room.min(payload.len() - pos);
        let last = pos + take == payload.len();
        let mut f = Vec::with_capacity(hlen + take);
        f.extend_from_slice(&p[..hlen]);
        if !first {
            f[0] = 0x45;
        }
        f.extend_from_slice(&payload[pos..pos + take]);
        put16(&mut f, 2, (hlen + take) as u16);
        let off = ip.frag_offset + (pos / 8) as u16;
        let mf = !last || ip.more_fragments;
        put16(&mut f, 6, off | if mf { 0x2000 } else { 0 });
        ip_checksum(&mut f);
        out.push(f);
        pos += take;
    }
    out
}

/// Cuts a large TCP packet (the stack's large-send offload hands these over before the NIC would cut them) into
/// segments of at most `mss` payload bytes, each with its own sequence number and fresh checksums.
pub fn segment_tcp(p: &[u8], mss: usize) -> Vec<Vec<u8>> {
    let Some(ip) = parse(p) else { return Vec::new() };
    if ip.proto != TCP || ip.l4.is_none() || ip.is_fragment() || mss == 0 {
        return Vec::new();
    }
    let h = ip.ihl + tcp_header_len(p, ip.ihl);
    let payload = &p[h..ip.total];
    if payload.len() <= mss {
        return vec![p[..ip.total].to_vec()];
    }
    let seq = u32::from_be_bytes([p[ip.ihl + 4], p[ip.ihl + 5], p[ip.ihl + 6], p[ip.ihl + 7]]);
    let n = payload.len().div_ceil(mss);
    let mut out = Vec::with_capacity(n);
    for (i, chunk) in payload.chunks(mss).enumerate() {
        let mut s = Vec::with_capacity(h + chunk.len());
        s.extend_from_slice(&p[..h]);
        s.extend_from_slice(chunk);
        put16(&mut s, 2, (h + chunk.len()) as u16);
        put16(&mut s, 4, ip.id.wrapping_add(i as u16));
        let sq = seq.wrapping_add((i * mss) as u32);
        s[ip.ihl + 4..ip.ihl + 8].copy_from_slice(&sq.to_be_bytes());
        if i + 1 < n {
            s[ip.ihl + 13] &= !(FIN | PSH);
        }
        if i > 0 {
            s[ip.ihl + 13] &= !CWR;
        }
        recompute(&mut s);
        out.push(s);
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn ipv4(proto: u8, src: [u8; 4], dst: [u8; 4], l4: &[u8], df: bool) -> Vec<u8> {
        let total = 20 + l4.len();
        let mut p =
            vec![0x45, 0, (total >> 8) as u8, total as u8, 0x12, 0x34, if df { 0x40 } else { 0 }, 0, 64, proto, 0, 0];
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend_from_slice(l4);
        recompute(&mut p);
        p
    }

    pub fn udp(src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut u = Vec::new();
        u.extend_from_slice(&sport.to_be_bytes());
        u.extend_from_slice(&dport.to_be_bytes());
        u.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        u.extend_from_slice(&[0xab, 0xcd]); // filled by recompute
        u.extend_from_slice(payload);
        ipv4(UDP, src, dst, &u, false)
    }

    pub fn tcp(
        src: [u8; 4],
        sport: u16,
        dst: [u8; 4],
        dport: u16,
        flags: u8,
        mss: Option<u16>,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut t = Vec::new();
        t.extend_from_slice(&sport.to_be_bytes());
        t.extend_from_slice(&dport.to_be_bytes());
        t.extend_from_slice(&1000u32.to_be_bytes());
        t.extend_from_slice(&0u32.to_be_bytes());
        let opts: Vec<u8> = match mss {
            Some(m) => vec![1, 1, 2, 4, (m >> 8) as u8, m as u8, 1, 0],
            None => Vec::new(),
        };
        t.push((((20 + opts.len()) / 4) as u8) << 4);
        t.push(flags);
        t.extend_from_slice(&[0xff, 0xff, 0, 0, 0, 0]);
        t.extend_from_slice(&opts);
        t.extend_from_slice(payload);
        ipv4(TCP, src, dst, &t, true)
    }

    pub fn checksums_ok(p: &[u8]) -> bool {
        let mut q = p.to_vec();
        recompute(&mut q);
        q == p
    }

    const PLAYER: [u8; 4] = [22, 33, 44, 7];
    const INNER: [u8; 4] = [100, 127, 0, 1];
    const LOCAL: [u8; 4] = [198, 51, 100, 20];

    #[test]
    fn parses_udp_and_tcp() {
        let p = udp(PLAYER, 5000, INNER, 28015, b"hello");
        let ip = parse(&p).unwrap();
        assert_eq!((ip.proto, ip.src, ip.dst), (UDP, Ipv4Addr::from(PLAYER), Ipv4Addr::from(INNER)));
        assert_eq!(ip.l4, Some(L4 { sport: 5000, dport: 28015, flags: 0 }));
        let t = tcp(PLAYER, 5000, INNER, 7777, SYN, Some(1460), b"");
        assert_eq!(parse(&t).unwrap().l4.unwrap().flags, SYN);
    }

    #[test]
    fn refuses_garbage() {
        assert!(parse(&[]).is_none());
        assert!(parse(&[0x60; 40]).is_none());
        let mut p = udp(PLAYER, 1, INNER, 2, b"x");
        p[2] = 0xff; // total length past the buffer
        assert!(parse(&p).is_none());
        let mut p = udp(PLAYER, 1, INNER, 2, b"x");
        p[0] = 0x44; // IHL 16
        assert!(parse(&p).is_none());
    }

    #[test]
    fn incremental_rewrite_matches_a_full_recompute() {
        for mut p in
            [udp(PLAYER, 5000, INNER, 28015, b"hello world"), tcp(PLAYER, 5000, INNER, 7777, SYN, Some(1460), b"")]
        {
            assert!(rewrite_addr(&mut p, true, Ipv4Addr::from(LOCAL)));
            assert_eq!(parse(&p).unwrap().dst, Ipv4Addr::from(LOCAL));
            assert!(checksums_ok(&p), "{p:?}");
            assert!(rewrite_addr(&mut p, false, Ipv4Addr::new(11, 22, 33, 245)));
            assert!(checksums_ok(&p));
        }
    }

    #[test]
    fn udp_without_checksum_stays_without() {
        let mut p = udp(PLAYER, 5000, INNER, 28015, b"hi");
        p[26] = 0;
        p[27] = 0;
        rewrite_addr(&mut p, true, Ipv4Addr::from(LOCAL));
        assert_eq!(&p[26..28], &[0, 0]);
        let mut q = p.clone();
        ip_checksum(&mut q);
        assert_eq!(q, p);
    }

    #[test]
    fn clamps_mss_only_downwards_and_only_on_syn() {
        let mut p = tcp(LOCAL, 7777, PLAYER, 5000, SYN | 0x10, Some(1460), b"");
        assert!(clamp_mss(&mut p, 1380));
        assert_eq!(be16(&p, 20 + 20 + 4), 1380);
        assert!(checksums_ok(&p));
        assert!(!clamp_mss(&mut p, 1380));
        let mut small = tcp(LOCAL, 7777, PLAYER, 5000, SYN, Some(1200), b"");
        assert!(!clamp_mss(&mut small, 1380));
        let mut data = tcp(LOCAL, 7777, PLAYER, 5000, 0x10, Some(1460), b"");
        assert!(!clamp_mss(&mut data, 1380));
        let mut none = tcp(LOCAL, 7777, PLAYER, 5000, SYN, None, b"");
        assert!(!clamp_mss(&mut none, 1380));
    }

    #[test]
    fn fragments_reassemble_to_the_original() {
        let payload: Vec<u8> = (0..3000u32).map(|i| i as u8).collect();
        let p = udp(LOCAL, 28015, PLAYER, 5000, &payload);
        let frags = fragment(&p, 1420);
        assert_eq!(frags.len(), 3);
        let mut joined = Vec::new();
        for (i, f) in frags.iter().enumerate() {
            assert!(f.len() <= 1420);
            let ip = parse(f).unwrap();
            assert_eq!(usize::from(ip.frag_offset) * 8, joined.len());
            assert_eq!(ip.more_fragments, i + 1 < frags.len());
            assert!(!ip.dont_fragment);
            let mut g = f.clone();
            ip_checksum(&mut g);
            assert_eq!(&g, f);
            joined.extend_from_slice(&f[ip.ihl..ip.total]);
        }
        assert_eq!(joined, p[20..]);
        assert_eq!(fragment(&udp(LOCAL, 1, PLAYER, 2, b"small"), 1420).len(), 1);
    }

    #[test]
    fn segments_a_large_send() {
        let payload: Vec<u8> = (0..5000u32).map(|i| (i * 7) as u8).collect();
        let p = tcp(LOCAL, 7777, PLAYER, 5000, 0x10 | PSH | FIN, None, &payload);
        let segs = segment_tcp(&p, 1380);
        assert_eq!(segs.len(), 4);
        let mut joined = Vec::new();
        for (i, s) in segs.iter().enumerate() {
            assert!(s.len() <= 1420);
            assert!(checksums_ok(s));
            let seq = u32::from_be_bytes([s[24], s[25], s[26], s[27]]);
            assert_eq!(seq, 1000 + (i * 1380) as u32);
            let last = i + 1 == segs.len();
            assert_eq!(s[33] & (FIN | PSH) != 0, last);
            joined.extend_from_slice(&s[40..]);
        }
        assert_eq!(joined, payload);
    }
}
