//! Finds the server name (SNI) inside a TLS ClientHello so the handshake bytes
//! can be split in the middle of the host name.
//!
//! What the original engine filters on (observed in UnicornHTTPS-core.dll):
//! payload[0] == 22 (0x16 handshake), payload[1] == 3, payload[2] in 0..=3,
//! payload[5] == 1 (ClientHello).

/// Returns (byte offset of the host name inside `buf`, length of the host name).
pub fn find_sni(buf: &[u8]) -> Option<(usize, usize)> {
    // Record header: type(1) version(2) length(2)
    if buf.len() < 5 || buf[0] != 0x16 || buf[1] != 0x03 {
        return None;
    }
    let hs = 5; // handshake header starts after the record header
    if buf.len() < hs + 4 || buf[hs] != 0x01 {
        return None; // not a ClientHello
    }
    let mut p = hs + 4;
    // client_version(2) + random(32)
    p = p.checked_add(34)?;
    if p >= buf.len() {
        return None;
    }
    // session_id
    let sid = *buf.get(p)? as usize;
    p = p.checked_add(1 + sid)?;
    // cipher suites
    let cs = u16::from_be_bytes([*buf.get(p)?, *buf.get(p + 1)?]) as usize;
    p = p.checked_add(2 + cs)?;
    // compression methods
    let comp = *buf.get(p)? as usize;
    p = p.checked_add(1 + comp)?;
    if p + 2 > buf.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([buf[p], buf[p + 1]]) as usize;
    p += 2;
    let end = (p + ext_total).min(buf.len());
    while p + 4 <= end {
        let etype = u16::from_be_bytes([buf[p], buf[p + 1]]);
        let elen = u16::from_be_bytes([buf[p + 2], buf[p + 3]]) as usize;
        p += 4;
        if p + elen > buf.len() {
            return None;
        }
        if etype == 0x0000 {
            // server_name list: list_len(2) then name_type(1) name_len(2) name
            if elen < 5 {
                return None;
            }
            let list_len = u16::from_be_bytes([buf[p], buf[p + 1]]) as usize;
            if list_len < 3 {
                return None;
            }
            let name_type = buf[p + 2];
            let name_len = u16::from_be_bytes([buf[p + 3], buf[p + 4]]) as usize;
            let start = p + 5;
            if name_type == 0 && name_len > 0 && start + name_len <= buf.len() {
                return Some((start, name_len));
            }
            return None;
        }
        p += elen;
    }
    None
}
