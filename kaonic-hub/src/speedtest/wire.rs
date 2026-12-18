//! The speed test's own messages: UDP datagrams over the tunnel, mux messages on
//! [`STREAM`] of the secure link (radio mode), and the TCP handshake and reports. Pure.
//!
//! ```text
//! message = "KST1" | type u8 | session u32 | phase u8 | body
//! DATA    = 1 | seq u32 | sent_us u32 | padding           sender → receiver
//! REPORT  = 2 | bytes u64 | packets u32 | lost u32 | ooo u32 | jitter_us u32 | highest u32 | last u8
//! START   = 3 |                                           receiver → sender: ready, send
//! END     = 4 | packets u32 | bytes u64                   sender → receiver: all sent
//! ECHO    = 5 | id u32 | sent_us u32                      either way; answered with ECHOED
//! ECHOED  = 6 | id u32 | sent_us u32
//! HELLO   = 7 |                                           TCP: the client's first bytes
//! ```
//! `highest` is the highest DATA seq seen, `u32::MAX` before the first.

/// The mux stream of radio-mode traffic.
pub const STREAM: u8 = 11;
const MAGIC: &[u8; 4] = b"KST1";
/// Magic, type, session and phase.
pub const HEADER: usize = 4 + 1 + 4 + 1;
/// The bytes of a DATA message before its padding.
pub const DATA_HEADER: usize = HEADER + 8;
/// The exact length of a REPORT, which TCP reads back as is.
pub const REPORT_LEN: usize = HEADER + 8 + 4 * 5 + 1;
/// Longest message accepted: a full-size tunnel datagram.
pub const MAX_LEN: usize = 1500;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub bytes: u64,
    pub packets: u32,
    pub lost: u32,
    pub ooo: u32,
    pub jitter_us: u32,
    pub highest: Option<u32>,
    /// The receiver's last report of the phase.
    pub last: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    /// `len` is the whole message's length; the padding is not kept.
    Data { seq: u32, sent_us: u32, len: usize },
    Report(Report),
    Start,
    End { packets: u32, bytes: u64 },
    Echo { id: u32, sent_us: u32 },
    Echoed { id: u32, sent_us: u32 },
    Hello,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub session: u32,
    pub phase: u8,
    pub body: Body,
}

fn header(out: &mut Vec<u8>, kind: u8, session: u32, phase: u8) {
    out.extend_from_slice(MAGIC);
    out.push(kind);
    out.extend_from_slice(&session.to_be_bytes());
    out.push(phase);
}

/// A DATA message of `len` bytes (at least [`DATA_HEADER`]).
pub fn data(session: u32, phase: u8, seq: u32, sent_us: u32, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len.max(DATA_HEADER));
    header(&mut out, 1, session, phase);
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&sent_us.to_be_bytes());
    // A pattern rather than zeros, so nothing on the way can compress it.
    let start = out.len();
    out.extend((start..len.max(DATA_HEADER)).map(|i| (i as u32).wrapping_mul(31).wrapping_add(seq) as u8));
    out
}

impl Message {
    pub fn new(session: u32, phase: u8, body: Body) -> Self {
        Self { session, phase, body }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(REPORT_LEN);
        match &self.body {
            Body::Data { seq, sent_us, len } => return data(self.session, self.phase, *seq, *sent_us, *len),
            Body::Report(report) => {
                header(&mut out, 2, self.session, self.phase);
                out.extend_from_slice(&report.bytes.to_be_bytes());
                for value in [report.packets, report.lost, report.ooo, report.jitter_us, report.highest.unwrap_or(u32::MAX)] {
                    out.extend_from_slice(&value.to_be_bytes());
                }
                out.push(u8::from(report.last));
            }
            Body::Start => header(&mut out, 3, self.session, self.phase),
            Body::End { packets, bytes } => {
                header(&mut out, 4, self.session, self.phase);
                out.extend_from_slice(&packets.to_be_bytes());
                out.extend_from_slice(&bytes.to_be_bytes());
            }
            Body::Echo { id, sent_us } | Body::Echoed { id, sent_us } => {
                header(&mut out, if matches!(self.body, Body::Echo { .. }) { 5 } else { 6 }, self.session, self.phase);
                out.extend_from_slice(&id.to_be_bytes());
                out.extend_from_slice(&sent_us.to_be_bytes());
            }
            Body::Hello => header(&mut out, 7, self.session, self.phase),
        }
        out
    }

    /// Strict: anything malformed, of the wrong length or too large is None.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_LEN {
            return None;
        }
        let rest = bytes.strip_prefix(MAGIC)?;
        let (&kind, rest) = rest.split_first()?;
        let (session, rest) = rest.split_first_chunk::<4>()?;
        let (&phase, rest) = rest.split_first()?;
        let session = u32::from_be_bytes(*session);
        let u32_at = |at: usize| rest.get(at..at + 4).map(|b| u32::from_be_bytes(b.try_into().expect("4 bytes")));
        let body = match (kind, rest.len()) {
            (1, len) if len >= 8 => Body::Data { seq: u32_at(0)?, sent_us: u32_at(4)?, len: bytes.len() },
            (2, 29) => {
                let highest = u32_at(24)?;
                Body::Report(Report {
                    bytes: u64::from_be_bytes(rest[..8].try_into().ok()?),
                    packets: u32_at(8)?,
                    lost: u32_at(12)?,
                    ooo: u32_at(16)?,
                    jitter_us: u32_at(20)?,
                    highest: (highest != u32::MAX).then_some(highest),
                    last: match rest[28] {
                        0 => false,
                        1 => true,
                        _ => return None,
                    },
                })
            }
            (3, 0) => Body::Start,
            (4, 12) => Body::End { packets: u32_at(0)?, bytes: u64::from_be_bytes(rest[4..12].try_into().ok()?) },
            (5, 8) => Body::Echo { id: u32_at(0)?, sent_us: u32_at(4)? },
            (6, 8) => Body::Echoed { id: u32_at(0)?, sent_us: u32_at(4)? },
            (7, 0) => Body::Hello,
            _ => return None,
        };
        Some(Self { session, phase, body })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_message_round_trips() {
        let report = Report { bytes: 1 << 40, packets: 9, lost: 2, ooo: 1, jitter_us: 1500, highest: Some(10), last: true };
        for body in [
            Body::Data { seq: 7, sent_us: 123, len: 700 },
            Body::Report(report),
            Body::Report(Report::default()),
            Body::Start,
            Body::End { packets: 3, bytes: 2100 },
            Body::Echo { id: 1, sent_us: 99 },
            Body::Echoed { id: 1, sent_us: 99 },
            Body::Hello,
        ] {
            let message = Message::new(0xdead_beef, 1, body);
            assert_eq!(Message::decode(&message.encode()), Some(message.clone()), "{message:?}");
        }
        assert_eq!(Message::new(1, 0, Body::Report(report)).encode().len(), REPORT_LEN);
        assert_eq!(data(1, 0, 0, 0, 0).len(), DATA_HEADER, "never shorter than its header");
    }

    #[test]
    fn malformed_messages_are_refused() {
        assert_eq!(Message::decode(b""), None);
        assert_eq!(Message::decode(b"KST1"), None);
        assert_eq!(Message::decode(b"KST2\x03\0\0\0\x01\0"), None, "wrong magic");
        assert_eq!(Message::decode(b"KST1\x09\0\0\0\x01\0"), None, "unknown type");
        assert_eq!(Message::decode(b"KST1\x03\0\0\0\x01\0x"), None, "trailing bytes");
        assert_eq!(Message::decode(b"KST1\x01\0\0\0\x01\0\0\0\0"), None, "short DATA");
        let mut report = Message::new(1, 0, Body::Report(Report::default())).encode();
        *report.last_mut().unwrap() = 2;
        assert_eq!(Message::decode(&report), None, "last is a flag");
        assert_eq!(Message::decode(&data(1, 0, 0, 0, MAX_LEN + 1)), None, "too large");
        assert!(Message::decode(&data(1, 0, 0, 0, MAX_LEN)).is_some());
    }
}
