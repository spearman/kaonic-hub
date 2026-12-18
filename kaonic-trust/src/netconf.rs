use std::collections::BTreeSet;

use ed25519_dalek::Signer;
use kaonic_pki::{IdentityHash, SigningKey};
use sha2::Digest;

use crate::{Error, Result};

const MAGIC: &[u8; 4] = b"KNCF";
/// The only version this crate applies.
pub const VERSION: u8 = 1;
/// Magic, version, generation.
const PREFIX_LEN: usize = 4 + 1 + 8;
const SIG_LEN: usize = 64;
pub const MAX_EXITS: usize = 4;
pub const MAX_OPT_OUT: usize = 16;
/// A blob of another version is kept and passed on up to this size (one radio frame).
pub const MAX_LEN: usize = 700;

/// Who may be an exit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Nobody: internet is not shared over the mesh.
    Off,
    /// Any node that offers it (not applied by this version).
    Auto,
    /// The listed exits, in order.
    Pinned,
}

impl Mode {
    fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Off),
            1 => Some(Self::Auto),
            2 => Some(Self::Pinned),
            _ => None,
        }
    }

    fn byte(self) -> u8 {
        match self {
            Self::Off => 0,
            Self::Auto => 1,
            Self::Pinned => 2,
        }
    }
}

/// The admin-signed network settings for internet sharing.
///
/// ```text
/// v1: "KNCF" | 1 | generation u64 | flags u8 | mode u8
///   | exits u8 (<= 4) | identity hash[16] * exits      in priority order
///   | opt_out u8 (<= 16) | identity hash[16] * opt_out  sorted
///   | Ed25519 sig[64]                                   over everything before it
/// ```
/// Integers are big-endian. Of another version only `"KNCF" | version | generation` and the
/// trailing signature are read: such a blob is ordered and passed on, but not applied. Blobs
/// are ordered by `(generation, SHA-256 of the blob)`, so every node keeps the same one.
#[derive(Clone, PartialEq, Eq)]
pub struct NetworkConfig {
    version: u8,
    generation: u64,
    flags: u8,
    mode: Mode,
    exits: Vec<IdentityHash>,
    opt_out: BTreeSet<IdentityHash>,
    bytes: Vec<u8>,
    sha256: [u8; 32],
}

impl NetworkConfig {
    /// Sign settings with the admin root's key. No exits means mode off, else pinned.
    pub fn sign(admin_key: &SigningKey, generation: u64, exits: &[IdentityHash], opt_out: impl IntoIterator<Item = IdentityHash>) -> Result<Self> {
        let opt_out: BTreeSet<IdentityHash> = opt_out.into_iter().collect();
        if exits.len() > MAX_EXITS {
            return Err(Error::Malformed("too many exits"));
        }
        if opt_out.len() > MAX_OPT_OUT {
            return Err(Error::Malformed("too many opted-out nodes"));
        }
        if exits.iter().enumerate().any(|(at, exit)| exits[..at].contains(exit)) {
            return Err(Error::Malformed("an exit is listed twice"));
        }
        let mode = if exits.is_empty() { Mode::Off } else { Mode::Pinned };
        let mut bytes = Vec::with_capacity(PREFIX_LEN + 4 + (exits.len() + opt_out.len()) * 16 + SIG_LEN);
        bytes.extend_from_slice(MAGIC);
        bytes.push(VERSION);
        bytes.extend_from_slice(&generation.to_be_bytes());
        bytes.push(0);
        bytes.push(mode.byte());
        bytes.push(exits.len() as u8);
        for exit in exits {
            bytes.extend_from_slice(&exit.0);
        }
        bytes.push(opt_out.len() as u8);
        for hash in &opt_out {
            bytes.extend_from_slice(&hash.0);
        }
        let signature = admin_key.sign(&bytes);
        bytes.extend_from_slice(&signature.to_bytes());
        let sha256 = sha2::Sha256::digest(&bytes).into();
        Ok(Self { version: VERSION, generation, flags: 0, mode, exits: exits.to_vec(), opt_out, bytes, sha256 })
    }

    /// Parse settings and check that `admin_key` signed them. Another version is accepted
    /// with its signature checked; [`Self::is_known`] is then false.
    pub fn from_bytes(bytes: &[u8], admin_key: &[u8; 32]) -> Result<Self> {
        if bytes.len() > MAX_LEN {
            return Err(Error::Malformed("network settings are too long"));
        }
        let (body, signature) = bytes.split_last_chunk::<SIG_LEN>().ok_or(Error::Malformed("network settings are truncated"))?;
        let (prefix, rest) = body.split_first_chunk::<PREFIX_LEN>().ok_or(Error::Malformed("network settings are truncated"))?;
        if &prefix[..4] != MAGIC || prefix[4] == 0 {
            return Err(Error::Malformed("not network settings"));
        }
        let verifying = ed25519_dalek::VerifyingKey::from_bytes(admin_key).map_err(|_| Error::BadSignature)?;
        verifying.verify_strict(body, &ed25519_dalek::Signature::from_bytes(signature)).map_err(|_| Error::BadSignature)?;
        let version = prefix[4];
        let generation = u64::from_be_bytes(prefix[5..13].try_into().unwrap());
        let sha256 = sha2::Sha256::digest(bytes).into();
        if version != VERSION {
            return Ok(Self { version, generation, flags: 0, mode: Mode::Off, exits: Vec::new(), opt_out: BTreeSet::new(), bytes: bytes.to_vec(), sha256 });
        }
        let [flags, mode, count, rest @ ..] = rest else {
            return Err(Error::Malformed("network settings are truncated"));
        };
        let mode = Mode::from_byte(*mode).ok_or(Error::Malformed("unknown sharing mode"))?;
        let count = usize::from(*count);
        if count > MAX_EXITS {
            return Err(Error::Malformed("too many exits"));
        }
        let (exits, rest) = rest.split_at_checked(count * 16).ok_or(Error::Malformed("network settings are truncated"))?;
        let exits: Vec<IdentityHash> = exits.as_chunks::<16>().0.iter().map(|chunk| IdentityHash(*chunk)).collect();
        if exits.iter().enumerate().any(|(at, exit)| exits[..at].contains(exit)) {
            return Err(Error::Malformed("an exit is listed twice"));
        }
        let (count, hashes) = rest.split_first().ok_or(Error::Malformed("network settings are truncated"))?;
        if usize::from(*count) > MAX_OPT_OUT {
            return Err(Error::Malformed("too many opted-out nodes"));
        }
        if hashes.len() != usize::from(*count) * 16 {
            return Err(Error::Malformed("network settings length does not match their counts"));
        }
        let mut opt_out = BTreeSet::new();
        for chunk in hashes.as_chunks::<16>().0 {
            let hash = IdentityHash(*chunk);
            if opt_out.last().is_some_and(|last| *last >= hash) {
                return Err(Error::Malformed("opted-out nodes are not sorted and unique"));
            }
            opt_out.insert(hash);
        }
        Ok(Self { version, generation, flags: *flags, mode, exits, opt_out, bytes: bytes.to_vec(), sha256 })
    }

    pub fn version(&self) -> u8 {
        self.version
    }

    /// This version can apply it.
    pub fn is_known(&self) -> bool {
        self.version == VERSION
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn flags(&self) -> u8 {
        self.flags
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// Exits in priority order.
    pub fn exits(&self) -> &[IdentityHash] {
        &self.exits
    }

    pub fn opt_out(&self) -> impl Iterator<Item = &IdentityHash> {
        self.opt_out.iter()
    }

    pub fn is_opted_out(&self, hash: &IdentityHash) -> bool {
        self.opt_out.contains(hash)
    }

    pub fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }

    /// The first 4 bytes of the blob's SHA-256, as digests carry them.
    pub fn fingerprint(&self) -> [u8; 4] {
        [self.sha256[0], self.sha256[1], self.sha256[2], self.sha256[3]]
    }

    /// The order between blobs: the higher wins.
    pub fn order(&self) -> (u64, [u8; 32]) {
        (self.generation, self.sha256)
    }

    /// Whether this blob replaces `current`.
    pub fn is_newer_than(&self, current: Option<&Self>) -> bool {
        current.is_none_or(|current| self.order() > current.order())
    }

    /// The signed encoding, to store or send to a peer.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl std::fmt::Debug for NetworkConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetworkConfig")
            .field("version", &self.version)
            .field("generation", &self.generation)
            .field("mode", &self.mode)
            .field("exits", &self.exits.len())
            .field("opt_out", &self.opt_out.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn public(key: &SigningKey) -> [u8; 32] {
        key.verifying_key().to_bytes()
    }

    /// Signs any bytes as the admin would, for blobs `sign` cannot make.
    fn signed(key: &SigningKey, body: &[u8]) -> Vec<u8> {
        let mut bytes = body.to_vec();
        bytes.extend_from_slice(&key.sign(body).to_bytes());
        bytes
    }

    #[test]
    fn settings_round_trip_with_the_exits_in_order() {
        let admin = key(1);
        let exits = [IdentityHash([9; 16]), IdentityHash([3; 16])];
        let blob = NetworkConfig::sign(&admin, 7, &exits, [IdentityHash([5; 16]), IdentityHash([2; 16])]).unwrap();
        assert_eq!(blob.as_bytes().len(), 13 + 3 + 2 * 16 + 1 + 2 * 16 + 64);
        let back = NetworkConfig::from_bytes(blob.as_bytes(), &public(&admin)).unwrap();
        assert_eq!(back, blob);
        assert_eq!((back.generation(), back.mode(), back.exits()), (7, Mode::Pinned, &exits[..]));
        assert!(back.is_known() && back.is_opted_out(&IdentityHash([2; 16])) && !back.is_opted_out(&IdentityHash([9; 16])));
        assert_eq!(back.opt_out().next(), Some(&IdentityHash([2; 16])), "sorted");
        let off = NetworkConfig::sign(&admin, 8, &[], []).unwrap();
        assert_eq!(NetworkConfig::from_bytes(off.as_bytes(), &public(&admin)).unwrap().mode(), Mode::Off);
        assert_eq!(off.as_bytes().len(), 13 + 3 + 1 + 64);
    }

    #[test]
    fn only_the_admin_signs_and_nothing_can_be_changed() {
        let admin = key(1);
        let blob = NetworkConfig::sign(&admin, 7, &[IdentityHash([9; 16])], []).unwrap();
        assert!(matches!(NetworkConfig::from_bytes(blob.as_bytes(), &public(&key(2))), Err(Error::BadSignature)));
        let forged = NetworkConfig::sign(&key(2), 8, &[IdentityHash([9; 16])], []).unwrap();
        assert!(NetworkConfig::from_bytes(forged.as_bytes(), &public(&admin)).is_err());
        let mut tampered = blob.as_bytes().to_vec();
        tampered[12] ^= 1;
        assert!(NetworkConfig::from_bytes(&tampered, &public(&admin)).is_err());
        assert!(NetworkConfig::from_bytes(&blob.as_bytes()[..40], &public(&admin)).is_err());
        let mut longer = blob.as_bytes().to_vec();
        longer.insert(20, 0);
        assert!(NetworkConfig::from_bytes(&longer, &public(&admin)).is_err());
    }

    #[test]
    fn caps_and_duplicates_are_refused() {
        let admin = key(1);
        let five: Vec<IdentityHash> = (1..=5).map(|n| IdentityHash([n; 16])).collect();
        assert!(NetworkConfig::sign(&admin, 1, &five, []).is_err());
        assert!(NetworkConfig::sign(&admin, 1, &five[..4], []).is_ok());
        assert!(NetworkConfig::sign(&admin, 1, &[IdentityHash([1; 16]), IdentityHash([1; 16])], []).is_err());
        assert!(NetworkConfig::sign(&admin, 1, &[], (0..17).map(|n| IdentityHash([n; 16]))).is_err());
        // Signed by the admin but over the caps, or unsorted: still refused.
        let mut body = b"KNCF\x01".to_vec();
        body.extend_from_slice(&1u64.to_be_bytes());
        body.extend_from_slice(&[0, 2, 5]);
        body.extend_from_slice(&[7; 5 * 16]);
        body.push(0);
        assert!(NetworkConfig::from_bytes(&signed(&admin, &body), &public(&admin)).is_err());
        let mut body = b"KNCF\x01".to_vec();
        body.extend_from_slice(&1u64.to_be_bytes());
        body.extend_from_slice(&[0, 0, 0, 2]);
        body.extend_from_slice(&[7; 16]);
        body.extend_from_slice(&[3; 16]);
        assert!(NetworkConfig::from_bytes(&signed(&admin, &body), &public(&admin)).is_err());
        let mut body = b"KNCF\x01".to_vec();
        body.extend_from_slice(&1u64.to_be_bytes());
        body.extend_from_slice(&[0, 9, 0, 0]);
        assert!(NetworkConfig::from_bytes(&signed(&admin, &body), &public(&admin)).is_err(), "unknown mode");
    }

    #[test]
    fn another_version_is_kept_and_ordered_but_not_known() {
        let admin = key(1);
        let mut body = b"KNCF\x02".to_vec();
        body.extend_from_slice(&9u64.to_be_bytes());
        body.extend_from_slice(b"fields of a later hub");
        let bytes = signed(&admin, &body);
        let blob = NetworkConfig::from_bytes(&bytes, &public(&admin)).unwrap();
        assert!(!blob.is_known());
        assert_eq!((blob.version(), blob.generation(), blob.exits().len()), (2, 9, 0));
        assert_eq!(blob.as_bytes(), &bytes[..]);
        assert!(NetworkConfig::from_bytes(&bytes, &public(&key(2))).is_err(), "its signature still counts");
        let mut huge = b"KNCF\x02".to_vec();
        huge.extend_from_slice(&9u64.to_be_bytes());
        huge.resize(MAX_LEN, 0);
        assert!(NetworkConfig::from_bytes(&signed(&admin, &huge), &public(&admin)).is_err(), "too long for a frame");
        let mut zero = b"KNCF\x00".to_vec();
        zero.extend_from_slice(&9u64.to_be_bytes());
        assert!(NetworkConfig::from_bytes(&signed(&admin, &zero), &public(&admin)).is_err());
    }

    #[test]
    fn the_higher_generation_wins_then_the_hash() {
        let admin = key(1);
        let a = NetworkConfig::sign(&admin, 3, &[IdentityHash([1; 16])], []).unwrap();
        let b = NetworkConfig::sign(&admin, 3, &[IdentityHash([2; 16])], []).unwrap();
        let c = NetworkConfig::sign(&admin, 4, &[], []).unwrap();
        assert!(c.is_newer_than(Some(&a)) && c.is_newer_than(Some(&b)) && !a.is_newer_than(Some(&c)));
        // Same generation: one of the two wins, the same on every node.
        assert_ne!(a.is_newer_than(Some(&b)), b.is_newer_than(Some(&a)));
        assert_eq!(a.is_newer_than(Some(&b)), a.sha256() > b.sha256());
        assert!(!a.is_newer_than(Some(&a)));
        assert!(a.is_newer_than(None));
        assert_eq!(a.fingerprint(), a.sha256()[..4]);
    }
}
