//! Protocol logic shared by the zNS zkVM guest, the host prover runner and the
//! fixture generator.
//!
//! Everything in here defines the wire protocol: the batch structures, the exact
//! bytes that get signed, the leaf/node hash functions and the Sparse Merkle Tree
//! traversal. The host that builds the tree and produces signatures (today a PHP
//! backend) must agree with this crate byte-for-byte, so this is the single place
//! those rules are written down.

pub mod smt;
#[cfg(feature = "reference-tree")]
pub mod tree;

pub use smt::{
    fold, first_divergence, key_bit, key_of, shares_prefix, verify_and_apply, Hash, Key,
    LeafRecord, Proof, Terminal, EMPTY, KEY_LEN, MAX_DEPTH,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[cfg(feature = "signatures")]
use ed25519_dalek::{Signature, VerifyingKey};

#[cfg(feature = "validation")]
use zcash_address::unified::{Address as ZcashUnifiedAddress, Container, Receiver};
#[cfg(feature = "validation")]
use zcash_address::{ConversionError, TryFromAddress, ZcashAddress};
#[cfg(feature = "validation")]
use zcash_protocol::consensus::NetworkType;

// ---------------------------------------------------------------------------
// Network parameterisation
// ---------------------------------------------------------------------------

/// Prefix on every signed message, carrying the protocol name and version.
///
/// Mainnet and testnet use distinct prefixes so a signature produced against a
/// staging deployment can never be replayed onto mainnet. This matters most for
/// `CHG`: that message binds only the domain, the new owner key and the nonce, so
/// without the prefix split a staging ownership transfer would be a valid mainnet
/// ownership transfer whenever the nonce ordering happened to allow it.
#[cfg(not(feature = "testnet"))]
pub const MESSAGE_PREFIX: &[u8] = b"zNS:1:";
/// See the mainnet variant for the rationale.
#[cfg(feature = "testnet")]
pub const MESSAGE_PREFIX: &[u8] = b"tzNS:1:";

/// The Zcash network whose Unified Addresses this build accepts.
#[cfg(all(feature = "validation", not(feature = "testnet")))]
pub const EXPECTED_NETWORK: NetworkType = NetworkType::Main;
/// See the mainnet variant.
#[cfg(all(feature = "validation", feature = "testnet"))]
pub const EXPECTED_NETWORK: NetworkType = NetworkType::Test;

/// ZIP-316 typecode of the Orchard receiver.
///
/// Every target address must carry one. Ironwood does NOT define a receiver of its own:
/// ZIP 229 states that "the addition of the Ironwood pool does not change address
/// structures or encodings", and that Orchard spending-key and viewing-key material grants
/// authority over notes in both the Orchard and Ironwood pools. ZIP 316 assigns only
/// 0x00 P2PKH, 0x01 P2SH, 0x02 Sapling and 0x03 Orchard; 0x04 is unassigned.
///
/// So an Orchard receiver is exactly what makes an address payable by the registrar, and
/// requiring anything else would reject every address a real wallet produces.
pub const ORCHARD_TYPECODE: u32 = 0x03;

/// Byte length of an Orchard raw address.
pub const ORCHARD_RECEIVER_LEN: usize = 43;

/// Domain suffixes the protocol will register.
pub const ALLOWED_ZONES: [&str; 5] = ["zcash", "zec", "private", "secure", "safe"];

// ---------------------------------------------------------------------------
// Hash domain separation
// ---------------------------------------------------------------------------

/// Domain-separation tags for the Sparse Merkle Tree hash functions.
///
/// A leaf preimage and an internal-node preimage are both fed to a bare SHA-256.
/// Without a tag, a preimage crafted to be exactly 64 bytes could be reinterpreted
/// as an internal node (the classic Merkle leaf/node confusion). Tagging makes the
/// two hash domains disjoint regardless of the lengths of the variable-size
/// `domain` and `target_address` fields.
///
/// NOTE: These tags are part of the wire protocol. The host that builds the tree
/// MUST apply the identical tags, including when deriving its empty-subtree
/// constant ladder, or every Merkle proof will fail to verify.
pub const LEAF_TAG: u8 = 0x00;
/// See [`LEAF_TAG`].
pub const NODE_TAG: u8 = 0x01;

// ---------------------------------------------------------------------------
// Wire types
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Transaction {
    pub tx_id: String,
    pub op: String,
    pub domain_name: String,
    pub old_target_address: String,
    pub target_address: String,
    pub old_pubkey: [u8; 32], // The previous owner
    pub pubkey: [u8; 32],     // The new/current owner
    pub price: u64,           // The requested action price
    pub old_price: u64,       // The previous price state
    pub nonce: u64,           // The current timestamp/nonce
    pub old_nonce: u64,       // The previous nonce from the DB
    pub signature: Vec<u8>,
    /// Compact-SMT proof for this domain's slot. See `docs/compact-smt.md`.
    pub proof: Proof,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct BatchPayload {
    pub old_root: [u8; 32],
    pub end_block_height: u32,
    pub transactions: Vec<Transaction>,
}

/// The set of state-transition operations the protocol accepts.
///
/// The wire format carries the operation as a 3-byte string. Parsing it into this
/// enum once per transaction avoids repeating the same string comparisons across
/// the invariant, signature-construction and SMT-transition stages.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Op {
    Reg,
    Upd,
    Chg,
    Lst,
    Ult,
    Buy,
}

impl Op {
    /// Parses the wire-format operation code. An unrecognised code panics, which
    /// makes the whole batch unprovable.
    pub fn parse(op: &str, tx_id: &str) -> Self {
        match op {
            "REG" => Op::Reg,
            "UPD" => Op::Upd,
            "CHG" => Op::Chg,
            "LST" => Op::Lst,
            "ULT" => Op::Ult,
            "BUY" => Op::Buy,
            _ => panic!("CRITICAL: Unknown operation '{}' in TX {}", op, tx_id),
        }
    }

    /// The canonical operation code as it appears inside signed messages.
    pub fn as_bytes(self) -> &'static [u8] {
        match self {
            Op::Reg => b"REG",
            Op::Upd => b"UPD",
            Op::Chg => b"CHG",
            Op::Lst => b"LST",
            Op::Ult => b"ULT",
            Op::Buy => b"BUY",
        }
    }

    /// Whether this operation carries a caller-supplied `target_address`.
    ///
    /// Two consequences, which is why they share one predicate and cannot drift:
    ///
    /// * The signed message binds the address only for these operations.
    /// * Only these operations need to *validate* the address. For CHG/LST/ULT the
    ///   leaf's address is pinned by the expected old leaf, so the only value that
    ///   can satisfy the Merkle proof is one that REG/UPD/BUY already validated on
    ///   the way in. Re-validating would repeat a Bech32m decode plus an F4Jumble
    ///   (BLAKE2b) pass, neither of which has an SP1 precompile.
    ///
    /// The validation induction holds as long as the genesis root is the empty tree
    /// (or every pre-seeded leaf was validated out-of-band).
    pub fn binds_target_address(self) -> bool {
        matches!(self, Op::Reg | Op::Upd | Op::Buy)
    }

    /// Whether the signed message binds the price. Only listing a domain does.
    pub fn binds_price(self) -> bool {
        matches!(self, Op::Lst)
    }
}

// ---------------------------------------------------------------------------
// Signed message construction
// ---------------------------------------------------------------------------

/// Builds the exact byte string a domain owner signs for `op`.
///
/// Layout, with the optional segments present only for the operations whose
/// predicate says so:
///
/// ```text
/// <PREFIX><OP>:<domain>[:<target_address>]:<pubkey_hex>[:<price>]:<nonce>
/// ```
///
/// `pubkey_hex` is the 64-character lowercase hex encoding of `pubkey`, and the
/// integers are plain decimal with no padding.
pub fn signing_message(
    op: Op,
    domain: &str,
    target_address: &str,
    pubkey: &[u8; 32],
    price: u64,
    nonce: u64,
) -> Vec<u8> {
    let mut pubkey_hex = [0u8; 64];
    write_hex(&mut pubkey_hex, pubkey);

    let mut msg =
        Vec::with_capacity(MESSAGE_PREFIX.len() + 128 + domain.len() + target_address.len());

    msg.extend_from_slice(MESSAGE_PREFIX);
    msg.extend_from_slice(op.as_bytes());
    msg.push(b':');
    msg.extend_from_slice(domain.as_bytes());
    msg.push(b':');

    if op.binds_target_address() {
        msg.extend_from_slice(target_address.as_bytes());
        msg.push(b':');
    }

    msg.extend_from_slice(&pubkey_hex);
    msg.push(b':');

    if op.binds_price() {
        push_u64_bytes(&mut msg, price);
        msg.push(b':');
    }

    push_u64_bytes(&mut msg, nonce);

    msg
}

/// Verifies an Ed25519 signature using the STRICT verification equation.
///
/// `verify_strict` is used rather than `verify` because the latter accepts
/// small-order public keys. Ed25519 has 8 small-order points, and for a public key
/// `A` of order 4 the cofactorless equation `[S]B = R + [k]A` can be satisfied for
/// an arbitrary message by grinding `R` until `k = 0 (mod 4)` — a 1-in-4 hit, i.e.
/// a universal forgery. `verify_strict` rejects small-order `A` and `R`, and also
/// removes signature malleability.
#[cfg(feature = "signatures")]
pub fn is_signature_valid(pubkey: &VerifyingKey, message: &[u8], sig_bytes: &[u8]) -> bool {
    if let Ok(signature) = Signature::from_slice(sig_bytes) {
        return pubkey.verify_strict(message, &signature).is_ok();
    }
    false
}

// ---------------------------------------------------------------------------
// Sparse Merkle Tree
// ---------------------------------------------------------------------------

/// Hashes a domain's state into its SMT leaf value.
///
/// Note the leaf commits to the domain name itself, which is what stops a leaf from
/// being relocated to a different path in the tree.
pub fn hash_leaf(
    domain: &str,
    pubkey: &[u8; 32],
    target_address: &str,
    price: u64,
    nonce: u64,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([LEAF_TAG]);
    hasher.update(domain.as_bytes());
    hasher.update(pubkey);
    hasher.update(target_address.as_bytes());
    hasher.update(price.to_le_bytes());
    hasher.update(nonce.to_le_bytes());
    hasher.finalize().into()
}

/// Hashes an internal SMT node from its two children.
pub fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([NODE_TAG]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// The 256-bit hash a domain's tree path is read from. Only the first 16 bytes are
/// consumed, giving a 128-bit path.
pub fn domain_path(domain: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(domain.as_bytes());
    hasher.finalize().into()
}

// ---------------------------------------------------------------------------
// Input validation
// ---------------------------------------------------------------------------

/// Validates that the address is a Zcash Unified Address on the expected network.
/// All other address types (Sapling, transparent, Sprout, TEX) are
/// automatically rejected by TryFromAddress's default implementations
/// which return Err(ConversionError::Unsupported(...)).
#[cfg(feature = "validation")]
struct UnifiedAddressValidator;

#[cfg(feature = "validation")]
impl TryFromAddress for UnifiedAddressValidator {
    type Error = &'static str;

    fn try_from_unified(
        net: NetworkType,
        address: ZcashUnifiedAddress,
    ) -> Result<Self, ConversionError<Self::Error>> {
        if net != EXPECTED_NETWORK {
            return Err(ConversionError::User("address is for the wrong network"));
        }

        // The address may carry any other receivers alongside it, but an Orchard one must
        // be present — see ORCHARD_TYPECODE. This mirrors the ingest gate in
        // rust_tx_scanner, so a command accepted by the indexer is one the circuit will
        // also accept.
        //
        // Only the receiver's presence is checked here; its length is fixed by the typed
        // variant. The scanner additionally decodes the payload as an `orchard::Address`,
        // which validates the curve point; doing that inside the zkVM would mean
        // unaccelerated Pallas arithmetic (SP1 has no Pallas precompile) for a property
        // that only affects whether the *owner* can be paid, and that the ingest gate has
        // already enforced.
        let has_orchard = address
            .items()
            .iter()
            .any(|item| matches!(item, Receiver::Orchard(_)));

        if has_orchard {
            Ok(UnifiedAddressValidator)
        } else {
            Err(ConversionError::User("address has no Orchard receiver"))
        }
    }
}

#[cfg(feature = "validation")]
pub fn is_domain_valid(domain: &str) -> bool {
    let bytes = domain.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }

    if bytes.iter().filter(|&&b| b == b'.').count() != 1 {
        return false;
    }

    if bytes[0] == b'-' || domain.contains("--") {
        return false;
    }

    let mut split = domain.splitn(3, '.');
    let prefix = match split.next() {
        Some(p) => p,
        None => return false,
    };
    let zone = match split.next() {
        Some(z) => z,
        None => return false,
    };
    if split.next().is_some() {
        return false;
    }

    if prefix.is_empty() || prefix.as_bytes().last() == Some(&b'-') {
        return false;
    }

    if !prefix
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return false;
    }

    ALLOWED_ZONES.contains(&zone)
}

#[cfg(feature = "validation")]
pub fn is_address_valid(address: &str) -> bool {
    if let Ok(zaddr) = address.parse::<ZcashAddress>() {
        zaddr.convert::<UnifiedAddressValidator>().is_ok()
    } else {
        false
    }
}

/// Whether a `Terminal::Blocked` record can be the preimage of a leaf in the tree.
///
/// [`hash_leaf`] concatenates `domain ‖ pubkey ‖ target_address` with no length prefixes,
/// so the bytes of one leaf can be cut into more than one record. Shift the boundary
/// between the domain and the pubkey — and with it the one between the pubkey and the
/// address — and the leaf hash stays the same while `record.domain`, and so the blocking
/// key, changes. That reopens the attack the full record exists to close
/// (`docs/compact-smt.md` §5.3): the prover picks the divergence bit, strands the blocking
/// domain's leaf off its own path, and can then prove that domain absent and register it
/// again.
///
/// Every leaf in the tree carries a valid domain (REG validates it) and a valid target
/// address (REG, UPD and BUY validate it; CHG, LST and ULT carry it over). Requiring the
/// same of the record leaves one way to cut the preimage, and each check alone does:
///
/// * The domain: no allowed zone is a prefix of another, so moving the cut either way
///   leaves the zone not allowed, or the domain without its one dot.
/// * The address, independently of the zone list: a Unified Address has no fixed length
///   (it may carry other receivers besides the Orchard one), but Bech32m ends its
///   human-readable part at the *last* `1`, and `1` is not in the data alphabet. Moving
///   the cut puts bytes in front of the address, which then belong to its human-readable
///   part (the wrong network), or cuts into or past that part. Either is refused.
///
/// The address check is the full decode, F4Jumble included, which has no SP1 precompile;
/// it runs only for a REG whose path ends at another domain's leaf.
#[cfg(feature = "validation")]
pub fn is_blocking_record_valid(record: &LeafRecord) -> bool {
    is_domain_valid(&record.domain) && is_address_valid(&record.target_address)
}

// ---------------------------------------------------------------------------
// Byte helpers
// ---------------------------------------------------------------------------

/// Writes `bytes` into `buf` as lowercase hex. `buf` must be at least twice as long.
pub fn write_hex(buf: &mut [u8], bytes: &[u8]) {
    const HEX_CHARS: &[u8; 16] = b"0123456789abcdef";
    for (i, &b) in bytes.iter().enumerate() {
        buf[i * 2] = HEX_CHARS[(b >> 4) as usize];
        buf[i * 2 + 1] = HEX_CHARS[(b & 0xf) as usize];
    }
}

/// Appends `val` to `buf` as unpadded decimal digits.
pub fn push_u64_bytes(buf: &mut Vec<u8>, mut val: u64) {
    if val == 0 {
        buf.push(b'0');
        return;
    }
    let mut tmp = [0u8; 20];
    let mut idx = 20;
    while val > 0 {
        idx -= 1;
        tmp[idx] = b'0' + (val % 10) as u8;
        val /= 10;
    }
    buf.extend_from_slice(&tmp[idx..]);
}

// ---------------------------------------------------------------------------
// Golden vectors
// ---------------------------------------------------------------------------
//
// These pin the wire protocol. The expected values were computed by an INDEPENDENT
// reference implementation (Python/hashlib), not by running this code, so a change
// in behaviour here fails rather than silently redefining the protocol.
//
// A host implementation (the PHP backend, a wallet) should reproduce every value in
// this module. If it cannot, the two sides disagree and proofs will not verify.

#[cfg(test)]
mod tests {
    use super::*;

    const PK: [u8; 32] = [1u8; 32];
    /// Lowercase hex of [`PK`].
    const PK_HEX: &str =
        "0101010101010101010101010101010101010101010101010101010101010101";
    const DOMAIN: &str = "alice.zcash";
    const ADDR: &str = "u1abcdef";

    fn hex(bytes: &[u8]) -> String {
        let mut buf = vec![0u8; bytes.len() * 2];
        write_hex(&mut buf, bytes);
        String::from_utf8(buf).unwrap()
    }

    // -- Hashing ------------------------------------------------------------

    #[test]
    fn domain_path_matches_reference() {
        assert_eq!(
            hex(&domain_path(DOMAIN)),
            "616716ed142738115eb1f08c70be69bbecb351c2914112f559bada57832485f6"
        );
    }

    #[test]
    fn hash_leaf_matches_reference() {
        assert_eq!(
            hex(&hash_leaf(DOMAIN, &PK, ADDR, 0, 1)),
            "0fc4765586375c3e8ae38d40c90e932558626c750f9abbaf4024e68f02c8de01"
        );
    }

    /// The tags exist to keep the leaf and node hash domains disjoint. Feeding the
    /// same bytes through both must not collide.
    #[test]
    fn leaf_and_node_hash_domains_are_separated() {
        let zero = [0u8; 32];
        // A leaf whose preimage is all-zero fields vs. a node of two zero children.
        let leaf = hash_leaf("", &zero, "", 0, 0);
        let node = hash_node(&zero, &zero);
        assert_ne!(leaf, node);
        assert_ne!(LEAF_TAG, NODE_TAG);
    }

    #[test]
    fn distinct_domains_take_distinct_paths() {
        assert_ne!(domain_path("alice.zcash"), domain_path("bob.zcash"));
    }

    // -- Signed messages ----------------------------------------------------

    fn msg(op: Op, price: u64) -> String {
        String::from_utf8(signing_message(op, DOMAIN, ADDR, &PK, price, 42)).unwrap()
    }

    #[cfg(not(feature = "testnet"))]
    #[test]
    fn signed_messages_match_reference() {
        assert_eq!(msg(Op::Reg, 0), format!("zNS:1:REG:{DOMAIN}:{ADDR}:{PK_HEX}:42"));
        assert_eq!(msg(Op::Upd, 0), format!("zNS:1:UPD:{DOMAIN}:{ADDR}:{PK_HEX}:42"));
        assert_eq!(msg(Op::Chg, 0), format!("zNS:1:CHG:{DOMAIN}:{PK_HEX}:42"));
        assert_eq!(
            msg(Op::Lst, 100_000_000),
            format!("zNS:1:LST:{DOMAIN}:{PK_HEX}:100000000:42")
        );
        assert_eq!(msg(Op::Ult, 0), format!("zNS:1:ULT:{DOMAIN}:{PK_HEX}:42"));
        assert_eq!(msg(Op::Buy, 0), format!("zNS:1:BUY:{DOMAIN}:{ADDR}:{PK_HEX}:42"));
    }

    /// A testnet build must not produce a message a mainnet verifier would accept.
    #[cfg(feature = "testnet")]
    #[test]
    fn testnet_messages_use_a_distinct_prefix() {
        assert_eq!(msg(Op::Chg, 0), format!("tzNS:1:CHG:{DOMAIN}:{PK_HEX}:42"));
        assert!(msg(Op::Reg, 0).starts_with("tzNS:1:"));
    }

    /// Only LST binds a price, so changing the price must not disturb any other
    /// operation's message.
    #[test]
    fn only_lst_binds_price() {
        for op in [Op::Reg, Op::Upd, Op::Chg, Op::Ult, Op::Buy] {
            assert_eq!(msg(op, 0), msg(op, 999), "{op:?} must not bind price");
        }
        assert_ne!(msg(Op::Lst, 1), msg(Op::Lst, 2));
    }

    /// The operation code is inside the signed bytes, so a signature for one
    /// operation cannot be replayed as another.
    #[test]
    fn operations_have_distinct_messages() {
        let all = [Op::Reg, Op::Upd, Op::Chg, Op::Lst, Op::Ult, Op::Buy];
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert_ne!(msg(*a, 7), msg(*b, 7), "{a:?} vs {b:?}");
            }
        }
    }

    // -- Op parsing ---------------------------------------------------------

    #[test]
    fn op_parse_round_trips() {
        for op in [Op::Reg, Op::Upd, Op::Chg, Op::Lst, Op::Ult, Op::Buy] {
            let code = core::str::from_utf8(op.as_bytes()).unwrap();
            assert_eq!(Op::parse(code, "tx"), op);
        }
    }

    #[test]
    #[should_panic(expected = "Unknown operation")]
    fn op_parse_rejects_unknown() {
        Op::parse("XXX", "tx-1");
    }

    #[test]
    #[should_panic(expected = "Unknown operation")]
    fn op_parse_is_case_sensitive() {
        Op::parse("reg", "tx-1");
    }

    // -- Domain validation --------------------------------------------------

    #[cfg(feature = "validation")]
    #[test]
    fn accepts_valid_domains() {
        for d in [
            "a.zcash", "alice.zec", "my-domain.private", "x1.secure", "0.safe",
            "a-b-c.zcash",
        ] {
            assert!(is_domain_valid(d), "{d} should be valid");
        }
    }

    #[cfg(feature = "validation")]
    #[test]
    fn rejects_invalid_domains() {
        for d in [
            "",                    // empty
            "alice",               // no zone
            "alice.com",           // unknown zone
            "alice.zcash.zec",     // two dots
            "-alice.zcash",        // leading hyphen
            "alice-.zcash",        // trailing hyphen
            "al--ice.zcash",       // double hyphen (also blocks punycode)
            ".zcash",              // empty prefix
            "Alice.zcash",         // uppercase
            "ali ce.zcash",        // space
            "ali_ce.zcash",        // underscore
            "alicé.zcash",         // non-ascii
            "alice.ZCASH",         // uppercase zone
        ] {
            assert!(!is_domain_valid(d), "{d} should be rejected");
        }
    }

    #[cfg(feature = "validation")]
    #[test]
    fn rejects_overlong_domains() {
        let long = format!("{}.zcash", "a".repeat(59)); // 59 + 6 = 65 bytes
        assert_eq!(long.len(), 65);
        assert!(!is_domain_valid(&long));

        let max = format!("{}.zcash", "a".repeat(58)); // exactly 64
        assert_eq!(max.len(), 64);
        assert!(is_domain_valid(&max));
    }

    #[cfg(feature = "validation")]
    #[test]
    fn every_allowed_zone_is_accepted() {
        for zone in ALLOWED_ZONES {
            assert!(is_domain_valid(&format!("test.{zone}")), "zone {zone}");
        }
    }

    // -- Address validation -------------------------------------------------

    #[cfg(feature = "validation")]
    #[test]
    fn rejects_non_unified_and_malformed_addresses() {
        for a in [
            "",
            "not-an-address",
            // PIVX shielded address, inherited from the pivx-name-prover fork.
            "ps12qtzaw6x3dh35xuukrqgk06e9ffx8szg2n2huqncwjsnj3ajczmklqgcx97kn63vwlge6gj2cmn",
            // Legacy Zcash transparent / Sapling forms are not Unified Addresses.
            "t1KrG29yWzoi7Bs2pvsgXozZYPvGG4D3sGi",
            "zs1z7rejlpsa98s2rrrfkwmaxu53e4ue0ulcrw0h4x5g8jl04tak0d3mm47vdtahatqrlkngh9sly",
        ] {
            assert!(!is_address_valid(a), "{a} should be rejected");
        }
    }
}

// ---------------------------------------------------------------------------
// Address policy tests
// ---------------------------------------------------------------------------
//
// Kept separate because they need zcash_address's *encoding* side to construct the
// Unified Addresses under test.

#[cfg(all(test, feature = "validation"))]
mod address_policy_tests {
    use super::*;
    use zcash_address::unified::{Address as Ua, Encoding, Receiver};
    use zcash_address::ToAddress;

    fn ua(receivers: Vec<Receiver>, net: NetworkType) -> String {
        let addr = Ua::try_from_items(receivers).expect("valid unified address");
        ZcashAddress::from_unified(net, addr).encode()
    }

    fn orchard(seed: u8) -> Receiver {
        Receiver::Orchard([seed; ORCHARD_RECEIVER_LEN])
    }

    #[test]
    fn accepts_a_unified_address_with_an_orchard_receiver() {
        assert!(is_address_valid(&ua(vec![orchard(1)], EXPECTED_NETWORK)));
    }

    /// Other receivers alongside Orchard are fine — only its presence is required.
    #[test]
    fn accepts_orchard_alongside_other_receivers() {
        assert!(is_address_valid(&ua(
            vec![orchard(2), Receiver::Sapling([3u8; 43]), Receiver::P2pkh([4u8; 20])],
            EXPECTED_NETWORK
        )));
    }

    /// The registrar receives and pays through Orchard key material, which per ZIP 229
    /// also covers the Ironwood pool. An address without an Orchard receiver is unusable
    /// for payouts even though it is a structurally valid Unified Address.
    #[test]
    fn rejects_a_unified_address_without_an_orchard_receiver() {
        // Transparent-only is not constructible: ZIP 316 forbids it (OnlyTransparent), so
        // Sapling-only is the meaningful "valid UA the registrar still cannot pay" case.
        assert!(!is_address_valid(&ua(vec![Receiver::Sapling([5u8; 43])], EXPECTED_NETWORK)));
        assert!(!is_address_valid(&ua(
            vec![Receiver::Sapling([6u8; 43]), Receiver::P2pkh([7u8; 20])],
            EXPECTED_NETWORK
        )));
    }

    /// 0x04 is unassigned in ZIP 316 and Ironwood defines no receiver of its own, so an
    /// address carrying only that is not payable and must be refused.
    #[test]
    fn rejects_an_unassigned_typecode_receiver() {
        let unknown = Receiver::Unknown { typecode: 0x04, data: vec![7u8; 43] };
        assert!(!is_address_valid(&ua(vec![unknown], EXPECTED_NETWORK)));
    }

    #[test]
    fn rejects_the_wrong_network() {
        let other = if EXPECTED_NETWORK == NetworkType::Main {
            NetworkType::Test
        } else {
            NetworkType::Main
        };
        assert!(!is_address_valid(&ua(vec![orchard(7)], other)));
    }

    // -- Blocking records ---------------------------------------------------

    const DOMAIN: &str = "alice.zcash";

    /// The shortest address (Orchard only) and a longer one.
    fn real_addresses() -> [String; 2] {
        [
            ua(vec![orchard(1)], EXPECTED_NETWORK),
            ua(
                vec![orchard(2), Receiver::Sapling([3u8; 43]), Receiver::P2pkh([4u8; 20])],
                EXPECTED_NETWORK,
            ),
        ]
    }

    /// The leaf preimage concatenates variable-length fields, so a real leaf's bytes can be
    /// re-cut into another record with the same hash but a different domain — and so a
    /// different blocking key. The guard must accept the real cut and refuse the other.
    #[test]
    fn a_recut_blocking_record_hashes_the_same_but_is_refused() {
        for ours in real_addresses() {
            let mut pubkey = [7u8; 32];
            // An ASCII last byte, so the address side of the re-cut is still valid UTF-8.
            pubkey[31] = b'q';
            let real = LeafRecord {
                domain: DOMAIN.into(),
                pubkey,
                target_address: ours.clone(),
                price: 0,
                nonce: 42,
            };

            // The domain's last byte moves into the pubkey, the pubkey's last into the
            // address.
            let mut recut_pubkey = [0u8; 32];
            recut_pubkey[0] = *DOMAIN.as_bytes().last().unwrap();
            recut_pubkey[1..].copy_from_slice(&pubkey[..31]);
            let recut = LeafRecord {
                domain: DOMAIN[..DOMAIN.len() - 1].into(),
                pubkey: recut_pubkey,
                target_address: format!("q{ours}"),
                price: 0,
                nonce: 42,
            };

            assert_eq!(recut.leaf(), real.leaf(), "the re-cut must be the same preimage");
            assert_ne!(key_of(&recut.domain), key_of(&real.domain), "yet name another key");
            assert!(is_blocking_record_valid(&real));
            assert!(!is_blocking_record_valid(&recut));
        }
    }

    /// The address alone pins the cut, whatever the zone list: no bytes can be moved onto
    /// the front of a valid address, nor any taken off it, and leave it valid. The moved
    /// bytes include Bech32 characters, `1` and the letters of the human-readable parts.
    #[test]
    fn a_unified_address_cannot_be_recut() {
        for ours in real_addresses() {
            assert!(is_address_valid(&ours));
            for k in 1..=12 {
                for moved in ["q", "u", "1", "u1", "t", "test", "0", "-"] {
                    let moved: String = moved.repeat(k).chars().take(k).collect();
                    let longer = format!("{moved}{ours}");
                    assert!(!is_address_valid(&longer), "{longer} must be refused");
                }
                let shorter = &ours[k..];
                assert!(!is_address_valid(shorter), "{shorter} must be refused");
            }
        }
    }

    /// A record cut the real way passes, in every zone and whatever receivers its address
    /// carries besides the Orchard one.
    #[test]
    fn real_blocking_records_are_accepted() {
        for target_address in real_addresses() {
            for domain in ALLOWED_ZONES.map(|zone| format!("a-1.{zone}")) {
                let record = LeafRecord {
                    domain,
                    pubkey: [9u8; 32],
                    target_address: target_address.clone(),
                    price: 5,
                    nonce: 6,
                };
                assert!(is_blocking_record_valid(&record), "{record:?}");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Cross-implementation address corpus
// ---------------------------------------------------------------------------
//
// Checks `is_address_valid` against the vectors in
// `docs/reference/fixtures/ua_corpus.json`. The front-end is checked against the same
// file with its own independent decoder (`js/vendor/f4jumble.js`), so a drift between the
// circuit's address rule and the client's fails a test here instead of letting a user pay
// for a command the prover cannot prove.
//
// Runs by default: the path is resolved through CARGO_MANIFEST_DIR, so it does not depend
// on the working directory, and UA_CORPUS overrides it. The scanner that gates ingest
// checks itself against this same file (`agrees_with_the_reference_corpus` in
// rust_tx_scanner), so the two rules cannot drift apart unnoticed.
#[cfg(all(test, feature = "validation"))]
mod address_corpus {
    use super::*;

    #[test]
    fn matches_the_reference_corpus() {
        let path = std::env::var("UA_CORPUS").unwrap_or_else(|_| {
            concat!(env!("CARGO_MANIFEST_DIR"), "/../docs/reference/fixtures/ua_corpus.json")
                .to_string()
        });
        let raw = std::fs::read_to_string(&path).expect("corpus is readable");

        let net_key = if cfg!(feature = "testnet") { "\"testnet\":" } else { "\"mainnet\":" };
        let mut checked = 0usize;
        let mut failures = Vec::new();

        for entry in raw.split("\"addr\":").skip(1) {
            let addr: String = serde_json::from_str(
                entry.split(",\"why\"").next().expect("addr field"),
            )
            .expect("addr is a JSON string");
            let want = entry
                .split(net_key)
                .nth(1)
                .map(|t| t.trim_start().starts_with("true"))
                .expect("verdict for this network");

            let got = is_address_valid(&addr);
            if got != want {
                failures.push(format!("{addr:?}: expected {want}, got {got}"));
            }
            checked += 1;
        }

        assert!(checked > 0, "corpus produced no cases");
        assert!(
            failures.is_empty(),
            "{} of {checked} cases disagree:\n{}",
            failures.len(),
            failures.join("\n")
        );
        eprintln!(
            "  {checked} corpus cases agree ({})",
            if cfg!(feature = "testnet") { "testnet" } else { "mainnet" }
        );
    }
}
