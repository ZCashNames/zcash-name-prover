//! Emits a Unified Address corpus with the verdict the protocol assigns to each case.
//!
//! The front-end validates addresses with its own hand-written decoder
//! (`js/vendor/f4jumble.js` + `bech32.js`), which shares no code with the `zcash_address`
//! crate the circuit uses. That makes them genuinely independent implementations of one
//! rule, and independent implementations drift. A front-end looser than the circuit lets a
//! user pay for a command the prover cannot prove; a stricter one rejects valid addresses.
//!
//! This writes the vectors; `zcash-name-front/scripts/ua_corpus.test.mjs` checks the
//! front-end against them.
//!
//! ```bash
//! cargo run --release --bin gen_ua_corpus -- --out docs/reference/fixtures/ua_corpus.json
//! ```
//!
//! Everything is derived from fixed seeds, so re-running produces a byte-identical file.

use std::fs;

use anyhow::{Context, Result};
use clap::Parser;
use orchard::keys::{FullViewingKey, Scope, SpendingKey};
use zcash_address::unified::{Address as UnifiedAddress, Encoding, Receiver};
use zcash_address::{ToAddress, ZcashAddress};
use zcash_protocol::consensus::NetworkType;

#[derive(Parser, Debug)]
#[command(author, version, about = "Generates a Unified Address validation corpus")]
struct Args {
    #[arg(long)]
    out: String,
}

/// A real Orchard-format address payload, derived from a fixed spending key.
///
/// Filler bytes would do for the circuit, which only checks the receiver's presence — but
/// the scanner that gates ingest decodes the payload as a curve point, so a corpus built
/// from arbitrary bytes would describe addresses the real pipeline rejects.
fn orchard_payload(seed: u8) -> Result<Vec<u8>> {
    let sk = Option::<SpendingKey>::from(SpendingKey::from_bytes([seed; 32]))
        .with_context(|| format!("seed {seed:#04x} is not a valid Orchard spending key"))?;
    Ok(FullViewingKey::from(&sk)
        .address_at(0u32, Scope::External)
        .to_raw_address_bytes()
        .to_vec())
}

fn ua(receivers: Vec<Receiver>, net: NetworkType) -> Result<String> {
    let addr = UnifiedAddress::try_from_items(receivers)
        .map_err(|e| anyhow::anyhow!("failed to build a unified address: {e:?}"))?;
    Ok(ZcashAddress::from_unified(net, addr).encode())
}

fn main() -> Result<()> {
    let args = Args::parse();
    let mut cases: Vec<String> = Vec::new();

    // `why` is carried through so a failure names the property that broke, not just an
    // opaque address.
    let mut add = |addr: String, why: &str, mainnet: bool, testnet: bool| {
        cases.push(format!(
            "{{\"addr\":{},\"why\":{},\"mainnet\":{},\"testnet\":{}}}",
            serde_json::to_string(&addr).unwrap(),
            serde_json::to_string(why).unwrap(),
            mainnet,
            testnet
        ));
    };

    let orch = |seed: u8| -> Result<Receiver> {
        let raw: [u8; 43] = orchard_payload(seed)?
            .as_slice()
            .try_into()
            .expect("orchard raw address is 43 bytes");
        Ok(Receiver::Orchard(raw))
    };

    // --- accepted: an Orchard receiver on the matching network ---
    for (i, seed) in [0x11u8, 0x12, 0x13].iter().enumerate() {
        add(ua(vec![orch(*seed)?], NetworkType::Main)?, &format!("mainnet orchard #{i}"), true, false);
        add(ua(vec![orch(*seed)?], NetworkType::Test)?, &format!("testnet orchard #{i}"), false, true);
    }

    // Other receivers alongside Orchard are fine - only its presence is required.
    add(
        ua(vec![orch(0x21)?, Receiver::Sapling([3u8; 43])], NetworkType::Main)?,
        "orchard + sapling", true, false,
    );
    add(
        ua(vec![orch(0x22)?, Receiver::Sapling([4u8; 43]), Receiver::P2pkh([5u8; 20])], NetworkType::Main)?,
        "orchard + sapling + transparent", true, false,
    );

    // --- rejected: structurally valid UAs the registrar cannot pay through ---
    add(ua(vec![Receiver::Sapling([7u8; 43])], NetworkType::Main)?, "sapling only, no orchard", false, false);
    add(ua(vec![Receiver::Sapling([8u8; 43]), Receiver::P2pkh([9u8; 20])], NetworkType::Main)?,
        "sapling + transparent, no orchard", false, false);

    // 0x04 is unassigned in ZIP 316 and Ironwood defines no receiver, so an address
    // carrying only that is not payable. Kept as a regression case: an earlier revision
    // gated on 0x04 and would have rejected every real wallet address.
    for len in [42usize, 43, 44] {
        add(
            ua(vec![Receiver::Unknown { typecode: 0x04, data: vec![9u8; len] }], NetworkType::Main)?,
            &format!("unassigned 0x04 receiver, {len}B"), false, false,
        );
    }

    // --- rejected: malformed encodings of an otherwise valid address ---
    let base = ua(vec![orch(0x31)?], NetworkType::Main)?;
    add(base.to_uppercase(), "uppercase spelling", false, false);
    add(base[..base.len() - 1].to_string(), "truncated", false, false);
    add(format!("{base}q"), "extended", false, false);
    let mut flipped: Vec<char> = base.chars().collect();
    let last = flipped.len() - 1;
    flipped[last] = if flipped[last] == 'q' { 'p' } else { 'q' };
    add(flipped.into_iter().collect::<String>(), "corrupted checksum", false, false);

    // --- rejected: not Unified Addresses at all ---
    for (a, why) in [
        ("", "empty"),
        ("not-an-address", "garbage"),
        ("u1", "prefix only"),
        ("t1KrG29yWzoi7Bs2pvsgXozZYPvGG4D3sGi", "transparent"),
        ("zs1z7rejlpsa98s2rrrfkwmaxu53e4ue0ulcrw0h4x5g8jl04tak0d3mm47vdtahatqrlkngh9sly", "legacy sapling"),
        ("ps10ayxgy96kzhzwe0mtd53lraj4hxsu9scyh730vwxna0ul2yxw2pwxvdceu8tajd40fhvkmx3dyz", "pivx sapling, wrong coin"),
    ] {
        add(a.to_string(), why, false, false);
    }

    let json = format!("[\n {}\n]\n", cases.join(",\n "));
    fs::write(&args.out, &json).with_context(|| format!("writing {}", args.out))?;

    let valid_main = cases.iter().filter(|c| c.contains("\"mainnet\":true")).count();
    let valid_test = cases.iter().filter(|c| c.contains("\"testnet\":true")).count();
    println!("wrote {}", args.out);
    println!("  {} cases; mainnet-valid={valid_main} testnet-valid={valid_test}", cases.len());
    Ok(())
}
