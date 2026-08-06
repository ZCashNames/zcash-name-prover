# zNS Prover (ZCash Name Service ZK Prover)

**zNS Prover** is a Zero-Knowledge (ZK) state-transition prover for the **ZCash Name Service (zNS)**. It executes batch validation of off-chain domain updates inside a zero-knowledge Virtual Machine (zkVM) and generates succinct cryptographic proofs (Groth16 SNARKs) to update domain state roots securely on-chain.

---

## 📌 Overview & Functionality

The zNS Prover processes batches of domain transactions, verifying all cryptographic and state transition rules off-chain before committing state changes to the blockchain.

### Supported Operations
- **`REG` (Register)**: Initial registration of a domain mapped to a ZCash Orchard Unified Address (`u1...`) target address and Ed25519 public key.
- **`UPD` (Update)**: Updating target addresses for existing domains.
- **`CHG` (Change Owner)**: Transferring domain ownership to a new Ed25519 public key.
- **`LST` (List)**: Listing a domain for sale on the marketplace at a specified price.
- **`ULT` (Unlist)**: Removing a domain listing from the marketplace.
- **`BUY` (Buy)**: Purchasing a listed domain and transferring ownership.

### What the Guest Program (`program`) Does
For each transaction in a batch, the guest program running inside the zkVM strictly enforces:
1. **Replay Protection**: Verifies sequential nonces (`nonce > old_nonce`).
2. **Input Validation**: Ensures valid domain string rules (with TLDs `.zcash`, `.zec`, `.private`, `.secure` and `.safe`) and ZCash mainnet Unified Address formats.
3. **Cryptographic Signatures**: Validates Ed25519 signatures of domain owners.
4. **State Transition Integrity**: Validates and updates leaf nodes in a *compact* Sparse Merkle Tree over a 128-bit key space. A leaf sits at the shallowest depth at which it is the only key in its subtree, so a proof carries roughly log₂(N) siblings rather than a fixed 128. An empty subtree is the single constant `EMPTY = 0x00 × 32` **at every height** — there is no per-height default-hash ladder, and the root of an empty tree is `EMPTY` itself. Leaf and internal-node hashes are domain-separated by a `0x00` / `0x01` tag prefix, so a leaf preimage can never be reinterpreted as an internal node. **The host that builds the tree must apply the identical tags and the same empty constant.** The format is specified in [`docs/compact-smt.md`](docs/compact-smt.md).
5. **ABI Commit**: Encodes and commits the initial root (`old_root`), final root (`new_root`), and target block height (`end_block_height`) as public values.

---

## 🛠 Tech Stack & Dependencies

- **[Succinct SP1](https://github.com/succinctlabs/sp1)**: A performant 100% open-source zero-knowledge virtual machine (zkVM) that executes arbitrary Rust code compiled to RISC-V.
- **Zero-Knowledge Proofs (Groth16 SNARKs)**: Utilizes SP1's proof generation capabilities to produce succinct Groth16 proofs suitable for cost-effective EVM verification.
- **[Alloy](https://github.com/alloy-rs/alloy)**: Solidity type definitions and ABI encoding/decoding for EVM interoperability.
- **Ed25519 & SHA-256**: Acceleration for signature verification and Merkle tree hashing inside the zkVM.

---

## 🔗 Smart Contract Integration & Trustless State

The zNS Prover operates in tandem with the **EVM anchor contract**:  
👉 **[ZCashNames/zcash-name-evm-anchor](https://github.com/ZCashNames/zcash-name-evm-anchor)**

### How Trustlessness is Achieved
1. **Off-Chain Execution, On-Chain Verification**: Sequencers bundle domain transactions off-chain and run the zNS Prover script to generate a Groth16 SNARK proof along with public outputs (`old_root`, `new_root`).
2. **Cryptographic Proof Verification**: The proof and public values are submitted to the EVM anchor contract. The contract verifies the proof via the SP1 Verifier contract on-chain.
3. **What the proof guarantees**: The smart contract does not have to re-execute the batch or scan Zcash. Given the inputs supplied, the proof mathematically guarantees that:
   - All transactions inside the batch were validly signed by their respective owners.
   - The state root transition from `old_root` to `new_root` strictly follows protocol rules without state corruption.
   - No invalid registrations, double-spends, or unauthorized domain transfers occurred.

4. **What the proof does *not* guarantee — and what covers it**: the proof says nothing about whether those inputs were the *real* command stream. A registrar could prove a perfectly valid transition over a censored or invented set of commands. That half is covered by **public replication, not cryptography**:

   - Every command is a shielded note sent to the registrar's protocol address, with the payment as its value and the signed command in its ZIP-302 memo — atomically bound.
   - The registrar **publishes the viewing key for that address**, so anyone can decrypt the entire command history from genesis, in canonical chain order.
   - The indexer is open source and deterministic, so any third party replays that history, computes the SMT root independently, and compares it with the root anchored on-chain.

   A registrar that censors, invents, mis-credits or reorders produces a root that every independent indexer contradicts. The system is therefore **fraud-evident**: deviation is detectable by anyone without permission, though a bad batch can land on-chain and be contradicted afterwards rather than being prevented outright.

> [!NOTE]
> Payments *in* are fully auditable this way. Notes the registrar *sends* — seller
> payouts and losing-bidder refunds — require the full viewing key (UFVK) rather than an
> incoming-only key to be visible. See
> [Trust & Privacy](https://docs.zcashnames.co/trust-and-privacy) for the full model,
> including what an auditor can and cannot verify about outgoing payments.

### Verification Key (`vKey`) & On-Chain Connection
- **What is a `vKey`?** When the guest program code (`program`) is compiled into a RISC-V ELF binary, SP1 computes a unique cryptographic 32-byte identifier called the **Program Verification Key (`vKey`)**. Any modification to the guest logic, dependencies, or code will alter this `vKey`.
- **Connecting to Smart Contract**: The anchor contract stores this exact `programVKey` on-chain. When a proof is submitted, the on-chain SP1 Verifier contract checks that the proof was generated specifically by the program matching this registered `vKey`. If a registrar attempts to run modified or malicious program code, the generated proof will be bound to a different `vKey` and rejected by the smart contract.

### Proving Open-Source Immutability (Reproducible Builds)
- Anyone can audit and verify that the registrar is running the exact, untampered open-source code from this repository.
- By running a deterministic Docker build (`cargo prove build --docker`), SP1 compiles the Rust guest code inside a standardized environment, producing an identical RISC-V ELF binary and `vKey` anywhere.
- Comparing your locally compiled `vKey` with the `programVKey` registered in the anchor contract mathematically proves that the deployed, active prover on the registrar side corresponds 1:1 with this open-source code.

---

## 📁 Repository Structure

```
├── zns-core/          # Shared protocol logic (the wire format's single source of truth)
│   ├── Cargo.toml
│   └── src/lib.rs     # Batch structs, leaf/node hashing, SMT, signed messages, validation
│                      # + golden-vector tests a host implementation must reproduce
├── program/           # ZK Guest Program (runs inside SP1 zkVM)
│   ├── Cargo.toml
│   └── src/main.rs    # Per-operation invariants & state transition driver
├── script/            # Host Prover Executable (CLI script)
│   ├── Cargo.toml
│   ├── src/main.rs    # SP1 Prover Client runner & proof generator
│   └── src/bin/       # Fixture and corpus generators (see below)
├── docs/
│   ├── compact-smt.md            # Specification of the tree — the contract a host must meet
│   └── reference/
│       ├── csmt_reference.py     # Independent implementation; source of the golden vectors
│       └── fixtures/ua_corpus.json  # Address-validation vectors, shared with the host
├── fixtures/          # A complete, valid example batch (see "Verifying it yourself")
├── Cargo.toml         # Workspace manifest with SP1 patched cryptographic crates
└── README.md
```

### Interoperating with the host

Anything both the prover and the host (the PHP backend, a signing wallet) must agree
on byte-for-byte lives in **`zns-core`** — the batch structures, the exact bytes that
get signed for each operation, the leaf and node hash functions, and the Merkle path
traversal order. It was previously duplicated between the guest and the runner.

`zns-core` ships golden-vector tests covering the leaf hash, the empty-subtree
ladder, the path bit-ordering and all six signed-message formats. **A host
implementation should reproduce every one of those values.** If it cannot, the two
sides disagree and proofs will not verify:

```bash
cargo test -p zns-core --features reference-tree
```

`--features reference-tree` is required: it builds the in-memory reference tree the SMT
and golden-vector suites check against. Without it only the 21 format tests run, not
the 39 that pin the tree. Add `--features testnet` to check the testnet parameterisation.

### Verifying it yourself

`fixtures/1_batch.json` is a complete, internally consistent batch — real Ed25519 keys,
real signatures, real mainnet Unified Addresses and real compact-SMT proofs — generated
deterministically. It exists so the whole pipeline can be exercised without a chain, a
database or a registrar:

```bash
cargo run --release --bin zns-script -- --batch-dir fixtures --batch-id 1 --execute
```

That runs the guest and prints the resulting roots and cycle count without proving.
Regenerate it from scratch with:

```bash
cargo run --release --bin gen_fixture -- --batch-dir fixtures --batch-id 1
```

The two must agree: the generator, `zns-core` and the circuit each derive the roots
independently, so a disagreement means they have drifted apart.

`fixtures/2_batch.json` is the same thing for **testnet** — it carries `utest1…`
addresses, so it only executes against a testnet build and will fail a default one with
`is not a valid Zcash Unified Address`:

```bash
cargo run --release --features testnet --bin zns-script -- --batch-dir fixtures --batch-id 2 --execute
```

`docs/reference/csmt_reference.py` is a deliberately independent implementation of the
tree, written from the specification rather than ported from the Rust. It is where the
golden vectors come from, and it doubles as an adversarial test of the spec:

```bash
python3 docs/reference/csmt_reference.py
```

### Network builds

The protocol is parameterised at compile time:

| Build | Message prefix | Accepted addresses | vKey |
|:---|:---|:---|:---|
| default | `zNS:1:` | mainnet Unified Addresses | mainnet |
| `--features testnet` | `tzNS:1:` | testnet Unified Addresses | distinct |

Because the prefix is compiled into the guest ELF, the two networks get different
vKeys, so a testnet proof cannot be submitted to the mainnet contract — and a
signature produced against a testnet deployment can never be replayed onto mainnet.

---

## 🚀 Usage

### Requirements
- **Rust toolchain** (compatible with SP1)
- **SP1 toolchain (`sp1up`)** installed

### Building the Guest Program
To compile the zkVM guest program into ELF format, navigate to the `program` directory:
```bash
cd program
cargo prove build
```

For deterministic/reproducible builds using Docker (to verify `vKey` matching):
```bash
cd program
cargo prove build --docker
```

> [!NOTE]
> The guest ELF — and therefore the `vKey` — is compiled by the SP1 `succinct`
> toolchain installed by `sp1up`, **not** by the toolchain named in `/rust-toolchain`
> (which governs only the host `script` build). `vKey` reproducibility depends on the
> SP1 toolchain version, the committed `Cargo.lock`, and the guest source. Use
> `--docker` to pin all of them at once.

### Running the Prover

The prover is invoked per batch. It reads `{batch_id}_batch.json` from `--batch-dir`
and writes its outputs alongside it.

Validate a batch cheaply, without paying for proving (reports the zkVM cycle count):
```bash
cargo run --release --bin zns-script -- --batch-dir /path/to/batches --batch-id 42 --execute
```

Generate the Groth16 proof for on-chain submission:
```bash
cargo run --release --bin zns-script -- --batch-dir /path/to/batches --batch-id 42
```

Set the proving backend via `SP1_PROVER` (see `.env.example`). The `mock` and `light`
modes cannot produce an on-chain-verifiable proof and are rejected unless
`--allow-mock` is passed; even then `{batch_id}_result.json` is withheld so a
sequencer can never submit an unusable proof.

#### Outputs

| File | Written when | Purpose |
|:---|:---|:---|
| `{batch_id}_proof.bin` | proof generated | Groth16 proof bytes for the EVM verifier |
| `{batch_id}_public_values.bin` | proof generated | ABI-encoded `(old_root, new_root, end_block_height)` |
| `{batch_id}_result.json` | proof generated **and** verified locally | The sequencer's "ready to submit" signal |
| `{batch_id}_debug.log` | always | Full trace log (appends across reruns) |
| `{batch_id}_error.txt` | on failure | The reason the batch failed |

#### Exit codes

| Code | Meaning |
|:---|:---|
| `0` | Success |
| `1` | Run failed — `{batch_id}_error.txt` contains the reason |
| `2` | Bad invocation — `--batch-dir`/`--batch-id` failed to parse, so no error file could be written. Details on stderr. |
