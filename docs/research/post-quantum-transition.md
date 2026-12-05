# Post-quantum transition: ChainTorrent's cryptography and launch chain

Current as of ledger log 57 (2026-12-04). The settled transition summary for moving ChainTorrent to post-quantum cryptography and to a chain whose own accounts and verification are post-quantum. It states the problem, the reconciled two-stage architecture, the scope disposition, what was proved and measured in research, and the remaining implementation and chain-fee benchmark tasks.

It summarizes the closed and independently reconciled post-quantum research (`Q11`–`Q20`, `S23`–`S45`, `X24`–`X34`, `E50`–`E94`) in the [research notebook](cryptography-research-notebook.md), the [critical path](cryptography-critical-path.md), the [post-quantum credential KEM derivations](cryptography-pq-credential-kem-derivation.md), the reproducible Core-SVP BKZ parameter and benchmark suite [pq_params_and_hash_benchmarks.py](scripts/pq_params_and_hash_benchmarks.py) (`E93`), and the blind second-agent re-derivation [PQ Rederivation Summary Conclusion.md](<PQ Rederivation Summary Conclusion.md>) (`E94`). The adapter-surface decoupling and subset-only collaborator dependency-injection rule (`Gate A`) are settled in [To-Do Coupling Discovery](../workplans/current/To-Do%20Coupling%20Discovery.md) and [composition.md](../agents/composition.md#collaborators-follow-ownership-rust-and-typescript).

## Problem

Every asymmetric primitive in the MVP suite is classical, and the parts that protect confidentiality are exposed retroactively.

- **Confidentiality is lost from public material alone.** The credential KEM (`kem/bb1_depth_one`), the envelope (`envelope/pairing_elgamal`) and the delivery proof (`proof/schnorr_fs`) live in a pairing group. One discrete logarithm, of the parameter set's `hpub`, opens every capsule of every deployment under that set from the sidecar and parameter set alone, and every envelope in settlement calldata and events yields its credential to the same adversary. Ciphertext, sidecars and envelopes are published permanently, so this is harvest-now-decrypt-later exposure. See the notebook's Q11 section.
- **Authority is lost at use.** Ed25519 handshake keys, secp256k1 device and chain signers, and a discrete-logarithm claim-verifier key are all forgeable by a quantum adversary when it acts.
- **The ledger itself is classical.** Base's sequencer, Ethereum's consensus signatures, the EVM's secp256k1 transaction signatures and its twenty-byte account form are outside the construction's control. A post-quantum application on a classical chain is bounded by the chain's integrity.
- **Hash and symmetric margins are below the target strength.** AES-256 exceeds NIST category 3. BLAKE3 is claimed at a 128-bit level (category 1 class); 256-bit digests and single-scalar digests sit at category 2 for collision; the twenty-byte identity form gives about `2^80` collision work. See the margins table and its correction in the notebook's Q11 section.
- **The interfaces carry the pairing construction's model.** A post-quantum member of the credential KEM, envelope or delivery proof family cannot be added without changing the other two families. See [To-Do Coupling Discovery](../workplans/current/To-Do%20Coupling%20Discovery.md).
- **The NSA flags these algorithms.** Its advisory [*Immediate Actions to Push Toward Post-Quantum*](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF) (PP-26-4956, Ver 1.0) lists for replacement "elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA, deprecated Diffie-Hellman groups, pairing-based cryptography". Its CNSA 2.0 table names AES-256, ML-KEM-1024 (FIPS 203), ML-DSA-87 (FIPS 204) and SHA-384 or SHA-512, and its footnote limits CNSA 2.0 to national security systems.
- **The adversary may be classical and present, not only quantum and future.** Filippo Valsorda's [analysis of the advisory](https://words.filippo.io/nsa-advisory/) reads its list, together with its reference to "recent discoveries" by "Frontier SI companies", as signalling that 256-bit elliptic curves (P-256, Curve25519, X25519, Ed25519) are "likely broken or significantly weaker than we thought", and reads the attack as classical. He notes that pairing-based cryptography is "preponderantly done over curves with ~256-bit prime subgroup order", BLS12-381's being 255 bits. If that reading holds, every curve in the MVP suite is in the same class by our deduction: Ed25519, secp256k1, P-256 for npm's attestations, BN254 and BLS12-381. Authority is then exposed now rather than when a quantum computer exists, and so is the launch chain's own secp256k1 ledger. The reading is an interpretation of the advisory, not an established attack.

## Solution

The reconciled architecture combines a post-quantum cryptographic suite behind capability-only adapter surfaces with a two-stage chain rollout (`Base → Chain_PQ`).

- **Security and hybrid policy (`P16`, `Q17a`, `S40`).** NIST Category 5 is the primary target and Category 3 is the minimum floor; pure post-quantum is the primary target and classical+PQ hybrid is the minimum floor. Category 5 hybrids MUST pair `ML-KEM-1024` or `ML-DSA-87` with **`P-384`** (`SecP384r1MLKEM1024` `0x11ED` in `RFC 10024`; `MLKEM1024-P384` `0x0051` in `draft-ietf-hpke-pq-05`; `id-MLDSA87-ECDSA-P384-SHA512` OID `1.3.6.1.5.5.7.6.49` in `RFC 10073`), never ~256-bit curves (`X25519MLKEM768` `0x11EC` is admitted strictly at the Category 3 TLS compatibility floor).
- **Symmetric cipher, wide digests, KDF, and streaming Merkle commitments (`Q11`, `Q17b`, `Q17c`, `S41`, `S45`, `X32`).**
  - Payload encryption stays `AES-256-CTR` (`64`-bit IV ‖ `64`-bit block counter, already Category 5).
  - Digests, XOF, and KDF standardize on raw 64-byte (`512`-bit) non-scalar byte digests (`2` EVM words / `1` native `QRVM` word), `SHAKE256` XOF, and **Option H1 (`cSHAKE256-512` + `KMAC256`, `SP 800-185`)** inside a single `Keccak-f[1600]` sponge TCB (`419.5 MiB/s` 1-core leaf hash, `2.96 µs` KDF).
  - Streaming commitments use the **`4 KiB`-leaf Bao-isomorphic 512-bit binary tree (`CT-MERKLE-512-4K-V1`)** (`3.125%` outboard, `u64le(i)` leaf index, `u64le(total_len)` in `is_root`, `0`-byte root verification, `Public`/`Keyed`/`Absent`) under **Option C1 decoupling**: `asset_root` (`Public` `plaintext_root` and local CAS key) is universally `CT-MERKLE-512-4K-V1` over raw bytes alone for deduplication, while per-deployment `ciphertext_root` and `sidecar_root` `commitment_scheme_id` are publisher-selectable on every deployment.
- **Post-quantum credential KEM, envelope, and delivery proof (`Q12`–`Q15`, `Q20`, `S32`–`S39`, `S44`, `S45`, `X24`–`X31`, `X34`).** Pure-PQ **`C12-MP`** (`[MP12]` `Module-LWE` asset scope, `Alternative B`) is the primary target suite, with optional **`Alternative D`** (`C11a` + `C12-MP` `KMAC256` dual-PRF combiner and shared-hash conjunctive `T3` settlement) retained as an explicit-publisher hybrid floor. Delivery uses `E77` (`LNP22`) + `E81` (`I_ν`-omitted `MLWE` stream mask) + `E84` (`DFM20` 512-bit round-chained QROM Fiat–Shamir) exact (`c_bar = 1, α_slack = 1`) 1-step deterministic verifiable encryption, requiring no `E_o` envelope chaining across resales (`R09`) and pairing a `3.8–6.6 KiB` buyer `T1` public key with a mandatory `T1` short-key PoP (`75–112 KiB` QROM, `0x09`).
- **Signatures, identity, vouchers, DID, device pairing, and TLS (`Q17d`–`Q17h`, `S42`, `S45`, `X33`).** Protocol identity IDs widen to `64 B` (`≥ 32 B` floor), and on-chain signer records store `(scheme_id, key_commitment: bytes64)` binding pure `ML-DSA-87` (`Cat 5`), `ML-DSA-65` (`Cat 3`), or `RFC 10073` `P-384` composite floor keys with explicit-nonce replay guards (never keying nullifiers on signature bytes, `X33`). Claim vouchers (`CT-CLAIM-VOUCHER-V1`) dual-sign on classical `Base`; `DID Document` keys use `W3C CID v1.0` `JsonWebKey` (`RFC 9964` `AKP`, no `priv`, `SHA-512` thumbprint) plus `ChainTorrentModuleLweEnvelopeKey2026`; reader pairing runs commit-then-reveal `ML-KEM-1024` with hedged coin `m` (`RFC 10024` §6); and project endpoints negotiate TLS 1.3 `0x11ED` primary / `0x11EC` floor.
- **Capability-only adapter decoupling (`Gate A`).** `kem`, `envelope`, `proof`, `hash-to-scalar`, and `signature` surfaces carry capability vocabulary only, and factories inject member-specific collaborators through `<Family>CollaboratorSet` and `I<Family>Collaborators` visitor bundles ([composition.md](../agents/composition.md#collaborators-follow-ownership-rust-and-typescript), [To-Do Coupling Discovery](../workplans/current/To-Do%20Coupling%20Discovery.md)).
- **Two-stage launch chain and non-deniable migration (`Q18`, `S43`, `S45`, `X27`, `X33`).**
  - Classical `Base` launch (`Alternative A`) is restricted **strictly to already-public `$0.00` plaintext** (holding confidential paid catalogs until `Chain_PQ` is live), eliminating confidential HNDL exposure (`S23`) while storing Day-1 `bytes64` `pq_key_commitment` (`ML-DSA-87`) anchors on every identity, publisher record, and claim voucher (guarded on rotation by a self-signed `ML-DSA-87` calldata signature).
  - The target chain is a first-party **`Chain_PQ`** modeled on `theQRL/go-qrl` `QRVM` (64-byte addresses, 512-bit words, `0x03` `ML-DSA-87`-only tx auth at `125k` gas) augmented with a 64-byte `CSHAKE256_512` opcode, `0x08` `KMAC256`, `0x09` `ctMlwePopVerify`, `0x0A` `ctMlweDeliverVerify`, `0x0B` `p256`/`p384` attestations, `1.5 MiB` `txMaxSize`, `65,536 B` `MaxCodeSize`, ~2 s BFT finality (`LC05`), and native sponsorship (`LC07`), migrating live records via a canonical `HARD` `B_freeze` snapshot so offline holders and `C12-MP` swarm objects survive untouched.

## Scope

Each item carries its reconciled `Log 57` standing.

- **Classical weaknesses of the MVP suite (`Q11`, `S23`–`S26`).** Closed and independently reconciled (`Log 57`, `E94`).
- **Moving off pairing-based constructions (`P16`, `Q17a`, `S23`, `S40`).** Settled: confidential paid catalogs are held until `Chain_PQ` + `C12-MP` + `E77`; classical `Base` serves already-public `$0.00` plaintext only.
- **`ML-DSA-87` beside `ML-DSA-65` (`Q17d`, `S29`, `S42`).** Settled: `signature/ml_dsa_87` (Category 5 primary target) and `signature/ml_dsa_65` (Category 3 floor) sit alongside classical concretes behind `SignatureCollaboratorSet`, backed on chain by `bytes64` scheme-tagged key commitments.
- **Credential KEM, envelope, proof, and collaborator decoupling (`Gate A`).** Complete: capability-only surfaces and `I<Family>Collaborators` visitor bundles are settled in [To-Do Coupling Discovery](../workplans/current/To-Do%20Coupling%20Discovery.md) and `docs/agents/` ([composition.md](../agents/composition.md#collaborators-follow-ownership-rust-and-typescript), [families.md](../agents/families.md), [dependency-injection.md](../agents/dependency-injection.md), [mocks.md](../agents/mocks.md)).
- **`ML-KEM-1024` (`Q12`, `Q17g`, `Q17h`, `S28`, `X26`).** Settled: excluded as a multi-holder credential KEM (`X26`), and adopted for commit-then-reveal reader device pairing with hedged coin `m` (`Q17g`) and `RFC 10024` hybrid TLS 1.3 (`Q17h`).
- **Lattice credential KEM, envelope, and QROM delivery proof (`Q12`–`Q15`, `S35`–`S39`, `S44`, `S45`, `E93`, `E94`).** Closed, Core-SVP BKZ sized, and independently reconciled within `< 5.1%` across both agents in both classical ROM and multi-round QROM.
- **Entitlement-scope attribution (`Q13`, `Q16`, `Q20`, `S27`, `S32`, `S45`, `X28`, `X34`).** Closed: pure-PQ `Alternative B` (`C12-MP` asset scope) is primary target; `Alternative D` (`C11a` + `C12-MP` combiner) is optional explicit-publisher hybrid floor; code-based (`Wave`-IBE) and post-SIDH isogeny (`QFESTA`) candidates fail `S27`/`R09` (`X34`).
- **Post-quantum launch chain and cross-chain migration (`Q18`, `LC01`–`LC09`, `S31`, `S43`, `S45`, `X27`, `X33`).** Closed at architecture and source-audit level: no live mainnet meets `LC01`–`LC09` (`X27`), fixing public-plaintext-only `Base` launch with Day-1 `pq_key_commitment` anchors and `HARD` `B_freeze` migration to `theQRL/go-qrl`-modeled first-party `Chain_PQ`.
- **Supporting cryptographic surfaces (`Q17b`–`Q17h`, `S30`, `S41`, `S42`, `X32`, `X33`).** Closed: Option H1 (`cSHAKE256-512` + `KMAC256`), `CT-MERKLE-512-4K-V1` Option C1 decoupling, `CT-CLAIM-VOUCHER-V1`, `W3C CID v1.0` / `RFC 9964` `AKP` + `ChainTorrentModuleLweEnvelopeKey2026`, hedged `ML-KEM-1024` pairing, and `RFC 10024` TLS 1.3 are specified; external code/registry signing (`Sigstore`, `Authenticode`, Apple, upstream npm `P-256`) is bounded out as external ecosystem residual (`S30`, `LC08`).
- **Specification adoption (`Gate B`), planning translation, and workplans.** Gate B updates the canonical specifications in `docs/research/`, followed by `docs/project-planning/` and `docs/workplans/`.

## Knowns

### From the repository's research

- **Delivery validity survives a quantum adversary as built (`S24`, `E53`).** The classical mint and transfer Sigma relations are statistically sound on false statements, and `E53` Corollary 13 preserves that soundness in the QROM (`O(q_H^2 / p)`). The minimum reduces to post-quantum authority signers (`ML-DSA`) and the chain's own integrity (`S31`).
- **Authority is restored by scheme-tagged `bytes64` post-quantum signers (`S29`, `S42`, `X33`).** Identity accounts and claim-verifier records store `(scheme_id: uint16, key_commitment: bytes64)` (`H_512("CT-KEY-COMMIT-V1" ‖ ...)`), admitting pure `ML-DSA-87` (`Cat 5`), `ML-DSA-65` (`Cat 3`), and `RFC 10073` `P-384` composite signers while keying replay protection strictly on explicit nonces/counters (`X33`).
- **`C12-MP` proves and sizes the asset-scope lattice credential KEM (`S35`, `S36`, `S44`, `S45`, `X24`, `X30`, `E93`, `E94`).** Unstructured `C12` Route 3 is proved in full from `E55` + `E56` (`S35`), rank-2 NTRU fails via `E58` Algorithm 2 (`X30`), and `[MP12]` (`E78`) `Module-LWE` `C12-MP` (with `I_ν` `a_head` reconstruction, 1D integer coset rerandomization keeping `(2a - z_top·b_1, m_2·b_1 - 2b_2)` constant across `∞` resales, 0-byte `FO` capsule checks, `p ≡ 5 mod 8`, and optional Planted-Bézout `(1+fg, f)` hint tail) sizes at **`26.9–32.3 KiB` sk / `45.6–53.7 KiB` capsule (Category 3)** and **`35.0–44.6 KiB` sk / `61.2–75.8 KiB` capsule (Category 5, `~1.5–1.8%` of a `4 MiB` piece group)**. [Derivation one](cryptography-pq-credential-kem-derivation.md#derivation-one-the-asset-scope).
- **The entitlement scope hits sharp linear coalition bounds across lattices, codes, and isogenies (`S27`, `S32`, `S45`, `X28`, `X34`).** Setting `B_1 = G` breaks at `k = 0` (outsider gadget inversion), pseudorandom `B_1` strips `tokenId` attribution at **`k = 2` colluding holders** (`2·v̄_{I_1} - v̄_{I_2}`), `Wave`-IBE hits the same `F_3`-linear bound (`X34`), and `QFESTA` torsion masking breaks `R09` seller rerandomization (`X34`). Policy adopts pure-PQ `Alternative B` (`C12-MP` asset scope) as primary target and retains `Alternative D` (`C11a` + `C12-MP` `KMAC256` combiner) as an optional explicit-publisher hybrid floor (`S32`). [Derivation two](cryptography-pq-credential-kem-derivation.md#derivation-two-the-entitlement-scope).
- **Exact (`c_bar = 1, α_slack = 1`) lattice verifiable encryption closes multi-hop resales in ROM and QROM (`S33`, `S34`, `S37`–`S39`, `S44`, `S45`, `X29`, `X31`).** Relaxed `E60` (`c_bar ≠ 1`) strands secondary resales (`S34`, `X29`) and outer `t`-fold parallel repetition fails (`E83`, `X31`). `E77` (`2022/284`) + `E81` (`I_ν`-omitted `MLWE` stream envelope, `3.8–6.6 KiB` buyer `T1` PK + mandatory `T1` short-key PoP `0x09` at `75–112 KiB` QROM) + `E84` (`[DFM20]` 512-bit round-chained QROM Fiat–Shamir, `p, q_2 ≡ 5 mod 8` 7-layer NTT or `d_{zkp}=128` radix-`2^{18}` `uint64` split) give 1-step deterministic buyer decryption with no `E_o` envelope chaining: **`T3` total (`E_n + π`) is `223–245 KiB` (Cat 3) / `319–350 KiB` (Cat 5)** in Regime B QROM (`~0.29–0.57 ms` native `0x0A` 3 GHz scalar CPU) and **`422–484 KiB` / `605–676 KiB`** in plain-`MLWE` Regime A QROM.
- **Verification and envelope bytes stay in settlement (`X25`, `Q15`, `S43`–`S45`).** Off-chain swarm envelopes with on-chain hashes break atomic payment-for-valid-credential settlement (`X25`). On `Chain_PQ`, native precompiles price `0x03` `ML-DSA-87` at `125,000` gas (`E89`) and run `0x08` `KMAC256`, `0x09` `ctMlwePopVerify`, `0x0A` `ctMlweDeliverVerify`, and `0x0B` `p256`/`p384` attestations inside `1.5 MiB` `txMaxSize`.
- **Symmetric, digest, KDF, and Merkle commitment margins meet Category 5 (`S25`, `S26`, `S41`, `X32`, `E93`).** `AES-256-CTR` is retained unchanged, while 128-bit `BLAKE3` (`S26`) and `< 256`-bit scalar digests (`X32`) give way to 64-byte raw byte digests, `SHAKE256`, Option H1 (`cSHAKE256-512` + `KMAC256`), and `CT-MERKLE-512-4K-V1` under Option C1 decoupling.

### From the NSA advisory

- CNSA 2.0 key establishment is ML-KEM-1024; signatures ML-DSA-87; hashes SHA-384 or SHA-512; symmetric AES-256. Hybrid key exchange for TLS 1.3 follows IETF RFC 10024.
- The advisory's actions run from inventory, to TLS 1.3 with approved profiles, to post-quantum certificate authorities, to re-signing software and firmware, to updates, to isolating what cannot be remediated.
- Its scope is national security systems; for ChainTorrent it is the strictest available reference, not an obligation.
- The PDF refuses automated retrieval (HTTP 403); the statements here are from its text as supplied for this brief, and the inventory list matches the passage Valsorda quotes.

### From Valsorda's analysis of the advisory

- **The headline is post-quantum migration, faster than planned.** He reads the advisory's top-level message as "PQC" rather than CNSA 2.0, which sits in a footnote.
- **256-bit elliptic curves are the class in question.** P-256 is called out by exclusion and EdDSA implicates Ed25519; pairing curves share the roughly 256-bit order. RSA is not called out, and he treats RSA 3072 and P-384 as a possible interim only.
- **ML-DSA and ML-KEM are "doing fine".** CNSA 2.0's choice of ML-DSA-87 and ML-KEM-1024 follows from its uniform 256-bit target.
- **Hybrid key exchange is permitted.** The advisory's reference to RFC 10024 admits X25519MLKEM768 as the most widely available hybrid; he calls this "commendable policy". Hybrid signatures are not discussed.
- **Urgency.** Because "adversaries are already collecting encrypted information", post-quantum authentication is a present concern as well as confidentiality; he expects attacks on elliptic curves or RSA to "get better or materialize over the next weeks and months". A separate public statement that "recent SI advances do not present an immediate and widespread threat" is read as immediate but not yet widespread.
- **His practical order** for general systems: TLS to X25519MLKEM768 first, private PKI to ML-DSA (else RSA 3072 or P-384), OpenSSH to a hybrid ML-DSA key type.
- He describes the post as hastily written and the advisory's implications as "somewhat hard to interpret". For ChainTorrent (`Q17a`, `S40`), no public ~256-bit ECDLP break exists as of 2026-12-03, so Category 5 hybrids pair `ML-KEM-1024` and `ML-DSA-87` strictly with `P-384` while `X25519MLKEM768` (`0x11EC`) is confined to the Category 3 TLS compatibility floor, and any confirmed ~256-bit ECDLP break triggers immediate `Q18` emergency cutover.

### ML-DSA parameter sets

From FIPS 204, the same algorithm at two strengths.

| | ML-DSA-65 | ML-DSA-87 |
| --- | --- | --- |
| NIST security category | 3 | 5 |
| Matrix dimensions | 6 × 5 | 8 × 7 |
| Public key | 1,952 bytes | 2,592 bytes |
| Private key | 4,032 bytes | 4,896 bytes |
| Signature | 3,309 bytes | 4,627 bytes |

The binding record and the device signer set carry `(scheme_id: uint16, key_commitment: bytes64)` (`H_512("CT-KEY-COMMIT-V1" ‖ u16be(scheme_id) ‖ u32be(|pk|) ‖ pk)`) with the key in calldata, so key width changes no stored record (`S29`, `S42`).

### What a launch chain must provide

Normative post-quantum launch-chain requirement set (`LC01`–`LC09`, notebook `Q18`):

- **`LC01`:** Native post-quantum transaction signatures (with no classical-key authorization bypass window) and affordable in-contract post-quantum signature verification (`ML-DSA-87`/`65`) for the identity account's signer set, signed intents, and claim vouchers.
- **`LC02`:** Affordable verification of the post-quantum delivery proof (`E77` + `E84`) and `T1` short-key PoP inside settlement, with envelope and proof bytes (`≥ 1.5 MiB` `txMaxSize`) available to contract execution (`X25`).
- **`LC03`:** A programmable contract layer (`65,536 B` `MaxCodeSize`): entitlement tokens whose transfer is disabled except through delivery, payment locks, escrow, claims, parameter sets, alias records, grant requests, the adapter registry, and paginated views.
- **`LC04`:** Collision-resistant account and identity width (`64 B` target, `≥ 32 B` floor), eliminating the ~`2^80` collision bound of 20-byte EVM addresses (`S25`, `X32`).
- **`LC05`:** Deterministic or bounded finality (~2 s BFT target) mapping onto `INCLUDED`, `SOFT`, `HARD`, and `SETTLED`, with sellers destroying credentials at `HARD`.
- **`LC06`:** Several independent RPC providers for the quorum view, and archive access for calldata/event envelope recovery.
- **`LC07`:** Native transaction sponsorship or contract accounts, so the relayer or paymaster carries free onboarding, batched grant requests, and fulfilling grants within the free-path subsidy budget.
- **`LC08`:** In-contract verification of upstream ingest attestations (`ECDSA P-256` for npm, `P-384` for CNSA-aligned upstreams) or a non-deniable PQ-verifiable bridge (`S30`).
- **`LC09`:** Open-source node/VM verifier implementation, public repository, public test network, and non-deniable cross-chain entitlement migration (`Base → Chain_PQ` `B_freeze` snapshot, `S31`, `S43`).

### Existing post-quantum chains

Evaluated from project documentation and primary client/VM source inspection (`E72`–`E76`, `E89`–`E92`, `S43`, `S45`):

| | Intrana | QRL 2.0 (`theQRL/go-qrl`) | QoreChain (`qorechain-core`) | Algorand (`go-algorand`) | Sui |
| --- | --- | --- | --- | --- | --- |
| Network | private testnet, "pre-public launch" | Testnet V2; mainnet TBD gated on audit | mainnet live since 7 June 2026 | mainnet | ML-DSA-65 on testnet; mainnet accounts Q1 2027 |
| Account width (`LC04`) | unverified | **64-byte native addresses** & 64-byte VM words (`common/types.go`) | 20-byte EVM addresses (fails `LC04`) | 32-byte addresses | 32-byte addresses |
| Transaction signatures | Ed25519 + ML-DSA-65 hybrid; ML-DSA-87 high assurance | native `ML-DSA-87` accounts and validators | secp256k1 + ML-DSA-87 Cosmos path; classical EVM window open | native Falcon-1024 accounts | ML-DSA-65, opt-in |
| In-contract PQ verify (`LC01`, `LC02`) | not described; no `E77` verifier | genesis `0x03` `mldsa87Verify` (`125k` gas, `ctx ≤ 255 B`), `0x06` `shake256hash` (`240 + 48/w` gas), `0x07` `xmssVerify`; no `E77` verifier | `0x0A01` `pqcVerify` (`~85k` gas, empty `ctx`) testnet-only; mainnet `active_static_precompiles` empty & `!full` build stubs | `TEAL v14` `falcon_verify` (`0x85`, `1,700`) & `ConsensusFuture`-gated `mldsa_verify` (`0xe8`, `MLDSA44`/`65` only, `ML-DSA-87` absent); `16 KiB` / ~32 KB tx-group cap blocks `E77` | no ML-DSA or `E77` verify function in Move |
| Contract layer (`LC03`) | WebAssembly on Wasmtime | EVM-derived `QRVM` / Hyperion | EVM live; CosmWasm and SVM off on mainnet | AVM | Move |
| Sponsorship (`LC07`) | sender pays only | none native (ERC-4337 EntryPoint viable over `0x03`) | account abstraction disabled on mainnet; EIP-7702 only | not assessed | not assessed |
| Finality (`LC05`) | BFT, ~1 s blocks | 60 s blocks; ~4–6 h finality (fails `LC05`) | ~3.1 s blocks; CPoS "not yet wired" | consensus messages Ed25519; VRF classical | not stated |
| Source (`LC09`) | no public repo found | open (`github.com/theQRL`) | Apache-2.0 (`github.com/qorechain`), "public builds refuse public networks" | open (`github.com/algorand/go-algorand`) | open |

Further notes from source inspection (`E89`–`E92`, `S43`, `S45`, `X27`):

- **No live mainnet satisfies `LC01`–`LC09` turnkey (`X27`).** Every surveyed chain lacks an `E77` lattice delivery-proof verifier (`LC02`) and fails at least one further requirement on mainnet.
- **Ethereum `EIP-8051` + `EIP-7932` (`E92`)** remain draft-only, cover Category 2 `ML-DSA-44` alone (`4,500` gas, `0x12`/`0x13` address clash), require `20,512-byte` expanded public keys in calldata, and hash keys into 20-byte addresses (`X32`).
- **`theQRL/go-qrl` (`QRVM`, `E89`) is the adopted reference substrate for first-party `Chain_PQ` (`S43`, `S45`).** Taking `QRVM`'s 64-byte native addresses, 512-bit VM words, and `0x03` `ML-DSA-87`-only tx/precompile path (`125k` gas) and adding a 64-byte `CSHAKE256_512` opcode, `0x08` `KMAC256`, `0x09` `ctMlwePopVerify`, `0x0A` `ctMlweDeliverVerify`, `0x0B` `p256`/`p384` attestations, `1.5 MiB` `txMaxSize`, `65,536 B` `MaxCodeSize`, ~2 s BFT finality (`LC05`), and native sponsorship (`LC07`) satisfies all of `LC01`–`LC09`.

## Unknowns

All ten post-quantum cryptographic research items (`Q11`–`Q20`) and the collaborator DI rule (`Gate A`) are closed and independently reconciled (`Log 57`, `S23`–`S45`, `X24`–`X34`, `E50`–`E94`). Only non-research implementation, benchmark, and external-ecosystem items remain:

### Cryptographic suite and benchmarks

- **Ongoing ~256-bit elliptic-curve cryptanalysis watch (`Q17a`, `S40`).** No public classical ~256-bit ECDLP attack exists as of 2026-12-04; any published practical break triggers immediate `Q18` emergency cutover from classical `Base` to `Chain_PQ`.
- **Classical harness baseline (`Q08` remainder, `Q06` second pass).** Empirical measurement of classical pairing/KEM/proof timings and `Base` Sepolia gas in `apps/harness-crypto` to tune classical piece-group defaults.
- **Held free-path `Chain_PQ` settlement fee ceiling (`Q15`, `Log 47`).** Native `0x0A` CPU cost (`~0.29–0.57 ms` at 3 GHz) and `T3` byte sizes (`223–350 KiB` Regime B; `422–676 KiB` Regime A) are verified (`E93`, `E94`), while dollar-denominated sponsored free-path fee ceilings await live `Chain_PQ` deployment fee parameters.

### Supporting surfaces

- **External ecosystem code and registry signing (`S30`).** Third-party release artifact signing (`Sigstore`, `Authenticode`, Apple notarization) and upstream package-registry release signing (npm `ECDSA P-256`) sit outside repository cryptographic authority until upstream operators migrate; ChainTorrent verifies upstream attestations on chain via `Base` `RIP-7212` and `Chain_PQ` `0x0B` (`LC08`).

### Launch chain and engineering

- **First-party `Chain_PQ` implementation (`Q18`, `S43`, `S45`).** Standing up the `theQRL/go-qrl`-modeled `Chain_PQ` client/VM with `CSHAKE256_512`, precompiles `0x08`–`0x0B`, `1.5 MiB` `txMaxSize`, `65,536 B` `MaxCodeSize`, ~2 s BFT consensus (`LC05`), native sponsorship (`LC07`), and `B_freeze` snapshot import (`LC09`).
- **Chain-concrete and browser-demo additions.** Adding `chain-forms/pq`, `chain/pq`, and `contracts/pq` beside the classical `Base` concretes, updating the planning set (`docs/project-planning/`) and workplans (`docs/workplans/`), and extending the WebAssembly site demonstration and cost instrumentation across both suites.

## Research targets

Cryptographic feasibility research (`Q11`–`Q20`) is complete. Follow-on execution tracks:

### Cryptographic suite

- Adopt the reconciled post-quantum suite and decoupled capability-only adapter surfaces across [cryptography.md](cryptography.md), [MVP Scope.md](<MVP Scope.md>), [MVP Application Requirements.md](<MVP Application Requirements.md>), and [MVP Execution Trace.md](<MVP Execution Trace.md>) (`Gate B`), then translate them into `docs/project-planning/` and `docs/workplans/`.
- Implement capability-only adapter concretes (`kem/c12_mp`, `envelope/mlwe_envelope`, `proof/lnp22_ve`, `signature/ml_dsa_87`, Option H1 `cSHAKE256-512` + `KMAC256`, `CT-MERKLE-512-4K-V1`) and execute `apps/harness-crypto` measurements.

### Supporting surfaces

- Implement `CT-CLAIM-VOUCHER-V1` dual-signing and `Chain_PQ` verification (`Q17e`), `W3C CID v1.0` / `RFC 9964` `AKP` + `ChainTorrentModuleLweEnvelopeKey2026` `DID Document` handling (`Q17f`), commit-then-reveal `ML-KEM-1024` reader pairing (`Q17g`), and `RFC 10024` `0x11ED`/`0x11EC` TLS 1.3 (`Q17h`).

### Launch chain

- Implement Day-1 `bytes64` `pq_key_commitment` anchors (with self-signed `ML-DSA-87` rotation guard) on public-plaintext-only `Base`, stand up `theQRL/go-qrl`-modeled first-party `Chain_PQ` (`CSHAKE256_512`, `0x08`–`0x0B`, ~2 s BFT, sponsorship), test `HARD` `B_freeze` snapshot migration, and measure sponsored `T3` settlement fees (`Q15`).

## Sources

### Repository

- [cryptography.md](cryptography.md): the credential, envelope, delivery proof, commitment, signature, and composition specifications.
- [cryptography-research-notebook.md](cryptography-research-notebook.md): active post-quantum ledger (`Logs 37–57`, `S01`–`S45`, `X01`–`X34`, `Q11`–`Q20`, `E50`–`E94`), with classical derivations in [cryptography-research-archive-classical.md](cryptography-research-archive-classical.md).
- [cryptography-critical-path.md](cryptography-critical-path.md): consolidated classical and post-quantum chain walks and open obligations (`Log 57`).
- [cryptography-pq-credential-kem-derivation.md](cryptography-pq-credential-kem-derivation.md): full mathematical derivations and reconciled bounds for `C12-MP` (`Alternative B`) and entitlement-scope coalitions (`S27`, `X34`).
- [cryptography-requirements.md](cryptography-requirements.md): authoritative requirements (`R01`–`R15`) and preferences (`P01`–`P16`, `Log 57`).
- [pq_params_and_hash_benchmarks.py](scripts/pq_params_and_hash_benchmarks.py): reproducible Core-SVP BKZ parameter and Keccak/hash benchmark suite (`E93`).
- [PQ Rederivation Summary Conclusion.md](<PQ Rederivation Summary Conclusion.md>) and [PQ Rederivation Full Report.md](<PQ Rederivation Full Report.md>): blind second-agent independent re-derivation (`E94`, preserved verbatim).
- [To-Do Coupling Discovery](../workplans/current/To-Do%20Coupling%20Discovery.md) and [composition.md](../agents/composition.md#collaborators-follow-ownership-rust-and-typescript): capability-only family surfaces and subset-only collaborator DI (`Gate A`).
- [technical-requirements.md](../project-planning/technical-requirements.md), [product-requirements.md](../project-planning/product-requirements.md), [dependency-map.md](../project-planning/dependency-map.md), [milestones.md](../project-planning/milestones.md): the planning set.

### Standards and guidance

- National Security Agency, [*Immediate Actions to Push Toward Post-Quantum*](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF), Cybersecurity Advisory PP-26-4956, Ver 1.0 (`E66`), and [CNSA 2.0 FAQ v2.2](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF) (`E67`).
- Filippo Valsorda, [analysis of the NSA advisory](https://words.filippo.io/nsa-advisory/) (`E68`).
- [FIPS 202 (`SHA-3` / `SHAKE256`), FIPS 203 (`ML-KEM`), FIPS 204 (`ML-DSA`), and NIST SP 800-185 (`cSHAKE256` / `KMAC256`)](https://csrc.nist.gov/projects/post-quantum-cryptography) (`E69`, `E70`, `E85`).
- [Bao verified-streaming Merkle tree specification](https://raw.githubusercontent.com/oconnor663/bao/master/docs/spec.md) (`E86`).
- [IETF RFC 9964 (`ML-DSA for JOSE and COSE`)](https://www.rfc-editor.org/rfc/rfc9964.txt), [IETF RFC 10024 (`PQ/T Hybrid TLS 1.3`)](https://www.rfc-editor.org/rfc/rfc10024.txt), [IETF RFC 10073 (`Composite ML-DSA`)](https://www.rfc-editor.org/rfc/rfc10073.txt), [`draft-ietf-hpke-pq-05`](https://www.ietf.org/archive/id/draft-ietf-hpke-pq-05.txt), and [W3C Controlled Identifiers v1.0](https://www.w3.org/TR/cid-1.0/) (`E71`, `E87`, `E88`).

### Chains

- Intrana: [/earth](https://intrana.net/earth), [/development](https://intrana.net/development), [/papers](https://intrana.net/papers), [blockchain paper](https://intrana.net/blockchain-paper).
- QRL: [roadmap](https://www.theqrl.org/roadmap), [QRL 2.0](https://www.theqrl.org/2/), [Zond testnet docs](https://test-zond.theqrl.org/testnet), [GitHub](https://github.com/theQRL).
- QoreChain: [docs](https://docs.qorechain.io/), [post-quantum security](https://docs.qorechain.io/architecture/post-quantum-security), [EVM precompiles](https://docs.qorechain.io/developer-guide/evm-precompiles), [consensus](https://docs.qorechain.io/architecture/consensus-mechanism), [version history](https://docs.qorechain.io/appendix/version-history), [GitHub](https://github.com/qorechain), [qorechain-sdk](https://docs.rs/crate/qorechain-sdk/0.6.1/source/src/lib.rs), [Quantum Computing Report coverage](https://quantumcomputingreport.com/qorechain-implements-complete-nist-post-quantum-cryptography-stack-on-public-mainnet/).
- Algorand: [post-quantum roadmap](https://algorand.co/blog/algorand-post-quantum-cryptography-roadmap), [post-quantum technology](https://algorand.co/technology/post-quantum).
- Sui: [Making Sui Quantum Ready](https://www.sui.io/blog/making-sui-quantum-ready), [signature verification in Move](https://docs.sui.io/develop/cryptography/signing).
- Quantus: [mainnet coverage](https://www.kucoin.com/news/flash/quantus-launches-mainnet-with-post-quantum-cryptography-from-block-one).
