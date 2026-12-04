# Entitlement cryptography critical path

Current as of ledger log 57 (2026-12-04). If the ledger's latest log row is higher than this number, this file is stale and must be re-synced before work resumes.

## Role and rules

This file is the current best statement of the construction and what remains. It is rewritten in place whenever understanding improves; it carries no dates in its body. The active ledger, [cryptography-research-notebook.md](cryptography-research-notebook.md), holds settled reasoning (`S01`–`S45`), exclusions (`X01`–`X34`), post-quantum candidates, increments, evidence (`E50`–`E94`), and active logs (`37`–`57`); closed classical derivations (`C01`–`C11`, `Q01`–`Q10`, `E01`–`E49`, `Logs 1–36`) are archived in [cryptography-research-archive-classical.md](cryptography-research-archive-classical.md), the blind second-agent re-derivation is [PQ Rederivation Summary Conclusion.md](<PQ Rederivation Summary Conclusion.md>), and the transition brief is [post-quantum-transition.md](post-quantum-transition.md). Every claim here cites a ledger ID or section. Where the files disagree, this file is authoritative for current belief and the ledger/archive for how that belief was reached.

Status vocabulary: **closed** means the construction supplies the step and the ledger records the derivation; **accepted residual** means the step is met only under a user-accepted limit, cited; **open** means a stated obligation remains, keyed to its owner.

## Chain walk: the nine steps against the chosen construction

The construction is the depth-one BB1 KEM in type-3 pairing groups with a per-suite identity scope (user decisions, logs 28 and 36): explicit-publisher suites use the entitlement scope, C11a, and escrow suites use the asset scope, C11c. A native key is issued at mint and rerandomized by the seller at each sale; capsules are common and KEM-form; delivery at mint, grant, and sale is an ElGamal envelope with a chained source-group proof verified by the settlement contract through the chain's pairing precompiles. Under the escrow suite any current holder authors a grant's credential, so no asset depends on its First Finder, which holds the master scalar only for an optional handover at claim, and a claim never depends on it.

### Step 1. Observable result — accepted residual

An entitled holder decrypts any piece to its original bytes using material assigned to its ownership interval. Supplied: each sale produces a tuple with a fresh total exponent, and the buyer may rerandomize again privately, so no two intervals share material (C11, S19). Plaintext is byte-identical (R03). The window is the ownership interval; no subwindow keys exist (Q05 section). Residual: a modified prior bearer's retained tuple still decrypts; loss at transfer is readings (a) and (a′) of interpretation 7, not (b) (P15, S01, log 24).

### Step 2. Decryption interface — closed

`Decrypt(C, pieceIndex, D_window, H_optional)` is instantiated with `C` the common encrypted payload, `H_optional` the common authenticated capsule sidecar, a universal public helper under P02 and P12, and `D_window` the holder's secret tuple. No per-holder helper exists; the only holder-specific object is the constant-size envelope in the settlement record (C11; Q09 third increment).

### Step 3. Payload compatibility — accepted residual

Every valid tuple for the entitlement's identity recovers the same encapsulated value `K = e(A, U) / e(V · W^I, B)`; the entitlement-specific blinding cancels (C11; Q09 third increment). No deployment-wide shared key exists. Residual: the per-piece `K` values are common derived material, payload-proportional at one per capsule, accepted under reading (B) of R04 (S13, log 14–15).

### Step 4. Authorization binding — closed

The settlement record stores, per interval, the holder, its two envelope keys and the digest of its envelope; the envelope's plaintext is unique under those keys, so the digest binds the delivered tuple without a separate commitment. The proof's challenge hashes the full context: chain, contract, asset, parameter-set digest, NFT, both interval counters, purpose, both parties, all four keys, both envelopes and the expiry (Q09 fourth increment, context schema). A proof is valid for exactly one settlement.

### Step 5. Private input — closed

Only the buyer can open its envelope: ElGamal in each source group under keys `pk1 = g1^x`, `pk2 = g2^y` with independent secrets, CPA-secure under SXDH; observers see ciphertexts and zero-knowledge proofs. No holder ever learns its own total exponent, so no coalition of holders can strip a key or recover the master scalar without solving co-CDH (C11; Q09 third increment). The protocol exposes no decryption oracle, so CPA plus proof of knowledge of the coins is the target of the security statement, not CCA (Q09 fourth increment, claim (ii) and "not claimed").

### Step 6. Resolution without threshold release — closed

An authorized secret participant creates the material at an allowed lifecycle event and nobody acts at read time: the issuer at mint under the master scalar (S17, R08), the seller at a voluntary sale from its own tuple (P13, log 15). Both are non-deniable because the escrow-ordered settlement needs no live action from anyone once payment is locked and the envelope is posted (Q09 fourth increment, T1–T4; S20). Reads are local (P11). No public-update mechanism and no read-path secret service exist (R07).

### Step 7. Future-state coverage — closed

The ciphertext is encrypted to a fixed identity, so any tuple issued later under the master scalar, or rerandomized from any existing tuple, decrypts it; entitlements are unbounded and never pre-counted (R10, X19). Later owners are covered by rerandomization. Escrow: the First Finder authors the first grant (P14, S0–S1) and every later grant is authored by any current holder under the asset scope (F2, log 36), so pre-claim liveness needs one holder online, the same condition as one seeder; claim registers the claimant's own parameter set and never needs the First Finder (S21, S2); handover is an optional shortcut (S3); later bodies carry one sidecar per live parameter set, with voluntary migration and retirement (S4). The registry accepts a deployment only if it covers every live set, which is the R11 rule (Q10 section).

### Step 8. Operational lifecycle — closed at the research level

An attempt is one piece-key derivation from one capsule. Before it, the conforming client holds a state view at the deployment's declared tier, no older than `τ_soft`, showing the wallet as owner at the credential's interval, a wallet-control assertion renewed every `τ_wallet`, and the authenticated payload descriptor. On a transfer out it stops at the declared tier and destroys the credential only at HARD, so a reorganized transfer never strands an owner; on a transfer in it uses the credential once settlement is at the declared tier and the tuple passes the local validity check.

No attempts occur offline, matching the user's stated always-online client. The persistent credential is `(x, y, E_o, interval index)`, constant size; the reading tuple is decrypted from `E_o` at start-up and may be rerandomized in memory, and a sale always starts from the fresh decryption of `E_o`. Losing `(x, y)` ends the ability to transfer (P13). `τ_soft` and `τ_wallet` are implementation parameters against the chain adapter's tiers (Q05 section; adopted into the MVP specifications at log 35).

### Step 9. Established components and composition proof — open

Components, all reviewed: the depth-one BB1 scheme (E46, symmetric; its selective-identity theorem is more than the KEM needs); ElGamal under SXDH; generalized Schnorr with Fiat–Shamir (E44), simulation-sound and weakly simulation-extractable by E48's Theorems 2 and 3 since responses are perfectly unique and first messages uniform; the EVM precompile interface (E47: boolean output only, second-group subgroup checks enforced by the BN254 pairing precompile and by every BLS12-381 MSM and pairing input); and standard KDF, length-preserving cipher, Bao, and hash-to-scalar.

Proof sketches of delivery soundness, ledger confidentiality, and non-malleability exist with their extraction and hybrid bookkeeping and concrete loss terms (Q09 fifth and seventh increments). Non-holder content confidentiality holds under decisional BDH-3b, the named Type-3 assumption of E49, through intermediate statement A1 and the embedding in the Q09 sixth increment; DBDH-3c does not suffice by that route, and no SXDH-only reduction is expected. All relations, the proof system, and the reductions were independently re-derived and confirmed by a second agent (Q09 eighth increment). Open: every measurement.

## What the walk shows

- **Closed:** steps 2, 4, 5, 6, 7, and 8 at the research level; step 9 except measurement.
- **Accepted residuals:** step 1 under P15; step 3 under S13.
- **Open:** measurement only.

No step needs a primitive of unknown existence or efficiency. The Q06 first pass finds every requirement met at the protocol-composition level under the recorded residuals (Q06 section). What separates this from a buildable, adoptable design is proofs, source inspection, re-derivation, implementation and measurement.

## Chain walk against a quantum adversary — target open, minimum reduced to signatures and chain

Every status above is against a classical adversary. P16 prefers, and does not require, that the chain hold against a quantum one: soundness at issuance and use is the minimum, later confidentiality of published material is the target, NIST Category 3 is the floor with Category 5 as the primary target, and classical+PQ hybrid is the floor with pure PQ as the target (Log 47). None of the classical discrete-logarithm assumptions holds post-quantum (S23), and NSA advisory PP-26-4956 (E66, E67) plus Valsorda's analysis (E68) raise a watch item for potential classical weakness in ~256-bit prime-order curves (`Ed25519`, `secp256k1`, `P-256`, `BN254`, `BLS12-381`, Q17). The walk is the ledger's Q11 and Q16–Q19 sections.

- **Step 1, observable result.** Holds; the residual is unchanged.
- **Step 2, decryption interface.** Holds.
- **Step 3, payload compatibility.** Classical `C11` fails retroactively (`S23`); replaced post-quantum by `C12-MP` (`S36`, `S44`, `S45`, `E78` `[MP12]`, `E93`, `E94`), which supplies common capsules (`45.6–53.7 KiB` Cat 3; `61.2–75.8 KiB` Cat 5, `~1.5–1.8%` of `4 MiB`), `I_ν`-reconstructed credentials (`26.9–32.3 KiB` Cat 3; `35.0–44.6 KiB` Cat 5), 0-byte `FO` holder well-formedness, and non-holder confidentiality under standard `Module-LWE` (independently re-derived & reconciled in `E94`).
- **Step 4, authorization binding.** Restored at Category 5 collision resistance by raw 64-byte (`512`-bit) non-scalar `cSHAKE256-512` digests (`S41`, `X32`; `2` EVM words / `1` native `QRVM` word) and `≥ 32–64 B` protocol identity IDs (`S42`, `LC04`).
- **Step 5, private input.** Classical ElGamal envelopes fail retroactively (`S23`); replaced post-quantum by `E77` (`2022/284`) + `E81` (`Sec 4.1`) `I_ν`-omitted `Module-LWE` verifiable encryption (`S37`–`S39`, `S44`, `S45`, `E93`, `E94`: `3.8–6.6 KiB` buyer `T1` PK + mandatory `T1` short-key PoP `ctMlwePopVerify` `0x09`, `52.5–94.1 KiB` 1-step deterministic envelope), while reader device pairing uses commit-then-reveal `ML-KEM-1024` (`0x0042` / `0x0051`) with hedged coin `m` (`Q17g`, `S42`, `X33`).
- **Step 6, resolution without threshold release.** Classical delivery validity survives QROM (`S24`, `E53` Cor 13), and post-quantum `E77`+`E83`+`E84` (`p, q_2 ≡ 5 mod 8` 7-layer NTT or `d_{zkp}=128` radix-`2^{18}` `uint64` split, `S45`) prove exact (`c_bar = 1`, `α_slack = 1`) delivery validity in both classical ROM (`E83`, `X31`) and multi-round QROM (`E84` `[DFM20]` + `S38`/`S39`; sized in `S44`/`E93` at `223–245 KiB` Cat 3 / `319–350 KiB` Cat 5 in Regime B QROM with `~0.29–0.57 ms` native `0x0A` CPU, and `422–484 KiB` / `605–676 KiB` in plain-`MLWE` Regime A QROM). Authority uses pure `ML-DSA-87` / `ML-DSA-65` (`RFC 10073` `P-384` hybrid floor, explicit-nonce replay `X33`) over `bytes64` commitments (`S29`, `S42`), verified on `Chain_PQ` via `QRVM` `0x03` (`125k` gas, `E89`) and native `0x08`–`0x0B` (`Q15`, `Q18`, `S45`).
- **Step 7, future-state coverage.** Holds post-quantum under `Alternative B` (`C12-MP` asset scope, primary target) and optional `Alternative D` (`C11a`+`C12-MP` dual-ciphertext `KMAC256` combiner + shared-hash atomic `T3`, explicit-publisher hybrid floor) (`S32`, `S36`, `S37`, `X28`): `C12-MP`'s 1D integer coset rerandomization keeps exact integer invariants `(2a - z_top·b_1, m_2·b_1 - 2b_2)` constant across `∞` resales (`R09`), classical `Base` launch carries only already-public plaintext (holding confidential paid catalogs until `Chain_PQ`), and `Base → Chain_PQ` Day-1 `pq_key_commitment` + `B_freeze` snapshot migration preserves offline holders and `C12-MP` swarm objects without re-encryption (`S43`, `R11`).
- **Step 8, operational lifecycle.** Unchanged: the attempt rule binds a conforming client only, and the adversary's gain is entitlement theft through step 6, not a bypass of the rule.
- **Step 9, components and composition.** `AES-256` (`Cat 5`), `SHAKE256` (`FIPS 202`), 64-byte raw digests + adopted **Option H1 (`cSHAKE256-512` + `KMAC256`)** + **`4 KiB`-leaf Bao-isomorphic verified-streaming tree (`CT-MERKLE-512-4K-V1`, `3.125%` outboard)** (`Q17b`/`c`, `S41`, `E85`, `E86`, `E93`), `ML-DSA-87`/`65` (`Q17d`/`e`/`f`, `S42`), hedged `ML-KEM-1024` pairing (`Q17g`), and `RFC 10024` `0x11ED`/`0x11EC` TLS 1.3 (`Q17h`, `S40`) replace every sub-Cat-3 classical/BLAKE3 component (`X32`).

The minimum therefore reduces to post-quantum signatures (`ML-DSA`) and to the launch chain's own integrity, account width, and contract-verification support (`LC01`–`LC09`, S31). Per Log 47, classical launch is assumed with an ASAP PQ target chain (including a first-party PQ chain if no existing PQ chain is tenable), so a cross-chain entitlement migration protocol is required unless an existing PQ chain proves tenable for direct launch (S31). The confidentiality target rests on Q12 and Q14, plus Category 5 target (Category 3 floor) hash/commitment/KDF concretes under Q17.

## The construction, stated once

All algebra is the ledger's C11 section and Q09 third and fourth increments; nothing here is new.

- **Groups, parameters and assumptions.** Type-3 pairing groups `G1, G2, GT` of prime order with `e: G1 × G2 → GT`; the curve is BLS12-381 through EIP-2537 as the primary verifier form with BN254 retained (E47); the network is Base. Assumptions: SXDH for the envelopes, decisional BDH-3b (E49) for the capsule KEM, the random-oracle model for the proofs. Each is a statement about a classical adversary (S23). The KEM's identity scope is fixed per suite: entitlement scope (`F_I = u0 · u1^I`, three-element capsule) for explicit-publisher suites, asset scope (fixed `F`, two-element capsule) for escrow suites. Public parameters `g1, u0, u1 ∈ G1` and `g2, hpub = g2^alpha ∈ G2`; the master scalar `alpha` is the issuer's. `F_I = u0 · u1^I ∈ G1` for the authenticated, domain-separated scalar mapping `I` of the exact entitlement identifier. The discrete logs among `g1, u0, u1` and between `g1` and any published element are never known.
- **Native key.** `(A, B) = (g1^alpha · F_I^r, g2^r)`, `r` disclosed to nobody. Validity `e(A, g2) = e(g1, hpub) · e(F_I, B)` with encoding and subgroup checks. Sale: `(A · F_I^s, B · g2^s)` with private `s`; the buyer may rerandomize again. Master-secret hiding and non-convertibility across identities are co-CDH.
- **Capsule, KEM form.** `(U, V, W) = (g2^t, u0^t, u1^t)`; encapsulated value `K = e(g1, hpub)^t`; decryption `K = e(A, U) / e(V · W^I, B)`, two pairings and one `G1` scalar multiplication. Well-formedness `e(V, g2) = e(u0, U)`, `e(W, g2) = e(u1, U)`, cacheable. Three source-group elements per capsule, about 128 bytes on BN254 and 192 on BLS12-381.
- **Payload.** The encryptor chooses a piece-group key per group; under each live set the sidecar entry carries that set's capsule and the key wrapped by XOR under a domain-separated KDF of `K` and the context (asset, deployment, suite, parameter set, group index, geometry); each group encrypted once. Everyone receives the same encrypted pieces and the same sidecars, each set's sidecar its own object; a body carries one per live parameter set.
- **Buyer keys.** `pk1 = g1^x ∈ G1`, `pk2 = g2^y ∈ G2`, independent nonzero secrets, each with a Schnorr proof of possession, the pair wallet-signed; the contract rejects identity-element keys; reusable across entitlements; persistent for the interval. Mint rejects an identity-element `F_I`.
- **Envelope.** `E = (g1^rho, A · pk1^rho, g2^sigma, B · pk2^sigma)`, two `G1` and two `G2` elements; the buyer recovers the tuple and checks validity locally with three pairings.
- **Mint proof.** Knowledge of `(alpha, r, rho, sigma)` with `hpub = g2^alpha`, `C1 = g1^rho`, `C2 = g1^alpha · F_I^r · pk1^rho`, `D1 = g2^sigma`, `D2 = g2^r · pk2^sigma`.
- **Transfer proof.** Knowledge of `(x_s, y_s, s, rho, sigma)` with `pk1_s = g1^x_s`, `C1_n = g1^rho`, `C2_n / C2_o = C1_o^(-x_s) · F_I^s · pk1_b^rho`, `pk2_s = g2^y_s`, `D1_n = g2^sigma`, `D2_n / D2_o = D1_o^(-y_s) · g2^s · pk2_b^sigma`. Soundness runs by induction from the mint proof along the entitlement's envelope history; only the total offset enters, so private rerandomization is preserved.
- **Proof form and verification.** Generalized Schnorr, Fiat–Shamir over the full context. Six scalars, about 192 bytes. With `G2` arithmetic at the verifier: sixteen source-group scalar multiplications in six multi-scalar multiplications, no pairing. With `G1` arithmetic only: the three `G2` first messages travel too, and the `G2` equations are checked either as three pairing products totalling twelve pairings, or as one hash-weighted product of ten pairs; the weighted form is the only single-call form, since no `G2` point repeats within an equation. A mint proof is ten pairings unweighted, eight weighted.
- **Settlement.** T1 register buyer keys, with proofs of possession and rejection of identity elements; T2 lock payment against the exact NFT, seller, price and expiry; T3 the seller posts envelope and proof, the contract verifies and atomically advances the counter, records the buyer and digest, transfers the NFT and releases payment; T4 refund on expiry. Mint is the same with the issuer as seller and registry-set price, zero pre-claim. Deterministic at T3; the only residual is the reorg race (X20).
- **Custody.** Parameter sets are the unit of issuance authority and are marked live per asset. S0 bootstrap under the First Finder's set; S1 escrow-live grants; S2 claim registers the claimant's own set; S3 optional handover; S4 every later body covers every live set, with voluntary migration of escrow-era holders and retirement of empty sets. Rotation is the publisher's recovery from a lost master scalar.
- **Costs, by formula.** Per capsule three source-group elements under the entitlement scope and two under the asset scope, 128 bytes compressed on BN254 and 192 on BLS12-381 for three, plus 32 bytes of wrapped piece-group key per group per live set; per interval on chain a four-element envelope and a six-scalar proof, plus three `G2` elements on BN254; per holder a constant credential. For a 16 KiB piece group with one live set that is between roughly 0.8 and 1.4 percent of payload depending on curve and scope, and a few hundredths of a percent for 1 MiB; each further live set adds its own sidecar. No byte, latency, proof or settlement cost has been measured.

## Open obligations

- **Q09.** Closed at the research level (fourth to eighth increments): relations, proof system, composition claims with bookkeeping and loss terms, assumption identified as decisional BDH-3b, sources reviewed, and an independent re-derivation reconciled with its corrections adopted.
- **Q08 remainder, measurement.** Encoding sizes, capsule and proof bytes, decryption latency, proof generation and verification cost on the chosen curve, and settlement cost against E47's interface.
- **Q06, second pass.** Re-run the whole-target table once the proofs and measurements exist.
- **Handoff, done (log 35).** The Q05 attempt rules, the Q10 state machine and sidecar-coverage rule, and the Q09 settlement protocol are adopted into cryptography.md, MVP Scope.md, MVP Application Requirements.md and the Execution Trace, with the adapters `IPairingAdapter`, `ICredentialKemAdapter`, `PairingElGamalAdapter` and `IDeliveryProofAdapter` named there. Still open in the workplan's To-Do: the attempt-rule parameters and piece-group size, which the validation harness measures.
- **Q11.** Answered (Q11 section; S24, S25, S26). The quantum random-oracle result the delivery-validity statement leans on is read and applies.
- **Q11.** Closed and independently reconciled (`Logs 38–41, 57`; `S23`–`S26`, `S45`; `E50`–`E53`, `E84`, `E94`).
- **Q12.** Closed, Core-SVP BKZ sized, and independently reconciled (`Logs 50, 55, 57`; `S27`, `S32`, `S35`, `S36`, `S44`, `S45`, `X24`, `X28`, `X30`; `E55`, `E56`, `E58`, `E78`, `E93`, `E94`; [derivations](cryptography-pq-credential-kem-derivation.md)). `C12-MP` (with `I_ν` `a_head` reconstruction and optional Planted-Bézout `(1+fg, f)` tail) is confirmed within `< 5.1%` across both independent passes (`Cat 3`: `26.9–32.3 KiB` sk, `45.6–53.7 KiB` cap; `Cat 5`: `35.0–44.6 KiB` sk, `61.2–75.8 KiB` cap).
- **Q13.** Closed and independently reconciled (`Logs 48, 57`; `S27`, `S32`, `S45`, `X24`, `X28`).
- **Q14.** Closed, Core-SVP BKZ sized, and independently reconciled in both ROM and QROM (`Logs 49–52, 55, 57`; `S33`, `S34`, `S37`–`S39`, `S44`, `S45`, `X29`, `X31`; `E53`, `E60`, `E77`, `E79`–`E84`, `E93`, `E94`). `E77`+`E83`+`E84` + `I_ν`-omitted `MLWE` stream envelope (`3.8–6.6 KiB` `T1` PK + mandatory `T1` short-key PoP `ctMlwePopVerify` `0x09`; `p, q_2 ≡ 5 mod 8` 7-layer NTT or `d_{zkp}=128` radix-`2^{18}` `uint64` split) eliminates `E_o` chaining (`223–350 KiB` Regime B QROM; `422–676 KiB` plain-`MLWE` Regime A QROM).
- **Q15.** Closed at research/op-count level (`Logs 43–45, 50, 54–55, 57`; `X25`, `S43`–`S45`, `E89`, `E93`, `E94`: `QRVM` `0x03` `ML-DSA-87` `125k` gas, `0x08` `KMAC256`, `0x09` `ctMlwePopVerify`, `0x0A` `E77` `~0.29–0.57 ms` 3 GHz scalar); live `Chain_PQ` fee ceiling remains held on deployment data (Log 47).
- **Q16.** Policy gates closed (Logs 44–48; `S32`, `X28`).
- **Q17 (`Q17a`–`Q17h`).** Closed and independently reconciled (`Logs 53–57`, `S40`–`S42`, `S45`, `X32`–`X33`, `E68`, `E71`, `E85`–`E88`, `E93`, `E94`), incorporating `0`-byte root verification & `u64le(total_len)` in `is_root` (`Q17c`) and `RFC 9964` `AKP` no-`priv` + `SHA-512` thumbprint rules (`Q17f`).
- **Q18.** Closed and independently reconciled (`Logs 46–47, 54–57`; `S31`, `S43`–`S45`, `X27`, `X33`, `E72`–`E76`, `E89`–`E94`), incorporating `go-qrl` `CSHAKE256_512` opcode + `1.5 MiB` `txMaxSize` + `65,536 B` `MaxCodeSize` requirements and self-signed `ML-DSA-87` calldata guards on `Base` `pq_key_commitment` rotations.
- **Q19.** Closed and reconciled (`Logs 46, 48–57`; `S35`–`S45`, `E93`, `E94`: [PQ Rederivation Summary Conclusion.md](<PQ Rederivation Summary Conclusion.md>)).
- **Q20.** Closed negatively (`Logs 46, 48, 57`; `S27`, `S45`, `X34`, `E94`: `Wave`-IBE `F_3`-linearity & post-SIDH `QFESTA` torsion masking).

All `P16` cryptographic research items (`Q11`–`Q20`) are now closed and independently reconciled (`Log 57`).

## Accepted residuals

Met only under a user-accepted limit. Not open items; do not re-open without the cited premise changing.

- Loss at transfer is readings (a) and (a′), not (b): a modified prior bearer's retained tuple still decrypts (P15, S01, log 24).
- Common per-piece encapsulated values exist and are payload-proportional; accepted under reading (B) of R04 (S13, log 14–15).
- Pre-claim grants depend on some holder of the escrow set being online, and escrow-era credentials carry no entitlement-level attribution, because the escrow suite uses the asset scope (P14, S21, S22, log 36). Claim itself depends on nobody.
- The piece-group keys are common to every holder and exportable as a payload-proportional key file; accepted as not resolvable with known practical methods, with the decapsulation-to-cipher seam preserved for a future multi-key PRF suite (S13, log 36).
- The First Finder may retain a copy of the master scalar; plaintext-equivalent and P08-class, not a benefit of ownership (custody section, R12 analysis).
- The publisher at mint and the seller at a voluntary sale are accepted, non-deniable dependencies (R08, P13, S20).
- Forced transfer, lost keys and recovery are non-obligations; a holder that loses its envelope secrets keeps reading but cannot transfer (P13).
- A buyer that reads a reverted step-3 envelope holds one entitlement's tuple without a settled transfer; S01-class (Q09 second increment, X20).
- Entitlement-level attribution of leaked tuples is available in the classical explicit-publisher suite; interval-level attribution is optional and defeated by rerandomization (S19).
- Third-party release artifact signing (`Sigstore`, `Authenticode`, Apple notarization) and upstream package-registry release signing (npm `ECDSA P-256`) sit outside repository cryptographic control and remain bounded external trust-boundary residuals until upstream migration, leaving only chain-side ingest attestation verification under `LC08` (S30, log 46).

## Do not re-propose

Check S01–S45 and X01–X34 in the ledger before proposing anything. Titles only; the ledger holds the reason and the reopening condition.

| ID | Excluded |
| --- | --- |
| X01 | Wrapped SCK via threshold release |
| X02 | Wrapped SCK via one server, HPKE, or a conventional hybrid PRE/ABE/KEM |
| X03 | Full-sized personalized ciphertext or XOR helper |
| X04 | Hash of public NFT, owner or state fields as a secret key |
| X05 | NFT mutation as automatic destruction of old mathematical capability |
| X06 | Public chain witness alone as the decryption witness |
| X07 | Plain WE false-statement security as sufficient |
| X08 | Fixed-recipient broadcast or SWE as a complete dynamic-NFT solution |
| X09 | Public registration automatically unlocking old ciphertexts |
| X10 | The AFGH proxy re-encryption instance |
| X11 | Linear public key delta |
| X12 | Threshold MPC, FHE or KMS operated by validators |
| X13 | Time release or consensus randomness alone |
| X14 | Hardware-enforced erasure or a TEE gate |
| X15 | Cooperative watermark as a decryption credential |
| X16 | Proof extractor as an operational traitor tracer |
| X17 | Abstract, interface or benchmark treated as a complete composition |
| X18 | Reviewed RBE, RABE or distributed-broadcast instances as retroactive access |
| X19 | Broadcast encryption with a setup-fixed slot count |
| X20 | Time-lock or VDF envelope for the Q09 reorg race |
| X21 | Puncturable or forward-secure KEM as an O(1) (b)-route |
| X22 | Offset-linkage proof as a correctness requirement (adopted only for precompile verifiability) |
| X23 | Source-group substitutes for the target-group first message of the direct validity proof |
| X24 | Lattice basis delegation as authorship at sale |
| X25 | Envelope and delivery proof off chain with only a hash in the settlement |
| X26 | Plain `ML-KEM-1024` (or any single-key ordinary PQ KEM) as a multi-holder credential KEM under unchanged `R04`/`R10` |
| X27 | Turnkey mainnet adoption of any currently surveyed PQ chain (`Intrana`, `QRL 2.0`, `QoreChain`, `Algorand`, `Sui`, `Quantus`) without closing its `LC01`–`LC09` gaps |
| X28 | Unstructured bounded-coalition lattice wildcard KEMs (`Alternative C`) and `O(t^2 log N)` combinatorial fingerprinting wrappers as mainline suites |
| X29 | Relaxed lattice verifiable encryption (`E60`, one-shot or `α`-shot, unchained or chained) as a multi-hop transferable credential delivery proof under unchanged `R09` |
| X30 | Rank-2 NTRU lattices (`E58` `2014/794`, `A = [1 | h]`) as the structured-lattice substrate for `C12` Route 3 published kernel hints |
| X31 | Outer `t`-fold parallel repetition `FS[Π^t]` (`t ≥ μ`) of a `(2μ + 1)`-move interactive lattice proof (`μ > 1`) under Fiat–Shamir to amplify soundness |
| X32 | 256-bit digests (`SHA-256`, `SHA3-256`, `BLAKE3`), single-scalar `< 256`-bit `hash-to-scalar` commitments, and 20-byte truncated key-hash addresses (`EIP-7932`) as Category 3+ bindings |
| X33 | Signature-byte uniqueness/nullifiers on `RFC 10073` composites (no quantum `SUF-CMA`), unhedged deterministic `ML-KEM.Encaps` coin `m` (`RFC 10024` Sec 6), and `secp256k1`-authorized cross-chain migration or `pq_key_commitment` rotation |
| X34 | Non-rank-metric code-based IBE (`Wave`-IBE) and post-SIDH isogeny IBE/WIBE (`QFESTA`) as coalition-proof common-capsule credential KEMs (`Q20`) |

Also do not restart with: the impossibility of revoking retained secrets (S01); traitor-tracing difficulty (P06, S06); a survey of the same broad encryption families (C01–C08); registration-based encryption as an access path (S11, X18); the earlier withdrawn premise that no issuer may hold a master secret (S17); a contract method as a secret holder (S03, S08); holder-assisted issuance under C11a (S22); or a shared secret across the two envelope keys (Q09 third increment, hazard). Under P16 do not re-survey C01–C08 for the classical adversary, do not relax R01–R15 silently (log 37), do not offer a single-key PQ KEM as a credential KEM (S28, X26), and do not mix architectural adapter-interface refactoring, codebase blast-radius mapping, or external third-party code-signing governance (S30) into cryptographic feasibility research (log 46).

## Next unit of work

On the classical track: validation-harness measurement on the chosen curve (Q08 remainder), followed by the Q06 second pass. No classical cryptographic research question remains open.

On the post-quantum track (`P16`, `Q11`–`Q20` closed and independently reconciled at `Log 57`, `S23`–`S45`, `X24`–`X34`, `E50`–`E94`):
1. **Specification & planning handoff:** settle **Gate A** (member-specific collaborator DI rule in [To-Do Coupling Discovery.md](../workplans/current/To-Do%20Coupling%20Discovery.md) / `docs/agents/`), **Gate B** (adopt the reconciled PQ suite and capability-only adapter surfaces into `cryptography.md`, `MVP Scope.md`, `MVP Application Requirements.md`, and `MVP Execution Trace.md`), and translate the two-phase rollout into `docs/project-planning/`.
2. **Implementation & chain-benchmark track (`Q15` held ceiling, `Q18` `Chain_PQ` build):** prototype the `0x08`–`0x0B` `Chain_PQ` precompiles and measure sponsored `T3` settlement fees against the free-path subsidy budget once the `theQRL`-informed first-party `Chain_PQ` prototype is stood up.