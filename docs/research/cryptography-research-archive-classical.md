# Entitlement cryptography research archive — classical phase (Logs 1–36)

Archived from [cryptography-research-notebook.md](cryptography-research-notebook.md) at Log 46 (2026-12-03) to keep active post-quantum research context concise while preserving complete ID-addressable provenance for the classical derivation phase.

- **Current consolidated construction and open work:** [cryptography-critical-path.md](cryptography-critical-path.md)
- **Authoritative current requirements and preferences (`R01`–`R15`, `P01`–`P16`):** [cryptography-requirements.md](cryptography-requirements.md)
- **Active ledger (`S01`+, `X01`+, `P16` post-quantum research `Q11`+, `C12`+, `E50`+, `Logs 37`+):** [cryptography-research-notebook.md](cryptography-research-notebook.md)

Nothing in this archive is deleted history: every classical candidate (`C01`–`C11`), classical delivery/custody/attempt derivation (`Q05`, `Q06`, `Q09` increments 1–8, `Q10`, `F0`–`F4`), classical queue entry (`Q01`–`Q10`), classical evidence item (`E01`–`E49`), and classical decision log (`1`–`36`), together with the pre-Log-27 requirements and interpretations snapshot, is preserved below with long lines recomposed under 1,000 characters.

---

## Current state described by the documents (initial baseline)

The adopted MVP encrypts one canonical, seekable payload per deployment using a shared content key (SCK). A threshold provisioning system checks the requesting identity's current entitlement against settled chain state and returns the SCK in a response wrapped to that identity for an authorization window. Distinct response bytes protect delivery; the unwrapped payload key is the same for every authorized holder of that deployment.

The reference client keeps the response and decrypt-capable material in memory and destroys them, including derivatives and active cipher contexts, at expiry. Subsequent authorization requires new provisioning. The stated expiry guarantee excludes modified clients deliberately retaining material. The threshold provisioner remains a dependency on the read path.

The documents separately describe a later cooperative plaintext-fingerprinting overlay using a variant seed committed by the entitlement. That seed is not currently a construction for distinct native decryption keys. Its secret authorship is unresolved. The proposal to allow compact decryption helpers must not be confused with this already-described fingerprint overlay.

The two original divergences remain distinct:

1. Individually wrapped responses contain a common SCK instead of native, distinct window material.
2. A threshold provisioning network resolves access instead of the desired entitlement-state and wallet-control mechanism without that network.

Relevant source sections: cryptography's **MVP Posture: Per-Window Provisioning**, **Provisioning Liveness, Centralization, and Participation**, **Recipient-Bound Decryption Credentials**, and the MVP scope's deferred **Recipient- and Window-Bound Decryption Credentials** and **Consensus-Native Provisioning**.

---

## Pre-Log-27 requirements, preferences, and interpretations snapshot

*Note: Since Log 27, [cryptography-requirements.md](cryptography-requirements.md) holds the authoritative current readings (including `R15` and `P16`). The tables and interpretation notes below preserve the pre-Log-27 provenance text.*

### Primary research requirements (historical ledger text)

| ID | Requirement | Historical interpretation and provenance |
| --- | --- | --- |
| R01 | One common ciphertext payload per deployment | Every holder obtains the same payload; no full personalized payload or replacement torrent per holder. Explicitly reaffirmed by the user. |
| R02 | Seekable, incremental decryption | Preserve random access and out-of-order piece delivery. Inherited from the cryptographic specification. |
| R03 | Recover the original plaintext | Byte-identical plaintext is preferred. No fingerprinting or watermark is necessary to satisfy the current objective. |
| R04 | Distinct native decryption material per entitlement window | A distinct transport envelope around a common SCK does not satisfy the original objective. Relaxing tracing did not withdraw this requirement. |
| R05 | Authenticate entitlement and holder at every attempt | Check valid issuance lineage, exact NFT identity, current settled ownership, and control of the bound wallet identity before every conforming-client decryption attempt. |
| R06 | Enforce expiry in the conforming protocol | Conforming clients stop decrypting and destroy window material when it expires or entitlement is lost under the state policy; cryptographic expiry against a modified client is not mandatory. Log 22 (2026-09-21): a bearer must lose decryption ability on transfer (distinct from retaining decrypted plaintext); settled as interpretation 7. |
| R07 | No threshold decryption or key-provisioning network | Consensus may authenticate public state under its BFT assumptions. Secret-sharing a content key among those same validators is still threshold provisioning, not its elimination. |
| R08 | No publisher dependency during reads | Once a valid entitlement exists, its holder needs no discretionary publisher cooperation to decrypt. 2026-09-16 / Log 15: the issuer may be on the pathway of an existing entitlement only without selective deniability (pre-published at mint/publication or atomically settled and verified); discretion applies only to new issuance (R10). |
| R09 | Transfer and future recipients | Transfers support owners unknown at encryption; the buyer needs its own material. Log 15: transfer must not depend on publisher discretion; voluntary seller participation is accepted (P13). Log 22: publisher minting of a replacement credential at transfer is acceptable iff non-deniable and mutates set membership without growing set size. |
| R10 | Dynamic entitlement issuance | Publishers may mint later without a protocol-imposed supply ceiling. Log 15: issuing new entitlements is the publisher's discretionary right, and publisher-driven scarcity is obligate. Log 22: the publisher must be able to mint an arbitrary, unknown number on demand without a pre-bound count; setup-fixed supply bounds are excluded (X19). |
| R11 | Asset-bound entitlement | A valid entitlement authorizes every live deployment of the asset. A new deployment cannot silently strand existing rights. |
| R12 | First Finder and escrow | Support bootstrap before the publisher arrives, later claim, and transfer of administrative authority without granting publisher rights to the bootstrapper. Log 22 (2026-09-21): escrow and claim confer no special benefit on the First Finder; the claimant's outcome must equal an original publisher's except for pricing escrow-era keys. |
| R13 | Nonselective availability | No particular publisher, helper operator, or provisioner should acquire a unilateral read-path veto; state the actual consensus and data-availability assumptions. |
| R14 | Evaluate the complete lifecycle | Identify who creates every secret and helper at encryption, mint, access, transfer, recovery, and escrow claim. Moving an unresolved issuer into another step is not a solution. |

### Preferences, concessions, and non-goals (historical ledger text)

| ID | Topic | Disposition |
| --- | --- | --- |
| P01 | No personalized helper | Preferred if a viable construction exists. It is not a reason to reject an otherwise conforming compact-helper construction. |
| P02 | Compact helper or variant object | Explicitly acceptable as a fallback when it is a small fraction of total object size. The NFT may define, authenticate, or reference it; a separate torrent colocated in the swarm is acceptable. |
| P03 | Full-sized personalized helper | Excluded. It defeats the distribution value of the common ciphertext. |
| P04 | Cryptographic dependence on current NFT state | Preferred over a client-only state check, but client enforcement is acceptable for the interim construction. |
| P05 | Modified-client revocation | Desired stronger property, not a current acceptance condition. Retained complete classical decryption inputs are outside the accepted expiry guarantee. |
| P06 | Traitor tracing | Nice to have, not a primary requirement. Do not block the access construction on unstrippable attribution or arbitrary-decoder tracing. |
| P07 | Plaintext watermarking | Optional, only if acceptable for the content. It is neither preferred nor required. |
| P08 | Plaintext redistribution | The project does **not attempt to disallow** it. Do not describe this as encouraging redistribution or add plaintext-control machinery. |
| P09 | Trusted hardware | The source specification rejects proprietary TEEs and hardware DRM. No later instruction has adopted them. |
| P10 | Speed of research | Accuracy, completeness, and precision take priority. Independent mathematical investigation is authorized; do not ask the user to supply a cryptographic solution. |
| P11 | Decryption locality | 2026-09-16: preferentially, decryption is an algorithmic, independent act of the entitlement possessor with no network or request-resolution latency; latency is accepted only where it cannot be avoided. |
| P12 | Variant or helper object availability | 2026-09-16: if a compact object is required for decryption at all, it may be unique to one holder, shared by many, or universal, and is expected to propagate through the swarm for recovery. Implied: it is not decryption-capable without the holder's private material. |
| P13 | Forced transfer, lost keys, recovery | 2026-09-16: not protocol obligations. Key custody is the possessor's liability, as with a physical object; a holder who loses a key is expected to purchase a new entitlement, and issuer re-issuance is trivial where it exists. Enabling forced transfer is neutral-to-negative; recovery is neutral-to-positive. |
| P14 | Single-participant First Finder bootstrap | 2026-09-21: the initial deployment must work with the First Finder as sole available credential source. Requiring an independent custodian before publication blocks bootstrap and is excluded. Other custodians or holder assistance may improve availability later without conferring publisher rights. |
| P15 | Cryptographic loss of decryption ability at transfer | 2026-09-21 (log 24): the preferred property — a prior bearer's retained material stops working even in a modified client — is unavailable under R01, P09, and R07. Distinguishable stale material (reading a′) is the working target; conforming-protocol loss (reading a) is the minimum viable construction. |

### Historical interpretations provenance (1–7)

1. **Window granularity.** The user proposed the ownership interval itself as a sufficient window: while the NFT remains registered to the holder. The initial document also specified bounded subwindows within an ownership interval, with settlement and volume limits. Every-attempt state checking remains required in either case; a single ownership interval does not require a fresh key at every check. Settled at the research level in Q05 (log 29).
2. **Native capability isolation.** The document prohibits exposing a common decryption-equivalent secret or deriving another window's capability. Relaxing tracing and adversarial expiry did not withdraw the common-SCK objection; do not quietly treat a persistent asset master key, an easily recoverable common key, or a rerandomized wrap as satisfying R04.
   - *2026-09-16 deduction (S13):* Every entitled holder of a fixed common ciphertext holds a compact decryption-equivalent object (its window material plus any helper), so R04 constrains what is **common**:
     - **(A) Attributability:** only per-holder compact objects decrypt and identify their holder, making issued-key attributability (not arbitrary-decoder tracing) primary.
     - **(B) Issued distinctness:** issued or generated holder material is per-holder even though decrypters derive a compact or payload-proportional common object such as per-piece keys.
     - **(C) Custody:** no party other than an entitled holder holds a compact common object at rest.
   - *User decision, 2026-09-16 (log 14):* **(C) is excluded** (P12); **(B) is accepted as sufficient**; **(A)'s prerequisites are available** (authenticated NFT ownership chain, NFT helper links under P02/S08, non-deniable issuer pathway under R08/P11).
   - *Operational criterion for (B) (log 15, S15 — sufficient if it yields a valid method, not obligate):*
     - (i) Conforming decryption consumes the holder's identity-bound private material per piece and produces no reusable common intermediate.
     - (ii) Every **compact** decryption-equivalent object a holder can derive either reveals that holder's identity secret or is traceable to the holder (separating (B) from a wrapped common key X02).
     - (iii) Payload-proportional derived objects (per-piece key files) and non-secret public helpers are acceptable.
   - *2026-09-21 review:* The earlier claim that (A) and (B) necessarily share the same mathematical core is withdrawn. Log 15 makes criterion (i)–(iii) a sufficient stronger route, not a definition of every acceptable route; fresh native keys with ledger-bound commitments satisfy issued distinctness without self-enforcement or tracing (evaluated in C11).
3. **Deletion and persistent credentials.** A wallet identity key may persist, whereas a retained asset decryption root that generates later window keys is a distinct capability that must be named explicitly rather than claiming leaf erasure destroys all capability. Settled in Q05 (log 29).
4. **Helper budget.** Small fraction is qualitative: measure total persistent bytes, per-holder bytes, per-window bytes, per-transfer bytes, and accumulation over time. Settled by formula in Q05 (log 29), pending curve byte measurement under Q08.
5. **Meaning of an attempt.** Piece, file, stream session, and retry boundaries require explicit finality, stale-state, reorganization, and offline rules; a cached historical proof is not proof of current ownership. Settled in Q05 (log 29).
6. **Transfer participation and recovery.** *User decision, 2026-09-16 (P13):* forced transfer, lost keys, and recovery are not protocol obligations. Voluntary seller participation and publisher participation at mint are accepted when non-deniable (R08). Remaining administrative transitions (First Finder and escrow claim, R12) and atomic verified delivery at settlement were closed in Q09 and Q10.
7. **Loss of decryption ability at transfer (2026-09-21, logs 22, 24, 25).** Three readings form an escalation chain:
   - **(a) Conforming-protocol loss (minimum viable):** entitlement and protocol authorization end at transfer and the conforming client destroys its material (R06), with modified prior bearers governed by S01/P05. Satisfied by C09, C10, and C11.
   - **(a′) Protocol-invalid and distinguishable stale material (working target):** the prior bearer's material differs from the new bearer's, so the protocol names the authorized credential of the open interval and treats prior material as stale. Satisfied by C10 and C11; not satisfied by C09.
   - **(b) Cryptographic loss against a modified prior bearer (unavailable preference, P15):** retained material stops working against the fixed ciphertext. Contradicts S01 under R01 (common ciphertext), R07/X12 (no read-path secret service), and P09/X14 (no TEE).
   - *NFT-method note and deduction (log 25):* A public contract method cannot hold or emit a secret (S03, S08, X06); it can only emit a fresh public epoch attestation `(e, k, pk)`. Reaching (b) without a read-time secret party (S20) requires pre-encrypting `E` per-epoch capsule sets over the deployment horizon (~120 monthly or ~520 weekly epochs over ten years) plus C02's private-witness decryption relation consuming both the public epoch attestation and the holder's private key `sk`, which remains gated on formability and true-statement security (E45 supplies false-statement security only). Puncturable KEMs do not remove the `E`-sidecar cost (X21).

---

## Classical candidate register (C01–C11)

Statuses describe the evidence accumulated in this investigation, not universal claims across entire cryptographic fields.

### C01 — Direct private-witness decryption

**Status: open (secondary branch); conceptual fit to avoiding a standing secret-release service.**

Proposed shape: the holder creates a fresh private window secret or keypair (not deterministically regenerable from the permanent wallet key if honest erasure is to remove capability). Wallet-authorized state binds its public commitment/key to a valid NFT context, and decryption uses that private witness (distinct from any broadcast transaction signature) together with authenticated chain evidence.

Precedent: Nuta–Schuldt–Nishide commits a fresh private ephemeral value in a signed blockchain record and uses it as an extractable-WE witness with erasure after use, though its recipient key is fixed at encryption rather than forming a transferable dynamic NFT policy [E01].

**Open obligations:** a secure relation accepting unknown future NFT holders; authentic chain continuation and finality; private-witness security for true statements; practical encryption and piece decryption; dynamic minting; First Finder; and direct payload compatibility (encrypting only an SCK under WE leaves SCK extractability unresolved). One 2026 general-purpose WE proposal estimates hundreds of terabytes of ciphertext for 100-bit security [E02], though specialized relations are not bounded by that figure.

### C02 — Specialized signature, commitment, or blockchain witness encryption

**Status: open (secondary issuer-free / (b)-route branch under Q02).**

| Subcandidate | Evidence accumulated | Exact missing step |
| --- | --- | --- |
| KZG-opening WE | Core ciphertext of one group element and pairing operations [E03]. | Opening must enforce valid NFT lineage, future ownership, and a private holder witness; compactness alone does not supply those predicates. |
| BLS signature WE | Jäger exposes encryption to a fixed verification key and tag with a signature witness; C++ implementation exists [E04]. | Key/tag are fixed at encryption; future owner keys require another construction, and published signatures make the witness public. |
| Homomorphic signature WE | Revised abstract reports constructions and implementation; full current version/benchmarks unverified here [E05]. | Aggregating signatures does not establish an existential future-owner policy or common-payload decryption. |
| Linearly verifiable SNARK framework | Abstract reports composable gadgets, set-membership/DNF applications, and post-registration RABE [E06]. | No verified gadget composition yet covers the full entitlement-plus-private-witness relation. |
| BABE | Uses interaction to supply missing input labels; honest-setup figures include 22.2 MiB storage and 126.5 ms decryption [E07]. | Not general noninteractive WE; label-supplier withholding risk is unresolved. |
| T+1-eWEB | Uses KZG state commitments, modified BLS signing, and next-validator knowledge for a next-block slot [E08]. | Next-block fixed-target coverage is not long-lived access for arbitrary future holders; PDF notes practicality limits. |

*(E09's IEEE arithmetic-circuit EWE claim was accessible at abstract level only and is neither validated nor refuted.)*

**Candidate relation sharpened by Q01 (2026-09-16; qualified 2026-09-21).** For `R((vk_cons, k), (pk, σ, sk)) := Verify(vk_cons, k‖pk, σ) ∧ pk = g^sk`, where the encryptor knows `(vk_cons, k)` and observers know `(pk, σ)`:

1. *Ciphertext formability.* Random-oracle message hashing (as in E04 BLS) blocks ciphertext formation when `H(k‖pk)` is unknown at encryption; certification must be algebraic in `pk` (structure-preserving or Waters-type) or proof-based (E06, E09), and validator-key rotation must be handled.
2. *Public-key substitution hazard.* In pairing-linear gadgets where the private-scalar term has form `X^sk` (`X ∈ G_T`), if an observer can obtain `Z ∈ G_2` with `X = e(g_1, Z)` from parameters, projection keys, or `pk`-dependent signature terms, then `X^sk = e(pk, Z)` is publicly computable without `sk`.
3. *Strippability and bearer witnesses.* Algebraic `pk` bindings must be checked for holder cancellation into a common witness (noting type-3 group separation), while proof-based WE (E06) yields private bearer proofs usable without `sk` (affecting optional clause (ii), not outsider confidentiality).

**The (b)-route (log 25).** Per-epoch pre-encrypted capsule sets consuming a public epoch attestation plus the holder's private key map onto C02, costing `E` sidecars plus C02's open formability, non-strippability, and true-statement security gaps (E45 gives false-statement security only; X21 excludes puncturable-KEM compression).

### C03 — Registration-based encryption and public compact updates

**Status: excluded as an independent access path (2026-09-16); retained as a component reference (S11–S14, X18).**

Users generate their own keys and a public curator aggregates registrations without a master secret (e.g., 914-byte ciphertexts and millisecond operations reported in [E10]), but reviewed RBE/RABE correctness [E11] applies only to ciphertexts encrypted under parameters that already include the registration.

**Leads dispositioned 2026-09-16:**
- Cuckoo Commitments [E30] compiles small- to large-identity RBE and inherits post-registration encryption.
- "Updatable RBE" refers to auxiliary decryptor information fetched after *later* registrations, with proven update-count lower bounds [E28, E29], not retroactive ciphertext retargeting.
- Revocable RABE [E32] removes access by deregistration rather than granting access to prior ciphertexts.
- Linear-CRS RABE in GLWW and E06 [E06, E12] retains the post-registration model.
- Distributed broadcast [E31] fixes the recipient subset from existing public keys at encryption for adaptive CCA security.
- Lattice RBE with insert/remove/update [E33] describes registry operations under standard post-registration RBE.

Retroactive access without a secret author reduces by S12 to C02/Q02; delivery of authored material to a known recipient needs only ordinary PKE (S14).

### C04 — Compact proxy re-encryption or delegated helper

**Status: conditional/open; superseded on the critical path by C11.**

Proposed shape: a secret-bearing party creates a compact header transformation bound to the new holder's public key and NFT context. In the examined AFGH construction [E13], a recipient with re-encryption value `g^(a1*b2)` and secret `b2` recovers `g^a1`, exposing a common weak decryption capability (X10, also failing clause (ii) on re-check). ERC-7857 [E14] is an unfinished ZK / TEE-dependent interface lead, not a trust-free construction.

*2026-09-16 / 2026-09-20 clarifications (log 15):* Voluntary seller participation and non-deniable publisher minting are accepted (P13, R08). "Seller" means the prior entitlement holder, never the publisher; forced transfer, lost keys, and recovery leave the obligation list (P13), while atomic, publicly verified settlement delivery supplies non-deniability.

### C05 — Key-homomorphic, updatable, or constrained-function helpers

**Status: reviewed instances deprioritized behind C11 (consolidated 2026-09-21).**

E15 Section 5.4 updates a header while recipients still recover a shared symmetric body key `kappa`; E16's compactness concerns header/token size while its chained construction re-encrypts the body; E17's packed LWE construction updates the body under a bounded update budget with polynomial-matrix token growth [E15–E17]. Simple invertible public deltas fail (X11).

### C06 — Delegatable identity/attribute encryption and local window derivation

**Status: leads fed into C10 and C11 (2026-09-20, S17, S01).**

Wildcard IBE, hierarchical delegation, and ABE key randomization [E18, E19] were initially held back by assuming the seller must lose mathematical capability on transfer; under S01 and logs 14–15, seller-derived child keys or rerandomized keys fit voluntary transfer directly, and retained ancestor sub-identity derivation is bounded to that single entitlement (S01).

### C07 — Traceable PRFs, traitor tracing, and functional encryption

**Status: parked for direct masks; partially unparked into C09 for master-issued post-encryption KEMs (S17).**

Reviewed lattice traceable PRFs exhibit two-key collusion exposure in older schemes and parameter tradeoffs in newer ones [E20, E21]; pairing-based optimal traitor tracing and registered FE remain adjacent references [E22, E23]. Arbitrary-decoder tracing remains optional (P06).

### C08 — Delegatable multi-key mask along the ownership chain

**Status: optional stronger branch; unsearched (Q07 answered in shape by per-piece headers).**

Targets a payload-masking PRF where distinct keys evaluate identically on every piece index, support fresh parent-to-child delegation with buyer randomness, and resist coalition stripping. Because payload-proportional per-piece keys are accepted under reading (B) (S13), per-piece KEM capsules (C10/C11) satisfy the primary target without needing a delegatable traceable PRF.

### C09 — Master-issued per-entitlement keys, bearer-transferred with the NFT

**Status: comparison baseline derived 2026-09-20 (S17); superseded by C11 for per-interval freshness.**

The publisher encrypts per-piece headers under public parameters, issues `key_i` at mint, and sellers bearer-transfer `key_i` atomically at sale. BGW05 all-slot broadcast [E35] is excluded by X19 due to its setup-fixed slot ceiling `N`; BB-WIBE depth 1 [E34] and traitor-tracing KEMs [E22, E37] avoid a slot bound. C09 yields per-entitlement keys shared across an entitlement's ownership chain, satisfying reading (a) of interpretation 7 but not reading (a′).

### C10 — Hierarchical delegation along the ownership chain (per-interval keys)

**Status: comparison candidate derived 2026-09-20 [E34]; superseded by C11 to avoid transfer-depth bounds.**

Encrypts piece by piece to the depth-`L` all-wildcard pattern `(*, …, *)` in WIBE [E34]; mint issues depth-1 key `(i)` and each sale delegates `(i, …, buyer)`.
- **Attribution limit (S18):** Any ancestor key can fill wildcards arbitrarily to derive valid descendant keys, so leaked keys attribute only to the ancestor prefix set, never non-repudiably to the leaf [E34, E36].
- **Q08 review correction (2026-09-21):** BB-WIBE uses BDDH and BBG-WIBE uses decisional `L`-BDHI; selective-pattern security suffices for one fixed public pattern [E38]; setup fixes maximum depth `L`, after which sales must fall back to bearer transfer.

### C09, C10 and C11 — verified cost and property comparison

Updated 2026-09-21 from E34 Figure 1 and Sections 6.1–6.2, E35 Section 3.1, and C11 derivations (`bG`, `bT` = source- and target-group serialized sizes in symmetric pairing notation; `d` = current depth; `L` = max depth; `N` = BGW slot count).

| Property | C09 / BGW05 all slots | C09 / BB-WIBE depth 1 | C10 / BB-WIBE depth L | C10 / BBG-WIBE depth L | C11a / randomized BB-WIBE depth 1 |
| --- | --- | --- | --- | --- | --- |
| Common capsule per piece | `2bG` | `3bG+bT` | `(2L+1)bG+bT` | `(L+2)bG+bT` | `3bG+bT` |
| Native holder key | `bG` | `2bG` | `(d+1)bG` | `(L-d+2)bG` (with delegation elements) | `2bG` |
| Public parameters | `(2N+1)bG` | `5bG` | `(2L+3)bG` | `(L+4)bG` | `5bG` |
| Pairings per capsule | 2 + subset product | 2 | `d+1` | 2 | 2 |
| Other decryption work | Precomputable user product | 1 wildcard exponentiation | ~`d` wildcard exponentiations | ~`d` wildcard exponentiations | 1 wildcard exponentiation |
| Native key changes at sale | No | No | Yes, by increasing depth | Yes, by increasing depth | Yes, by fresh randomization |
| Sales before depth exhaustion | No depth limit | No depth limit | `L−1` after depth-1 mint | `L−1` after depth-1 mint | No configured depth limit |
| Issuance ceiling | `N` fixed at setup — excluded (X19) | No slot-count parameter | No slot-count parameter | No slot-count parameter | No slot-count parameter |
| Cryptographic identity | Fixed slot | Fixed entitlement ID | Growing ownership path | Growing ownership path | Fixed entitlement ID |
| Holder/window binding | Ledger + delivery | Ledger + delivery | Path + ledger + delivery | Path + ledger + delivery | Tuple commitment/envelope + ledger |
| Main security assumption | Decisional `N`-BDHE | BDDH | BDDH | Decisional `L`-BDHI | Inherits BB-WIBE for fixed policy |
| Publisher needed after mint | No | No | No | No | No |
| Retained old key decrypts | Yes | Yes | Yes | Yes | Yes |
| Tracing/non-repudiation | No | No | Prefix only (S18) | Prefix only (S18) | Entitlement-level in C11a; rerandomizable |

**Comparison conclusion:** C11a achieves fresh per-interval native keys at C09's depth-1 size and pairing cost with no transfer-depth bound and no setup-time issuance ceiling.

### C11 — Fixed-depth rerandomization of native entitlement keys

**Status: algebra verified and independently re-derived 2026-09-21; adopted in type-3 KEM form as the classical MVP construction (logs 28–36).**

- **C11a (same-identity BB-WIBE, entitlement scope):** In symmetric notation, public parameters `g1, g2, h1 = g1^alpha, u0, u1`, master secret `h2 = g2^alpha`, entitlement scalar `I`, `F_I = u0 * u1^I`. Mint samples `r` and issues `D = (A, B) = (h2 * F_I^r, g1^r)` without disclosing `r`. Capsule `C_j = (g1^t_j, u0^t_j, u1^t_j, M_j * e(h1, g2)^t_j)` decrypts via `M_j = Z_j * e(B, V_j * W_j^I) / e(U_j, A)`. At sale, the seller samples private offset `s` and outputs `D_new = (A * F_I^s, B * g1^s)` (exponent `r + s`), constant size across unbounded sales; the buyer may rerandomize privately again (S19). Public validity check: `e(A, g1) = e(h1, g2) * e(F_I, B)` plus subgroup/encoding checks.
- **Independent re-derivation deductions (2026-09-21, log 23):**
  1. *Master-secret hiding:* Recovering `h2` from any coalition of valid tuples `(h2 · F^r_i, g1^r_i)` requires `F^r_i` from `g1^r_i` (CDH); no holder learns its total exponent, and a seller's known offset `s` gives no advantage.
  2. *Cross-entitlement non-convertibility:* Converting a C11a tuple for `I` into one for `I' ≠ I` requires `u1^r` from `g1^r` (CDH), and the validity equation uniquely identifies `I`.
- **C11b (same-attribute Waters CP-ABE [E40]):** 3-element rerandomizable keys under `q`-parallel BDHE (BSW [E41] uses generic groups); dominated by C11c's 2-element asset-scope keys.
- **C11c (fixed asset identity `I_asset`, asset scope):** Uses `F = F_I_asset` for every credential of an asset (`2bG+bT` capsule, `2bG` key, 2 pairings). Any compatible holder credential can generate fresh randomized tuples for ledger-authorized recipients or a claimant without `h2` (enabling F2 holder-assisted escrow grants, adopted for escrow suites in log 36). Generator hygiene: never publish `dlog_g1(F)` or `dlog_g1(g2)`, either of which exposes `h2`.
- **Common payload, R11, capsule validity, and atomic delivery:** Independent per-piece-group keys wrapped under domain-separated KDF outputs give one common payload and sidecar per live parameter set (exposing payload-proportional piece keys accepted under S13). Public capsule well-formedness (`e(U, u0) = e(g1, V)` and `e(U, u1) = e(g1, W)`) prevents malformed capsules from splitting honest holders. Escrow-ordered settlement prevents ordinary withholding while leaving the bounded S01-class pre-finality reorg residual (X20).

---

## Classical delivery, custody, attempt, and evaluation derivations (Q05, Q06, Q09, Q10)

### Q09 first and second increments — symmetric linear encryption, representation proof, and settlement ordering (2026-09-21, logs 19 & 23)

- **First increment (symmetric groups, target-group verifier):** Encrypts each element `Q ∈ {A, B}` under Decision Linear encryption [E43] to buyer key `(u, v, h)` (`u^x = v^y = h`) as `(u^r_Q, v^s_Q, Q * h^(r_Q + s_Q))` (6 group elements). Defining `Y = e(h1, g2)`, `P = e(h, g1)`, `R = e(F_I, h)`, and `T = e(E_A3, g1) / (Y * e(F_I, E_B3))`, validity reduces to five prime-order representation equations over `(r_A, s_A, r_B, s_B)` proved via generalized Schnorr / Fiat–Shamir [E44] (`6bG + 5bZ` total). Superseded for EVM deployment by the third increment because EVM precompiles lack target-group arithmetic.
- **Second increment (settlement ordering and freshness):** Locking buyer payment (step 1), posting envelope + proof (step 2), and atomically verifying, transferring the NFT, and releasing payment in contract execution (step 3) eliminates ordinary withholding by either party. If step 2 is read by the buyer and reorganized out before finality, leakage is bounded to that single entitlement (S01-class; time-lock/VDF envelopes do not fix it, X20). Buyer post-delivery rerandomization guarantees key freshness independently of seller honesty (S19).

### Q09 third increment — EVM verifier environment, type-3 layout, and chained source-group proof (2026-09-21, log 28)

- **Verifier environment:** Resolved to EVM pairing precompiles [E47] (`BN254` EIP-196/197 `G1` arithmetic + pairing check; `BLS12-381` EIP-2537 `G1`/`G2` arithmetic + MSM + pairing check), which provide boolean pairing-product checks and no target-group operations.
- **Type-3 C11a layout & KEM capsule:** `g1, u0, u1 ∈ G1`; `g2, hpub = g2^alpha ∈ G2`; `F_I = u0 · u1^I ∈ G1`; native key `(A, B) = (g1^alpha · F_I^r, g2^r) ∈ G1 × G2`; rerandomization `(A · F_I^s, B · g2^s)`; validity `e(A, g2) = e(g1, hpub) · e(F_I, B)`. KEM capsule `(U, V, W) = (g2^t, u0^t, u1^t) ∈ G2 × G1 × G1` (~128 B on BN254, ~192 B on BLS12-381), encapsulating `K = e(g1, hpub)^t = e(A, U) / e(V · W^I, B)`, with cacheable well-formedness `e(V, g2) = e(u0, U)` and `e(W, g2) = e(u1, U)`.
- **SXDH ElGamal envelope:** Buyer registers `pk1 = g1^x ∈ G1` and `pk2 = g2^y ∈ G2` with **independent** nonzero secrets `x, y` (sharing `x` across groups enables a pairing DDH test) and Schnorr proofs of possession. Envelope `E = (C1, C2, D1, D2) = (g1^rho, A · pk1^rho, g2^sigma, B · pk2^sigma)` (4 elements: ~192 B on BN254, ~288 B on BLS12-381).
- **Direct-proof obstacle & chained source-group proof:** Replacing the direct proof's target-group commitment with source-group preimages `pk1^b1` exposes `pk1^rho` and leaks `A` (X23), while Groth–Sahai [E42] is much larger. Instead, the seller proves its new envelope `E_n` re-encrypts its decryption of the prior settled envelope `E_o` shifted by `s`, via witness `(x_s, y_s, s, rho, sigma)` over six source-group equations:
  - `G1`: `pk1_s = g1^x_s`, `C1_n = g1^rho`, `C2_n · C2_o^(-1) = C1_o^(-x_s) · F_I^s · pk1_b^rho`
  - `G2`: `pk2_s = g2^y_s`, `D1_n = g2^sigma`, `D2_n · D2_o^(-1) = D1_o^(-y_s) · g2^s · pk2_b^sigma`
  - Base case (mint `R_M`): witness `(alpha, r, rho, sigma)` over `hpub = g2^alpha`, `C1 = g1^rho`, `C2 = g1^alpha · F_I^r · pk1^rho`, `D1 = g2^sigma`, `D2 = g2^r · pk2^sigma`.
- **Consequences:**
  1. Envelope secrets `(x, y)` persist for the interval as the next sale's witness (loss prevents transfer only, P13).
  2. Full 4-element envelope travels in calldata/events with its digest stored in contract state; no separate commitment is needed.
  3. Fiat–Shamir over full context binds coins for non-malleability/non-replay without a decryption oracle (CPA + PoK model).
  4. Buyer keeps the 3-pairing local validity check as defence in depth.

### Q09 fourth through eighth increments — formal claims, DBDH-3b reduction, bookkeeping, and reconciliation (2026-09-21, logs 29–33)

- **Settlement protocol (`T1`–`T4`, fourth increment):**
  - `T1`: Buyer registers `(pk1_b, pk2_b)` with Schnorr proofs of possession under a wallet signature (identity elements rejected).
  - `T2`: Buyer locks payment against exact NFT, seller, price, and expiry.
  - `T3`: Seller posts `(E_n, π_T)` with `E_o` in calldata; contract checks `H(E_o)`, loads seller keys and `F_I`, verifies `π_T`, and atomically advances the interval counter, stores `(buyer, pk1_b, pk2_b, H(E_n))`, emits `E_n` and `π_T`, transfers the NFT, and releases payment (mint substitutes issuer, `π_M`, and registry price).
  - `T4`: Buyer withdraws lock on expiry.
  - Challenge hash context: `H(domain-tag ‖ suite-id ‖ chain-id ‖ contract ‖ asset-id ‖ parameter-set digest ‖ nft-id ‖ counter-old ‖ counter-new ‖ purpose ‖ seller ‖ buyer ‖ pk1_s ‖ pk2_s ‖ pk1_b ‖ pk2_b ‖ E_o ‖ E_n ‖ expiry ‖ R1 ‖ … ‖ R6)`.
- **Proof sketches & assumption reduction (fifth and sixth increments):**
  - *Preliminaries discharged:* Linear representation Sigma protocols have perfectly unique responses and uniform first messages, so E48's Theorems 2 and 3 yield unbounded simulation soundness and weak simulation extractability (error `Q/h`) in the ROM [E44, E48]; subgroup checks are enforced by EIP-197 on BN254 and at registration/MSM/pairing on BLS12-381 [E47].
  - *(i) Delivery soundness:* By induction from `R_M` along settled `R_T` envelopes using index-guessing (`1/N` loss, single rewinding) and E48 Theorem 3 extraction.
  - *(ii) Ledger confidentiality:* Simulating all proofs (including key-registration proofs of possession) and replacing `G1`/`G2` ElGamal masks under independent coins via `m` DDH hybrids in `G1` and `G2`.
  - *(iii) Non-holder content confidentiality:* Intermediate Assumption `A1` reduces tightly to Chatterjee–Menezes decisional `BDH-3b` [E49] (since Boneh–Boyen [E46] is symmetric-only): given `(ĝ1^α, ĝ1^γ; ĝ2^β, ĝ2^γ; Z)`, set `g1 := ĝ1^α`, `u0 := ĝ1^c0`, `u1 := ĝ1^c1`, `g2 := ĝ2`, `hpub := ĝ2^β`, and challenge capsule `(U, V, W) := (ĝ2^γ, (ĝ1^γ)^c0, (ĝ1^γ)^c1)`, mapping `e(g1, hpub)^t` to `e(ĝ1, ĝ2)^(αβγ)` without needing `g1^t`.
  - *(v) Non-malleability and replay:* Enforced by full-statement challenge hashing (`Q/h` collision bound) and strictly advancing interval counters.
- **Concrete hybrid loss (seventh increment):** Total observer advantage across `m` envelopes, `J` capsules, and `Q = Q_H + Q_P` queries is bounded by `m·(Adv_DDH,G1 + Adv_DDH,G2) + J·Adv_DBDH-3b + m·Q/p + Q/h`.
- **Eighth increment — independent re-derivation reconciled (log 33):** A second maintainer independently re-derived and confirmed C11a/C11c correctness, `R_M`/`R_T`, the Sigma protocol, the `X23` leak principle, the shared-secret DDH hazard, and the `DBDH-3b` rebasing reduction (noting `DBDH-3c` is insufficient), adopting five corrections:
  1. *Operation counts:* On BN254 (`G1`-only arithmetic), transfer verification uses 12 pairings unweighted across 3 calls or 10 pairings in 1 hash-weighted call (mint: 10 unweighted, 8 weighted); on BLS12-381 (`G1`+`G2` arithmetic), verification uses 16 scalar multiplications across 6 MSMs and 0 pairings.
  2. *Persistent credential:* Fixed to `(x, y, E_o, interval index)`; the reading tuple is decrypted from `E_o` at startup (optionally rerandomized in memory), and the next sale always starts from fresh decryption of `E_o`.
  3. *Confidentiality hybrid precision:* Proofs of possession are simulated, coins (not keys) are independent, insider hybrids replace masks on honest-recipient envelopes only, and programming failure is `(Q_H + Q_P)/p` per proof.
  4. *Hygiene checks:* Reject identity-element buyer keys (`x = 0` or `y = 0`) at registration and reject any mint where `F_I` is the identity element.
  5. *Custody consistency:* `R_M` requires `alpha`, matching parameter sets as the unit of explicit issuance authority.

### First Finder, escrow custody (F0–F4), and Q10 state machine (logs 18–29, 36)

| Path | How authorship survives | Benefit | Condition or conflict |
| --- | --- | --- | --- |
| F0 — First Finder as initial custodian | First Finder initializes `P0`, retains compatible issuance material, serves pre-claim grants, and optionally hands over `alpha0` at claim. | Satisfies mandatory single-participant bootstrap (P14); holders read and sell locally. | Pre-claim grants under C11a depend on First Finder reachability; claim completion never does (S21). |
| F1 — Independent replicated custodians | Bootstrap encrypts per-asset issuance secret (or a depth-2 WIBE level-1 asset minting key, log 28) to multiple custodians. | Removes single-custodian pre-claim grant bottleneck without threshold signing. | Any one corrupt custodian can leak asset capability; blocked as an initial creation requirement by P14. |
| F2 — Existing-holder assistance | Under asset-scope C11c, any current holder authors fresh grant credentials from its own envelope using `R_T`. | Pre-claim grant liveness needs only one online holder (same as one seeder); adopted for escrow suites in log 36. | Mutually exclusive with per-entitlement attribution (S22), so explicit-publisher suites retain C11a. |
| F3 — Public bootstrap credential | Publish escrow decryption credential openly in the swarm. | Zero custodian dependency. | Violates P12 (helper decrypts without private holder material); excluded unless conceded. |
| F4 — Private-witness bootstrap | Unlock escrow credential via C02 restricted/extractable WE. | Avoids persistent secret author. | Unsolved C02 future-holder relation and true-statement security gaps. |

- **Q10 parameter-set state machine (log 29):**
  - `S0 Bootstrap`: First Finder samples `alpha0`, publishes `P0`, encrypts deployment 0 sidecar, creates escrow record.
  - `S1 Escrow-live`: Zero-price grants authored by First Finder (`F0`) or, under escrow asset-scope suites (log 36), by any online holder (`F2`).
  - `S2 Claimed`: Claimant proves authority on-chain, samples `alpha1`, and registers `P1` as live without needing the First Finder (S21); `P0` holders keep reading deployment 0 and selling under `P0`. Retained `alpha0` by a non-erasing First Finder is plaintext-equivalent (P08-class), conferring R12 equivalence except for escrow-era pricing (log 22).
  - `S3 Optional handover`: Reachable First Finder may deliver `alpha0` encrypted to claimant keys with a Schnorr proof against `hpub0 = g2^alpha0`, then erase.
  - `S4 Later bodies, migration, and rotation`: Every new deployment must include a sidecar for every live parameter set (**R11 registry rule**); `P0` holders may voluntarily migrate to `P1` replacements (R09), empty sets retire, and publisher key loss is handled by registering a new parameter set.

### Q05 — window, storage, and attempt semantics (log 29)

- **Window & storage:** The cryptographic window is the ownership interval; persistent credential is `(x, y, E_o, interval index)` (constant size).
- **Per-attempt rule:** One attempt = one piece-group key derivation from a capsule, requiring a `SOFT`-tier state view no older than `τ_soft`, a session wallet-control assertion renewed every `τ_wallet`, and an authenticated deployment descriptor (no offline attempts).
- **Reorganizations:** Stop new attempts when transfer-out appears at `SOFT`; destroy the credential and derived keys only at `HARD` finality so a reorg never strands an owner.
- **Helper budget formula:** Per capsule: 3 source-group elements in C11a (2 in C11c) + 32-byte wrapped key (< 1.4% at 16 KiB, hundredths of a percent at 1 MiB); constant on-chain per settlement and constant per holder.

### Q06 — classical whole-target evaluation (first pass, log 29)

Against a classical adversary, `R01`–`R14` (and `R15`, log 34) are met at the protocol-composition level under recorded user-accepted residuals (`S13` common piece-group keys, `P15`/`S01` modified-client retention, `X20` pre-finality reorg race, `P08`-class retained First Finder secret); `P05` and `P15` remain unavailable as classed. Only implementation and curve/gas measurement (Q08 remainder, Q06 second pass) remained open prior to reopening under `P16` (log 37).

---

## Classical research queue (Q01–Q10)

| Order | Question | Completion condition | Final classical state |
| --- | --- | --- | --- |
| Q01 | Can public RBE/RABE updates grant future registrants access to a fixed old payload? | Cross-epoch correctness, secret author, header/body sizes. | Closed negative for reviewed instances (2026-09-16; scope refined 2026-09-21, S11–S14, X18). Parked. |
| Q02 | Can restricted WE express a future authorized holder with a private witness efficiently? | Precise relation, formability, non-strippability, true-statement security. | Secondary issuer-free and interpretation 7(b) branch (C02, E45, X21). Open, off critical path. |
| Q03 | Can compact PRE/delegation produce native window material without a common decrypter? | Full lifecycle secret trace, construction or counterexample. | AFGH instance excluded (X10); broader PRE deprioritized behind C11. |
| Q04 | Can key-homomorphic or updatable encryption improve common-payload composition? | Equations, collusion resistance, body invariance, sizes. | E15–E17 consolidated in C05 and deprioritized behind C11. |
| Q05 | Lifecycle, window, storage, and attempt semantics | Window granularity, credential layout, finality/reorg rules, helper formulas. | Closed at research level (log 29) and adopted into MVP specs (logs 35–36). |
| Q06 | Does the assembled classical candidate satisfy the whole target? | Evaluate R01–R15, preferences, interpretations, proofs, and measured costs. | First pass complete at composition/proof level (logs 29–33); second pass awaits harness measurements. |
| Q07 | Does a delegatable multi-key mask (C08) exist? | Primitive, source, delegation framing, sizes. | Answered in shape by per-piece KEM headers under reading (B) (log 16); mask form unsearched/unneeded. |
| Q08 | Exact costs and properties of C09, C10, and C11 | Group/op counts, depth/supply bounds, type-3 layout, byte/gas benchmarks. | Algebraic comparison and type-3 layout complete (logs 18, 28–29); harness measurement open. |
| Q09 (inc. 1–4) | Non-deniable, publicly verifiable encrypted credential delivery at mint/transfer | Envelope scheme, EVM-verifiable Sigma relations `R_M`/`R_T`, T1–T4 ordering, context hash. | Derived in type-3 groups against EIP-196/197/2537 precompiles with chained source-group proofs (logs 19–29). |
| Q09 (inc. 5–8) | Formal security reductions, assumption identification, and independent re-derivation | ROM soundness/ZK/extractability, KEM assumption reduction, loss terms, second-agent check. | Closed at research level: reduced to SXDH + DBDH-3b + ROM via E48/E49 and independently reconciled (logs 30–33). |
| Q10 | First Finder bootstrap, escrow liveness, and administrative claim without threshold custody | Custody state machine, claim independence, R11 deployment coverage rule. | Closed at research level (`S0`–`S4`, `S21`, per-suite `F2`/`C11c` for escrow in log 36) and adopted into specs. |

---

## Classical evidence register (E01–E49)

| ID | Primary source | Evidence and use |
| --- | --- | --- |
| E01 | [Nuta, Schuldt, Nishide: blockchain-based forward-secure PKE, 2022/073](https://eprint.iacr.org/2022/073); [journal PDF](https://www.jstage.jst.go.jp/article/transfun/advpub/0/advpub_2022CIP0016/_pdf/-char/en) | Reviewed: private ephemeral opening, signed chain registration, erasure, EWE assumption, fixed recipient. |
| E02 | [General witness encryption proposal, 2026/175](https://eprint.iacr.org/2026/175) | Abstract reviewed: hundreds-of-terabytes estimate at 100-bit security; not a lower bound on specialized relations. |
| E03 | [Witness encryption for KZG commitments, 2024/264](https://eprint.iacr.org/2024/264) | Reviewed restricted relation and compact 1-element core; AGM assumptions, no arbitrary NFT predicates. |
| E04 | [Jäger, CCS 2024](https://robocall.science/publication/ccs24/ccs24.pdf); [BLS-WE repo](https://github.com/wspr-ncsu/BLS-Witness-Encryption) | Reviewed fixed key/tag BLS signature WE interface; C++ repo checked, internals/runtime unaudited. |
| E05 | [Homomorphic signature-based WE, 2025/443](https://eprint.iacr.org/2025/443) | Revised July 2026 abstract reviewed; full current construction and benchmarks unverified here. |
| E06 | [WE from Linearly Verifiable SNARKs, 2025/1364](https://eprint.iacr.org/2025/1364) | CRYPTO 2025 abstract reviewed: composable gadgets and post-registration linear-CRS RABE (S11). |
| E07 | [BABE, Jan 2026 paper](https://docs.babylonlabs.io/papers/BABE_Research_Paper_Jan_2026.pdf) | Reviewed pp. 6–9: interactive label supply, honest setup, 22.2 MiB storage, 126.5 ms decrypt; not noninteractive WE. |
| E08 | [Blockchain WE, 2025/1064](https://eprint.iacr.org/2025/1064) | Next-block KZG/BLS state-slot construction reviewed; version scope differs between abstract and PDF. |
| E09 | [Arithmetic-circuit EWE claim, IEEE DOI](https://doi.org/10.1109/JIOT.2025.3540308) | Abstract-level lead only; primary text inaccessible. |
| E10 | [Efficient registration-based encryption, 2022/1505](https://eprint.iacr.org/2022/1505) | Reviewed self-generated keys/public curator model (914 B ciphertexts); retroactive access not supported. |
| E11 | [Registered ABE](https://www.cs.utexas.edu/~dwu4/papers/RegisteredABE.pdf) | Definition 4.2 reviewed: correctness requires encryption under parameters subsequent to registration. |
| E12 | [Linear-CRS RABE](https://www.cs.utexas.edu/~dwu4/papers/RegisteredABE-Linear.pdf); [Plain-model RBE, 2025/502](https://eprint.iacr.org/2025/502.pdf); [arXiv 2506.10338](https://arxiv.org/html/2506.10338v1) | Dispositioned 2026-09-16 under C03 alongside E28–E33; all retain post-registration or fixed-subset models. |
| E13 | [Ateniese, Fu, Green, Hohenberger: Improved PRE](https://isi.jhu.edu/~mgreen/proxy.pdf) | Reviewed pairing construction and weak-secret recovery supporting the C04/X10 counterexample. |
| E14 | [ERC-7857](https://eips.ethereum.org/EIPS/eip-7857) | Inspected interface limitations: unfinished ZK path and TEE-dependent behavior. |
| E15 | [Key-homomorphic constrained PRFs, 2015/180](https://eprint.iacr.org/2015/180.pdf) | Section 5.4 reviewed: header updates preserve a shared symmetric body key `kappa` recovered by recipients. |
| E16 | [Updatable Encryption Speed and Security, 2020/222](https://eprint.iacr.org/2020/222.pdf) | Definition 3.2 & Section 4.1 reviewed: compact tokens, chained body re-encryption rather than unchanged body. |
| E17 | [CCA-1 Updatable Encryption, 2022/1339](https://eprint.iacr.org/2022/1339.pdf) | Section 5.4 reviewed: LWE body updates, bounded update budget, token growth with packing parameter. |
| E18 | [Generalised key delegation for HIBE (WKD-IBE, 2007/221)](https://research.ibm.com/publications/generalised-key-delegation-for-hierarchical-identity-based-encryption); [MDPI WIBE](https://www.mdpi.com/2079-9292/9/9/1453) | Feeds C10: wildcard entries derive concrete child keys and constant-size broadcast headers (second link HTTP 403). |
| E19 | [Decentralized Authorization with Private Delegation](https://escholarship.org/uc/item/8r20m39b) | Uninspected lead on delegated authorization metadata vs. payload encryption. |
| E20 | [Traceable PRFs, 2020/316](https://eprint.iacr.org/2020/316.pdf) | Reviewed conceptual direct-mask model and evaluation-key distinction; parked. |
| E21 | [Collusion-resistant traceable PRFs](https://www.cs.utexas.edu/~dwu4/papers/TPRF-CR.pdf) | Reviewed two-key collusion weakness in earlier scheme and subsequent parameter tradeoffs. |
| E22 | [Optimal traitor tracing, 2024/867](https://eprint.iacr.org/2024/867.pdf) | Pairing-based traceable KEM reviewed at research level; informs C09. |
| E23 | [Registered FE / tracing without trusted authority, 2024/179](https://eprint.iacr.org/2024/179.pdf) | Adjacent result; registration still does not unlock prior ciphertexts. |
| E24 | [Functional WE and extractability, 2013/650](https://eprint.iacr.org/2013/650.pdf) | Reviewed security distinction: using a secret in a relation does not prevent witness-holder secret extraction. |
| E25 | [Broadcast and trace from positional WE, PKC 2019](https://www.iacr.org/archive/pkc2019/114420110/114420110.pdf) | Definition 4 reviewed: fresh-challenge decoder games differ from decoders specialized to one fixed ciphertext. |
| E26 | [Witness PRFs for vector commitments, 2026/1079](https://eprint.iacr.org/2026/1079) | Restricted-opening lead; does not imply general NFT payload composition. |
| E27 | [Witness PRFs, 2014/301](https://eprint.iacr.org/2014/301.pdf) | Reviewed: witnesses for one input yield one value; varying inputs break fixed-payload compatibility. |
| E28 | [Garg et al.: Registration-Based Encryption, 2018/919](https://eprint.iacr.org/2018/919) | Defining abstract reviewed: encrypts under parameters subsequent to registration; `O(log n)` decryptor updates (S11). |
| E29 | [Mahmoody, Qi, Rahimi: RBE Update Lower Bounds, 2022/1285](https://eprint.iacr.org/2022/1285) | Abstract reviewed: `Ω(log n / log log n)` decryptor updates, confirming RBE updates are not ciphertext retargeting. |
| E30 | [Fiore, Kolonelos, de Perthuis: Cuckoo Commitments, 2023/1389](https://eprint.iacr.org/2023/1389) | Abstract reviewed: compiles small- to large-identity RBE (1.7 MB ciphertexts for 1,000 users); no retroactive access. |
| E31 | [Lee: Adaptive CCA Distributed Broadcast Encryption, arXiv 2506.10338](https://arxiv.org/abs/2506.10338) | Abstract reviewed: sender fixes recipient subset from existing public keys at encryption. |
| E32 | [Revocable Registered ABE With Deregistration, IEEE IoT-J 2025](https://doi.org/10.1109/jiot.2025.3573050) | Abstract snippet: revocation/deregistration removes access rather than granting retroactive access. |
| E33 | [Scalable RBE from Lattices, 2026/717](https://eprint.iacr.org/2026/717) | Snippet: bucketed laconic-encryption registry ops under standard post-registration RBE. |
| E34 | [Abdalla et al.: IBE Gone Wild (WIBE), 2006/304](https://eprint.iacr.org/2006/304.pdf); [supplied text](papers/vertopal.com_2006-304.latex) | Full Figure 1 & Sections 6.1–6.2 reviewed: symmetric BB-WIBE (BDDH) and BBG-WIBE (L-BDHI); basis for C10 and C11. |
| E35 | [Boneh, Gentry, Waters: Broadcast Encryption](https://crypto.stanford.edu/~dabo/papers/broadcast.pdf) | Section 3.1 reviewed: `2N+1` public elements, 1-element key, 2-element KEM header, fixed slot count `N` (excluded X19). |
| E36 | [Kiayias, Yung DRM 2002](https://crypto.stanford.edu/DRM2002/asymvpp2.pdf); [Watanabe, Hanaoka, Imai PKC 2001](https://doi.org/10.1007/3-540-44586-2_17) | Abstract-level: asymmetric traitor tracing and discrete-log self-enforcement for clause (ii). |
| E37 | [Chabanne, Phan, Pointcheval: Public Traceability, Eurocrypt 2005](https://doi.org/10.1007/11426639_32) | Abstract-level: pairing traitor tracing with rate approaching 1; C09 lead. |
| E38 | [Selective to Full Security Transformations, 2012/341](https://eprint.iacr.org/2012/341.pdf) | Extracted text: selective-pattern WIBE security suffices for one fixed public pattern. |
| E39 | [Birkett et al.: CCA-Secure WIBE, 2006/377](https://eprint.iacr.org/2006/377.pdf) | Intro extracted: improves WIBE CPA-to-CCA level blowup; C10 lead. |
| E40 | [Waters: CP-ABE, 2008/290](https://eprint.iacr.org/2008/290.pdf) | Section 3 reviewed: symmetric-pairing selective security under `q`-parallel BDHE; basis for C11b. |
| E41 | [Bethencourt, Sahai, Waters: CP-ABE](https://www.cs.utexas.edu/~bwaters/publications/papers/cp-abe.pdf) | Section 4.2 reviewed: `Delegate` over same attribute set yields fresh randomized keys (generic-group proof). |
| E42 | [Groth, Sahai: Non-interactive Proof Systems for Bilinear Groups](https://web.cs.ucla.edu/~sahai/work/web/2008%20Publications/Eurocrypt_Groth2008.pdf) | Intro/framework reviewed: constant-size pairing-product proofs, larger/costlier than Q09's chained Schnorr proof. |
| E43 | [Boneh, Boyen, Shacham: Short Group Signatures](https://crypto.stanford.edu/~dabo/papers/groupsigs.pdf) | Section 3.2.1 reviewed: Decision Linear encryption used in Q09 first increment (unnecessary in type-3 SXDH). |
| E44 | [RFC 8235: Schnorr NIZK Proof](https://www.rfc-editor.org/rfc/rfc8235.html) | Reference for Schnorr / Fiat–Shamir context binding generalized to Q09's multi-equation relations. |
| E45 | [Hair, Sahai: WE via Prime-Order Generic Groups, arXiv 2609.18275v1](https://arxiv.org/html/2609.18275v1) | Inspected 2026-09-21: false-statement security only; explicitly excludes true statements with unknown witnesses (C02). |
| E46 | [Boneh, Boyen: Selective-ID IBE Without Random Oracles, 2004/172](https://eprint.iacr.org/2004/172); [supplied text](papers/vertopal.com_2004-172.latex) | Reviewed from supplied text (log 31): Section 4.1 BB1 HIBE and Theorem 4.1 tight DBDH proof in symmetric groups only. |
| E47 (BN254) | [EIP-196](https://eips.ethereum.org/EIPS/eip-196) and [EIP-197](https://eips.ethereum.org/EIPS/eip-197) | Reviewed (log 30): `G1` add/mul and boolean pairing check; EIP-197 enforces `G1` curve and `G2` subgroup checks (`G1` cofactor 1). |
| E47 (BLS12-381) | [EIP-2537](https://eips.ethereum.org/EIPS/eip-2537) | Reviewed (log 30): Final; boolean pairing check, `G1`/`G2` MSM and pairing reject wrong-subgroup points (`ADD` does not, so validate keys at registration). |
| E48 | [Faust et al.: Non-malleability of Fiat–Shamir, 2012/704](https://eprint.iacr.org/2012/704); [supplied text](papers/vertopal.com_2012-704.latex) | Reviewed (log 31): Theorems 2 & 3 give unbounded simulation soundness and weak simulation extractability (`Q/h` error) for `R_M`/`R_T`. |
| E49 | Chatterjee, Menezes: Asymmetric pairings — role of ψ revisited (2011); [supplied text](papers/vertopal.com_1-s2.0-S0166218X11001648-main/9bd1c399148b4d479439e96d3fa83645.latex) | Reviewed (log 31): Section 3.1 defines `BDH-3 ≤ BDH-3b ≤ BDH-3c`; used in Q09 sixth increment to reduce `A1` to decisional `BDH-3b`. |

---

## Classical decision and progress log (1–36)

| Sequence | Decision or progress | Effect |
| --- | --- | --- |
| 1 | Current wrapped-SCK and threshold-provisioning divergences identified and accepted. | Research targets both native distinct material and threshold-free access. |
| 2 | User requested backward reasoning from the observable target to established methods. | Maintain the complete dependency chain; do not ask the user for mathematical solutions. |
| 3 | NFT methods, mutation, and references offered as hypotheses, explicitly not authoritative solutions. | Explore authenticated context and helper paths; do not infer secret delivery from public execution. |
| 4 | Ownership interval proposed as a possible window; byte-identical plaintext preferred. | Do not require a new key at every check or watermarking merely for attribution. |
| 5 | Ownership/state checking required at every decryption attempt. | Mandatory conforming-client behavior even if algebraic current-state dependence is unavailable. |
| 6 | Plaintext policy corrected to not attempting to disallow redistribution. | No plaintext policing or encouragement is part of the research objective. |
| 7 | Full-sized personalized Path C rejected. | Preserve common-payload distribution economics. |
| 8 | Traitor tracing downgraded to nice to have. | Stop treating attribution of arbitrary derived material as the critical path. |
| 9 | Protocol enforcement explicitly accepted; modified-client cryptographic expiry not mandatory. | Stop cycling on retained-secret replay as a blocker. |
| 10 | Small-fraction variant/helper objects accepted as fallback, optionally NFT-linked torrents. | Investigate compact helpers; do not equate them with rejected full-sized Path C. |
| 11 | State-of-art snapshot delivered; restricted WE, registered encryption, and PRE remained candidates. | No candidate declared complete; further lead discovery did not close composition gaps. |
| 12 | 2026-09-15: user requested a persistent notepad after repeated research cycles. | Created [cryptography-research-notebook.md](cryptography-research-notebook.md) consolidating requirements, exclusions, and queue. |
| 13 | 2026-09-16: Q01 investigated and closed negative (S11–S14, X18, C03); C02 sharpened; C08/Q07 added. | RBE leaves the critical path; R04 reading clarification put to the user. |
| 14 | 2026-09-16: user excluded R04 reading (C), accepted (B) as sufficient, confirmed (A) prerequisites, and dropped forced transfer/recovery. | P11–P13 added; R08 clarified; S15 recorded; C04/C08 revised; X10 re-checked. |
| 15 | 2026-09-16 (recorded 2026-09-20): criterion (i)–(iii) ruled sufficient rather than obligate; seller means prior holder; publisher scarcity set as obligate. | R08–R10 clarified; S15 reworded; master-secret issuance at mint admitted (S17). |
| 16 | 2026-09-20: C09 and C10 derived under S17; C06/C07 partially unparked; S16–S18 and E34–E39 recorded. | Q07 answered in shape by C10; Q08 placed first on the critical path. |
| 17 | 2026-09-20: user requested a C09/C10 cost-and-property table from a local copy of the WIBE paper. | Draft comparison recorded; halted pending the supplied WIBE text path. |
| 18 | 2026-09-21: verified exact BB/BBG/BGW costs from supplied WIBE text and derived C11 fixed-depth native-key rerandomization. | Q08 algebraic comparison completed; C11 leads; Q09 delivery and Q10 custody (`F1`–`F4`) opened. |
| 19 | 2026-09-21: user asked why the First Finder cannot retain its secret until claim; added F0, derived Q09 first increment, inspected E45. | F0 custody shown viable; sole-custodian liveness framed as an availability choice. |
| 20 | 2026-09-21: derived C11c fixed-asset specialization enabling holder-assisted grants without `h2` and added public capsule checks. | F0 + holder assistance (`F2`) established as a conditional lifecycle. |
| 21 | 2026-09-21: user clarified initial bootstrap necessarily has the First Finder as sole source. | P14 settled sole-source bootstrap; later custodian growth optional. |
| 22 | 2026-09-21: user restated unbounded on-demand minting, non-deniable existing entitlements, loss at transfer, and R12 claimant equivalence. | R06, R09, R10, R12 updated; X19 excluded fixed slot counts; interpretation 7 framed. |
| 23 | 2026-09-21: second maintainer independently re-derived C11a/C11c and Q09 first increment, adding CDH hiding/non-convertibility and S19. | Q09 second increment (escrow-first settlement ordering and S01-class reorg residual) recorded. |
| 24 | 2026-09-21: user settled interpretation 7 as an escalation chain: (a) minimum, (a′) working target, (b) unavailable preference (P15). | C11 confirmed as meeting working target (a′). |
| 25 | 2026-09-21: user noted claimants can re-key under their own master key and explored NFT-method read freshness. | S20 and S21 recorded (claim never needs First Finder; dual sidecars cover `P0`); C02 `(b)`-route analyzed. |
| 26 | 2026-09-21: reviewed and excluded three external proposals: time-lock/VDF envelopes, puncturable KEMs, mandatory offset-linkage for correctness. | X20–X22 recorded with reopening conditions. |
| 27 | 2026-09-21: separated current belief into [cryptography-critical-path.md](cryptography-critical-path.md) and [cryptography-requirements.md](cryptography-requirements.md). | Notebook designated append-only ledger; discipline items 1 and 9 updated. |
| 28a | 2026-09-21: user accepted C11a with F0 custody after clarifying F2 excludes entitlement-level attribution (S22). | C11a/C11c choice closed for explicit publishers; Q09 confirmed next. |
| 28b | 2026-09-21: derived Q09 third increment against EVM precompiles (E47) — type-3 layout, KEM capsule, SXDH envelope, and chained source-group proof. | X23 (direct-proof source-group leak) and E46/E47 recorded; stored envelope replaces separate commitment. |
| 29 | 2026-09-21: recorded Q09 fourth increment (`R_M`, `R_T`, `T1`–`T4`, context hash), Q10 state machine `S0`–`S4` + R11 rule, Q05 conclusions, and Q06 pass 1. | Complete classical construction specified at protocol-composition level; E48 added; current-state files synced. |
| 30 | 2026-09-21: recorded Q09 fifth increment proof sketches and intermediate Assumption `A1`; confirmed E47 subgroup rules from EIPs. | Requested LaTeX conversions of E46, E48, and Chatterjee–Menezes 2011 after PDF-extraction blocks. |
| 31 | 2026-09-21: inspected supplied E46, E48, and Chatterjee–Menezes (E49) texts (Q09 sixth increment); spawned independent re-derivation agent. | Reduced `A1` to decisional `BDH-3b` (E49) and discharged Fiat–Shamir simulation soundness/extractability via E48 Theorems 2 & 3. |
| 32 | 2026-09-21: recorded Q09 seventh increment bookkeeping (index-guessing `1/N` extraction and concrete hybrid advantage bounds). | Reduced open Q09 research work to reconciling the second agent's re-derivation. |
| 33 | 2026-09-21: reconciled second agent's independent re-derivation (Q09 eighth increment), confirming all relations and the `BDH-3b` reduction. | Adopted 5 corrections (exact pairing/MSM counts, `(x, y, E_o, idx)` credential, PoP simulation, identity-element rejections); Q09 closed. |
| 34 | 2026-09-21: user reframed measurement as a validation harness in specs/workplan and restated modular adapter inversion. | R15 added; capsule sidecar named "header sidecar" in specs; length-preserving cipher + Bao retained. |
| 35 | 2026-09-21: adopted classical construction into `cryptography.md`, `MVP Scope.md`, `MVP Application Requirements.md`, `MVP Execution Trace.md`, and workplan To-Do. | Provisioning committee removed from MVP posture; escrow-salt custodian flagged as open To-Do decision. |
| 36 (1–4) | 2026-09-22: user review resolved offline First Finder by setting KEM scope per suite (`C11c` + `F2` for escrow, `C11a` for explicit publishers) and accepted piece-group keys as an Open Problem residual. | Closed dead-escrow risk without splintering ciphertext; V2 container nesting and claim-style asset ownership transfer recorded. |
| 36 (5–9) | 2026-09-22: user review added explicit hash-card KDF/hash-to-scalar/encoding IDs, Ethereum/EIP-1193/712/4337 wallet standards, abuse vectors, swarm publication, and workplan history cleanup. | Re-synced specs and current-state files; classical critical path reduced solely to harness measurement and Q06 pass 2. |
