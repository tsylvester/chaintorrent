<!-- Template: antithesis_non_functional_requirements.md -->
# Non-Functional Requirements Review

## Overview

A review of the non-functional requirements ChainTorrent's MVP and reconciled post-quantum transition must meet, drawn from [post-quantum-transition.md](../research/post-quantum-transition.md), [cryptography-critical-path.md](../research/cryptography-critical-path.md), [cryptography.md](../research/cryptography.md), [MVP Scope](../research/MVP%20Scope.md), [MVP Application Requirements](../research/MVP%20Application%20Requirements.md), and the planning documents written against them, in particular the [feature spec](feature-spec.md), [technical approach](technical-approach.md), [technical feasibility](technical-feasibility.md), [success metrics](success-metrics.md), and [risk register](risk-register.md).

The source documents state most of these requirements as operational requirements with proof obligations rather than as a separate non-functional list, so this review extracts them, gives each an identifier of the form `NF-nn`, cites where it is stated, and assigns a disposition: **stated** where a source fixes the requirement and its proof; **partial** where a source names the property without a threshold, mechanism, or proof; **gap** where nothing in the sources addresses it and this review proposes it. The `NF` identifiers and dispositions are closed-set types declared in the module implementing this review, each with a canonical spelling, used as internal record keys and comparisons rather than text, and rendered only in review tables and planning outputs.

Two conventions from the sources govern this document. First, every requirement in the Application Requirements is simultaneously an operational requirement and an integration or end-to-end test obligation, so a non-functional requirement here is not satisfied by a unit test where its proof crosses a process, adapter, storage, network, custody, or chain boundary. Second, no threshold that the sources leave to measurement is given a value here; where a threshold is set at declaration, the review says so.

## Security

The protocol's security posture is stated in [cryptography.md](../research/cryptography.md)'s Security Properties and Security Considerations and [post-quantum-transition.md](../research/post-quantum-transition.md), and the application's in the Application Requirements' cross-cutting and per-family rows. The review groups them by what they protect.

| ID | Requirement | Source | Disposition |
| --- | --- | --- | --- |
| NF-S01 | Confidentiality: no party holding no credential can derive decryption capability from ciphertext, header sidecars, ledger envelopes, or delivery proofs. Post-quantum (`kem/c12_mp` + `envelope/mlwe_envelope` + `proof/lnp22_ve` + Option H1 + `AES-256-CTR`) holds under `Module-LWE` (and `Module-SIS` in Regime B) in QROM (`S36`–`S39`, `E94`); classical pairings (`SXDH` + `BDH-3b`) fail retroactively (`S23`), restricting `Base` strictly to `$0.00` public plaintext (plus public dogfood) until `Chain_PQ` (`LC-03`, `S43`) | cryptography.md, Security Properties; post-quantum-transition.md; LC-03 | Stated and independently reconciled (`Log 57`, `E94`); external review pending before priced deployment |
| NF-S02 | Delivery soundness: a settlement the contract accepts has delivered a valid credential for the exact entitlement to the registered recipient keys, preserved in QROM for both 1-step unchained `Lnp22Ve` (`E77` exact `c_bar = 1, α_slack = 1` + `E84` 512-bit round-chained Fiat–Shamir, `S37`–`S39`, `X29`, `X31`) and chained `SchnorrFs` (`S24`); a seller cannot be paid without delivering and a buyer cannot obtain the envelope before payment is locked | cryptography.md, Security Properties; LC-05, CR-09, CD-01 through CD-03 | Stated |
| NF-S03 | Replay and non-malleability (`X33`): every delivery proof hashes its complete statement into its challenge (`E84` round-prefixed 512-bit chain in `Lnp22Ve`) and is valid for one settlement; across all signed intents, settlements, and claim vouchers, replay/uniqueness MUST key strictly on explicit signed nonces and interval counters, never on signature bytes (`RFC 10073` lacks quantum `SUF-CMA`) | cryptography.md, Signatures & Replay Attacks; CR-03, CR-09, LC-05, LC-13 | Stated |
| NF-S04 | Authorization is per attempt from a fresh state view at the declared settlement-tier identifier, never from a cached view, a prior session, or a credential for another interval | cryptography.md, Cryptographic Authorization Invariants; EC-04, EC-05 | Stated |
| NF-S05 | No selective withholding: reading needs no party but the holder, transfer needs no party but seller and buyer, and no step of use or transfer requires the live action of any single third party | cryptography.md, Architectural Invariants | Stated |
| NF-S06 | Decrypt-capable material is memory-only, excluded from logs and diagnostics, and zeroized at every success, interval-end, cancellation, loss, and error lifecycle-transition identifier; the persistent credential is held only under custody | EC-08, CR-07, IW-04 | Stated |
| NF-S07 | Every external input, descriptor, hash-card compatibility statement, `<Family>CollaboratorSet`, adapter response, IPC request, network message, and chain event is untrusted until admitted through its owner's guard, selection admission, and composition admission before any credential exercise or side effect | XA-01, IC-05, EC-01, CR-06; cryptography.md, Manifest Bounds Validation | Stated |
| NF-S08 | Local APIs are authenticated and least-privileged: a project process gains no custody, credentials, keys, or authority by requesting a package, and transfer, key export, settings mutation, and binding changes require interactive local-presence confirmation through a daemon-owned surface no IPC message can satisfy | XA-02 | Stated |
| NF-S09 | Downloaded artifacts and updates are authenticated before execution; tampering halts without replacing the working version | SI-04, IC-02, SI-17 | Stated |
| NF-S10 | Recipient envelope keys are never wallet keys and require on-chain proof-of-possession admission (`0x09` `ctMlwePopVerify` short-key PoP for `MlweEnvelopeAdapter`; independent secrets + Schnorr PoP + identity-element and trivial-target rejection for `PairingElGamalAdapter` / `Bb1DepthOneKemAdapter`) | IW-07, CR-04, LC-08 | Stated |
| NF-S11 | Signing-key custody for artifact signing, its rotation, and who holds it | XA-08 | Stated: artifact signing keys are held under issuance-grade custody with a documented rotation and revocation path before the first signed release |
| NF-S12 | Seeder agnosticism: possession of encrypted pieces or the sidecar confers no access | cryptography.md, Seeder Agnosticism | Stated |
| NF-S13 | Blast radius: a leaked credential exposes one asset; a leaked piece-group key exposes one group of one deployment; no number of credentials recovers the issuance secret (`[MP12]` trapdoor `T_0` with `R_Z` erased in `c12_mp`; `α` in `bb1_depth_one`) | cryptography.md, Blast Radius Containment | Stated |
| NF-S14 | Claim-voucher front-running and replay resistance (`CT-CLAIM-VOUCHER-V1`): binds claimant identity, `claimant_pq_commitment: bytes64`, `claimant_param_set_digest: bytes64`, `claim_set_root: bytes64`, and explicit `voucher_nonce` (`X33`) under `ML-DSA-87` (`ctx = "chaintorrent.claim-voucher.v1"`), verified against revocable `(verifier_key_id, scheme_id, key_commitment: bytes64)` keys and dual-signed (classical + `ML-DSA-87`) on `Base` | cryptography.md, Escrow Claim Front-Running; PC-03, PC-07 | Stated |
| NF-S15 | Failure messages identify the failed capability through its identifier and a safe recovery action without exposing secrets or suggesting insecure bypasses | XA-04 | Stated |
| NF-S16 | Threat model for the daemon as a supply-chain surface on developer machines, stated as such | XA-09; risk register R-07 | Stated: a threat-model statement for the local package host covering same-user processes, local privilege escalation, artifact substitution, and redirect abuse |
| NF-S17 | Accepted residuals stated, not overclaimed: modified-client retention, common piece-group keys, settlement reversal, asset-level attribution under pure-PQ `Alternative B` (`S27`, `X34`; classical `tokenId` attribution under `C11a` and optional `Alternative D`, `S32`), and upstream ecosystem signing (`Sigstore`, `Authenticode`, Apple, npm `P-256`, `S30`) | cryptography.md, Security Properties & Considerations; post-quantum-transition.md (`S27`, `S30`, `S32`) | Stated |
| NF-S18 | Device authority and `Q17g` reader pairing: `holder_seed` never leaves a `root` device; reader pairing uses 512-bit QR commitment or commit-then-reveal `ML-KEM-1024` (`0x0042` / `MLKEM1024-P384` `0x0051`) under `XA-02` local presence with `FIPS 203` §7.2 `ek` validation, mandatory hedged coin `m` (`RFC 10024` §6 `X33`), `AES-256-GCM` wrap of `envelope_secrets` only, and immediate `dk_pair` erasure; revoked devices fail their next state view and purge | IW-05, EC-04, EC-08; cryptography.md, Key Agreement | Stated |
| NF-S19 | Post-quantum security category, hybrid curve rule, and 64-byte commitment/identity widths: NIST Category 5 primary target / Category 3 floor; pure-PQ target / `P-384`-paired hybrid floor (`0x11EC` confined to Cat 3 TLS floor, `S40`); raw `64 B` (`512`-bit) non-scalar digests + Option H1 (`cSHAKE256-512` + `KMAC256`) + universal `CT-MERKLE-512-4K-V1` `asset_root` (Option C1, `X32`); `64 B` (`≥ 32 B` floor) `Chain_PQ` identity IDs, `bytes64` key commitments, and `W3C CID v1.0` / `RFC 9964` `AKP` (`SHA-512` thumbprint, `priv` forbidden) `DID Document` profile | cryptography.md, Cryptographic Primitives & Binding Schema; CR-02, CR-03, CR-11, IW-03 | Stated |
| NF-S20 | Endpoint TLS 1.3 post-quantum transport (`Q17h`): project-operated RPC, relayer, seed-host, and claim-verifier endpoints negotiate `RFC 10024` TLS 1.3 `SecP384r1MLKEM1024` (`0x11ED`) primary / `X25519MLKEM768` (`0x11EC`) Category 3 floor, `TLS_AES_256_GCM_SHA384`, classical-only ECDHE and `KyberDraft` disabled, `FIPS 203` §7.2 `ek` validation, and pinned pure `ML-DSA-87` daemon/relayer keys | XA-11; cryptography.md, Cryptographic Primitives | Stated |
| NF-S21 | Non-deniable post-quantum chain migration (`Base → Chain_PQ`): Day-1 `bytes64` `pq_key_commitment` (`ML-DSA-87`) stored on every `Base` identity, publisher, and claim record with a mandatory self-signed `ML-DSA-87` calldata signature on any rotation, and canonical `HARD`-finalized `B_freeze` snapshot import to `Chain_PQ` (`secp256k1` carrying zero migration authority, `X33`) | cryptography.md, Launch Chain Policy; LC-01, post-quantum-transition.md (`S43`, `S45`) | Stated |

**Assessment.** The cryptographic and application security requirements are unusually complete and each carries a proof obligation. Signing-key custody for the release channel and the package host's threat-model statement are XA-08 and XA-09. External review of the composition and the verifier is a stated prerequisite for any priced deployment and is the one security requirement whose satisfaction depends on a party outside the project.

## Performance

| ID | Requirement | Source | Disposition |
| --- | --- | --- | --- |
| NF-P01 | Interactive install wall-clock for the local developer, with the fraction authorization adds, measured and reported against baseline under the declared corpus and conditions; the data drives adjustment of the configured defaults, the adjustment outcome an owning identifier, and baseline measurements rendered only through canonical output spellings | RO-06; MVP Scope, Cost Instrumentation | Stated; reported against baseline |
| NF-P02 | A plaintext CAS hit serves with no network, chain, swarm, or authorization work | PR-06 | Stated |
| NF-P03 | The initiating install's latency ends with the response of the source — its ingest-source identifier — that served it, independent of background bootstrap, request registration, ciphertext prefetch, and grant pickup | FF-02, PR-03, PR-08 | Stated |
| NF-P04 | Per-attempt state reads are view calls, batched and paginated across a dependency closure with the ceiling advertised by the adapter, never one request per package and never one request the recipient cannot accept | LC-06; MVP Scope, Entitlement Ledger | Stated |
| NF-P05 | Decapsulation and KDF cost per piece group (`2.96 µs` Option H1 `KMAC256` baseline, `E93`) measured across declared classical and post-quantum suites, adjusting piece-group defaults (`16 KiB` classical; `4 MiB` PQ scale) where measurements support a better value | CD-07, AS-21; post-quantum-transition.md (`E93`) | Stated; defaults configured, adjusted from measurement |
| NF-P06 | Seekable, order-independent decryption: any piece decrypts from its index alone, with no per-piece expansion and no padding | cryptography.md, Cryptographic Primitives | Stated |
| NF-P07 | Incremental verified-streaming Merkle verification at leaf granularity (`4 KiB` leaves over `cSHAKE256-512` at `419.5 MiB/s` 1-core in `CT-MERKLE-512-4K-V1`, `u64le(i)` leaf index, `u64le(total_len)` in `is_root`, `0`-byte root check) without downloading the remainder | cryptography.md, Cryptographic Primitives; CR-02, EC-02 | Stated |
| NF-P08 | Delivery-verification gas/CPU per mint and transfer measured across declared classical (`Base` Sepolia) and post-quantum (`Chain_PQ` `0x0A` `~0.29–0.57 ms` 3 GHz scalar CPU; `0x03` `ML-DSA-87` `125k` gas, `E89`/`E93`) verifiers | CD-07, RO-03; post-quantum-transition.md (`E89`, `E93`) | Stated; measured per target verifier |
| NF-P09 | The chain family's `PENDING_SETTLEMENT` authorization-decision identifier handled by bounded exponential-backoff wait and retry (`XA-10`) rather than failure, so an install reading state it just wrote does not abort (`Chain_PQ` targets ~2 s BFT finality, `LC05`) | EC-05, XA-10; cryptography.md, Phase 2; post-quantum-transition.md (`LC05`) | Stated |
| NF-P10 | Resource footprint of the daemon on a developer machine: CPU at idle, memory, and bandwidth consumed by seeding and by the background prefetch of ciphertext, which roughly doubles a first run's disk and bandwidth | RO-07, ST-06, PR-11, SI-20 | Stated: the daemon exposes and respects configurable upload bandwidth and idle CPU limits, the prefetch obeys them and the ciphertext quota, the first-run cost is disclosed at install, and the acceptance run records idle footprint on each supported platform identifier |
| NF-P11 | Cold-start time of the daemon after reboot before the package host is serving | RO-08 | Stated: measured and reported in the acceptance run; no threshold |

**Assessment.** The performance model is correctly built around configured defaults and a set of measurements that adjust them. The developer's side of the ledger, the daemon's idle and seeding footprint, is RO-07; it is the cost a developer notices after install latency.

## Reliability

| ID | Requirement | Source | Disposition |
| --- | --- | --- | --- |
| NF-R01 | Long-running operations are durable, restartable, idempotent jobs whose transitions carry owning identifiers preserved in checkpoints, surviving process and machine failure with exactly-once effects or safe compensation | XA-03, FF-03, IC-07 | Stated |
| NF-R02 | The daemon and seed host survive reboot and editor or terminal closure without losing, duplicating, or corrupting durable work | SI-06, SW-03, AS-18 | Stated |
| NF-R03 | Installation, update, repair, and uninstall are checkpointed with rollback to the prior coherent state | SI-08, SI-15, SI-16, SI-17, SI-18 | Stated |
| NF-R04 | Transport and storage failures leave resumable acquisition and seeding jobs without exposing unauthenticated partial data | SW-06 | Stated |
| NF-R05 | The per-attempt state view is a quorum of two of three configured nodes agreeing at a common reference within the freshness bound; one unreachable or stale node does not deny; divergent state at one reference and an over-age view fail closed — quorum and node-health outcomes as owning identifiers preserved in comparisons and fail-closed refusals | XA-06 | Stated, as a decision table |
| NF-R06 | No single operator's unavailability denies reading, transfer, grant, claim, or `Base → Chain_PQ` migration: reads are local; grants under asset-scope suites (escrow suites and pure-PQ `Alternative B`) come from any holder; claims never need the First Finder; `B_freeze` snapshot import preserves offline holders without pre-freeze action | cryptography.md, Intermediary Independence & Launch Chain Policy; CD-05, CD-06, PC-04 | Stated |
| NF-R07 | A reorganized transfer never strands a still-owner: attempts stop at the declared settlement-tier identifier and destruction waits for its `HARD` member | EC-08, LC-04 | Stated |
| NF-R08 | Readiness is an active end-to-end health probe producing a typed readiness-state identifier, not the presence of files or processes | SI-13 | Stated |
| NF-R09 | A lost envelope is recoverable from chain history through any honest full-history node | CD-04, IW-05 | Stated |
| NF-R10 | Data availability of envelopes and proofs: carried in settlement calldata and events, not by a hash of bytes held elsewhere | cryptography.md, Credential Delivery; research notebook Q09 fourth increment | Stated |
| NF-R11 | Availability of the swarm object itself: replication is a constructed factor through retention assignment | MVP Scope, Retention Obligation | Partial. The shape ships; nothing is enforced and no replication factor is set. In the MVP, availability of an ingested asset rests on the project seed host for the core closure and on voluntary seeding for the rest |
| NF-R12 | Backoff bounds and retry limits for the chain family's `PENDING_SETTLEMENT` authorization-decision identifier, discovery, transport, and queued request submission — retry decisions as typed identifiers | XA-10; EC-05, SW-06, PR-10 | Stated: bounded exponential backoff with adapter-advertised ceilings as owning identifiers recorded in the configuration registry, adapter settings admitted before jobs, reads, or lifecycle effects |

**Assessment.** Reliability of the local system is thoroughly specified through durable jobs and checkpointed lifecycle operations. Reliability of the network is where the MVP is honest about its limits: the retention obligation is unenforced, so long-tail availability is voluntary, and the seed host covers only the core closure. This is a stated MVP boundary, not an oversight, and the review records it so it is not mistaken for a guarantee.

## Scalability

| ID | Requirement | Source | Disposition |
| --- | --- | --- | --- |
| NF-SC01 | Credential size is constant across any number of sales; capsule cost is independent of the number of entitlements; issuance is unbounded with no setup-time count | cryptography.md, Credential KEM; research requirements R10 | Stated |
| NF-SC02 | Sidecar and Merkle-tree overhead scale linearly with payload: `CT-MERKLE-512-4K-V1` outboard is a fixed `3.125%` (`1,416 B` `16 KiB`-piece proof; `5,256 B` storage-audit packet); classical capsules add `~0.8–1.4%` at `16 KiB` piece groups, and post-quantum `C12-MP` capsules (`45.6–75.8 KiB`) add `~1.5–1.8%` at `4 MiB` piece groups per live set | cryptography-critical-path.md; post-quantum-transition.md (`E93`, `S41`, `S44`) | Stated and Core-SVP BKZ sized (`E93`); tuned from harness data |
| NF-SC03 | On-chain storage per entitlement is constant per interval (`holder`, suite-tagged recipient keys, one `bytes64` envelope digest — `2` EVM words / `1` native `QRVM` word), while `Chain_PQ` sets `txMaxSize = 1.5 MiB` and `MaxCodeSize = 65,536 B` (`LC02`, `LC03`) to carry `223–676 KiB` QROM `T3` settlements in calldata/events | cryptography.md; post-quantum-transition.md (`S44`, `S45`, `LC02`, `LC03`) | Stated |
| NF-SC04 | Batch reads paginate with an adapter-advertised ceiling, so a thousand-package closure is one traversal | MVP Scope, Entitlement Ledger | Stated |
| NF-SC05 | Deployments may be multi-homed across transports as one object aggregated by typed transport-locator identifiers; discovery aggregates across concurrent discovery-source identifiers | SW-01, SW-02 | Stated |
| NF-SC06 | Relayer cost scales with identities and free mints and is bounded by a global per-window budget and maximum sponsored liability carried as budget or sponsorship state identifiers, with per-identity limits as one layer; `Chain_PQ` free-path `T3` dollar fee ceilings remain held pending live `Chain_PQ` deployment fee parameters (`Q15`) | LC-10, RO-01; cryptography-requirements.md (`Q15`) | Stated; `Base` pool sized from measured gas and `Chain_PQ` ceiling held on live fee data |
| NF-SC07 | Chain throughput and finality: one binding transaction per identity, one settlement per mint or transfer (`~2 s` BFT finality target on `Chain_PQ`, `LC05`), and view-only per-attempt reads | MVP Scope, Gas Relayer; post-quantum-transition.md (`LC05`, `LC07`) | Stated; live network throughput measured on deployment |
| NF-SC08 | Load profile of continuous-decryption content classes | MVP Scope, What the MVP Does and Does Not Exercise | Stated as out of scope; decapsulation time per group is recorded as the baseline |
| NF-SC09 | Plaintext CAS and ciphertext store are sized and retained independently, with quota and eviction-policy identifiers exposed | PR-05, SW-05 | Stated |

**Assessment.** The cryptographic scaling properties are the construction's strengths and are stated exactly. The unbounded quantities are economic rather than technical: relayer cost with adoption and chain capacity on Base. Both resolve with the harness measurements and the dogfood run.

## Maintainability

| ID | Requirement | Source | Disposition |
| --- | --- | --- | --- |
| NF-M01 | Every cryptographic component and external touchpoint is a capability-only adapter family: a factory owning the generic interface, member/value identifiers, `<Family>CollaboratorSet` / `I<Family>Collaborators` visitor bundles (injecting subset-only collaborators without `Option` fields or placeholder generics), and declarations with private concretes beneath it; declaration lookup without construction and composition admission (`declaration.collaborators == B::SET`) precede factory construction and every side effect | cryptography.md, Adapter Composition; docs/agents/standards/code/composition.md & docs/agents/standards/families.md; R15; SI-10, IC-05 | Stated |
| NF-M02 | Three dependency rings with dependencies pointing inward, consumer to provider, with no cycles; the protocol and domain ring depends on no host, chain SDK, wallet, transport, or storage engine | Application Requirements, Composition Boundary | Stated |
| NF-M03 | One Rust implementation of protocol rules, workflows, cryptography, storage, networking, and delivery shared by every surface; TypeScript only where a host imposes it and owning no protocol logic | Application Requirements, Implementation Language and Runtime Policy | Stated |
| NF-M04 | Every requirement identifier maps to a proof-class identifier and a test facility — mock-only members excluded from production proof sets; unit, integration, and end-to-end facilities ship with the repository | XA-07; MVP Scope, Test Facilities | Stated |
| NF-M05 | Immutable compatibility statements (deployment suites) and Option C1 decoupling: changing an incompatible cryptographic component uses sidecar addition or a successor deployment covering every live parameter set, never reinterpreting existing ciphertext | cryptography.md, Adapter Composition; LC-09 | Stated |
| NF-M06 | Versioned configuration registry with schema-aware, reversible migrations under configuration-schema-version identifiers, one canonical declaration for each shared value | IC-04, SI-17 | Stated |
| NF-M07 | Repository authoring discipline: test-first, bottom-up, strict typing, guards at every boundary, `Success | Error` returns, and `< 1,000`-character line hygiene | docs/agents topics (index.md, tdd-ordering.md, line-length.md, workplan-structure.md) | Stated |
| NF-M08 | Specification discipline: every rule classified under its owning statement-class identifier as invariant, defined behavior, required-but-unresolved, or implementation choice; no fact duplicated across authorities | cryptography.md, Statement Classes | Stated |
| NF-M09 | Observability for maintenance: structured logs and traces correlating one request across every subsystem under typed log or trace categories; health states as owning identifiers consistent across surfaces, with configuration, compatibility, health, and telemetry names rendered only at their document boundaries | RO-04, RO-05, IC-08 | Stated |
| NF-M10 | Contract upgradeability: constructor-injected adapters from a governance-controlled registry — the identity, signature-scheme, attestation-source, entitlement-form, delivery-version, verifier-form, and payment-asset values provider-owned identifiers, their composition admitted before constructor binding or proxy changes — immutable once bound, with optional EIP-1967 proxies | cryptography.md, Population Strategy; risk register R-14 | Stated: a single project-held key governs the registry in the MVP, recorded as scaffolding in risk register R-14 |
| NF-M11 | Adapter and suite versioning across releases: how a client treats a deployment hash-card outside its supported set | IC-09 | Stated: a per-release compatibility statement listing the admitted compatibility statements across classical `Base` and post-quantum `Chain_PQ` suites, failing closed naming the statement |
| NF-M12 | Custody adapters upgrade in place: blobs headed by adapter version, wrapping-key identifier, and derivation parameters; a checkpointed migration verified against the on-chain binding and envelope-key registration, custody upgrade admission completed before rewrapping or retiring the old blob | IW-02, IW-04; product requirements, default key custody | Stated |

**Assessment.** Maintainability is where the project has invested most deliberately: capability-only adapters, subset-only collaborator visitor bundles, inward rings, one shared Rust implementation, a proof class per requirement, and an authoring discipline enforced by `docs/agents/`.

## Compliance

| ID | Requirement | Source | Disposition |
| --- | --- | --- | --- |
| NF-C01 | Ingest and launch-stage eligibility: ingest adapters target archives publicly distributed at no charge (`npm` availability), and classical `Base` is strictly restricted to already-public `$0.00` plaintext (plus the public open-source project dogfood package), holding confidential paid catalogs until `Chain_PQ` (`S23`, `S43`) | cryptography.md, Ingest Source Eligibility & Launch Chain Policy; MVP Scope; LC-03; risk register R-01 | Stated |
| NF-C02 | Software license: source-available with a conformance clause making a non-conforming client a violation; per-asset content terms; the project's packages obligating an entitlement for use and a license per copy sold or bundled | MVP Scope, Distribution and Client License; LI-01 | Partial. Required; legal drafting is on the release path |
| NF-C03 | Maintainer privacy in escrow records: no maintainer-derived field published on chain at all; the claim set is established from upstream metadata at verification | MVP Scope, Entitlement Ledger and Escrow Claim; PC-02, PC-04 | Stated |
| NF-C04 | Consumption privacy: entitlement records are public by design for public content; a first run in the default installation-mode identifier publishes the identity's dependency closure as grant requests at once, consented at install, and the cache-only mode identifier leaves no chain footprint; the individual and private-content cases are recorded as open with candidate constructions; private-registry variants are excluded until real admitted members exist, no private-registry adapter shipping before a consumption-privacy answer | cryptography.md, Dependency Graph Privacy; SI-20, PR-10 | Stated as open; onboarding disclosure and cache-only mode in the requirements |
| NF-C05 | Telemetry records no secrets and no identifying data beyond what the ledger publishes | RO-03; success metrics, Data Sources | Stated |
| NF-C06 | Consent: user interaction limited to unavoidable OS permissions, explicit package-manager redirect consent, the request and prefetch consent items as consent-item identifiers with the first-run cost disclosure, custody user presence, recovery confirmation, and funding for the paid proof; a consent trace fails for anything else | SI-19, SI-20 | Stated |
| NF-C07 | Content governance: no takedown; advisories are signed, append-only, and evaluated against a local trust set under advisory or trust disposition identifiers; jurisdictional obligations for gateway and indexer operators carried as jurisdiction identifiers are raised, not answered | cryptography.md, Content Governance | Stated as framed; not implemented in the MVP |
| NF-C08 | Regulatory treatment of priced transferable entitlements and of the paymaster — payment-asset and submission-family member identifiers in compliance records, legal-review names rendered only at document boundaries | LI-02 | Stated: legal review scoped to these, in parallel with the harness, before the transaction flow proof |
| NF-C09 | Export or cryptographic-distribution constraints on shipping a packaged client containing `AES-256`, lattice (`ML-KEM`, `ML-DSA`, `Module-LWE`), and pairing cryptography across every supported platform and jurisdiction identifier | LI-02 | Stated: confirmed during legal review before the transaction flow proof |
| NF-C10 | Accessibility of the desktop application and extension | IC-10 | Stated: platform accessibility baselines for the Tauri surfaces and the extension's webviews, recorded in release evidence |

**Assessment.** Compliance is bounded cleanly: the license (`LI-01`), regulatory review, and `AES-256`/lattice/pairing export confirmation (`LI-02`) sit on the release path and run in parallel with the harness.

## Outcome Alignment

The non-functional requirements serve the three outcomes defined in [success-metrics.md](success-metrics.md):
- *The benefit is felt:* `NF-P01` through `NF-P03` and `NF-P10` govern whether a developer experiences anything beyond faster repeat installs and controlled local resource use.
- *The lifecycle and post-quantum transition are proven:* `NF-S01` through `NF-S06`, `NF-S18` through `NF-S21`, `NF-R06`, and `NF-R07` enforce the settlement, replay, TLS, and `Base → Chain_PQ` migration invariants whose failure would otherwise be silent.
- *The economics and compliance boundaries hold:* `NF-P05`, `NF-P08`, `NF-SC02`, and `NF-SC06` drive empirical sizing, while `NF-C01`, `NF-S05`, and `NF-C07` confine ingest/launch exposure to already-public content without introducing takedown or read-path vetoes. Outcome and KPI records preserve typed requirement, disposition, platform, suite, and outcome identifiers internally and render canonical spellings only at output boundaries.

## Primary KPIs

The [success metrics](success-metrics.md) hold the full KPI set. The non-functional subset that a release is gated on, rendered here as canonical spellings at this output boundary:

| KPI | Requirement served | Target |
| --- | --- | --- |
| Interactive install wall-clock and authorization fraction | NF-P01 | Reported against baseline |
| Zero protected material in telemetry, logs, storage, crash artifacts | NF-S06, NF-C05 | Zero |
| Zero accepted invalid or replayed deliveries/vouchers; zero authorizations under a stale or altered view | NF-S02, NF-S03, NF-S04, NF-S14 | Zero |
| Zero protected side effects from invalid compositions, `<Family>CollaboratorSet` mismatches, or untrusted inputs | NF-S07, NF-M01 | Zero |
| Durable-job recovery at every persisted transition | NF-R01, NF-R02 | Every checkpoint |
| Clean-install, reinstall, repair, and uninstall fidelity across the platform matrix | NF-R03 | Every supported platform |
| Delivery-verification gas/CPU and decapsulation time per group across classical and PQ suites | NF-P05, NF-P08 | Measured and recorded |

## Leading Indicators

- State-read volume and latency per install, the empirical input to `τ_soft` (NF-P01, NF-P04).
- Decapsulation time per group multiplied by groups per package on the dogfood corpus (NF-P05).
- Daemon idle CPU, memory, and upload bandwidth on each platform identifier (NF-P10).
- Bootstrap job completion rate and time after induced termination (NF-R01).
- Requirement-to-proof reconciliation progress against node completion (NF-M04).
- Adapter capability declarations, `<Family>CollaboratorSet` declarations, and provider-owned values present for every implementation before its consumer is authored (NF-M01).

## Lagging Indicators

- Every acceptance scenario passing on clean machines (including `XA-11` TLS 1.3 `0x11ED`/`0x11EC` checks).
- External cryptographic review completed with findings dispositioned (NF-S01, NF-S02).
- License text adopted and content-terms field populated for the project's packages (NF-C02).
- Legal review of priced entitlements, the paymaster, and `AES-256`/lattice/pairing export complete (NF-C08, NF-C09).
- Piece-group size (`16 KiB` classical; `4 MiB` PQ), compatibility-statement identifiers, `τ_soft`, and `τ_wallet` defaults in force recorded in release evidence through declared spellings or wire codes only (NF-P05, NF-P08).

## Measurement Plan

The [success metrics](success-metrics.md) measurement plan applies unchanged: configured defaults, validation harness, acceptance run, dogfood baseline, adopting population. Non-functional additions to that plan:

- **Security proofs run as scenarios, not as audits.** Every `NF-S` row with a requirement identifier is proven by its named integration or end-to-end test run over real declared members (including `X33` replay/hedging, `pq_key_commitment` rotation guards, and `XA-11` TLS 1.3 profiles).
- **Platform and suite matrix.** Reliability and installation requirements are measured across Windows, macOS, and Linux, and cryptographic metrics across declared classical and post-quantum suites, typed by requirement, adapter, platform, suite, and outcome identifier.
- **Footprint capture.** Idle footprint and cold-start time are captured in the same acceptance run on each platform.
- **Compliance checklist.** NF-C02, NF-C08, and NF-C09 are checked as release evidence items with a document reference each, since they have no runtime measurement.
- **Review closure.** External cryptographic review findings are tracked to disposition and recorded in release evidence before the transaction flow proof.

## Risk Signals

The [risk register](risk-register.md) and success metrics carry the full set. Those specific to non-functional properties, each signal's states carried as typed identifiers:

- Authorization fraction of install wall-clock rising (NF-P01).
- Any sensitive field in a telemetry scan (NF-S06).
- Any divergence between the Rust reference and on-chain/native verifiers (`contracts/evm` or `Chain_PQ` `0x09`/`0x0A`) on the harness vector set (NF-S02).
- Any IPC call from an unprivileged principal succeeding beyond a package request or bypassing local presence (NF-S08).
- Any endpoint accepting classical-only ECDHE, `KyberDraft`, or unpinned daemon/relayer keys (NF-S20).
- Host configuration differing from the pre-install snapshot after a failed install (NF-R03).
- Attempts halting on the disagreement outcome more often than one failed node explains (NF-R05).
- Grant fulfilment slowing with the First Finder offline (NF-R06).
- Relayer subsidy consumption rising faster than identity creation (NF-SC06).
- A module consuming an adapter family outside its declared surface or `<Family>CollaboratorSet` (NF-M01).
- Daemon upload bandwidth or idle CPU exceeding the configured limits (NF-P10).

## Guardrails

Non-functional guardrails that block release. They are the same as the success metrics' guardrails, restated against requirement identifiers:

- Install wall-clock and authorization fraction reported against baseline (NF-P01).
- No protected material anywhere it should not be (NF-S06, NF-C05).
- No authorization without a current view; no accepted invalid or replayed delivery or voucher; no signature-byte nullifiers (`X33`) (NF-S02 through NF-S04, NF-S14).
- No confidential paid catalog deployed on classical `Base` prior to `Chain_PQ` + `C12-MP` + `E77`/`E84`, and no `Base` identity/publisher/claim registered without its Day-1 `bytes64` `pq_key_commitment` (NF-S01, NF-S21, NF-C01).
- No side effects from invalid compositions, `<Family>CollaboratorSet` mismatches, or untrusted inputs (NF-S07, NF-M01).
- Consent boundary honored; package-manager configuration restored exactly (NF-C06, NF-R03).
- Free path rate-limited; grant pool not drained (NF-SC06).
- Ciphertext under obligation never evicted by plaintext policy (NF-SC09).
- Foreground install independent of background bootstrap (NF-P03).
- No priced deployment before external cryptographic review and legal/export review (NF-S01, NF-C08, NF-C09); diagnostic or release text never becomes a comparison key or uses `Debug` or `Display` as a name.

## Next Steps

- Write the local package host's threat-model statement for release evidence, its values attached to their owning identifiers (NF-S16).
- Record artifact signing-key custody under its custody-owned identifiers in the release process before the first signed artifact (NF-S11).
- Start legal drafting and `AES-256`/lattice/pairing export review in parallel with the harness (NF-C02, NF-C08, NF-C09).
- Track the `AdapterRegistry` governance key's multi-party replacement path in [risk-register.md](risk-register.md) (`R-14`, NF-M10).
- Carry NF-P10, NF-P11, and NF-S20 (`XA-11`) into the acceptance run's measurement and verification set.

# Additional Content

## Usability and user experience

The document descriptor names usability and the template has no section for it. The sources state it through the consent and installation requirements rather than as a separate property.

| ID | Requirement | Source | Disposition |
| --- | --- | --- | --- |
| NF-U01 | Either entry-point identifier yields a working system with no manual component installation, endpoint entry, or account creation | SI-01, SI-02, SI-19 | Stated |
| NF-U02 | Package-manager redirect is explicit, visible, and reversible under its redirect-scope identifier; a toolchain is never silently rerouted | SI-07; MVP Scope, Package Manager Integration | Stated |
| NF-U03 | One repair operation from any surface restores service without discarding state | SI-16 | Stated |
| NF-U04 | Health and diagnostics carry their owning health-state identifiers and failure messages name a safe recovery-action identifier, consistent across CLI, desktop, extension, and API — internal control-surface state and comparisons typed, surface text rendered only at the output boundary | RO-05, XA-04, IC-08 | Stated |
| NF-U05 | The seeding archive is visible as the user's contribution; the plaintext CAS is private; eviction warns before removing anything not re-authorizable under its holding-kind identifier | SW-07; MVP Scope, Local CAS | Stated |
| NF-U06 | A free package installs without the user holding or knowing about cryptocurrency | MVP Scope, Gas Relayer; RO-01 | Stated |
| NF-U07 | Onboarding offers cache-only mode (`no chain footprint`), presents automatic grant requests and ciphertext prefetch as explicit consent-item identifiers, and discloses that a first run roughly doubles disk and bandwidth and publishes requests on chain | SI-20; MVP Scope, Package Manager Integration | Stated |
| NF-U08 | Recovery and multi-device use never silently create a different principal — principal-rotation outcomes typed identifiers — and expose rotation semantics to the user as rendered output | IW-05 | Stated |

## How to read the dispositions

"Stated" means a source fixes the requirement and its proof; it does not mean the requirement is built or proven. "Partial" and "gap" are findings for the upstream specifications and planning documents, not for the code, and each proposal is worded so that it can be adopted into the Application Requirements as a row with a proof column — stated, partial, and gap preserved as disposition identifiers rather than labels used as keys or comparisons, and disposition spellings rendered only when the review or a specification row is emitted. The review found no non-functional requirement in the sources that conflicts with another; the remaining partial item (`NF-C02` license text) sits on the legal/compliance release path rather than the protocol side.
