<!-- Template: antithesis_risk_register.md -->
# Risk Register

## Overview

Specific identified risks to ChainTorrent's MVP and reconciled post-quantum transition, consolidated from:
- the owner concept record [concept.md](concept.md) (`UC-*`, `US-*`, `CRQ-*`, `PCN-*`, `Constraints`, and all four owner decisions in `Answers to Document Questions`: single-author flat layout at `docs/planning/<output>` with [business-case.md](business-case.md), [business-case-critique.md](business-case-critique.md), and [business-case-revised.md](business-case-revised.md) preserved as-is; [private-projects.md](features/private-projects.md) deferred outside this active MVP planning chain pass; existing planning documents prevailing wherever `concept.md` conflicts with them; and product-owning packages permitted to depend on fixed canonical-format and wrapper-mechanics packages with private vendor types and zero plan-selected implementations);
- the concluded research specifications ([cryptography.md](../research/cryptography.md), [post-quantum-transition.md](../research/post-quantum-transition.md), [PQ Rederivation Summary Conclusion.md](<../research/PQ Rederivation Summary Conclusion.md>), [cryptography-critical-path.md](../research/cryptography-critical-path.md), [blockchain.md](../research/blockchain.md), [license_model.md](../research/license_model.md), [MVP Scope](../research/MVP%20Scope.md), [MVP Application Requirements](../research/MVP%20Application%20Requirements.md), [MVP Execution Trace](../research/MVP%20Execution%20Trace.md), and [root-custody-recovery-ux-conclusion.md](../research/root-custody-recovery-ux-conclusion.md));
- the deferred preservation backlogs ([network-deferred-requirements.md](../research/network-deferred-requirements.md), [application-deferred-requirements.md](../research/application-deferred-requirements.md), and [root-custody-recovery-ux-deferred-requirements.md](../research/root-custody-recovery-ux-deferred-requirements.md));
- the earlier planning chain documents its chain row names: the preserved [business case](business-case.md) (following current owner records, research conclusions, and governance standards wherever a preserved passage is superseded; [authoring.md](../agents/standards/planning/planning-documents/authoring.md)), the validated [feature spec](feature-spec.md), [success metrics](success-metrics.md), and [technical approach](technical-approach.md), and the regenerated [dependency map](dependency-map.md) with its subgroup files; and
- repository engineering and architectural governance ([index.md](../agents/index.md) and [best-practices.md](../agents/standards/best-practices.md), spanning all nine principle groups, thirty-one principle files, and the standards topic sections they cite).

Each risk is one block below with the template's fields; the Notes field of each carries affected components, dependencies, sequencing, guardrails, signals, and open questions, which the document descriptor asks for and the template does not name separately.

Ratings are qualitative. **Impact** is High when the risk would block release, break an invariant, or lose the adopting population; Medium when it would degrade a release-defining metric or require rework across more than one component; Low when it is contained; None when the design leaves no impact to rate. **Likelihood** is High when the sources record the condition as inherent or unmeasured; Medium when it depends on a decision or measurement; Low when the design already forecloses it and only implementation error remains; Undetermined when the sources record no basis for a near-term judgment; Foreclosed by design when the structure leaves no condition to occur. The sources supply no probabilities and none are invented.
Risks retain stable `R-*` identifiers rather than severity ordering; accepted residuals (`R-19`, `R-20`, `R-28`, and `R-29`) are placed last because they are not open.

A summary table is under Additional Content.

---

## Risk
**R-01. Unauthorized public redistribution and irrevocability of ingested packages.** The specification confines ingest adapters to content its rights holder distributes to the public at no charge, and the MVP implements that as public npm availability. npm serves every public package to anyone at no charge regardless of its license, so availability tests that the publisher chose free public distribution, and a user obtains nothing from the swarm they could not already obtain from npm.

What the swarm changes is who distributes and whether it can be withdrawn: First Finders and seeders redistribute to the public without the grant the publisher gave npm, some restrictive licenses forbid redistribution even of freely obtainable bytes, and the swarm is irrevocable by design so a publisher loses the ability to unpublish. The escrow contract also mints a transferable `$0.00` entitlement the publisher never authorized, conferring nothing beyond what npm gave while carrying the content's canonical identity.

## Impact
Medium. No revenue is denied, since npm charged nobody for the download, so the post-claim pricing paradox does not arise for this corpus. The exposure is an objection from a rights holder of a freely distributed package to unauthorized redistribution or to the loss of withdrawal, landing on the ingest path and on seeders. Seeders hold ciphertext they cannot read, which places them closer to a cache than to a public copy.

## Likelihood
Medium. Public npm mirrors and enterprise proxies redistribute the same packages today and are largely uncontested, which is evidence that objections are uncommon; a swarm serving strangers and refusing withdrawal is a different posture from a proxy serving one organization's licensees, which is why the likelihood is not Low.

## Mitigation
The principle is stated in the specification and MVP Scope: free public distribution by the rights holder's own choice, with public npm availability as the implementing test, and the residual named as redistribution and irrevocability rather than denied revenue. The MVP ingests whatever npm serves; a license check at ingest is a later policy decision. Signed, append-only advisory backlinks (`CT-METAREF-V1`, `BS15`, `BS35`) evaluated against a local trust set — with consensus blocklists and alias/`Hash-Card` deletion constitutionally prohibited (`BS26`, `BX14`) — are the specification's mechanism for a publisher's later objection to reach clients without registry mutation.

## Seed Examples
- A vendor publishes a proprietary SDK to npm at no charge under a license that forbids redistribution. A First Finder ingests it and the swarm serves it permanently. Every user could already download it from npm; the vendor's objection is to the redistribution and to being unable to withdraw it, not to lost sales.
- A publisher unpublishes a package from npm for a reason of their own; the swarm continues to serve it and the publisher's only recourse is an advisory.

## Mitigation Plan
- Carry the principle and its residual into onboarding messaging.
- Give a publisher, when the advisory mechanism is built, a visible channel for objection that conforming clients can act on locally, the objection and advisory dispositions carried as owning identifiers.

## Notes
- **Affected components:** `adapter-ingest-npm` as a separate thin adapter package implementing the `ingest-port` family port (`IIngestPort`) — selected by its owning `IngestIdentifier` member, admitted through its settings admission and the 5-phase pre-run DAG fold, and wired solely at the composition root ([placement.md](../agents/standards/structure/boundaries/placement.md), [configuration-intake.md](../agents/standards/families/configuration-intake.md)) — First Finder bootstrap workflow, seed hosts, MVP Scope's ingest section, business case; `CT-METAREF-V1` advisory backlinks in V2.
- **Dependencies:** none technical; a policy decision.
- **Sequencing:** before `concrete-first-finder-stage` authoring.
- **Guardrails:** no First Finder ingest from a source the public cannot retrieve at no charge; eligibility carried as an owning disposition identifier, configured source text admitted only at its boundary, source and refusal identities preserved in First Finder and seed-host records, and advisory output rendered without diagnostic names.
- **Signals:** a rights holder's objection to a specific escrowed asset.
- **Open questions:** none in the MVP.

---

## Risk
**R-02. Measured cryptographic cost makes installs noticeably slower.** Byte, latency, proof, and gas figures come only from measurement. If decapsulation per piece group multiplied by groups per package, plus a state read per attempt, adds a noticeable fraction to a developer's install, the north-star benefit is not felt and the adopting population notices.

## Impact
High. Interactive install wall-clock is the binding constraint every other metric is subordinate to.

## Likelihood
Medium. Classical sidecar overhead (`~0.8–1.4%` at `16 KiB` piece groups) and post-quantum `C12-MP` capsule overhead (`~1.5–1.8%` at `4 MiB` piece groups, `45.6–75.8 KiB` per capsule) are bounded, and `E93` host microbenchmarks establish fast primitive baselines (`419.5 MiB/s` `cSHAKE256-512` 1-core leaf hash, `2.96 µs` `KMAC256`, `~0.29–0.57 ms` 3 GHz scalar CPU for `Chain_PQ` `0x0A` verification), while end-to-end Rust KEM decapsulation and live network state-read latency await `apps/calibration` and dogfood measurement.

## Mitigation
Configure piece-group defaults (`16 KiB` classical baseline; `4 MiB` post-quantum scale), attempt-rule parameters (`τ_soft`, `τ_wallet`), and per-adapter process-boundary deadlines and hedge delays as explicit shipped defaults in hash-card fields and member settings admissions with zero hidden production defaults ([bounded-calls.md](../agents/standards/families/bounded-calls.md), [no-production-defaults.md](../agents/standards/code/types/no-production-defaults.md)).
Measure sizes, timings, and gas/CPU across both classical (`Base` Sepolia) and post-quantum (`C12-MP` + `E77`/`E84` `Chain_PQ` `0x09`/`0x0A`) suites in `apps/calibration` (built as a driving composition root over the application's families and plans, owning zero application transforms or requirements of its own; [placement.md](../agents/standards/structure/boundaries/placement.md)) and the dogfood run, adjusting defaults for subsequent deployments where the data supports a better value.
Enforce strict five-stage hedged `PR-03` source resolution — (1) local plaintext CAS, (2) local ciphertext under a held credential, (3) swarm ciphertext under a held credential, (4) upstream ingest source, and (5) swarm ciphertext under a bounded-wait grant only when the ingest source is unavailable — under cancel-safe deadlines (`FF-02`, `PR-08`) and zero-gas, zero-session-lock paginated 2-of-3 quorum views (`BS36`, `LC-06`, `XA-06`), and have adapters report every port operation and application call in a timestamped span with outcome and setting-named deadline/retry/bound events ([required-instrumentation.md](../agents/standards/code/instrumentation/required-instrumentation.md)) — with durations calculated by whoever reads the collector's timestamps — to tune `τ_soft` (`PCN-LOCAL-DECRYPTION`). Install-once content crosses the attempt boundary rarely, bounding exposure for the package corpus.

## Seed Examples
- On the chosen network, a state view at the declared tier takes long enough that a thousand-package closure, even paginated, adds seconds a developer notices.
- Choosing an overly small piece-group size on a post-quantum deployment inflates `C12-MP` sidecar bytes and decapsulation count.

## Mitigation Plan
- Run `apps/calibration` across declared classical and post-quantum suites, recording capsule, envelope, and proof sizes, decapsulation time, proof times, and verifier gas/CPU against configured defaults (CD-07, AS-21).
- Adjust piece-group defaults where measurements support it, recording measurements and defaults in force in release evidence through canonical spellings or wire codes only.
- Measure whole-command time, authorization fraction, and state-read latency during the dogfood run; tune `τ_soft` and `τ_wallet`.
- Report every adjustment with the data behind it.

## Notes
- **Affected components:** `apps/calibration`, encrypted consumption and cohesive read-path consumption stage (`consumption-stage-port` / `concrete-consumption-stage`, separated from write-path delivery stage), the chain family's settlement and entitlement-state views, deployment hash-card parameters.
- **Dependencies:** `apps/calibration` across declared classical and PQ suites; the dogfood run.
- **Sequencing:** `apps/calibration` and the dogfood run precede the adjustments and release-evidence records that consume their measurements; unrelated work does not wait on either.
- **Guardrails:** none; the measurement drives adjustment (RO-06).
- **Signals:** authorization fraction of install wall-clock rising; the `PENDING_SETTLEMENT` authorization-decision identifier's dwell time rising; repeated setting-named elapsed-deadline or transient-retry structured events reported by adapters ([required-instrumentation.md](../agents/standards/code/instrumentation/required-instrumentation.md)).
- **Open questions:** measured paginated 2-of-3 quorum batch-read latency (`ct_getProof` and `evaluateAuthorizationBatch`) on `Base` and `Chain_PQ`.

---

## Risk
**R-03. Delivery is not proof-secure, or an on-chain / native verifier diverges from the Rust reference.** Both the classical (`C11` + `SchnorrFs`) and post-quantum (`C12-MP` + `MlweEnvelope` + `Lnp22Ve` `E77`+`E84`) compositions have full derivations and blind second-agent re-derivations agreeing within `< 5.1%` (`E94`), rather than an external third-party audit, and the Rust reference verifiers must match both the Solidity `Base` verifier (`contracts/evm`) and the native `Chain_PQ` `0x09`/`0x0A` precompile verifiers (`contracts/pq`) bit for bit.

## Impact
High. Delivery soundness prevents a seller being paid without delivering a valid, resalable credential (`R09`) and prevents an envelope for one entitlement being recorded against another; a verifier flaw or relaxation (`X29`) silently breaks the settlement boundary.

## Likelihood
Low for the mathematics (`S24` and `S35`–`S39` proved in the QROM and independently confirmed in `E94`); Medium for implementation, where canonical field encodings, `p, q_2 ≡ 5 mod 8` 7-layer NTT / radix-`2^{18}` `uint64` arithmetic, `E84` round-prefixed 512-bit Fiat–Shamir chains, subgroup checks, and `T1` short-key PoP (`0x09`) are exact failure points.

## Mitigation
External cryptographic review before any priced deployment; cohesive `dyn`-compatible `kem-port`, `envelope-port`, and `proof-port` family port packages over closed bounded form descriptors and versioned canonical product encodings (`boundary-wrappers`, `canonical-codec`, `protocol-products`) with shared algebraic traits isolated in plan-selectable algebraic-capability packages (`pairing-capability`, `pairing-protocol-capability`, `hash-to-scalar-capability` with `cshake256_scalar` wide reduction for `Chain_PQ` `Alternative D` and classical `Base` `keccak256_scalar`, and `lattice-capability`) strictly below concretes and adapters ([placement.md](../agents/standards/structure/boundaries/placement.md), [family-and-capability.md](../agents/standards/families/family-and-capability.md), [cohesive-traits.md](../agents/standards/families/cohesive-traits.md)).
Each plan-selectable algebraic instantiation (`concrete-kem-c12-mp-*`, `concrete-envelope-mlwe-*`, `concrete-proof-lnp22-ve-*`, `concrete-kem-bb1-*`, `concrete-envelope-elgamal-*`, `concrete-proof-schnorr-*`, plus `Alternative D` concretes) lives in its own separate thin concrete package wired solely at composition roots via exhaustive closed-set `match` arms ([further-member.md](../agents/standards/families/further-member.md), [closed-set-matches.md](../agents/standards/code/types/closed-set-matches.md)).
Automated constant and wire-coded vector generation from the Rust reference; explicit checked-overflow integer arithmetic ([integer-arithmetic.md](../agents/standards/code/types/integer-arithmetic.md)); reusable `test-support` contract runners, derangement-probed `Covers:` proofs, and coverage-guided fuzz targets over receipt decoders seeded from malformed-encoding generators with shrinking and persisted regression replay ([contract-tests.md](../agents/standards/testing/scopes/integration/contract-tests.md), [fuzz.md](../agents/standards/testing/scopes/fuzz.md)); and bit-for-bit cross-verification against both `contracts/evm` (private to `adapter-chain-base`, `BLS12-381`/`BN254`) and `Chain_PQ` `0x09`/`0x0A` plus conjunctive-only `0x10`–`0x19` `Alternative D` precompiles (`0x01`/`0x07` disabled from genesis, `BS29`, `contracts/pq` private to `adapter-chain-pq`), mutating every statement field, round chain, and response (CR-08–CR-10, CD-03, AS-13).

## Seed Examples
- The `BN254` batched pairing-product check is implemented unweighted rather than hash-weighted, letting a crafted proof pass.
- An `Lnp22Ve` implementation omits one round index in `E84`'s 512-bit hash chain `h_i = H(i - 1, h_{i-1}, a_i)` or uses relaxed `c_bar ≠ 1` (`X29`), stranding secondary resales (`R09`).
- A buyer registers a malformed `Module-LWE` key without `0x09` `ctMlwePopVerify` or an off-subgroup `G2` key on `BLS12-381`.
- Two pairing libraries encode the same target-group element to different bytes (`CR-10`), or Rust and `0x0A` disagree on `I_ν` `a_head` mod-`p` centering.

## Mitigation Plan
- Implement Rust reference verifiers first and generate constants and wire-coded test vectors for `contracts/evm` and `Chain_PQ` `0x09`/`0x0A`.
- Enforce exact target-group encoding vectors (`CR-10`) on pairing concretes and Core-SVP BKZ / exact-norm vectors (`E93`, `CR-08`, `CR-09`) on `C12-MP` and `Lnp22Ve`.
- Run mutation and replay suites over every statement field, round commitment, and PoP check across all declared concretes.
- Commission external cryptographic review in parallel with `apps/calibration` and gate priced deployments on its disposition.

## Notes
- **Affected components:** `kem-port`, `envelope-port`, and `proof-port` family port packages and their per-instantiation thin concrete packages; `pairing-capability`, `pairing-protocol-capability`, `hash-to-scalar-capability` (`cshake256_scalar` and `keccak256_scalar`), and `lattice-capability` algebraic-capability packages below concretes/adapters; `adapter-chain-base` (privately owning `contracts/evm`); `Chain_PQ` `0x09`/`0x0A`/conjunctive `0x10`–`0x19` & `adapter-chain-pq` (privately owning `contracts/pq`); and the `apps/calibration` driving composition root ([placement.md](../agents/standards/structure/boundaries/placement.md)).
- **Dependencies:** declared classical and post-quantum verifier forms.
- **Sequencing:** `apps/calibration`; chain-adapter contract deployments; external review before Transaction Flow Proof.
- **Guardrails:** zero accepted invalid deliveries; zero Rust-vs-chain verifier divergences.
- **Signals:** any vector divergence between Rust and `contracts/evm` or `Chain_PQ` `0x09`/`0x0A`.
- **Open questions:** external reviewer selection and lead time.

---

## Risk
**R-04. Execution breadth across platforms and `Chain_PQ`, and the strict completion boundary.** Every operational requirement carries a boundary-crossing proof, every acceptance scenario (`AS-01`–`AS-30`) runs packaged on clean Windows, macOS, and Linux machines without developer toolchains (`XA-05`, `XA-07`), spanning four control surfaces, signed installation and service lifecycle across all thirteen injected OS, process-boundary, and platform-boundary family ports (`lifecycle-port`, `credential-store-port`, `firewall-port` controls, `filesystem-port`, `clock-port`, `entropy-port`, durable `idempotency-store-port`, `storage-port`, at-rest `at-rest-cipher-port`, driven `operator-escalation-port` channel, `platform-paths-port`, `artifact-verifier-port`, and `ipc-port`), three services, `apps/calibration`, and story-based end-to-end tests, with no timeline or budget set against them.
It also spans two chain stages ([blockchain.md](../research/blockchain.md)): `contracts/evm` privately inside `adapter-chain-base` on `Base`, plus `theQRL/go-qrl` `QRVM`-modeled first-party `Chain_PQ` (`64 B` addresses, `512`-bit words, `CSHAKE256_512`, `0x03` `ML-DSA-87`, `0x06` `shake256hash`, `0x08`–`0x0B`, V2+ `0x0C` `pqStarkVerify` seam, `0x0D` `sha512hash`, `0x0E` `ctRandaoBeacon` + bounded system `EndBlock` hooks, conjunctive-only `0x10`–`0x19` `Alternative D` pairing precompiles with standalone classical `0x01`/`0x07` disabled from genesis, and pre-work disposition of inherited `0x02`/`0x04`/`0x05` utility precompiles).
`Chain_PQ` further requires single-slot `CometBFT` `ABCI 2.0` `~1.5–2.0 s` `HARD` finality under non-PoW/non-PoS `IValidatorPowerAdapter` Era-1 PoA across `N >= 21` operators with `< 1/3` power each, 3D vector metering `[exec_gas, transient_witness_bytes, archive_bytes]` + `StateSlotQuota`, segregated permanent `tx_envelope_root_64B` `E_n` archive vs. post-`HARD` prunable `witness_root_64B` `π` proofs, native `LC07` sponsorship, `contracts/pq` privately inside `adapter-chain-pq`, and `B_freeze` migration.

## Impact
High. Delivery risk, not design risk: publishing, claims, Transaction Flow Proof, and `Chain_PQ` network engineering sit late in the graph, and the completion boundary forbids mocked adapters, off-chain-only verifiers, and manually prepared machines as completion evidence.

## Likelihood
High. The breadth is a fact of the requirements and no schedule or team exists to set against it.

## Mitigation
Producer-first, test-first, bottom-up sequencing across the three-ring hexagonal package boundary ([feature-spec.md](feature-spec.md), [technical-approach.md](technical-approach.md), [placement.md](../agents/standards/structure/boundaries/placement.md), [tdd-ordering.md](../agents/standards/structure/tdd-ordering.md)): fixed canonical-format `canonical-codec` (`alloy-*` private, excluded from Ring 2b workflow orchestrators), upstream shared-product `boundary-wrappers` (`zeroize`/`tiny-keccak` private) and `protocol-products`,
shared workspace test-support `telemetry-capture` (`packages/telemetry-capture`, `telemetry-capture/capture`, zero workspace dependencies, exported behind `feature = "test-support"`, declared strictly in `[dev-dependencies]` or optional `test-support` with zero production consumers, built directly on lockfile-pinned `tracing` `0.1.45` with zero local subscribers or capture harnesses for deterministic parallel Rust instrumentation assertions `RO-04`, `RO-05`, `XA-07`; [telemetry-capture.md](../agents/standards/testing/tests/telemetry-capture.md)),
and plan-selectable algebraic-capability packages (`pairing-capability`, `pairing-protocol-capability`, `hash-to-scalar-capability`, `lattice-capability` strictly below concretes/adapters) precede cohesive family port packages, Ring 2b workflow orchestrators, and separate thin concrete/adapter packages wired solely at composition roots after 5-phase pre-run DAG fold admission ([composition-root-lifecycle.md](../agents/standards/code/dependency-injection/composition-root-lifecycle.md)).
Plan unbuilt work directly in plan-only packages, plan-only flat node folders, and executable module documentation (`Requirements:` tags with `@vN`, folder module-path cross-references, branch contracts, and declarative rationale, retiring separate markdown workplans; [workplan-structure.md](../agents/standards/structure/workplan-structure.md), [executable-spec.md](../agents/standards/structure/workplan-structure/executable-spec.md)), decouple the `$0.00` public-plaintext `Base` launch path (anchored from Day 1 with `bytes64` `pq_key_commitment`, `PCN-PHASED-CHAIN-ROLLOUT`) from the parallel `Chain_PQ` track (`LC09`, `R11`, `R13`: zero pre-`B_freeze` offline-holder action, auto-refunding undelivered `Base` locks, zero swarm ciphertext re-encryption), and keep [private-projects.md](features/private-projects.md) ([concept.md](concept.md)), V2+ items, and Layer-2/Layer-3 backlogs (`UN-01`–`UN-05.5`, `UA-01`–`UA-08.3`) strictly deferred.

## Seed Examples
- Platform-specific service lifecycle on one supported OS consumes the effort planned for credential delivery.
- The license text waits on legal drafting while engineering completes, holding release.

## Mitigation Plan
- Execute in dependency-ordered producer stages (`interface → builders → tests → conformance checks/guards & implementation`; [tdd-ordering.md](../agents/standards/structure/tdd-ordering.md), [technical-approach.md, Sequencing](technical-approach.md#sequencing)), staffing cross-platform packaging and `Chain_PQ` VM engineering in parallel with protocol workflows while reusing verified third-party packages without reimplementation under zero-advisory lockfile gates ([third-party-capabilities.md](../agents/standards/families/third-party-capabilities.md)).
- Define the demonstrable milestone with its own north-star and install wall-clock measurement.
- Calibrate team sizing and schedule estimates from initial foundation, family-port, primary cryptographic-concrete, and `apps/calibration` node-folder velocity.

## Notes
- **Affected components:** all.
- **Dependencies:** drafting-gated selections (`R-09`) and `Chain_PQ` engineering (`R-26`).
- **Sequencing:** throughout.
- **Guardrails:** completion boundary as written; no test-only bypass; zero local `tracing::Subscriber` or capture harness outside `telemetry-capture/capture` ([telemetry-capture.md](../agents/standards/testing/tests/telemetry-capture.md)).
- **Signals:** requirement-to-proof reconciliation lagging implementation progress.
- **Open questions:** timeline and funding.

---

## Risk
**R-05. Beachhead value proposition is parity with existing tools.** Cross-project reuse, the north-star benefit, is already available from pnpm's content-addressable store; outage insulation is available to enterprises from private proxies. The protocol's distinguishing property, transferable irrevocable entitlements, is invisible at $0.00 on permissively licensed content.

## Impact
High. If the individual developer feels no benefit beyond what they have, the adopting population does not adopt and nothing downstream follows.

## Likelihood
Medium. The long-tail outage-survival benefit and network accumulation are real and no substitute offers them, but they depend on adoption having happened.

## Mitigation
Lead the developer value proposition with what substitutes cannot do: the swarm holds what anyone fetched, not what one machine fetched. Use the build-platform superseeder mechanism as the adoption engine. Present supply-chain benefits, on-chain provenance and advisories that follow content across re-encryptions via the universal `CT-MERKLE-512-4K-V1` `asset_root`, as first-class. Measure the north star on the dogfood population before release so the claim is evidenced.

## Seed Examples
- A developer already on pnpm installs ChainTorrent, sees identical reuse, notices a daemon and a seeding archive, and removes it.
- A registry operator ships a native peer cache and captures the outage benefit.

## Mitigation Plan
- Lead the beachhead argument with what substitutes cannot do.
- Describe the cold-start dynamics: seed host for the core closure, build platforms as superseeders, long tail by accumulation.
- Instrument and report north-star and remote-encrypted-hit rate from the dogfood run.

## Notes
- **Affected components:** business case, onboarding messaging, seed host, discovery.
- **Dependencies:** none technical.
- **Sequencing:** before release; messaging before the demonstrable milestone.
- **Guardrails:** none; a market risk.
- **Signals:** north star flat against baseline; uninstall rate.
- **Open questions:** whether build platforms will in fact superseed without being asked.

---

## Risk
**R-06. Consumption privacy for the adopting population.** Every entitlement is a public on-chain record binding an identity to an asset, a first run in the default mode publishes the identity's whole dependency closure as grant requests at once rather than as it is used, and per-attempt state reads form a traffic stream to whichever node serves them. The specification's argument that public consumption is a benefit concerns organizations concealing inherited risk; it says a solo participant's install history is a behavioral profile and that pseudonymity only partially helps.

## Impact
High for adoption; Medium for the protocol. Individual developers are the MVP's adopting population and the population the argument excludes. Disclosure of their install history at onboarding may be a reason not to adopt.

## Likelihood
High. The condition is inherent in the design for public content and the MVP ships no privacy construction.

## Mitigation
State the exposure at onboarding, where the request and prefetch behaviors are consent items (`SI-19`) and the cache-only member of the installation-mode identifier (`PCN-CACHE-ONLY-MODE`, `SI-20`, `AS-30` — creating no chain identity, registering no request, prefetching nothing, and emitting zero chain, relayer, or swarm traffic) exists for a user who wants only the local cache and the registry; default, cache-only, own-node, and configured-RPC selections carry their owning member or mode identifiers with settings admitted before the 5-phase pre-run DAG fold ([configuration-intake.md](../agents/standards/families/configuration-intake.md)).
Read state from the client's own node where it can, which discloses nothing through the read path. Keep revocable private repositories/folders ([private-projects.md](features/private-projects.md), [concept.md](concept.md)) and private-registry adapters deferred outside this active MVP pass behind protected Layer-1/Layer-2 seams (`BS09`, `BS36`, `UN-04`, keeping base-ledger scarcity publicly auditable `BX03`), and gate any future private-registry member through 5-phase pre-run DAG fold admission before non-service-reading construction or any identity, request, or read side effect.

## Seed Examples
- A developer's identity is linked to a real name by one transaction; their entire install history, with timing, is retroactively public.
- A configured RPC provider logs a client's state-read stream and reconstructs its dependency set in real time.

## Mitigation Plan
- Carry the exposure in onboarding consent text, with consent, `PCN-CACHE-ONLY-MODE`, and read-path choices recorded as identifiers (`SI-19`, `SI-20`, `AS-30`).
- Prefer own-node state reads in the default configuration where a light client is available.
- Keep the candidate constructions — unlinkably sponsored ephemeral per-asset 64-byte principals, PQ-ZK-provable `CT-JMT-512` `Entitlement` leaves (`0x0C` `pqStarkVerify`/`LNP22`), blinded/PIR reads, `Dandelion++` relay, and aggregate settlement — recorded as open V2 Layer-2/Layer-3 overlay directions in [cryptography.md](../research/cryptography.md) (`Dependency Graph Privacy`), [blockchain.md](../research/blockchain.md) (`BS09`, `BS36`), and [network-deferred-requirements.md](../research/network-deferred-requirements.md) (`UN-04`).

## Notes
- **Affected components:** entitlement contract, `chain-port` entitlement-state views, onboarding, documentation.
- **Dependencies:** the auditability-versus-privacy tension, unresolved.
- **Sequencing:** consent text before release; constructions post-MVP.
- **Guardrails:** telemetry records no identifying data beyond what the ledger publishes.
- **Signals:** adoption objections citing privacy.
- **Open questions:** which side of the tension a resolution sacrifices.

---

## Risk
**R-07. The daemon and registry redirect are a supply-chain attack surface.** A local registry endpoint on every developer machine, redirecting the package manager, is precisely the component an attacker would want.
The protocol's own distribution channel, signed artifacts and updates, is a second surface, alongside hostile manifests, hash-cards, or sidecars probing credentials or overflowing geometry (`EC-01`, `CR-06`), incompatible adapter or out-of-release suite compositions triggering premature side effects (`SI-10`, `IC-05`, `IC-09`), competing or mismatched alias entries (`PR-02`, `DEPLOYMENT_DEAD`), or local package-host resolution/lockfile drift (`PR-01`, `PR-09`).

## Impact
High. A compromised daemon can serve arbitrary tarballs to every project on the machine; a compromised update channel can do so to every machine.

## Likelihood
Medium. The Application Requirements address it: authenticated artifacts and updates, least-privilege authenticated local API, untrusted-until-validated inputs, verified content addressing before anything is served. Residual risk is implementation error and key management for signing.

## Mitigation
Artifact and update authentication under the `artifact-verifier-port` family's scheme identifier (`SI-04`, `IC-02`, `SI-17`, `XA-08`); plaintext served only after verification against the universal 64-byte `CT-MERKLE-512-4K-V1` `asset_root` or verified upstream attestation (`PR-04`, `EC-07`, `FF-01`); least-authority adapter handles constructed per holder's declared resources, paths, namespaces, and operations with narrow `deps` (so `adapter-package-host-npm` holds only the storage and CAS handles its loopback package-host implementation requires, with zero custody, signing, or settings-mutation handles; [least-authority.md](../agents/standards/code/dependency-injection/least-authority.md), [standalone-signature.md](../agents/standards/code/composition/standalone-signature.md)).
Authenticated IPC requires OS-mediated interactive local-presence confirmation on a daemon-owned surface (`LAContext`, Windows Hello / Secure Desktop CredUI, Linux `Polkit`, or login-session headless `pkttyagent`/PAM) for transfer, key export, restore, rotation, pairing, settings mutation, and binding changes (`XA-02`, separated cleanly from `SC 3.3.8` passphrase entry; [root-custody-recovery-ux-conclusion.md](../research/root-custody-recovery-ux-conclusion.md)), backed by a documented supply-chain threat model (`XA-09`, with the non-elevated Windows `scheduled-task` same-integrity memory residual accepted in `R-29`).
Pre-parse outside-fed size ceilings (`ConfigurationRefusal`/`ValueRefusal`, [bounded-calls.md](../agents/standards/families/bounded-calls.md)), including `.ctrecovery.json` `<= 32_768` B / JSON depth `<= 4` / bounded `Argon2id` intake (`m in 19_456..=262_144`, `m*t <= 1_048_576`, mitigating `CVE-2026-115837`); and `RFC 10024` `0x11ED`/`0x11EC` TLS 1.3 rejecting `0-RTT` state-mutating replay (`Q17h`) with `FIPS 203` §7.2 `ek` validation and pinned pure `ML-DSA-87` daemon/relayer channels (`XA-11`).
Run coverage-guided fuzzing over every untrusted intake surface — including `IW-05`'s 2 recovery-bundle targets (`fuzz_recovery_bundle_parse_and_admit`, `fuzz_recovery_bundle_decrypt_framing`) — seeded from owning malformed-encoding generators with shrinking and persisted unit-test regression replay (`XA-01`, `CR-06`; [fuzz.md](../agents/standards/testing/scopes/fuzz.md)).
5-phase pre-run composition-root admission (`ConfigurationRefusal`, cycle `CompositionRefusal`, settings admissions, `ServiceDeclarationRefusal`, and DAG fold `CompositionRefusal`, refusing incompatible pairs or out-of-release hash-card suites before non-service-reading construction or side effects; `SI-10`, `IC-05`, `IC-09`, `AS-17`; [composition-root-lifecycle.md](../agents/standards/code/dependency-injection/composition-root-lifecycle.md)) and pre-decapsulation receipt decoding on cohesive sidecar stage (`sidecar-stage-port` / `concrete-sidecar-stage`) authenticating deployment record, hash-card, checked-overflow manifest/counter bounds, and `bytes64` sidecar root before any credential is touched (`EC-01`, `CR-06`, proven via chain and custody `test-support` port substitutes).
Client-evidence alias selection (`PR-02`, failing closed naming competing roots and isolating `DEPLOYMENT_DEAD` root mismatches as further append-only alias entries without rebinding or removing aliases; `PR-10`, `PC-02`, `BX14`) with stateless packuments and upstream resolved-graph/portable-lockfile parity (`PR-01`, `PR-09`);
strict third-party dependency admission enforcing license compatibility, zero published advisories over the committed lockfile (`cargo audit` / `cargo deny` — including the single new `IW-05` workspace crate, RustCrypto `argon2` — and `npm audit` / `pnpm audit`, `NF-M13`), un-yanked/maintained status, minimal features, and lockfile pinning ([third-party-capabilities.md](../agents/standards/families/third-party-capabilities.md), [once-after-edits.md](../agents/process/proof/linting-proof/once-after-edits.md)); and explicit, visible, reversible redirect (`SI-07`).

## Seed Examples
- A malicious local process calls the daemon's IPC and obtains a decrypted credential or administrative authority.
- A tampered update artifact with valid-looking metadata replaces the working daemon.

## Mitigation Plan
- Signing-key custody and rotation for artifacts as part of the release process (`XA-08`).
- IPC authentication, least-authority handle scoping, and capability separation carried as IPC member, principal, and capability identifiers, tested from untrusted local users and project scripts (`XA-02`).
- Enforce pre-parse size ceilings and run coverage-guided fuzz targets over every receipt decoder, plan intake, member settings admission, and validating guard seeded from malformed-encoding generators, shrinking and replaying persisted regressions while surfacing typed two-arm errors intact ([fuzz.md](../agents/standards/testing/scopes/fuzz.md), [surfaced-never-altered.md](../agents/standards/code/errors-and-returns/surfaced-never-altered.md)).
- Gate every build manifest and lockfile on zero-advisory `cargo audit` / `npm audit` / `pnpm audit` and dependency-admission checks ([third-party-capabilities.md](../agents/standards/families/third-party-capabilities.md)).
- Security review of the daemon alongside the cryptographic review.

## Notes
- **Affected components:** installer, daemon, `concrete-resolution-stage`, cohesive pre-decapsulation sidecar stage (`sidecar-stage-port` / `concrete-sidecar-stage`), IPC, update mechanism, package host (`adapter-package-host-npm`).
- **Dependencies:** platform credential stores for signing verification.
- **Sequencing:** across swarm/storage adapter, chain-adapter, `apps/daemon`, and `adapter-package-host-npm` authoring.
- **Guardrails:** no protected side effects, non-service-reading member construction, or credential exercise from untrusted input, invalid/out-of-release compositions (`SI-10`, `IC-05`, `IC-09`, `AS-17`), or unauthenticated manifests/sidecars (`EC-01`, `CR-06`); resolved-graph and portable-lockfile parity with upstream (`PR-01`, `PR-09`); no unauthenticated artifact executed.
- **Signals:** any IPC call from a principal whose capability identifiers do not cover it succeeding beyond package requests; lockfile or resolved-graph divergence from upstream (`PR-01`) or `DEPLOYMENT_DEAD` alias mismatches (`PR-10`); relevant 5-phase composition and sidecar stage admission completing before artifact execution, redirect, credential exercise, or protected IPC effects.
- **Open questions:** none; XA-08 fixes signing-key custody and rotation.

---

## Risk
**R-08. Free-path abuse and subsidy exhaustion.** Every free mint verifies a proof on chain at relayer expense, every new identity costs a binding transaction, and payment locks can be opened and abandoned. The subsidy is unfunded, unsized, and scales with adoption.

## Impact
Medium. Exhaustion stops free onboarding, which is the MVP's only onboarding; griefing ties up buyers' funds briefly.

## Likelihood
Medium for cost growth with adoption on `Base` (where L2 execution is cheap and L1 calldata dominates) and on `Chain_PQ` (where `0x0A` CPU is `~0.29–0.57 ms` while `223–676 KiB` QROM `T3` dollar fee ceilings remain held pending live `Chain_PQ` fee parameters under `Q15`); Medium for deliberate abuse.

## Mitigation
Global per-window expenditure budgets and maximum sponsored liabilities alongside per-identity rate limits sized to a realistic dependency closure, evaluated with explicit checked-overflow integer arithmetic (`LC-10`, `RO-01`, `AS-27`; [integer-arithmetic.md](../agents/standards/code/types/integer-arithmetic.md)); short published lock expiries with auto-refund; explicit typed sponsorship failure states that queue requests locally and never produce false authorization; two-stage `< 150 µs` `Chain_PQ` mempool ingress validation (`BS22`); and per-install relayer gas / `QuotaAllowance` events reported by adapters (`RO-03`; [required-instrumentation.md](../agents/standards/code/instrumentation/required-instrumentation.md)).
Sponsorship (`ERC-4337` / relayer on `Base`; native `LC07` `Sponsorship Envelope`s and Era-1 `QuotaAllowance`s under 3D vector metering `[exec_gas, transient_witness_bytes, archive_bytes]` + `StateSlotQuota` on `Chain_PQ`, `BS06`, `BS07`, `BS38`) is named as scaffolding to be replaced, and `Chain_PQ` vector-fee constants, `StateSlotQuota` deletion-rebate ratios, and free-path `T3` dollar fee ceilings are held until empirical validator benchmarks exist (`Q15`).

## Seed Examples
- Many fresh identities flood free mints for one package; each mint costs a precompile verification.
- A buyer opens locks against many listings and lets them lapse.

## Mitigation Plan
- Size the grant pool from measured gas per mint and per binding after `apps/calibration` and the dogfood run.
- Set rate-limit policy as a relayer parameter, not a contract constant, the rate-limit decisions typed.
- Record the owner decision on what replaces the subsidy and when free onboarding ends in the owner record and downstream revisable planning documents (leaving the preserved business-case documents unchanged per [authoring.md](../agents/standards/planning/planning-documents/authoring.md)).

## Notes
- **Affected components:** relayer, entitlement contract, lock logic.
- **Dependencies:** launch network for gas; ERC-4337 support.
- **Sequencing:** `apps/relayer` authoring, entering on the chain and submission families.
- **Guardrails:** grant pool not drained by a flood.
- **Signals:** subsidy consumption rising faster than identity creation.
- **Open questions:** pool funding source and size; replacement path.

---

## Risk
**R-09. Drafting-gated and pre-work-gated selections delay folder authoring.** Two open gates remain: final drafting of the non-OSI bespoke source-available commercial license, the separate commercial patent and protocol conformance license (with registration-backed accountable distributor identity), redistribution/contribution/enforcement terms, and per-asset `contentTerms` wording (`LI-01`, [license_model.md](../research/license_model.md)); and the pre-work disposition of inherited native `Chain_PQ` `QRVM` low-address utility precompiles (`0x02` `sha256`, `0x04` `identity`, `0x05` `modexp`, distinct from disabled classical authority slots `0x01` and `0x07`; [blockchain.md, Open Problems](../research/blockchain.md#open-problems)).
The third formerly open gate — fresh-profile `root` custody recovery UX (`IW-05`) — is **closed** by [root-custody-recovery-ux-conclusion.md](../research/root-custody-recovery-ux-conclusion.md), settling the pure symmetric + PQ-native `.ctrecovery.json` (`v1`) workflow inside `apps/daemon` + `concrete-identity-stage` above committed `ICustodyPort::invoke` with zero `custody-port` or Milestone `#16a` (`adapter-custody-keyring`) API churn (`R-PORT-COMPAT`), leaving only implementation-time admission and conformance checks.

## Impact
Medium. The license (`LI-01`) gates Transaction Flow Proof and release rather than early packages; the `0x02`/`0x04`/`0x05` utility-precompile disposition gates freezing the `Chain_PQ` precompile table and compiling `Chain_PQ` contract libraries or adapters targeting those slots; and the closed `IW-05` gate no longer blocks identity/custody authoring.

## Likelihood
Medium. Each remaining open selection has a clear owner and build-stage gate.

## Mitigation
Treat drafting of the source-available and commercial patent/protocol conformance licenses plus `contentTerms` wording (`LI-01`, [license_model.md](../research/license_model.md)) and `LI-02` legal/export review as prerequisites for Transaction Flow Proof and release, and resolve the `0x02`/`0x04`/`0x05` utility-precompile disposition before freezing the `Chain_PQ` precompile table.
For the closed `IW-05` gate ([root-custody-recovery-ux-conclusion.md](../research/root-custody-recovery-ux-conclusion.md)), enforce implementation-time admission of RustCrypto `argon2` (`NF-M13` `cargo audit`/`cargo deny` SemVer check + `apps/calibration` cross-host `Argon2id` latency calibration), the 2 `XA-01` recovery-bundle fuzz targets (`fuzz_recovery_bundle_parse_and_admit`, `fuzz_recovery_bundle_decrypt_framing`), and per-OS `IC-10` WCAG 2.2 AA & `Polkit` CI checks.
Also enforce the 4 non-breaking `E-UX-05` conformance checks (`adapter-custody-keyring` enforcing `DeviceRole::Root` + `XA-02` on `ReadCustodiedMaterial` `9_u8`; `concrete-identity-stage` batching `> 256` overflow envelopes via `PersistEntitlementEnvelope` `4_u8`; `apps/daemon` arming `XA-02` presence nonce TTL immediately before custody read/write; `apps/cli` framing headless TTY/fd passphrases in `SecretWrapper` local `ipc-port` messages), with accepted residuals tracked in `R-29`.

## Seed Examples
- Final license and per-asset `contentTerms` wording (`LI-01`) slips past `apps/calibration` completion, holding priced Transaction Flow Proof and release.
- Contract library compilation on `Chain_PQ` assumes `0x02`/`0x04`/`0x05` 256-bit EVM gas/word behavior before their 512-bit `QRVM` disposition is recorded.

## Mitigation Plan
- Start license drafting and `LI-02` legal/export review in parallel with `apps/calibration`.
- Disposition inherited `QRVM` utility precompiles `0x02`, `0x04`, and `0x05` before freezing the `Chain_PQ` precompile table ([blockchain.md, Open Problems](../research/blockchain.md#open-problems)).
- Execute the closed `IW-05` gate's implementation-time checks at admission: RustCrypto `argon2` `NF-M13` audit and `apps/calibration` latency calibration, both `XA-01` recovery-bundle fuzz targets, all 4 `E-UX-05` conformance checks, and per-OS `IC-10`/`Polkit` CI audits.

## Notes
- **Affected components:** licensing, `Chain_PQ` `QRVM` precompile table & `adapter-chain-pq` (`contracts/pq`); closed `IW-05` implementation checks in `concrete-identity-stage`, `apps/daemon`, `adapter-custody-keyring` (zero Milestone `#16a` API churn), `apps/cli`, and `apps/calibration`.
- **Dependencies:** legal drafting; `Chain_PQ` VM precompile disposition (`IW-05` custody recovery UX closed by [root-custody-recovery-ux-conclusion.md](../research/root-custody-recovery-ux-conclusion.md)).
- **Sequencing:** before the build stage that depends on each open gate.
- **Guardrails:** no plan-only package or flat node folder's executable module documentation authored against an unrecorded decision (halting under [discovery-halt.md](../agents/process/turn/discovery-halt.md) rather than inventing values, with separate markdown workplans retired; [workplan-structure.md](../agents/standards/structure/workplan-structure.md), [executable-spec.md](../agents/standards/structure/workplan-structure/executable-spec.md)), and no consumer built before its owning shared-product, algebraic-capability, or family port package exists in permanent bottom-up dependency order ([tdd-ordering.md](../agents/standards/structure/tdd-ordering.md), [placement.md](../agents/standards/structure/boundaries/placement.md)).
- **Signals:** an executable module-documentation cross-reference or `Requirements:` obligation blocked on an unrecorded selection, or plan intake / the 5-phase pre-run DAG fold refusing an unmapped or incompatible member selection as a typed `ConfigurationRefusal` or `CompositionRefusal` ([configuration-intake.md](../agents/standards/families/configuration-intake.md)).
- **Open questions:** final wording of the non-OSI bespoke source-available commercial license, the separate commercial patent and protocol conformance license, redistribution/contribution/enforcement terms, and per-asset `contentTerms` (`LI-01`, [license_model.md](../research/license_model.md)), and the `0x02`/`0x04`/`0x05` `QRVM` utility-precompile disposition ([blockchain.md, Open Problems](../research/blockchain.md#open-problems)). (`IW-05` custody recovery UX is closed; no open gate remains.)

---

## Risk
**R-10. Legal framings overreach and regulatory questions are unexamined.** The planning documents invoke digital first sale and the fair-use line for machine-learning corpora; neither transfers to verbatim redistribution. Tradeable priced entitlements settling in a named payment asset carried as the payment family's asset identifier, even in the dogfood proof where that identifier's member is Base's native asset, and a paymaster — the submission family's member identifier — subsidizing transactions may attract securities, consumer-protection, or money-transmission scrutiny that no document considers.

## Impact
Medium for the MVP, whose corpus was distributed to the public at no charge by its publishers and whose priced proof is nominal; High for the path to priced content.

## Likelihood
Medium. The MVP's exposure is bounded as R-01 describes; the regulatory questions are unexamined rather than known to be adverse.

## Mitigation
Restate the legal framings as analogies and name the settled two-license structure in [license_model.md](../research/license_model.md) — a versioned non-OSI bespoke source-available commercial license (publicly inspectable on GitHub; no-fee rights to inspect, evaluate, study, modify, and test outside production; zero commercial patent grant; reserved names and marks) paired with a separate commercial patent and protocol conformance license (required for all production-network participation regardless of revenue; royalties from the protocol-maintenance share of the transaction waterfall; preserving entitlement portability, holder control, open swarm participation, protocol maintenance, and non-discrimination; with registration-backed accountable distributor identity on the production handshake reaching commercially deployed, protocol-compatible clean-room implementations) — as the actual protection.
Commission legal and export/distribution review (`LI-01`, `LI-02`) scoped to the source and patent/protocol license wording, redistribution/contribution/enforcement terms, patent claims and enforceability, the eligibility rule, the regulatory treatment of priced entitlements (confined on `Base` to already-public dogfood bytes, `LC-03`) and the paymaster, and shipping a packaged client containing `AES-256`, lattice (`ML-KEM`, `ML-DSA`, `Module-LWE`), and pairing cryptography across supported platforms, in parallel with `apps/calibration`.

## Seed Examples
- A reader of the business case takes "digital first sale" as a legal basis and relies on it.
- The paymaster is characterized in some jurisdiction as a regulated payment service.

## Mitigation Plan
- Keep the legal framings as analogies across the planning set.
- Legal and cryptographic export review (`LI-01`, `LI-02`) in parallel with `apps/calibration`.
- Record the outcome in release evidence (`LI-02`), [license_model.md](../research/license_model.md), and [MVP Scope](../research/MVP%20Scope.md)'s licensing section.

## Notes
- **Affected components:** business case, licensing, relayer, priced dogfood path.
- **Dependencies:** R-01.
- **Sequencing:** before the transaction flow proof.
- **Guardrails:** no priced deployment before legal and export review (`LI-02`); the payment asset and sponsorship mechanism are compared as identifiers in legal-review, dogfood, lock, and deployment records, and payment, submission, chain forms, and chain composition admission completes before any priced deployment or transaction.
- **Signals:** none technical.
- **Open questions:** which jurisdictions; whether the reference client and protocol libraries carry different licenses; exact patent claims, jurisdictional strategy, and prosecution; and final license wording, redistribution/forking rules, contributor rights (assignment, irrevocable license, or CLA for a clean enforcement chain), termination, cure, notice, governing law, remedies, and enforceability analysis ([license_model.md](../research/license_model.md)).

---

## Risk
**R-11. First Finder bootstrap fails, duplicates, collides on `deployment_id`, or races incorrectly.** Two finders ingest the same version and produce different ciphertexts; a deployment reuses a locally chosen `deployment_id`; a loser fails to destroy its issuance secret; a delegated seed host falsely reports custody; or a background bootstrap saga completes twice, wedges on a lapsed lease, or never finishes after the initiating process exits.

## Impact
Medium. Duplicate deployments or parameter sets fragment the swarm; a reused `deployment_id` risks `(key, IV)` collision; a retained loser issuance secret is plaintext-equivalent capability outside custody rules; and a wedged or never-completing saga means the asset never reaches the swarm (while foreground installs remain unaffected because verified upstream plaintext is served immediately in strict five-stage hedged `PR-03` order, `FF-02`, `PR-08`).

## Likelihood
Low. Registry-assigned `deployment_id` allocation under state lock (`FF-04`), state-locked registration on the universal 64-byte `CT-MERKLE-512-4K-V1` `asset_root` (Option C1, `FF-05`), loser zeroization, delegated Option C1 Merkle audits (`SW-04`), and fencing-token durable idempotent sagas (`FF-03`, `XA-03`) are specified with explicit proofs (`AS-09`, `AS-10`, `AS-12`, `AS-18`).

## Mitigation
Obtain a registry-assigned, globally unique, non-reusable `deployment_id` under state lock (held in a move-only single-use wrapper, never locally chosen; `FF-04`, `CR-05`) and draw randomness strictly through the injected `entropy-port` ([process-boundary-sources.md](../agents/standards/code/dependency-injection/process-boundary-sources.md)).
The first state-locked registration on the universal 64-byte `CT-MERKLE-512-4K-V1` `asset_root` wins (Option C1 decoupling universal `Public` `asset_root` from per-deployment `ciphertext_root` and `sidecar_root` `commitment_scheme_id`, with delegated `ISeedHostPort` custody verified via random verified-streaming Merkle authentication challenges under `CT-MERKLE-512-4K-V1` or the deployment's declared `commitment_scheme_id`, `SW-04`); the loser zeroizes ciphertext, sidecar, issuance secret, cipher state, and keystream and resolves the winner (`FF-05`).
Run every irreversible bootstrap stage under an issue-time `StageIdempotencyKey` in `idempotency-store-port`, recording before the effect its key, keyed input digest fingerprint (via secret wrappers without raw byte exposure), move-only single-use custody, and external deduplication identity, encrypting secret custody at rest via `at-rest-cipher-port` (erased on claim/expiry), and enforcing monotonic fencing-token in-flight leases (`LiveLeaseConflict`).
Commit versioned data-only outcome records (holding output product encodings or observed service settlement, zero stored errors or error codes; `ReplayedFailure`, `KeyPayloadMismatch`) and reconcile lapsed leases via `ResumeByKey` and a background completer that escalates unresolvable records through the driven `operator-escalation-port` (`FF-03`, `XA-03`; [irreversible-effects.md](../agents/standards/families/irreversible-effects.md), [outcome-records.md](../agents/standards/code/errors-and-returns/outcome-records.md)), after 5-phase pre-run DAG fold admission across `ingest-port`, `custody-port`, `chain-port`, `seed-host-port`, `idempotency-store-port`, `at-rest-cipher-port`, and `operator-escalation-port`.

## Seed Examples
- Two CI runners in one organization install the same new version within the same block.
- The daemon is killed between encryption and registration; after its lease lapses, `ResumeByKey` / background completer reconciliation resumes under a fresh fencing token without allocating a duplicate deployment, while a concurrent retry during a live lease is refused as `LiveLeaseConflict`.

## Mitigation Plan
- Race independent finders in the `US-PUB-ENCRYPTED-SWARM` story end-to-end test and inspect chain state, stores, and secret lifecycle (`AS-12`).
- Terminate at every checkpoint, inject lease lapses and superseded fencing tokens, verify data-only outcome records and `operator-escalation-port` routing on unresolvable state, and prove single completion (`FF-03`, `XA-03`, `AS-10`, `AS-18`).
- Challenge delegated seed hosts with random verified-streaming Merkle authentication paths (`CT-MERKLE-512-4K-V1` or declared `commitment_scheme_id`) to detect false possession reports (`SW-04`).

## Notes
- **Affected components:** First Finder workflow, registry contract (`FF-04` state-locked `deployment_id` & `FF-05` escrow lock), `custody-port`, `seed-host-port`, `entropy-port`, `idempotency-store-port`, `at-rest-cipher-port`, `operator-escalation-port`.
- **Dependencies:** registry contract's state lock; durable idempotency-store, at-rest cipher, and operator-escalation ports.
- **Sequencing:** `concrete-first-finder-stage` authoring.
- **Guardrails:** one canonical escrow asset record per `CT-MERKLE-512-4K-V1` `asset_root` from bootstrap; globally unique registry-assigned `deployment_id` (`FF-04`); zero stored errors or error codes in outcome records.
- **Signals:** any race loser retaining secret state; `LiveLeaseConflict`, `KeyPayloadMismatch`, or `operator-escalation-port` events emitted in structured spans; failed delegated `SW-04` Merkle challenges.
- **Open questions:** none.

---

## Risk
**R-12. Launch-chain properties change under the deployment.** `Base` — a chain-family network identifier — is the initial public-plaintext launch network. Its centralized sequencer, L1 data-fee pricing, precompile pricing, settlement latency at each settlement-tier identifier, and RPC availability are outside the project's control. A sequencer outage stalls mints, grants, and transfers on `Base` while reads continue from configured nodes; a fee or precompile repricing changes classical delivery cost; a censoring RPC denies reads, its outcome carried as a typed identifier.

## Impact
Medium. Reads are protected by 2-of-3 quorum views and continue through a sequencer outage; settlement stalls delay new grants on `Base` without affecting cached installs; cost changes affect the subsidy. Long-term chain sovereignty and post-quantum durability are resolved by migrating via canonical `HARD`-finalized `B_freeze` snapshot to first-party **`Chain_PQ`** (`S43`).

## Likelihood
Medium. OP Stack upgrades are routine. EIP-2537 (`BLS12-381`) and `RIP-7212` (`P-256`) are live on `Base`; unconfirmed networks remain excluded from declared sets until a real confirmed member provides them.

## Mitigation
Chain behind an adapter with settlement expressed through settlement-tier identifiers rather than confirmation counts; 2-of-3 quorum state views failing closed on divergence (`XA-06`, verifying `< 4 KiB` `CT-JMT-512` `ct_getProof` state proofs and `receipts_root_64B` event proofs against quorum headers on `Chain_PQ`, `LC-06`, `BS23`, `BS30`) under declared per-call adapter deadlines and bounded retries with exponential backoff and jitter on declared transient failures ([bounded-calls.md](../agents/standards/families/bounded-calls.md)).
Complete 5-phase pre-run DAG fold admission across `chain-forms-port`, `chain-port`, `submission-port`, and `payment-port` (checking algebraic-capability choices as product form-descriptor properties) before post-fold construction, deployment, or mutation ([composition-root-lifecycle.md](../agents/standards/code/dependency-injection/composition-root-lifecycle.md)), report gas in adapter outcome events ([required-instrumentation.md](../agents/standards/code/instrumentation/required-instrumentation.md)), and store Day-1 `bytes64` `pq_key_commitment` (`ML-DSA-87`, rotation-guarded by self-signed `ML-DSA-87` calldata signature) anchors on `Base` enabling non-deniable `HARD` `B_freeze` snapshot migration to `Chain_PQ` (`R-26`).

## Seed Examples
- Base's sequencer stalls; mints, grants, and transfers wait while reads continue from configured nodes until the freshest agreeing view ages past `τ_soft`.
- A hard fork changes pairing precompile gas and the free path's cost per mint on `Base` doubles.

## Mitigation Plan
- Measure precompile pricing on `Base` Sepolia in `apps/calibration` and monitor gas against the dogfood baseline.
- Enforce Day-1 `bytes64` `pq_key_commitment` anchors on `Base` so `B_freeze` snapshot cutover to `Chain_PQ` requires zero `Base` contract redesign.

## Notes
- **Affected components:** `adapter-chain-base`, `adapter-chain-pq`, `submission-port`, `pairing-capability` algebraic-capability package (below classical `Base` concretes), relayer.
- **Dependencies:** `R-26` for `Chain_PQ` cutover.
- **Sequencing:** `apps/calibration` and ongoing.
- **Guardrails:** attempts proceed with one node failed; halt on disagreement.
- **Signals:** rising `PENDING_SETTLEMENT` dwell; gas deviation from baseline.
- **Open questions:** none.

---

## Risk
**R-13. An escrow-salt custodian would leave a record unclaimable or reintroduce a dependency; the escrow record therefore carries no maintainer commitment and no custodian exists.** Siting a salt with the First Finder would make a claim depend on a party designed to be unnecessary; siting it with the claim verifier would make a lost salt a permanently unclaimable record; and the commitment confers nothing the attestor verifier can use. The verifier establishes the claim set from upstream metadata at verification time; a commitment is reopened only with a ZK-Email verifier that computes its own at claim without a custodian — a member excluded from the claim-verifier family's current declared set until a real member provides it, its composition admitted before any commitment-reopening or claim effect.

## Impact
None. A custodian would be a contract-level change once deployments exist, which is why the record's form is fixed before `adapter-chain-base` / `adapter-chain-pq` contract authoring.

## Likelihood
Foreclosed by design; the residual is the absence of any maintainer binding at ingest, which the per-version claim design does not use.

## Mitigation
PC-02 and PC-04 carry the rule; the claim-set record's form and its absent maintainer commitment are typed schema and layout identifiers, not field-name text.

## Seed Examples
- A verifier holding a salt loses it in a key rotation, and every escrowed version of a package becomes unclaimable forever; the design forecloses this.

## Mitigation Plan
- Author the claim-set state layout without a commitment field, its absence declared in the layout identifier.

## Notes
- **Affected components:** escrow contract, claim verifier, PC-02, PC-04.
- **Dependencies:** none.
- **Sequencing:** `adapter-chain-base` / `adapter-chain-pq` contract authoring.
- **Guardrails:** claim completes with the First Finder and any portal-like component absent.
- **Signals:** none until the surface exists.
- **Open questions:** none.

---

## Risk
**R-14. Governance of the adapter registry and centralization scaffolding.** Adapters are resolved from a governance-controlled on-chain `AdapterRegistry`; each contract binding is constructor-injected and immutable once bound, while registry governance in the MVP sits under a single project-held key recorded as scaffolding.

The registry binds the identity adapters, the signature adapter per signature-scheme identifier, the attestation verifier per attestation-source identifier, the entitlement-form identifier, the delivery verifier per delivery-version and verifier-form identifiers, and the payment-asset adapter per payment-asset identifier — every registry value provider-owned and typed, admitted before binding with no consumer-owned enumeration, and requiring no change to the registry, lock, or entitlement contracts when further adapters are bound; the same key updates the upstream source-key table (`LC08`). The relayer, project seed host, and claim verifier are centralized conveniences the project operates off the read path.

## Impact
Medium. For a decentralization thesis, a single governing key over adapter resolution and source keys is scaffolding that must be replaced; captured scaffolding could become authoritative in practice if clients default to it.

## Likelihood
Medium. The scaffolding is bounded by design, none is on a client's critical path, and the verifier key is revocable on chain.

## Mitigation
Keep every service behind a repo-owned family port package with an open/closed replacement path ([further-member.md](../agents/standards/families/further-member.md), [closed-set-matches.md](../agents/standards/code/types/closed-set-matches.md)) over `XA-11` TLS 1.3 (`0x11ED`/`0x11EC`, `0-RTT` state-mutating replay rejected `Q17h`, pinned pure `ML-DSA-87` daemon/relayer channels); the seed host is a convenience no client depends on, the verifier is one implementation with a revocable key, and the relayer covers the free path only.
Track the `AdapterRegistry` governance key's multi-party replacement path as an explicit post-MVP governance requirement ([cryptography.md, Population Strategy](../research/cryptography.md#population-strategy-breakdown); [blockchain.md, Network Governance](../research/blockchain.md#network-governance-upgrades-and-ecosystem-evolution), `BS26`, `BS35`, `BS39`, `BX14`, `BX15`),
constitutionally restricting governance to additive `AdapterRegistry` and source-key table (`LC08`) admissions, 3D vector fee/quota parameters, `IValidatorPowerAdapter` Era-1/Era-2 transition scheduling, and coordinated publicly inspectable source-available (`LC09`) binary upgrade heights anchoring the reproducible release `Hash-Card` (`asset_root_64B`, `BS35`), banning entitlement seizure, alias/`Hash-Card` mutation or deletion, `HARD` rollbacks, decryption gatekeepers, and token-weighted voting, and transitioning on `Chain_PQ` to Era-2 `1-PoL-human-1-vote` + $R_{org}$ caps + `VetoSignalling`.

## Seed Examples
- The governing key is compromised and rebinds every new escrow contract's adapters, or admits a source key that forges attestations, so the on-chain attestation check is only as strong as that key's custody.
- Clients ship with the project's discovery endpoint as the only configured source and the swarm degrades when it is down.

## Mitigation Plan
- Hold the governing key under issuance-grade custody discipline and design its multi-sig / stake-conditioned replacement before moving beyond scaffolding.
- Ship default configuration with more than one discovery source and at least three state-read nodes (`XA-06`), each configured list admitted name by name through its owner.
- Publish the replacement path for each service in the owner record and downstream revisable planning documents (leaving the preserved business-case documents unchanged per [authoring.md](../agents/standards/planning/planning-documents/authoring.md)).

## Notes
- **Affected components:** `AdapterRegistry` and escrow/registry contracts, source-key table, relayer, seed host, claim verifier, default configuration.
- **Dependencies:** none.
- **Sequencing:** before `adapter-chain-base` / `adapter-chain-pq` contract authoring.
- **Guardrails:** protocol resolves with every project-run service unreachable.
- **Signals:** any acceptance scenario that passes only with a project service reachable.
- **Open questions:** how governance moves off the single key.

---

## Risk
**R-15. Settlement reversal.** A settlement included below `SETTLED` is reverted after a buyer read its envelope, leaving the buyer one entitlement's credential without a settled transfer, or after a seller's transfer, which under the attempt rule leaves the seller still able to read.

## Impact
Low. The exposure is one entitlement's credential held by a non-holder, the same bounded quantity a seller could produce by leaking its own; forward-only, non-compounding, self-healing, and the seller may re-post.

## Likelihood
Low for public free packages reading at the chain family's `INCLUDED` settlement-tier identifier, which accept a higher frequency of an already-accepted failure; lower for priced deployments declaring a deeper tier identifier (`SOFT` or above), and bounded to a single `~1.5–2.0 s` commit window on `Chain_PQ` under single-slot `CometBFT` `ABCI 2.0` `HARD` finality (`LC05`, halting `HARD` advancement rather than finalizing conflicting histories on partition `BS04`).

## Mitigation
Reads at the declared settlement-tier identifier, destruction at its `HARD` member, the tier declared per deployment and immutable; scarcity is ordered by the ledger, never by a credential (`LC-04`, `LC-05`, `AS-19`); and ownership changes solely through mint, grant, and delivery — standard token transfer and approval entry points are disabled, receiver callbacks run after state is final under a reentrancy guard, and no transition leaves a holder without a credential envelope recorded for its interval (`LC-11`, `AS-27`).

## Seed Examples
- A reorganization on the L2 reverts a transfer after the buyer decrypted; the buyer holds a working credential and no entitlement; the seller re-posts and the sale completes.

## Mitigation Plan
- Exercise included, pending, reorganized, stale, and insufficient-tier references through the attempt rule as typed reference identifiers preserved in attempt-rule records and comparisons (LC-04).
- Declare and justify a deeper tier for the priced dogfood deployment.

## Notes
- **Affected components:** `chain-port` settlement-tier views and `concrete-consumption-stage`.
- **Dependencies:** chain tier mapping.
- **Sequencing:** `concrete-consumption-stage` and `concrete-delivery-stage` authoring.
- **Guardrails:** destruction only at the `HARD` tier member, destruction comparisons carrying the identifier.
- **Signals:** reorg depth on the chosen network identifier exceeding the tier mapping's assumptions, tier and reference states preserved as identifiers in risk signals rather than text.
- **Open questions:** none; a stated property.

---

## Risk
**R-16. Claim verifier attestation key compromise.** The claim verifier is an attestor signing **`CT-CLAIM-VOUCHER-V1`** vouchers (`(chain_id, registry_contract, voucher_nonce, verifier_key_id, claimant_identity, claimant_pq_commitment: bytes64, claimant_param_set_digest: bytes64, proof_class, claim_set_root: bytes64, issued_at, expires_at)`) under `ML-DSA-87` (`ctx = "chaintorrent.claim-voucher.v1"`), registered on chain as `(verifier_key_id, scheme_id, key_commitment: bytes64, status, validity_window)` and dual-signed (classical + `ML-DSA-87`) on `Base`; compromise of an active verifier key would hand publisher authority over escrowed assets to an attacker.

## Impact
High if realized; the attacker gains issuance and pricing authority over every escrowed asset it claims.

## Likelihood
Low. Verifier keys are registered on chain with `validity_window`, rotation, and revocation, vouchers bind claimant, `claimant_pq_commitment`, `claim_set_root`, contract, chain, explicit `voucher_nonce` (`X33`), and expiry, and revoked-key or replayed-nonce vouchers are rejected (PC-03, PC-07, AS-27).

## Mitigation
On-chain verifier-key rotation and revocation, explicit `voucher_nonce` spending (`X33`), additive-versioned `CT-CLAIM-VOUCHER-V1` encodings ([versioned-encodings.md](../agents/standards/families/versioned-encodings.md)), dual-signed `ML-DSA-87` archival on `Base`, claimant-identity binding, and upstream verification calls running under declared deadlines, bounded retries with backoff and jitter, and response size bounds ([bounded-calls.md](../agents/standards/families/bounded-calls.md)).

## Seed Examples
- A leaked verifier key signs a voucher claiming a popular package's escrow records to an attacker address before revocation lands.

## Mitigation Plan
- Hold verifier signing keys under issuance-grade custody discipline.
- Exercise key rotation, revocation, and signature-malleation replay refusal (`X33`) in the acceptance run.
- Admit future ZK-Email or DNSSEC verifiers as further `claim-verifier-port` adapter packages post-MVP without contract storage changes.

## Notes
- **Affected components:** claim verifier, escrow contract, verifier key registry.
- **Dependencies:** none.
- **Sequencing:** `concrete-claim-stage` authoring.
- **Guardrails:** revoked key's vouchers and replayed `voucher_nonce` values rejected (`X33`).
- **Signals:** any voucher signed outside the verifier's audited path.
- **Open questions:** none for the MVP.

---

## Risk
**R-17. Secret leakage through storage, logs, diagnostics, or crash artifacts.** Decrypted credentials, piece-group keys, cipher state, keystream, issuance secrets (`[MP12]` trapdoor `T_0` or `α`), `holder_seed`, or recipient envelope secrets written where they should not be, or Setup failing to erase `R_Z` in `lattice-capability/c12_mp_kem`.

## Impact
High if realized; a persisted decrypted credential defeats interval-end destruction, and a logged issuance secret or un-erased `R_Z` is plaintext-equivalent capability for the asset.

## Likelihood
Low by design, since the specification mandates memory-only material and zeroization at every transition; Medium in practice, since this is a common implementation failure.

## Mitigation
Hold all memory-only and secret-bearing material inside the upstream shared-product `boundary-wrappers` package's zeroizing secret wrappers and move-only single-use wrappers (`secret_wrapper`, `single_use_wrapper`, privately consuming `zeroize` and `tiny-keccak` with zero plan-selected implementations and zero leaked vendor types; [placement.md](../agents/standards/structure/boundaries/placement.md), [third-party-capabilities.md](../agents/standards/families/third-party-capabilities.md)), which clear bytes on drop/disposal, expose keyed-digest fingerprinting, enforce constant-time equality under `test` configuration alone, and render only closed form descriptors in `Debug`/`Display`/inspect and structured adapter span/event fields (`CR-07`; [required-instrumentation.md](../agents/standards/code/instrumentation/required-instrumentation.md)).
Erase `R_Z` at `C12-MP` setup and `dk_pair` / coin `m` immediately after `Q17g` pairing, zeroize at success, `HARD` interval-end, revocation, race-loss, cancellation, and error transitions (`EC-08`), encrypt any in-flight saga or outcome-record secret custody at rest via the injected `at-rest-cipher-port` and erase on claim/expiry ([durable-store.md](../agents/standards/families/irreversible-effects/durable-store.md)), forbid raw secret bytes in uniquely owned `Send + Sync + 'static` errors (zero `Arc`/`Rc`; [ownership-and-thread-safety.md](../agents/standards/code/errors-and-returns/ownership-and-thread-safety.md)), inspect custody surfaces before/after decryption and transfer out (`IW-04`), and scan telemetry and exports (`RO-03`, `ST-04`, `AS-20`, `AS-28`).
For `IW-05` backup and fresh-profile `root` recovery ([root-custody-recovery-ux-conclusion.md](../research/root-custody-recovery-ux-conclusion.md)), keep Tauri `apps/desktop` and `shells/vscode-extension` webviews strictly secret-free (`S-UX-02`, `X-UX-01`), forbid CLI-flag and environment-variable passphrases (`S-UX-03`, `X-UX-03`), and transmit `apps/cli` TTY/fd passphrases exclusively in `SecretWrapper`-framed local `ipc-port` messages (`E-UX-05`).
Apply `zeroize = "1.9"` + `mlock`/`VirtualLock` + `PR_SET_DUMPABLE=0`/`PT_DENY_ATTACH`, keep outbound clipboard copy opt-in with 45 s digest-guarded clear (`X-UX-04`), write `.ctrecovery.json` atomically (`0600`/owner-DACL, zero plaintext temp files), and exclude recovery bundles/secrets from `ST-04` exports and `tracing`; compiler/OS best-effort residuals (`zeroize` LLVM spills, voluntary macOS/X11 clipboard markers) are accepted in `R-29`.

## Seed Examples
- A crash dump after a failed decryption contains expanded AES key schedules.
- A debug log line prints an envelope's unwrapped canonical field sequence.

## Mitigation Plan
- Instrument lifecycle boundaries and crash artifacts in the acceptance run, proving form-descriptor-only span/event redaction and zero raw secret bytes in Rust tests exclusively through the Ring 1 shared workspace test-support package `telemetry-capture/capture` (`[dev-dependencies]` / optional `test-support`, `features = ["test-support"]`, zero local subscribers; `RO-04`, `RO-05`, `XA-07`; [telemetry-capture.md](../agents/standards/testing/tests/telemetry-capture.md)).
- Treat any sensitive field in a telemetry scan as a release-blocking security defect.

## Notes
- **Affected components:** all components handling decrypt-capable material; logging; diagnostics.
- **Dependencies:** none.
- **Sequencing:** `concrete-delivery-stage` and `concrete-consumption-stage` authoring, and throughout.
- **Guardrails:** no protected material in any telemetry, log, storage, or crash artifact.
- **Signals:** any telemetry scan hit.
- **Open questions:** none.

---

## Risk
**R-18. Installation leaves a machine misconfigured or reroutes the toolchain without visible consent.** Partial installation after a failure, a redirect the user did not knowingly accept, or an uninstall that leaves npm pointed at a dead endpoint.

## Impact
High for trust; a toolchain silently rerouted is indistinguishable from a compromised one, and the protocol cannot ask for trust while behaving like the thing it warns about.

## Likelihood
Low. The requirements mandate explicit reversible consent, backup of every change, rollback on later failure, idempotent reinstall, repair, and exact restoration on uninstall (SI-07, SI-08, SI-14 through SI-18).

## Mitigation
Execute onboarding and lifecycle mutations through `apps/installer` and `plan-orchestrator` (`IC-01`) as a durable saga whose full 5-phase pre-run admission — pre-parse document size/schema intake, declaration-graph cycle check, member settings admissions, pre-fold declaration collection, and the DAG fold verifying `compensable`, `resumable`, and `terminal` finality ordering with wired compensations and finalizers — completes before non-service-reading members are constructed with least-authority scoped handles or any mutating stage runs ([composition-root-lifecycle.md](../agents/standards/code/dependency-injection/composition-root-lifecycle.md), [least-authority.md](../agents/standards/code/dependency-injection/least-authority.md), [irreversible-effects.md](../agents/standards/families/irreversible-effects.md)).
Run every mutating stage under issue-time idempotency keys, fencing-token leases, and data-only outcome records, compensating in reverse topological order on later refusal, decoding additive versions across every retained configuration and store record version on update (`SI-17`, [versioned-encodings.md](../agents/standards/families/versioned-encodings.md)), and on shutdown stopping intake, draining in-flight calls to the configured drain deadline, disposing members in reverse construction order once, and flushing the instrumentation collector last — proven by injecting failure after every mutating stage via stateful `test-support` port substitutes and comparing to the pre-install snapshot.

## Seed Examples
- Installation fails after writing the npm registry configuration — a redirect-scope identifier — and before starting the daemon; every install on the machine fails until the user finds the change.

## Mitigation Plan
- Failure injection at every checkpoint in the acceptance run (AS-04, AS-05).
- Consent trace review for any unexplained interaction (SI-19).

## Notes
- **Affected components:** installer (`IC-01`), `settings-catalogue`, `adapter-redirect-npm` package-manager configuration, and all thirteen injected OS, process-boundary, and platform-boundary family ports (`lifecycle-port`, `credential-store-port`, `firewall-port` controls, `filesystem-port`, `clock-port`, `entropy-port`, durable `idempotency-store-port`, `storage-port`, at-rest `at-rest-cipher-port`, driven `operator-escalation-port` channel, `platform-paths-port`, `artifact-verifier-port`, and `ipc-port`).
- **Dependencies:** all thirteen injected OS, process-boundary, and platform-boundary adapter ports and their stateful `test-support` port substitutes ([process-boundary-sources.md](../agents/standards/code/dependency-injection/process-boundary-sources.md)).
- **Sequencing:** `concrete-install-stage` and `apps/installer` authoring.
- **Guardrails:** consent boundary; exact restoration.
- **Signals:** any host configuration difference from the snapshot after a failed install, checkpoint and snapshot records preserving the selection identifiers and typed stage outcomes for exact rollback and host comparisons.
- **Open questions:** none.

---

## Risk
**R-21. Remote head rendezvous as a control surface over claimed daemons.** Deferred to V2 under MVP Scope's Website, Account, and Remote Head. When built, a rendezvous through which a browser reaches a user's local daemon becomes, if compromised, a path to every daemon claimed to an account.

## Impact
High if realized in that tier; none in the MVP, which ships no rendezvous and no remote head — their members, provider identifiers, and command kinds held out of the MVP's declared sets and identifier variants until real implementations exist.

## Likelihood
Low by design once built: the daemon dials outbound only over `RFC 10024` `0x11ED`/`0x11EC` TLS 1.3, browser and daemon communicate end to end under a pure `ML-DSA-87` key the daemon pins, commands go to the daemon and keys never leave it, and value-moving operations require local presence (`XA-02`). A compromised rendezvous can deny service and cannot read or forge.

## Mitigation
The constraints above are recorded in MVP Scope as the tier's architectural protection, so they are design conditions rather than later hardening. The daemon's authenticated IPC under XA-02 is the only surface a remote head drives.

## Seed Examples
- A compromised rendezvous replays a captured command to a daemon; the daemon rejects it because the session key is pinned and the command is bound to it.
- A rendezvous operator attempts to initiate a transfer from a claimed daemon; the daemon refuses because transfer requires local presence.

## Mitigation Plan
- When the tier is scoped, author its requirements with its constraints as acceptance criteria before any rendezvous code exists.
- Extend the consent trace to record the authorizing-surface identifier for every operation, with typed selections and composition admission before any remote command or value-moving effect.

## Notes
- **Affected components:** daemon IPC, a future rendezvous service, a future remote head.
- **Dependencies:** none in the MVP.
- **Sequencing:** post-MVP.
- **Guardrails:** no operation that moves value or exports keys is reachable remotely.
- **Signals:** none until the tier exists.
- **Open questions:** who runs the rendezvous; whether the project seed host and site is that operator.

---

## Risk
**R-22. Account-to-identity mapping as a deanonymizing record.** Deferred to V2 with the account service. A familiar sign-in linked to an on-chain identity is the single record that retroactively unmasks that identity's public install history, which the specification's Dependency Graph Privacy section identifies as the individual developer's exposure.

## Impact
High for the individuals affected if the mapping leaks; none in the MVP, which has no account service — account-service and provider-identifier variants excluded from MVP declared sets until real members exist.

## Likelihood
Medium once the tier exists: an account service is an ordinary web service with ordinary breach exposure, and the mapping is exactly what an attacker would take.

## Mitigation
Recorded in MVP Scope as the tier's protection: the mapping is held only by the account service, never on chain or in the DID Document; linking is optional — linking mode, provider, mapping, deletion, and authorization-path values typed with their owners — and an identity with no account loses nothing; no key is ever derived from a provider identifier; and the account never owns an entitlement, so the mapping is not on any authorization path.

## Seed Examples
- An account-service breach publishes the table of provider identifiers to on-chain identities; every linked developer's dependency history is now attributable to a name.
- A user links and later wishes to unlink; the mapping must be deletable and its deletion must leave the identity functional.

## Mitigation Plan
- When the tier is scoped, treat the mapping store as the most sensitive data the project holds, with deletion on request and no export path.
- Carry the first-run disclosure through to account creation, so the user knows what linking discloses before linking.

## Notes
- **Affected components:** a future account service; onboarding disclosure.
- **Dependencies:** R-06.
- **Sequencing:** post-MVP.
- **Guardrails:** mapping never on chain; identity functional without an account; mapping or disclosure output rendered only at its boundary.
- **Signals:** none until the tier exists.
- **Open questions:** whether the account's encrypted recovery backup of the holder seed is offered at all, given that it makes the account service a custodian of an encrypted identity.

---

## Risk
**R-23. First-run disk and bandwidth doubling.** In the default member of the installation-mode identifier a first run fetches and holds both the plaintext and the deployment's ciphertext for every dependency, so disk and download roughly double against npm alone. That is the price of independence and of seeding before holding, and it is the one observable cost of the first-run rule that is not latency.

## Impact
Medium for adoption on constrained machines and metered or slow connections; none for the foreground install, which the prefetch never delays.

## Likelihood
High. The condition is inherent in the default mode.

## Mitigation
Disclose the ~2x cost at install (`SI-20`), and serve foreground requests in strict five-stage hedged `PR-03` source order — (1) local plaintext CAS, (2) local ciphertext under a held credential, (3) swarm ciphertext under a held credential, (4) upstream ingest source, and (5) swarm ciphertext under a bounded-wait grant only when the ingest source is unavailable — under cancel-safe deadlines and parallel hedge delays while holding zero lock guards across `await` points ([bounded-calls.md](../agents/standards/families/bounded-calls.md), [concurrent-calls.md](../agents/standards/families/concurrent-calls.md)).
Actively enforce configured daemon upload-bandwidth and idle-CPU limits (`RO-07`, `ST-06`), metered and battery settings, and the ciphertext store's quota (evaluated with explicit checked integer arithmetic; [integer-arithmetic.md](../agents/standards/code/types/integer-arithmetic.md)); stop the prefetch, never the install, when the quota is reached (`PR-08`, `PR-11`); verify any delegated seed host via random verified-streaming Merkle authentication challenges (`CT-MERKLE-512-4K-V1` or the deployment's declared `commitment_scheme_id` under Option C1, `SW-04`); and offer the `PCN-CACHE-ONLY-MODE` installation-mode member (`SI-20`, `AS-30`), which prefetches nothing and emits zero chain, relayer, or swarm traffic.

## Seed Examples
- A developer on a metered connection installs a large project; the prefetch waits for an unmetered connection while the install completes at npm's speed.
- A machine with a small disk hits the ciphertext quota; later assets stay pending under the quota pending-reason identifier, its canonical spelling rendered only at output, and the plaintext install is unaffected.

## Mitigation Plan
- Verify the prefetch obeys each setting (`RO-07` upload-bandwidth and idle-CPU limits, metered/battery rules) and the quota in turn and that the foreground install's latency across the five-stage hedged `PR-03` path is unchanged with background work stalled (`PR-08`, `PR-11`, `AS-09`, `AS-29`).
- Record first-run disk and bandwidth per closure alongside daemon cold-start time (`RO-08`) and idle CPU, memory, and upload bandwidth under default and tightened limits on each supported platform in the acceptance run (`RO-07`).

## Notes
- **Affected components:** `concrete-resolution-stage`, prefetch job, ciphertext store, installer consent flow.
- **Dependencies:** R-06 for the consent step.
- **Sequencing:** with `adapter-cas-filesystem` and `adapter-package-host-npm` authoring.
- **Guardrails:** the foreground-isolation outcome as a typed identifier.
- **Signals:** pending assets accumulating under the quota or metered pending-reason identifiers, carried in consent, job, store, and acceptance records and rendered from canonical spellings only at output.
- **Open questions:** none.

---

## Risk
**R-24. A lost or compromised admitted device, or a custody upgrade that changes the principal.** A reader device holds `envelope_secrets` (received over the `Q17g` commit-then-reveal `ML-KEM-1024` `0x0042`/`0x0051` paired channel with hedged coin `m` and immediate `dk_pair` erasure) and its own `ML-DSA-87` device key; an admitted device holds a signer permission on the identity's account (`20 B` ERC-1271 contract account on `Base`; `64 B` native `0x03` `ML-DSA-87` account on `Chain_PQ`) — `root` and `reader` are the real MVP members of the custody family's versioned device-role identifier, while `read-delegate` and `signer` remain anticipated values without admitted variants until real members provide them; and a custody upgrade rewraps `holder_seed` on a root under its adapter-version identifier.

## Impact
Medium. A compromised reader under a conforming client reads what the identity holds until its next state view after revocation; a compromised signer acts within its permissions until revoked; a principal changed by an upgrade would strand the identity's entitlements.

## Likelihood
Medium for device loss, which is ordinary; Low for an upgrade or pairing fault, which checkpointed chain verification and `Q17g` SAS confirmation prevent.

## Mitigation
`holder_seed` never leaves a `root` device (`PCN-KEY-CUSTODY`, `IW-05`); `Q17g` reader pairing on cohesive in-process pairing stage (`pairing-stage-port` / `concrete-q17g-pairing-stage`, separated from persistent process-boundary `custody-port`; [cohesive-traits.md](../agents/standards/families/cohesive-traits.md)) validates `ek_pair` per `FIPS 203` §7.2, draws hedged coin `m` via the injected `entropy-port` + static secret (`RFC 10024` §6, `X33`), confirms local-presence SAS (`XA-02`), wraps `envelope_secrets` only under `AES-256-GCM`, and zeroizes `dk_pair` and `m` immediately (`IW-05`); and every attempt's wallet-control assertion checks that the device key remains admitted on the identity's account in the current 2-of-3 quorum state view — revoking a device purges its envelopes and `envelope_secrets` at its next view (`EC-04`, `EC-08`).
Custody blobs carry explicit additive encoding/adapter versions, wrapping-key identifiers, and derivation parameters with every retained version readable by its decoder ([versioned-encodings.md](../agents/standards/families/versioned-encodings.md)), and an in-place custody upgrade runs as a checkpointed idempotent job ([irreversible-effects.md](../agents/standards/families/irreversible-effects.md)) that reads the new adapter's declaration before rewrapping beside the old blob, verifies that re-derived public keys match the on-chain binding, `pq_key_commitment`, and envelope-key registration, **and verifies that any held envelope decrypts to a valid credential before retiring the old blob and wrapping key**, compensating cleanly on mismatch (`IW-02`, `IW-04`).
Under the resolved `IW-05` ceremony ([root-custody-recovery-ux-conclusion.md](../research/root-custody-recovery-ux-conclusion.md)), `adapter-custody-keyring` enforces `DeviceRole::Root` + `XA-02` presence on `ReadCustodiedMaterial` (`9_u8`) for backup export with zero `custody-port` or Milestone `#16a` API churn (`E-UX-05`).
`apps/daemon` + `concrete-identity-stage` enforce the fail-closed `S0`–`S9` restore FSM (single-call `RecoverRootFromHolderSeed` `7_u8` for `<= 256` envelopes + durable `PersistEntitlementEnvelope` `4_u8` overflow backfill, `reconcile_custody` crash resume, 2-of-3 `XA-06` quorum pre-flight, and `LC-13` active-signer revocation audit with last-`ControlBranch` self-lockout guard); holder key-loss liability (`P-HOLDER-LIABILITY`) and Stage-1 `Base` pre-binding fail-closed residuals are accepted in `R-29`.

## Seed Examples
- A laptop is stolen; the user revokes it from the workstation; the laptop's client, on its next state read, fails the wallet-control assertion and purges.
- In the anticipated signer-role case, a phone admitted on the identity's contract account with permission to lock payment is compromised; the attacker can approve purchases within that permission until revocation.
- A keystore upgrade derives from a truncated seed or corrupts an envelope secret; the re-derived key check or the held-envelope credential-decryption check fails and the job compensates without retiring the old blob or wrapping key (`IW-02`, `IW-04`).

## Mitigation Plan
- Prove revocation and purge at the next state view in the identity and credential delivery stages.
- Default each contract-signer permission to its narrowest owning permission identifier; require the root custody-role identifier for admission and rescoping, compared with typed identifiers in the current state view.
- Prove the in-place upgrade's held-envelope decryption check and clean rollback/compensation on both a mismatched public key and an envelope that fails to decrypt to a valid credential (`IW-02`, `IW-04`).
- Prove the 4 `E-UX-05` conformance checks, the fail-closed `S0`–`S9` restore FSM (`<= 256` single-call + `PersistEntitlementEnvelope` overflow backfill), and the `LC-13` active-signer audit with last-`ControlBranch` self-lockout guard (`IW-05`).

## Notes
- **Affected components:** `custody-port` (`adapter-custody-keyring`), cohesive pairing stage (`pairing-stage-port` / `concrete-q17g-pairing-stage`), `identity-port`, `concrete-identity-stage`, `apps/daemon`, identity contract account, encrypted-consumption attempt workflow & consumption stage (`consumption-stage-port` / `concrete-consumption-stage`), relayer.
- **Dependencies:** R-19 for non-conforming retention; R-06, since the signer set on chain discloses how many devices an identity has admitted; R-29 for accepted `P-HOLDER-LIABILITY` and Stage-1 `Base` pre-binding fail-closed posture pending `D-CHAIN-PORT-UNBOUND-ACCOUNT-VIEW`.
- **Sequencing:** `adapter-chain-base` / `adapter-chain-pq` contract, `concrete-identity-stage`, `concrete-q17g-pairing-stage`, and `adapter-custody-keyring` authoring.
- **Guardrails:** no authorization without an admitted device key in the current view.
- **Signals:** attempts from a revoked device key; upgrade rollbacks.
- **Open questions:** none.

---

## Risk
**R-25. Retroactive quantum harvest-now-decrypt-later (`S23`) and near-term ~256-bit elliptic-curve cryptanalysis (`Q17a`, `S40`).** Classical pairing sidecars, parameter sets (`hpub = g2^α`), and ledger ElGamal envelopes lose confidentiality retroactively to a quantum adversary from permanent public material alone (`S23`), and NSA Advisory `PP-26-4956` plus Valsorda's analysis (`E66`–`E68`) flag ~256-bit prime-order curves (`Ed25519`, `secp256k1`, `P-256`, `BN254`, `BLS12-381`) as an active classical cryptanalysis watch item.

## Impact
High if confidential content were encrypted under classical pairings or if `secp256k1` controlled post-quantum migration; Low on the classical `Base` launch stage because `Base` carries only already-public plaintext and stores Day-1 `ML-DSA-87` anchors.

## Likelihood
High over long asset lifetimes for quantum adversaries; Low / Undetermined near-term for a practical classical ~256-bit ECDLP break (none peer-reviewed as of `2026-12-27`, `S40`, `S-ECC-RISK-SEPARATION` in [root-custody-recovery-ux-conclusion.md](../research/root-custody-recovery-ux-conclusion.md), explicitly separated from confirmed 2027 ECC retirement timelines in NSA `CNSSP 15` / `PP-26-4956`, Chrome/Edge, Cloudflare, AWS, and Microsoft).

## Mitigation
Restrict classical `Base` strictly to `$0.00` already-public plaintext (plus the already-public project dogfood package), holding confidential paid catalogs until `Chain_PQ` + `C12-MP` + `E77`/`E84` (`PCN-PHASED-CHAIN-ROLLOUT`, `LC-03`, `S43`); pair all Category 5 hybrid floors strictly with **`P-384`** (`0x11ED`, `0x0051`, `RFC 10073` OID `.49`, distinct from the Category 3 `P-384` composite floor OID `.46` `MLDSA65-P384` and the Category 3 TLS compatibility floor `X25519MLKEM768` `0x11EC`, while strictly forbidding `RFC 10073` composite component-key reuse outside the composite key, `S40`).
Disable standalone classical `0x01`/`0x07` precompiles from genesis on `Chain_PQ` while admitting `0x10`–`0x19` pairing precompiles conjunctively only alongside `0x0A` `ctMlweDeliverVerify` (`Alternative D`, `S32`, `BS29`); store Day-1 `bytes64` `pq_key_commitment` (`ML-DSA-87`) anchors on `Base` so any confirmed ~256-bit ECDLP break triggers immediate `HARD` `B_freeze` cutover to `Chain_PQ` (`LC09`, `R11`, `R13`); and keep the MVP `IW-05` `root` custody recovery ceremony strictly pure symmetric + PQ lattice / `ML-DSA-87`-native (`Argon2id`, `KMAC256` `CMT-4`, `AES-256-GCM`, chunked BIP-350 Bech32m, optional `ML-DSA-87` provenance, zero ECC/AEC dependency, excluding 2026 `P-256` WebAuthn L3 PRF / CTAP 2.1–2.2 passkeys; `S-PURE-SYMMETRIC-PQ-NATIVE-MVP-RECOVERY`).

## Seed Examples
- An adversary archives swarm sidecars today and later computes discrete logarithms; on `Base` every archived object was already public npm plaintext, while confidential catalogs on `Chain_PQ` are protected by `Module-LWE` (`C12-MP` + `MlweEnvelope`).
- A practical classical ~256-bit ECDLP attack is published; the project freezes `Base` at `B_freeze` and activates `Chain_PQ` using the archived `ML-DSA-87` commitments (`X33`).

## Mitigation Plan
- Enforce the `$0.00` public-plaintext restriction on `Base` (`LC-03`), verify `P-384` / `0x11ED` hybrid-floor configurations (`XA-11`), and reject `RFC 10073` component-key reuse (`S40`).
- Track peer-reviewed and ePrint cryptanalysis on ~256-bit elliptic curves (`Q17a`) with a pre-rehearsed `B_freeze` emergency cutover runbook.

## Notes
- **Affected components:** `kem-port`, `envelope-port`, `proof-port`, `signature-port`, `adapter-chain-base`, `adapter-chain-pq`, endpoint TLS (`XA-11`).
- **Dependencies:** `R-26` (`Chain_PQ` readiness for cutover and confidential catalogs).
- **Sequencing:** policy active from Day 1; `Chain_PQ` before confidential paid catalogs.
- **Guardrails:** zero confidential paid assets registered on classical `Base`; zero ~256-bit curves in Category 5 hybrid floors; zero `RFC 10073` component-key reuse outside the composite key (`S40`); standalone classical `0x01`/`0x07` disabled from genesis on `Chain_PQ` (`BS29`).
- **Signals:** published cryptanalytic progress reducing ~256-bit ECDLP security margins.
- **Open questions:** none at the specification level.

---

## Risk
**R-26. First-party `Chain_PQ` engineering breadth and `Base → Chain_PQ` `B_freeze` snapshot migration (`Q18`, `LC01`–`LC09`, `S43`, `S45`, `X27`, [blockchain.md](../research/blockchain.md)).** Primary source inspection (`E89`–`E92`) proved no surveyed third-party mainnet satisfies `LC01`–`LC09` turnkey (`X27`), requiring ChainTorrent to stand up first-party `Chain_PQ` on the `theQRL/go-qrl` `QRVM` substrate and migrate live `Base` records via a `HARD`-finalized `B_freeze` snapshot.
`Chain_PQ` encompasses `64 B` addresses (`LC04`), `512`-bit words, `Hyperion` PQ Solidity (`contracts/pq`, V2+ `(vm_id, code_hash_64B)` multi-VM seam `BS27`), `CSHAKE256_512` opcode, `0x03` `ML-DSA-87` (`125k` gas), `0x06` `shake256hash`, `0x08` `kmac256`, `0x09` `ctMlwePopVerify`, `0x0A` `ctMlweDeliverVerify`, `0x0B` contract-only `p256`/`p384` attestations (`LC08`), V2+ `0x0C` `pqStarkVerify` seam, `0x0D` `sha512hash`, `0x0E` `ctRandaoBeacon` + bounded system `EndBlock` hooks (`BS31`), conjunctive-only `0x10`–`0x19` `Alternative D` pairing precompiles with standalone classical `0x01`/`0x07` disabled from genesis (`BS29`), `1.5 MiB` `txMaxSize`, and `65,536 B` `MaxCodeSize`.
It settles under single-slot `CometBFT` `ABCI 2.0` `~1.5–2.0 s` `HARD` finality (`LC05`) with non-PoW/non-PoS `IValidatorPowerAdapter` Era-1 PoA across `N >= 21` operators (`< 1/3` power per operator, `BS19`, `BS34`), 3D vector metering `[exec_gas, transient_witness_bytes, archive_bytes]` + `StateSlotQuota` (`BS07`, `BS22`, `BS38`), segregated permanent `tx_envelope_root_64B` (`E_n` archive) vs. post-`HARD` prunable `witness_root_64B` (`π` proofs, `BS08`, `BS23`), and native `LC07` sponsorship.

## Impact
High for unlocking confidential paid catalogs (`PCN-PHASED-CHAIN-ROLLOUT`) and completing post-quantum ledger migration; Low for initial `$0.00` public-package onboarding on `Base`.

## Likelihood
Medium. `go-qrl` already implements `64 B` addresses, `512`-bit words, `0x03` `ML-DSA-87` (`125k` gas), and `0x06` `shake256hash` (`E89`), while custom `0x08`–`0x0E` and conjunctive `0x10`–`0x19` precompiles, pre-work disposition of inherited `0x02`/`0x04`/`0x05` utility precompiles, `CometBFT` `ABCI 2.0` `~1.5–2.0 s` `HARD` finality + two-phase parallel `Block-STM` execution (`BS05`), 3D vector metering + `StateSlotQuota`, witness segregation, native `LC07` sponsorship, and `B_freeze` snapshot import require dedicated chain engineering.

## Mitigation
Build on open-source `theQRL/go-qrl` + `CometBFT` `ABCI 2.0` rather than starting from scratch; disposition inherited `QRVM` utility precompiles `0x02` `sha256`, `0x04` `identity`, and `0x05` `modexp` before freezing the `Chain_PQ` precompile table ([blockchain.md, Open Problems](../research/blockchain.md#open-problems)); generate `0x09`/`0x0A` and conjunctive `0x10`–`0x19` verifier vectors from the Rust reference; and anchor every `Base` identity, publisher, and claim from Day 1 with `bytes64` `pq_key_commitment` (`ML-DSA-87`, self-signed `ML-DSA-87` rotation guard).
At `HARD`-finalized `B_freeze`, auto-refund in-flight `Base` `T2` locks lacking completed `T3` delivery, re-verify all embedded `ML-DSA-87` calldata self-signatures and import canonical `R_Base(B_freeze)` records into `Chain_PQ` genesis so offline holders require zero pre-`B_freeze` action (`R08`, `R13`, `S43`) and `secp256k1` carries zero migration authority (`X33`), and preserve existing swarm ciphertexts without re-encryption (`LC09`, `R11`, `R13`).

## Seed Examples
- `Chain_PQ` `txMaxSize` is left at a legacy `128 KiB` default and rejects `223–676 KiB` QROM `T3` settlements (`LC02`).
- An offline holder returns months after `B_freeze` and activates seamlessly on `Chain_PQ` by revealing `pk_mldsa87` matching its Day-1 `pq_key_commitment`, while an in-flight `Base` `T2` lock without `T3` delivery at `B_freeze` auto-refunded cleanly and existing swarm ciphertexts needed zero re-encryption.

## Mitigation Plan
- Disposition inherited native `QRVM` utility precompiles (`0x02` `sha256`, `0x04` `identity`, `0x05` `modexp`; [blockchain.md, Open Problems](../research/blockchain.md#open-problems)), then stand up a `Chain_PQ` devnet (`N >= 21` `< 1/3` Era-1 PoA validators, single-slot `CometBFT` `ABCI 2.0` `~1.5–2.0 s` `HARD`, `CSHAKE256_512`, `0x03`, `0x06`, `0x08`–`0x0E`, conjunctive `0x10`–`0x19` with `0x01`/`0x07` disabled, `1.5 MiB` `txMaxSize`, `65,536 B` `MaxCodeSize`, permanent `tx_envelope_root_64B` vs. prunable `witness_root_64B`), benchmarking 3D vector metering `[exec_gas, transient_witness_bytes, archive_bytes]`, `StateSlotQuota` rebates, and sponsored `T3` settlement fees (`Q15`).
- Rehearse end-to-end `Base → Chain_PQ` `B_freeze` snapshot export/import with active, claimed, escrowed, undelivered-lock auto-refund, and offline-holder fixtures.

## Notes
- **Affected components:** `Chain_PQ` node/`QRVM` + `CometBFT` `ABCI 2.0` runtime, `concrete-chain-forms-pq`, `adapter-chain-pq` (privately owning `contracts/pq` `Hyperion` PQ Solidity), `adapter-chain-base` (privately owning `contracts/evm` `pq_key_commitment` anchors).
- **Dependencies:** Rust-reference post-quantum verifier vectors; pre-work `0x02`/`0x04`/`0x05` utility-precompile disposition.
- **Sequencing:** Day-1 anchors in `contracts/evm`; `0x02`/`0x04`/`0x05` disposition before `Chain_PQ` precompile freeze; `Chain_PQ` devnet and `Q15` vector-fee benchmarks before confidential paid catalogs.
- **Guardrails:** offline holders require zero pre-`B_freeze` action (`R13`); in-flight `Base` locks lacking `T3` delivery auto-refund; existing swarm ciphertexts require zero re-encryption (`LC09`, `R11`); `secp256k1` carries zero authority on `Chain_PQ` (`X33`); standalone classical `0x01`/`0x07` disabled from genesis (`BS29`); `< 1/3` BFT power per operator across `N >= 21` Era-1 PoA validators (`BS19`, `BS34`).
- **Signals:** `0x0A` execution time, `CT-JMT-512` state growth, or 3D-metered `T3` fee exceeding free-path subsidy targets (`Q15`).
- **Open questions:** pre-work disposition of inherited native `QRVM` low-address utility precompiles (`0x02` `sha256`, `0x04` `identity`, `0x05` `modexp`), and live `Chain_PQ` 3D vector-fee constants, `StateSlotQuota` deletion-rebate ratio, and held free-path `T3` dollar fee ceiling (`Q15`; [blockchain.md, Open Problems](../research/blockchain.md#open-problems)).

---

## Risk
**R-27. Post-quantum implementation pitfalls: `RFC 10073` component-key reuse and signature-byte nullifiers, unhedged `ML-KEM` coins, outer Fiat–Shamir repetition, and `pq_key_commitment` rotation hijack (`S40`, `X31`, `X33`, `S45`).** Subtle post-quantum hazards break security if implemented naively: `RFC 10073` composite signatures (`.49`/`.46`) forbid component-key reuse outside the composite key (`S40`, `RFC 10073` §3.1/§9.3) and lack quantum `SUF-CMA` (Shor mauls the classical signature half); `ML-KEM.Decaps` recovers encapsulation coin `m` (`RFC 10024` §6); outer `t`-fold parallel repetition `FS[Π^t]` (`t ≥ μ`) of 9-move `E77` suffers exponential `Q^μ` soundness loss (`E83` Thms 5–6, `X31`); and allowing `secp256k1`-only rotation of `pq_key_commitment` on `Base` lets an ECDLP attacker hijack `Chain_PQ` activation.

## Impact
High. Any of these creates a silent cross-protocol stripping, replay, seed-leakage, forged-delivery, or account-takeover vulnerability.

## Likelihood
Low by design, since each is explicitly prohibited in [cryptography.md](../research/cryptography.md), [blockchain.md](../research/blockchain.md), and [MVP Application Requirements](../research/MVP%20Application%20Requirements.md); Medium without dedicated negative tests.

## Mitigation
Forbid `RFC 10073` composite component-key reuse outside the composite key (`S40`) and keep `ISignaturePort` cohesive without subset-only public-key recovery ([cohesive-traits.md](../agents/standards/families/cohesive-traits.md)); key all replay, uniqueness, `txid`, and idempotency checks strictly on explicit signed nonces and interval counters (`CR-03`, `LC-05`, `LC-13`, `PC-03`, `X33`).
Hedge `Q17g` `ML-KEM-1024` (`0x0042`) / `MLKEM1024-P384` (`0x0051`) coin `m` on cohesive pairing stage (`pairing-stage-port` / `concrete-q17g-pairing-stage`) via the injected `entropy-port` + secret salt (`IW-05`), and pass injected `entropy-port` in narrow `deps` to hedged `concrete-signature-ml-dsa-87`, `concrete-signature-ml-dsa-65`, `concrete-signature-composite-mldsa87-p384`, and `concrete-signature-composite-mldsa65-p384` (forbidding `RFC 10073` `.49`/`.46` component-key reuse `S40`) while deterministic `concrete-signature-ed25519`, `concrete-signature-secp256k1`, `concrete-signature-p256`, and `concrete-signature-p384` hold zero `entropy-port` in `deps` ([further-member.md](../agents/standards/families/further-member.md), [standalone-signature.md](../agents/standards/code/composition/standalone-signature.md), [process-boundary-sources.md](../agents/standards/code/dependency-injection/process-boundary-sources.md)).
Amplify `E77` soundness strictly inside one protocol instance (`|C|`, `λ`, projection rows, `CR-09`), and require a self-signed `ML-DSA-87` calldata signature verified by conforming clients and `Chain_PQ` importers on any `Base` `pq_key_commitment` rotation (`LC-01`).

## Seed Examples
- A contract keys voucher replay on `keccak256(signature)` instead of `voucher_nonce`; a quantum adversary mauls the classical half of a composite signature and replays the claim, or a caller reuses an `RFC 10073` component key standalone (`S40`).
- A root device derives `m = H(holder_seed)` deterministically during `Q17g` pairing; the reader recovers `m` via `Decaps`.

## Mitigation Plan
- Audit every contract, `txid` computation, and daemon table for signature-hash nullifiers and `RFC 10073` component-key reuse, enforcing explicit nonces/counters and isolated composite keys everywhere (`S40`, `X33`).
- Test signature-malleated voucher/intent replays, component-key reuse refusals, unhedged-coin static checks, single-instance `E77` transcripts, and unsigned `pq_key_commitment` rotation rejections in CI (`LC-01`, `IW-05`, `PC-07`).

## Notes
- **Affected components:** `signature-port` (`concrete-signature-ml-dsa-87`, `concrete-signature-ml-dsa-65`, `concrete-signature-composite-mldsa87-p384`, `concrete-signature-composite-mldsa65-p384`, `concrete-signature-ed25519`, `concrete-signature-secp256k1`, `concrete-signature-p256`, `concrete-signature-p384`), cohesive pairing stage (`pairing-stage-port` / `concrete-q17g-pairing-stage` for `Q17g`, separated from persistent `custody-port`), `concrete-proof-lnp22-ve-*`, `adapter-chain-base` (`contracts/evm`), `adapter-chain-pq` (`contracts/pq`), claim verifier.
- **Dependencies:** injected `entropy-port` for hedged `Q17g` `ML-KEM` pairing stage (`concrete-q17g-pairing-stage`) and hedged `concrete-signature-ml-dsa-87`, `concrete-signature-ml-dsa-65`, `concrete-signature-composite-mldsa87-p384`, and `concrete-signature-composite-mldsa65-p384` concretes.
- **Sequencing:** enforced from initial interface and test authoring.
- **Guardrails:** zero `RFC 10073` component-key reuse (`S40`); zero signature-byte nullifiers (`X33`); zero unhedged `ML-KEM.Encaps` calls; zero outer `FS[Π^t]` loops (`X31`); zero `pq_key_commitment` rotations accepted without valid `ML-DSA-87` signatures.
- **Signals:** any negative replay or rotation guard test failing in CI.
- **Open questions:** none.

---

## Risk
**R-19. Accepted residual: modified-client retention and common piece-group keys.** A modified client can retain a decrypted credential past its interval. Every credential recovers the same encapsulated values, so the piece-group keys are common to every holder and exportable as a payload-proportional key file whose leak is unattributable.

## Impact
Medium for priced content; Low for the MVP's already-public corpus. A published key set decrypts the swarm copy for everyone at zero marginal cost and attributes to no one.

## Likelihood
High that the capability exists; it is a consequence of one canonical ciphertext under a symmetric cipher without trusted hardware and is recorded as not resolvable with known practical methods.

## Mitigation
Accepted and stated (`PCN-ANALOG-HOLE`, [concept.md](concept.md)). The piece-group size bounds how much one leaked key unlocks; classical `C11a` and optional `Alternative D` (`C11a` + `C12-MP` with conjunctive `0x0A` AND `0x10`–`0x19` verification on `Chain_PQ`, `BS29`) attribute a leaked raw credential to its entitlement against classical coalitions, while pure-PQ `Alternative B` (`C12-MP`) attributes at the asset level (`S27`, `S32`, `X34`).
The non-OSI source-available and separate commercial patent/protocol conformance licenses forbid distributing or operating a client that removes or bypasses entitlement enforcement (with zero production-network patent/protocol grant regardless of revenue and registration-backed accountable distributor identity on the production handshake reaching copied source and clean-room implementations for legal/operational accountability and revocability without claiming TEE binary attestation; [license_model.md](../research/license_model.md)); the decapsulation-to-cipher seam is preserved for a future multi-key PRF suite; and per-entitlement variance addresses plaintext attribution against unmodified clients in V2.

## Seed Examples
- A holder extracts and publishes the piece-group keys for a priced deployment; anyone holding the ciphertext decrypts it.

## Mitigation Plan
- Choose piece-group defaults (`16 KiB` classical; `4 MiB` PQ) with both sidecar overhead and per-key exposure in view.
- Do not describe the protocol as preventing modified-client retention; the specification claims bounded operation for the conforming client, not hostile DRM.

## Notes
- **Affected components:** the payload-cipher and KEM suite members under their owning member identifiers, piece-group size.
- **Dependencies:** none.
- **Sequencing:** none; not open.
- **Guardrails:** none.
- **Signals:** a published key set for a priced asset.
- **Open questions:** none; reopen only if a practical multi-key PRF suite becomes available as a real admitted member.

---

## Risk
**R-20. Accepted residual: pre-claim grant liveness and asset-scope attribution.** Under asset-scope suites (escrow suites and pure-PQ `Alternative B`, `S27`, `X34`), any current holder can reissue a grant's credential, so a new identity needs at least one holder online during an upstream outage — stricter than a blind seeder holding only ciphertext (and in the MVP, swarm retention replication is unenforced beyond voluntary seeding and the `SW-08` project seed host covering the core closure until Era-2 `PoL + WindowPoSt`; [MVP Scope, Retention Obligation](../research/MVP%20Scope.md#retention-obligation)) — and raw credentials attribute to the asset rather than an individual `tokenId` (explicit publishers wanting classical `tokenId` attribution on `Chain_PQ` may opt into `Alternative D`, `S32`).
Availability differs per operation and is stated per operation in [MVP Scope](../research/MVP%20Scope.md) and [feature-spec.md](feature-spec.md): cached plaintext needs nobody; an existing holder's encrypted read needs only a 2-of-3 quorum state view; a new escrow grant needs one online holder; post-claim issuance follows the publisher's policy.

## Impact
Low while the registry is available, since an identity without a credential is served by the registry and its request is fulfilled later, in its absence if need be; Medium during a registry outage, when a healthy swarm with no holder online is a real state and the new user is told truthfully that no grant author is reachable, with a retry succeeding once one appears.

## Likelihood
High that the condition exists; Low that it bites for popular packages; Medium for the long tail, which is where the availability differentiation is claimed.

## Mitigation
Accepted and stated. An identity without a credential is served by the registry while available and its request stays pending until any holder fulfils it, offline requesters included; the conforming client serves pending requests automatically as it seeds; the project seed host holds an entitlement and credential for every core-closure asset it seeds (`SW-08`); and a claim never needs the First Finder.

## Seed Examples
- A rarely used package's only holder is offline; blind seeders hold every byte; a new identity cannot obtain a grant until a holder returns, and the client says so.

## Mitigation Plan
- Verify grant fulfilment with the First Finder permanently offline (AS-26).
- Verify that a swarm with only non-holder seeders reports the missing-author reason identifier accurately and is not counted as new-user availability.
- Monitor grant fulfilment latency separately from swarm health.

## Notes
- **Affected components:** `concrete-delivery-stage`, `apps/seed-host`, and the availability pilot.
- **Dependencies:** none.
- **Sequencing:** `concrete-delivery-stage` authoring.
- **Guardrails:** First Finder absence affects nothing.
- **Signals:** grant fulfilment slowing while the swarm-health outcome identifier holds.
- **Open questions:** none.

---

## Risk
**R-28. Accepted residual: external release-artifact and upstream package-registry signing (`S30`, `LC08`).** Third-party release-artifact signing ecosystems (`Sigstore`, `Authenticode`, Apple notarization) and upstream package-registry attestations (`npm` `ECDSA P-256`) sit outside ChainTorrent's cryptographic authorship and remain classical until their upstream operators migrate.

## Impact
Medium at the time of use if classical PKI or `P-256` were broken before upstream migration (forged upstream alias statement or release signature); zero retroactive confidentiality impact because signatures carry no harvest-now-decrypt-later secret (`S23`).

## Likelihood
High that external ecosystems continue using classical signing in the near term; Low that ChainTorrent could unilaterally replace upstream registry keys.

## Mitigation
Accepted and bounded at the trust boundary (`S30`): ChainTorrent verifies upstream attestations on chain (`Base` `RIP-7212` `P-256`; `Chain_PQ` contract-only `0x0B` `p256`/`p384` and `0x0D` `sha512hash`, `LC08`, `BS29`, strictly forbidden for transaction sender authentication) against a governance-rotatable source-key table, checks decrypted bytes against lockfile `integrity` and universal `CT-MERKLE-512-4K-V1` `asset_root` (`PR-02`), holds project artifact-signing keys under `XA-08` custody with rotation/revocation, and admits post-quantum upstream schemes as separate thin adapter packages implementing `artifact-verifier-port`, plus their `IAttestationVerifier` chain verification counterparts, under open/closed extension ([further-member.md](../agents/standards/families/further-member.md), [closed-set-matches.md](../agents/standards/code/types/closed-set-matches.md)) as ecosystems adopt them.

## Seed Examples
- `npm` rotates from `ECDSA P-256` to a post-quantum or `P-384` registry key; `AdapterRegistry` and the source-key table bind the new verifier concrete with no change to existing asset roots.

## Mitigation Plan
- Verify forged and mismatched upstream signatures fail closed at both client (`FF-01`) and contract (`PC-02`).
- Rehearse project artifact signing-key rotation and revocation (`XA-08`).

## Notes
- **Affected components:** `artifact-verifier-port`, `adapter-ingest-npm` (`ingest-port`), `IAttestationVerifier` (`Base` `RIP-7212` and `Chain_PQ` `0x0B`).
- **Dependencies:** upstream ecosystem standards (`S30`).
- **Sequencing:** `XA-08` before first signed release.
- **Guardrails:** tampered artifacts (`SI-04`) and forged attestations (`FF-01`, `PC-02`) always rejected.
- **Signals:** upstream registry key-rotation advisories.
- **Open questions:** upstream `npm` / `Sigstore` post-quantum migration timelines.

---

## Risk
**R-29. Accepted residual: root custody recovery UX boundaries, platform residuals, and empirical funnel calibration (`IW-05`, `P-HOLDER-LIABILITY`).** Concluding [root-custody-recovery-ux-conclusion.md](../research/root-custody-recovery-ux-conclusion.md) closes the `R-09` `IW-05` gate with zero `custody-port` or Milestone `#16a` API churn while leaving six bounded accepted residuals:
(1) holder key-loss and compromise liability (`P-HOLDER-LIABILITY`, `PCN-KEY-CUSTODY`) — lost `.ctrecovery.json` bundles or forgotten passphrases without an offline record, stolen-`Root`-seed compromise beyond `LC-13` active-signer revocation, and involuntary forced transfer remain permanently out of scope;
(2) non-elevated Windows `scheduled-task` same-integrity memory inspection (`XA-09`, `SI-06`, `adapter-lifecycle-scheduled-task`), where Windows PPL is unavailable to third-party user-mode applications and same-integrity `OpenProcess(PROCESS_VM_READ)` remains an OS-level residual (closed under elevated dedicated-account `adapter-lifecycle-windows-service`);
(3) Rust `zeroize` compiler/hardware best-effort limits (`S-UX-04`, `E-UX-02`), where LLVM register/stack spills and move `memcpy` source slots sit outside application control;
(4) voluntary macOS (`org.nspasteboard.ConcealedType`/`TransientType`) and Linux X11 (`x-kde-passwordManagerHint=secret`) clipboard concealment conventions (`S-UX-04`, `E-UX-03`), which are not kernel-enforced confidentiality;
(5) Stage-1 `Base` pre-binding fail-closed posture pending additive `D-CHAIN-PORT-UNBOUND-ACCOUNT-VIEW` in `chain-port` + `adapter-chain-base`, refusing custody writes rather than guessing on `InsufficientReachableAgreement` (while Stage-2 `Chain_PQ` proves non-existence natively via `CtJmtStateProofPacket { is_inclusion: false }`); and
(6) empirical JS-developer onboarding funnel conversion vs. drop-off (`R-ONBOARDING-CACHE-ONLY`, `E-ONB-USABILITY-AND-NIST`), transferred from `abstract`-level HCI cohorts pending local `RO-03` dogfood calibration.

## Impact
Medium for an individual holder who loses both backup and passphrase (`P-HOLDER-LIABILITY`) or runs under same-integrity compromise on non-elevated Windows `scheduled-task`; Low for compiler/clipboard residuals, Stage-1 `Base` pre-binding fail-closed refusal (which preserves `R-NO-SILENT-FORK`), and `RO-03` funnel tuning.

## Likelihood
High that platform limits (`XA-09` non-elevated Windows, LLVM `zeroize` spill limits, voluntary macOS/X11 clipboard conventions) and holder-custody responsibility (`P-HOLDER-LIABILITY`) persist; Undetermined for JS-developer onboarding drop-off prior to `RO-03` dogfood measurement.

## Mitigation
Accepted and bounded in [root-custody-recovery-ux-conclusion.md](../research/root-custody-recovery-ux-conclusion.md):
- `P-HOLDER-LIABILITY` is mitigated via anti-reset-fallacy warnings (`C-KIT-COMPANION-SHEET`), Tier 2 blocking backup gates (`PC-01`+publisher seed, `PC-03`, `RO-02`, `LC-05` paid resale, `IW-05` `Reader` pairing, `IW-06`/`LC-01` rotation) requiring 4-phase zero-plaintext round-trip verification (`BackupVerificationReceipt`), and honest `LC-13` compromise disclosures.
- Non-elevated Windows `scheduled-task` is disclosed verbatim in `XA-09` and closed under elevated `adapter-lifecycle-windows-service`.
- Rust `zeroize` spill limits are bounded by workspace `zeroize = "1.9"`, pre-sized `SecretWrapper`/`Zeroizing` buffers, `mlock`/`VirtualLock`, `PR_SET_DUMPABLE=0`/`PT_DENY_ATTACH`, single-call `RecoverRootFromHolderSeed` + immediate drop, and zero-secret Tauri/VS Code webviews (`S-UX-02`, `X-UX-01`).
- Clipboard markers are bounded by strictly opt-in outbound secret copy (default off), excluding X11 `PRIMARY`, and 45 s digest-guarded auto-clear (`X-UX-04`).
- Stage-1 `Base` pre-binding stays fail-closed until `D-CHAIN-PORT-UNBOUND-ACCOUNT-VIEW` lands ([root-custody-recovery-ux-deferred-requirements.md](../research/root-custody-recovery-ux-deferred-requirements.md)), and onboarding friction is kept off Tier 0 (`PCN-CACHE-ONLY-MODE`) and Tier 1 free installs while calibrated empirically via privacy-preserving `RO-03` dogfood telemetry.

## Seed Examples
- A developer running non-elevated `adapter-lifecycle-scheduled-task` on Windows executes untrusted same-integrity code that calls `OpenProcess(PROCESS_VM_READ)` against the daemon (`XA-09`).
- A user attempts fresh-profile `Root` restore on Stage-1 `Base` before any on-chain binding exists and before `D-CHAIN-PORT-UNBOUND-ACCOUNT-VIEW` lands; the FSM fails closed with zero custody writes rather than silently creating a forked principal.

## Mitigation Plan
- Enforce RustCrypto `argon2` `NF-M13` admission (`cargo audit`/`cargo deny` SemVer check) and cross-host `Argon2id` latency calibration in `apps/calibration` (`I-KDF-AND-ENTROPY`).
- Run both `XA-01` recovery-bundle fuzz targets (`fuzz_recovery_bundle_parse_and_admit`, `fuzz_recovery_bundle_decrypt_framing`) and verify all 4 non-breaking `E-UX-05` conformance checks (`adapter-custody-keyring` `Root`+`XA-02` on `ReadCustodiedMaterial` `9_u8`; `concrete-identity-stage` `> 256` `PersistEntitlementEnvelope` `4_u8` overflow backfill; `apps/daemon` just-in-time `XA-02` nonce TTL; `apps/cli` `SecretWrapper`-framed local `ipc-port` passphrases).
- Run per-OS `IC-10` WCAG 2.2 AA & `Polkit` CI checks and calibrate onboarding funnel conversion locally via privacy-preserving `RO-03` dogfood telemetry; land additive `D-CHAIN-PORT-UNBOUND-ACCOUNT-VIEW` in `chain-port` + `adapter-chain-base` when Stage-1 `Base` pre-binding restore is prioritized.

## Notes
- **Affected components:** `concrete-identity-stage`, `apps/daemon`, `adapter-custody-keyring` (zero Milestone `#16a` API churn), `apps/cli`, `apps/desktop`, `shells/vscode-extension`, `adapter-lifecycle-scheduled-task`, `chain-port` + `adapter-chain-base` (`D-CHAIN-PORT-UNBOUND-ACCOUNT-VIEW`), `apps/calibration`.
- **Dependencies:** `D-CHAIN-PORT-UNBOUND-ACCOUNT-VIEW` for Stage-1 `Base` pre-binding restore ([root-custody-recovery-ux-deferred-requirements.md](../research/root-custody-recovery-ux-deferred-requirements.md)); `RO-03` dogfood run for empirical funnel calibration.
- **Sequencing:** `argon2` `NF-M13`/latency, 2 `XA-01` fuzz targets, 4 `E-UX-05` checks, and `IC-10` CI checks run at `concrete-identity-stage` / `apps/daemon` / `apps/calibration` admission; accepted residuals remain documented rather than open.
- **Guardrails:** zero silent principal creation (`R-NO-SILENT-FORK`), zero plaintext recovery secrets in webviews/CLI-args/env/`ST-04`/`tracing`, and zero `custody-port` or Milestone `#16a` API churn (`R-PORT-COMPAT`).
- **Signals:** `RO-03` dogfood onboarding drop-off or Tier 2 verification abandonment; any `argon2` advisory or latency regression; any `E-UX-05` or `XA-01` fuzz regression.
- **Open questions:** none; accepted residuals and deferred seam (`D-CHAIN-PORT-UNBOUND-ACCOUNT-VIEW`) recorded explicitly.

---

# Additional Content

## Summary table

This summary renders the register's risk, impact, likelihood, and owner-role ratings for review.

| ID | Risk | Impact | Likelihood | Owner by role |
| --- | --- | --- | --- | --- |
| R-01 | Unauthorized redistribution and irrevocability of ingested packages | Medium | Medium | Project lead |
| R-02 | Cryptographic cost makes installs noticeably slower | High | Medium | Cryptography implementer |
| R-03 | Delivery proof or on-chain/native verifier flaw | High | Low / Medium | Cryptography implementer |
| R-04 | Execution breadth across platforms and `Chain_PQ` | High | High | Project lead |
| R-05 | Beachhead parity with existing tools | High | Medium | Project lead |
| R-06 | Consumption privacy for developers | High / Medium | High | Project lead |
| R-07 | Daemon as supply-chain surface | High | Medium | Daemon implementer |
| R-08 | Free-path abuse, subsidy, and held `Chain_PQ` fee ceiling | Medium | Medium | Relayer operator |
| R-09 | Drafting- and pre-work-gated selections | Medium | Medium | Project lead |
| R-10 | Legal framings, regulation, and cryptographic export review | Medium / High | Medium | Project lead |
| R-11 | First Finder race, `deployment_id` collision, and saga failure | Medium | Low | First Finder implementer |
| R-12 | Launch-chain properties change prior to `Chain_PQ` cutover | Medium | Medium | Chain adapter implementer |
| R-13 | Escrow-salt custodian | None | Foreclosed by design | Project lead |
| R-14 | Adapter registry governance and scaffolding | Medium | Medium | Project lead |
| R-15 | Settlement reversal | Low | Low | Chain adapter implementer |
| R-16 | Claim verifier attestation key compromise | High | Low | Claim verifier operator |
| R-17 | Secret leakage or un-erased setup trapdoor intermediates | High | Low / Medium | All implementers |
| R-18 | Installation misconfiguration | High | Low | Installer implementer |
| R-21 | Remote head rendezvous over claimed daemons | High when built / none in MVP | Low | Project lead |
| R-22 | Account-to-identity mapping as deanonymizing record | High when built / none in MVP | Medium | Project lead |
| R-23 | First-run disk and bandwidth doubling | Medium | High | Daemon implementer |
| R-24 | Lost or compromised device; pairing or custody upgrade fault | Medium | Medium / Low | Daemon implementer |
| R-25 | Retroactive quantum HNDL (`S23`) and ~256-bit curve watch (`Q17a`) | High unmitigated / Low under `Base` policy | High (quantum) / Low / Undetermined (classical) | Cryptography & chain lead |
| R-26 | First-party `Chain_PQ` engineering and `B_freeze` snapshot migration | High for confidential catalogs / Low on `Base` | Medium | Chain & VM implementer |
| R-27 | PQ pitfalls (`S40` component-key reuse, `X31` parallel FS, `X33` sig-nullifiers / `ML-KEM` coin / rotation) | High | Low / Medium | Cryptography & contract implementers |
| R-19 | Accepted residual: modified-client retention and common keys | Medium / Low | High | None |
| R-20 | Accepted residual: pre-claim grant liveness and asset-scope attribution | Low / Medium | High / Low / Medium | None |
| R-28 | Accepted residual: external release and upstream registry signing (`S30`) | Medium | High | None |
| R-29 | Accepted residual: root custody recovery UX boundaries, platform limits, and funnel calibration (`IW-05`, `P-HOLDER-LIABILITY`) | Low / Medium | High / Undetermined | None |

## Relationship to the other documents

[concept.md](concept.md)'s Preferences, Concessions and Non-Goals, the preserved [business-case.md](business-case.md)'s Risks & Mitigation and SWOT, [feature-spec.md](feature-spec.md), [technical-approach.md](technical-approach.md)'s Risk Mitigation table, [success-metrics.md](success-metrics.md)'s Guardrails and Risk Signals, and [dependency-map.md](dependency-map.md)'s Risk Mitigation table and Open Questions all name subsets of these risks. This register is the consolidated list; where an earlier companion document names a risk not here, the register is incomplete and should be extended rather than the companion trimmed. `R-01`, `R-06`, `R-10`, `R-14`, and `R-25`–`R-29` are inherited directly from the research and specification documents and recorded so every build and launch decision proceeds with them visible.

## What this register does not cover

Revocable private git repositories and Dropbox/Box/OneDrive-style tracked folders ([private-projects.md](features/private-projects.md), `US-PUB-PRIVATE-REVOKE`, `CRQ-PRIVATE-REVOCABLE` — kept deferred outside this active MVP planning chain pass per [concept.md, Answers to Document Questions](concept.md#answers-to-document-questions)), and deferred V2+ items in [MVP Scope](../research/MVP%20Scope.md) (`Deferred to V2+, but Architecturally Protected` — seeder compensation, retention enforcement, Sybil resistance, per-entitlement variance, streaming, private content, and the post-claim pricing paradox), carry their own risks that the MVP does not encounter.
Likewise, deferred Era-2 `Chain_PQ` `PoL + WindowPoSt` / macroeconomic `"Game of Life"` activation, the standalone `Cross-Chain Forex Payment Translator` (`BS28`, [blockchain.md, Open Problems](../research/blockchain.md#open-problems)), and the consolidated Layer-2 (`UN-01`–`UN-05.5`, [network-deferred-requirements.md](../research/network-deferred-requirements.md)) and Layer-3 (`UA-01`–`UA-08.3`, [application-deferred-requirements.md](../research/application-deferred-requirements.md)) preservation backlogs sit outside this register's scope and are protected behind verified non-blocking architectural seams.
The additive V2 recovery seams in [root-custody-recovery-ux-deferred-requirements.md](../research/root-custody-recovery-ux-deferred-requirements.md) (`D-V2-SLIP39-THRESHOLD-SHARES`, `D-V2-HSM-WRAPPING-PKCS11-V32`, `D-V2-SPLIT-SECRET-2SKD`) likewise sit outside the active MVP risk register behind zero-churn additive seams above `ICustodyPort` (distinct from the downstream Stage-1 `Base` pre-binding lookup `D-CHAIN-PORT-UNBOUND-ACCOUNT-VIEW`, whose fail-closed posture is tracked in `R-29`).
Deferred licensing, patent, distributor-governance, and entitlement-class matters in [license_model.md, Deferred matters](../research/license_model.md#deferred-matters) — exact patent claims and prosecution, exact waterfall fee percentages and allocation formulas, end-user/node-operator/federated-node identity, alternative-distributor credential issuance, delegation, and multi-distributor governance workflows past the MVP single-distributor boundary, governance transition to a foundation, and rental, lending, or other future entitlement types — likewise sit outside the active MVP risk register beyond the open legal-drafting gates tracked in `R-09` and `R-10`.
