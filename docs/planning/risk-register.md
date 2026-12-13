<!-- Template: antithesis_risk_register.md -->
# Risk Register

## Overview

Specific identified risks to ChainTorrent's MVP and reconciled post-quantum transition, consolidated from [post-quantum-transition.md](../research/post-quantum-transition.md), [cryptography-critical-path.md](../research/cryptography-critical-path.md), [cryptography.md](../research/cryptography.md), [MVP Scope](../research/MVP%20Scope.md), [MVP Application Requirements](../research/MVP%20Application%20Requirements.md), and the planning documents written against them: the [business case](business-case.md), its [critique](business-case-critique.md), the [feature spec](feature-spec.md), the [technical approach](technical-approach.md), the [technical feasibility assessment](technical-feasibility.md), the [non-functional requirements review](non-functional-requirements.md), and the [success metrics](success-metrics.md).

Each risk is one block below with the template's fields; the Notes field of each carries affected components, dependencies, sequencing, guardrails, signals, and open questions, which the document descriptor asks for and the template does not name separately.

Ratings are qualitative. **Impact** is High when the risk would block release, break an invariant, or lose the adopting population; Medium when it would degrade a release-defining metric or require rework across more than one component; Low when it is contained. **Likelihood** is High when the sources record the condition as inherent or unmeasured; Medium when it depends on a decision or measurement; Low when the design already forecloses it and only implementation error remains. The sources supply no probabilities and none are invented.
Impact and likelihood are declared as rating identifiers in the module implementing this register, one spelling per real rating and an explicit typed ordering for risk sorting; ratings and accepted-residual status are carried as identifiers in risk records and comparisons, their spellings rendered only in the register and summary output. Risks are ordered approximately by the product of the two ratings, highest first, with accepted residuals last because they are not open.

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
The principle is stated in the specification and MVP Scope: free public distribution by the rights holder's own choice, with public npm availability as the implementing test, and the residual named as redistribution and irrevocability rather than denied revenue. The MVP ingests whatever npm serves; a license check at ingest is a later policy decision. Advisory backlinks and the local trust set are the specification's mechanism for a publisher's later objection to reach clients without registry mutation.

## Seed Examples
- A vendor publishes a proprietary SDK to npm at no charge under a license that forbids redistribution. A First Finder ingests it and the swarm serves it permanently. Every user could already download it from npm; the vendor's objection is to the redistribution and to being unable to withdraw it, not to lost sales.
- A publisher unpublishes a package from npm for a reason of their own; the swarm continues to serve it and the publisher's only recourse is an advisory.

## Mitigation Plan
- Carry the principle and its residual into onboarding messaging.
- Give a publisher, when the advisory mechanism is built, a visible channel for objection that conforming clients can act on locally, the objection and advisory dispositions carried as owning identifiers.

## Notes
- **Affected components:** `ingest/npm` as the ingest family's member identifier selected through settings-carrying admission beneath the ingest factory, First Finder bootstrap workflow, seed hosts, MVP Scope's ingest section, business case; advisory backlinks in V2.
- **Dependencies:** none technical; a policy decision.
- **Sequencing:** before the First Finder engine milestone.
- **Guardrails:** no First Finder ingest from a source the public cannot retrieve at no charge; eligibility carried as an owning disposition identifier, configured source text admitted only at its boundary, source and refusal identities preserved in First Finder and seed-host records, and advisory output rendered without diagnostic names.
- **Signals:** a rights holder's objection to a specific escrowed asset.
- **Open questions:** none in the MVP.

---

## Risk
**R-02. Measured cryptographic cost makes installs noticeably slower.** Byte, latency, proof, and gas figures come only from measurement. If decapsulation per piece group multiplied by groups per package, plus a state read per attempt, adds a noticeable fraction to a developer's install, the north-star benefit is not felt and the adopting population notices.

## Impact
High. Interactive install wall-clock is the binding constraint every other metric is subordinate to.

## Likelihood
Medium. Classical sidecar overhead (`~0.8–1.4%` at `16 KiB` piece groups) and post-quantum `C12-MP` capsule overhead (`~1.5–1.8%` at `4 MiB` piece groups, `45.6–75.8 KiB` per capsule) are bounded, and `E93` host microbenchmarks establish fast primitive baselines (`419.5 MiB/s` `cSHAKE256-512` 1-core leaf hash, `2.96 µs` `KMAC256`, `~0.29–0.57 ms` 3 GHz scalar CPU for `Chain_PQ` `0x0A` verification), while end-to-end Rust KEM decapsulation and live network state-read latency await `apps/harness-crypto` and dogfood measurement.

## Mitigation
Configure piece-group defaults (`16 KiB` classical baseline; `4 MiB` post-quantum scale) and attempt-rule parameters as hash-card fields; measure sizes, timings, and gas/CPU across both classical (`Base` Sepolia) and post-quantum (`C12-MP` + `E77`/`E84`) suites in `apps/harness-crypto` and the dogfood run, adjusting defaults for subsequent deployments where the data supports a better value. Instrument state-read volume and latency per install to tune `τ_soft`. Install-once content crosses the attempt boundary rarely, bounding exposure for the package corpus.

## Seed Examples
- On the chosen network, a state view at the declared tier takes long enough that a thousand-package closure, even paginated, adds seconds a developer notices.
- Choosing an overly small piece-group size on a post-quantum deployment inflates `C12-MP` sidecar bytes and decapsulation count.

## Mitigation Plan
- Run `apps/harness-crypto` across declared classical and post-quantum suites, recording capsule, envelope, and proof sizes, decapsulation time, proof times, and verifier gas/CPU against configured defaults (CD-07, AS-21).
- Adjust piece-group defaults where measurements support it, recording measurements and defaults in force in release evidence through canonical spellings or wire codes only.
- Measure whole-command time, authorization fraction, and state-read latency during the dogfood run; tune `τ_soft` and `τ_wallet`.
- Report every adjustment with the data behind it.

## Notes
- **Affected components:** `apps/harness-crypto`, encrypted consumption, the chain family's settlement and entitlement-state views, deployment hash-card parameters.
- **Dependencies:** `apps/harness-crypto` across declared classical and PQ suites; the dogfood run.
- **Sequencing:** the harness grouping and the dogfood run precede the adjustments and release-evidence records that consume their measurements; unrelated work does not wait on either.
- **Guardrails:** none; the measurement drives adjustment (RO-06).
- **Signals:** authorization fraction of install wall-clock rising; the `PENDING_SETTLEMENT` authorization-decision identifier's dwell time rising.
- **Open questions:** measured paginated batch-read latency on `Base` and `Chain_PQ`.

---

## Risk
**R-03. Delivery is not proof-secure, or an on-chain / native verifier diverges from the Rust reference.** Both the classical (`C11` + `SchnorrFs`) and post-quantum (`C12-MP` + `MlweEnvelope` + `Lnp22Ve` `E77`+`E84`) compositions have full derivations and blind second-agent re-derivations agreeing within `< 5.1%` (`E94`), rather than an external third-party audit, and the Rust reference verifiers must match both the Solidity `Base` verifier (`contracts/evm`) and the native `Chain_PQ` `0x09`/`0x0A` precompile verifiers (`contracts/pq`) bit for bit.

## Impact
High. Delivery soundness prevents a seller being paid without delivering a valid, resalable credential (`R09`) and prevents an envelope for one entitlement being recorded against another; a verifier flaw or relaxation (`X29`) silently breaks the settlement boundary.

## Likelihood
Low for the mathematics (`S24` and `S35`–`S39` proved in the QROM and independently confirmed in `E94`); Medium for implementation, where canonical field encodings, `p, q_2 ≡ 5 mod 8` 7-layer NTT / radix-`2^{18}` `uint64` arithmetic, `E84` round-prefixed 512-bit Fiat–Shamir chains, subgroup checks, and `T1` short-key PoP (`0x09`) are exact failure points.

## Mitigation
External cryptographic review before any priced deployment; capability-only family surfaces with `<Family>CollaboratorSet` visitor bundles; automated constant and wire-coded vector generation from the Rust reference; and bit-for-bit cross-verification against both `contracts/evm` (`BLS12-381`/`BN254`) and `Chain_PQ` `0x09`/`0x0A`, mutating every statement field, round chain, and response (CR-08–CR-10, CD-03, AS-13).

## Seed Examples
- The `BN254` batched pairing-product check is implemented unweighted rather than hash-weighted, letting a crafted proof pass.
- An `Lnp22Ve` implementation omits one round index in `E84`'s 512-bit hash chain `h_i = H(i - 1, h_{i-1}, a_i)` or uses relaxed `c_bar ≠ 1` (`X29`), stranding secondary resales (`R09`).
- A buyer registers a malformed `Module-LWE` key without `0x09` `ctMlwePopVerify` or an off-subgroup `G2` key on `BLS12-381`.
- Two pairing libraries encode the same target-group element to different bytes (`CR-10`), or Rust and `0x0A` disagree on `I_ν` `a_head` mod-`p` centering.

## Mitigation Plan
- Implement Rust reference verifiers first and generate constants and wire-coded test vectors for `contracts/evm` and `Chain_PQ` `0x09`/`0x0A`.
- Enforce exact target-group encoding vectors (`CR-10`) on pairing concretes and Core-SVP BKZ / exact-norm vectors (`E93`, `CR-08`, `CR-09`) on `C12-MP` and `Lnp22Ve`.
- Run mutation and replay suites over every statement field, round commitment, and PoP check across all declared concretes.
- Commission external cryptographic review in parallel with the harness and gate priced deployments on its disposition.

## Notes
- **Affected components:** `kem`, `envelope`, `proof`, `pairing`, `hash-to-scalar`, `contracts/evm`, `Chain_PQ` `0x09`/`0x0A` & `contracts/pq`, and `apps/harness-crypto`'s `generate` and `verifier` families.
- **Dependencies:** declared classical and post-quantum verifier forms.
- **Sequencing:** the harness grouping; registry contract deployments; external review before Transaction Flow Proof.
- **Guardrails:** zero accepted invalid deliveries; zero Rust-vs-chain verifier divergences.
- **Signals:** any vector divergence between Rust and `contracts/evm` or `Chain_PQ` `0x09`/`0x0A`.
- **Open questions:** external reviewer selection and lead time.

---

## Risk
**R-04. Execution breadth across platforms and `Chain_PQ`, and the strict completion boundary.** Every operational requirement carries a boundary-crossing proof, every acceptance scenario runs packaged on clean Windows, macOS, and Linux machines, four control surfaces, signed installation and service lifecycle, two chain stages (`contracts/evm` on `Base` plus `theQRL/go-qrl`-modeled first-party `Chain_PQ` with `0x08`–`0x0B`, ~2 s BFT, sponsorship, and `B_freeze` migration), three services, and a demonstration harness, with no timeline or budget set against them.

## Impact
High. Delivery risk, not design risk: publishing, claims, Transaction Flow Proof, and `Chain_PQ` network engineering sit late in the graph, and the completion boundary forbids mocked adapters, off-chain-only verifiers, and manually prepared machines as completion evidence.

## Likelihood
High. The breadth is a fact of the requirements and no schedule or team exists to set against it.

## Mitigation
Producer-first, test-first, bottom-up sequencing (`docs/agents/`, [dependency-map.md](dependency-map.md)) — every provider-owned identifier, settings admission, declaration lookup, and composition admission placed before its consumers — plus clean decoupling between the `$0.00` public-plaintext `Base` launch path (anchored from Day 1 with `bytes64` `pq_key_commitment`) and the parallel `Chain_PQ` track that gates confidential paid catalogs. Deferred V2 items stay deferred.

## Seed Examples
- Platform-specific service lifecycle on one supported OS consumes the effort planned for credential delivery.
- The license text waits on legal drafting while engineering completes, holding release.

## Mitigation Plan
- Execute in dependency-ordered producer stages (`docs/agents/standards/structure/tdd-ordering.md`, [dependency-map.md](dependency-map.md)), staffing cross-platform packaging and `Chain_PQ` VM engineering in parallel with protocol workflows.
- Define the demonstrable milestone with its own north-star and install wall-clock measurement.
- Calibrate team sizing and schedule estimates from measured `apps/harness-crypto` throughput.

## Notes
- **Affected components:** all.
- **Dependencies:** drafting-gated selections (`R-09`) and `Chain_PQ` engineering (`R-26`).
- **Sequencing:** throughout.
- **Guardrails:** completion boundary as written; no test-only bypass.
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
Lead the developer value proposition with what substitutes cannot do: the swarm holds what anyone fetched, not what one machine fetched. Use the business case's build-platform superseeder mechanism as the adoption engine. Present supply-chain benefits, on-chain provenance and advisories that follow content across re-encryptions via the universal `CT-MERKLE-512-4K-V1` `asset_root`, as first-class. Measure the north star on the dogfood population before release so the claim is evidenced.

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
State the exposure at onboarding, where the request and prefetch behaviors are consent items and the cache-only member of the installation-mode identifier, with no chain identity and no request, exists for a user who wants only the local cache and the registry; default, cache-only, own-node, and configured-RPC selections carry their owning member or mode identifiers with settings admitted through the responsible families. Read state from the client's own node where it can, which discloses nothing through the read path. Record the private-content and individual cases as open in the specification, with candidate constructions, and gate any private-registry member through declaration and composition admission before identity, request, or read side effects.

## Seed Examples
- A developer's identity is linked to a real name by one transaction; their entire install history, with timing, is retroactively public.
- A configured RPC provider logs a client's state-read stream and reconstructs its dependency set in real time.

## Mitigation Plan
- Carry the exposure in onboarding consent text, with consent and read-path choices recorded as identifiers.
- Prefer own-node state reads in the default configuration where a light client is available.
- Keep the candidate constructions — ephemeral wallets, blinded reads, aggregate settlement, zero-knowledge entitlement proofs — recorded as open V2 design directions in [cryptography.md](../research/cryptography.md) (`Dependency Graph Privacy`).

## Notes
- **Affected components:** entitlement contract, entitlement-state adapter, onboarding, documentation.
- **Dependencies:** the auditability-versus-privacy tension, unresolved.
- **Sequencing:** consent text before release; constructions post-MVP.
- **Guardrails:** telemetry records no identifying data beyond what the ledger publishes.
- **Signals:** adoption objections citing privacy.
- **Open questions:** which side of the tension a resolution sacrifices.

---

## Risk
**R-07. The daemon and registry redirect are a supply-chain attack surface.** A local registry endpoint on every developer machine, redirecting the package manager, is precisely the component an attacker would want. The protocol's own distribution channel, signed artifacts and updates, is a second surface.

## Impact
High. A compromised daemon can serve arbitrary tarballs to every project on the machine; a compromised update channel can do so to every machine.

## Likelihood
Medium. The Application Requirements address it: authenticated artifacts and updates, least-privilege authenticated local API, untrusted-until-validated inputs, verified content addressing before anything is served. Residual risk is implementation error and key management for signing.

## Mitigation
Artifact and update authentication under the artifact-verifier family's scheme identifier (`SI-04`, `IC-02`, `SI-17`, `XA-08`); plaintext served only after verification against the universal 64-byte `CT-MERKLE-512-4K-V1` `asset_root` or verified upstream attestation (`PR-04`, `EC-07`, `FF-01`); authenticated least-privilege IPC requiring interactive local-presence confirmation through a daemon-owned surface for transfer, key export, settings mutation, and binding changes (`XA-02`) backed by a documented supply-chain threat model (`XA-09`); `RFC 10024` `0x11ED`/`0x11EC` TLS 1.3 and pinned pure `ML-DSA-87` daemon/relayer channels (`XA-11`); boundary fuzzing (`XA-01`); and explicit, visible, reversible redirect (`SI-07`).

## Seed Examples
- A malicious local process calls the daemon's IPC and obtains a decrypted credential or administrative authority.
- A tampered update artifact with valid-looking metadata replaces the working daemon.

## Mitigation Plan
- Signing-key custody and rotation for artifacts as part of the release process.
- IPC authentication and capability separation carried as IPC member, principal, and capability identifiers, tested from untrusted local users and project scripts.
- Fuzz every adapter contract and IPC request as untrusted documents narrowed by their owners, with validation refusals carried as typed errors.
- Security review of the daemon alongside the cryptographic review.

## Notes
- **Affected components:** installer, daemon, IPC, update mechanism, package host.
- **Dependencies:** platform credential stores for signing verification.
- **Sequencing:** the swarm, contracts, daemon skeleton, and package-host milestones.
- **Guardrails:** no protected side effects from untrusted input; no unauthenticated artifact executed.
- **Signals:** any IPC call from a principal whose capability identifiers do not cover it succeeding beyond package requests; relevant composition admission completes before artifact execution, redirect, or protected IPC effects.
- **Open questions:** none; XA-08 fixes signing-key custody and rotation.

---

## Risk
**R-08. Free-path abuse and subsidy exhaustion.** Every free mint verifies a proof on chain at relayer expense, every new identity costs a binding transaction, and payment locks can be opened and abandoned. The subsidy is unfunded, unsized, and scales with adoption.

## Impact
Medium. Exhaustion stops free onboarding, which is the MVP's only onboarding; griefing ties up buyers' funds briefly.

## Likelihood
Medium for cost growth with adoption on `Base` (where L2 execution is cheap and L1 calldata dominates) and on `Chain_PQ` (where `0x0A` CPU is `~0.29–0.57 ms` while `223–676 KiB` QROM `T3` dollar fee ceilings remain held pending live `Chain_PQ` fee parameters under `Q15`); Medium for deliberate abuse.

## Mitigation
Global per-window expenditure budgets and maximum sponsored liabilities alongside per-identity rate limits sized to a realistic dependency closure (`LC-10`, `RO-01`, `AS-27`); short published lock expiries with refund; explicit typed sponsorship failure states that queue requests locally and never produce false authorization; and per-install relayer gas/fee telemetry (`RO-03`). Sponsorship (`ERC-4337` / relayer on `Base`, native `LC07` on `Chain_PQ`) is named as scaffolding to be replaced, and `Chain_PQ` free-path dollar fee ceilings are held until live `Chain_PQ` fee parameters exist (`Q15`).

## Seed Examples
- Many fresh identities flood free mints for one package; each mint costs a precompile verification.
- A buyer opens locks against many listings and lets them lapse.

## Mitigation Plan
- Size the grant pool from measured gas per mint and per binding after the harness and dogfood run.
- Set rate-limit policy as a relayer parameter, not a contract constant, the rate-limit decisions typed.
- Define what replaces the subsidy and when free onboarding ends, in the business case.

## Notes
- **Affected components:** relayer, entitlement contract, lock logic.
- **Dependencies:** launch network for gas; ERC-4337 support.
- **Sequencing:** the relayer milestone, entering on the chain and submission families.
- **Guardrails:** grant pool not drained by a flood.
- **Signals:** subsidy consumption rising faster than identity creation.
- **Open questions:** pool funding source and size; replacement path.

---

## Risk
**R-09. Drafting-gated selections delay node authoring.** The license text and custody recovery UX gate the work that depends on them.

## Impact
Medium. The license gates release, not nodes; recovery UX gates the identity milestone.

## Likelihood
Medium. The license and recovery UX have owners and milestones.

## Mitigation
Treat the license as a release prerequisite; decide recovery UX at the identity milestone.

## Seed Examples
- Recovery UX is left to the desktop milestone, and the identity milestone's custody adapter is reworked to fit it.

## Mitigation Plan
- Decide custody recovery UX before the identity milestone.
- Start license drafting with the harness.

## Notes
- **Affected components:** identity, licensing.
- **Dependencies:** legal drafting; the identity milestone's design.
- **Sequencing:** before the work that depends on each.
- **Guardrails:** no node authored against an unrecorded decision, and no consuming node authored before its provider identifier, declaration lookup, selection admission, and composition admission exist at earlier dependency positions; any missing producer function receives a complete node between its last producer and first consumer.
- **Signals:** a node's `deps` element naming an unresolved adapter — an unresolved adapter selection carried as a typed planning refusal rather than a text name.
- **Open questions:** the license text, the recovery UX.

---

## Risk
**R-10. Legal framings overreach and regulatory questions are unexamined.** The planning documents invoke digital first sale and the fair-use line for machine-learning corpora; neither transfers to verbatim redistribution. Tradeable priced entitlements settling in a named payment asset carried as the payment family's asset identifier, even in the dogfood proof where that identifier's member is Base's native asset, and a paymaster — the submission family's member identifier — subsidizing transactions may attract securities, consumer-protection, or money-transmission scrutiny that no document considers.

## Impact
Medium for the MVP, whose corpus was distributed to the public at no charge by its publishers and whose priced proof is nominal; High for the path to priced content.

## Likelihood
Medium. The MVP's exposure is bounded as R-01 describes; the regulatory questions are unexamined rather than known to be adverse.

## Mitigation
Restate the legal framings as analogies and name licensing as the actual protection. Commission legal and export/distribution review (`LI-01`, `LI-02`) scoped to the license text, the eligibility rule, the regulatory treatment of priced entitlements (confined on `Base` to already-public open-source dogfood bytes, `LC-03`) and the paymaster, and shipping a packaged client containing `AES-256`, lattice (`ML-KEM`, `ML-DSA`, `Module-LWE`), and pairing cryptography across supported platforms, in parallel with the harness.

## Seed Examples
- A reader of the business case takes "digital first sale" as a legal basis and relies on it.
- The paymaster is characterized in some jurisdiction as a regulated payment service.

## Mitigation Plan
- Keep the legal framings as analogies across the planning set.
- Legal and cryptographic export review (`LI-01`, `LI-02`) in parallel with the harness.
- Record the outcome in release evidence (`LI-02`) and [MVP Scope](../research/MVP%20Scope.md)'s licensing section.

## Notes
- **Affected components:** business case, licensing, relayer, priced dogfood path.
- **Dependencies:** R-01.
- **Sequencing:** before the transaction flow proof.
- **Guardrails:** no priced deployment before legal and export review (`LI-02`); the payment asset and sponsorship mechanism are compared as identifiers in legal-review, dogfood, lock, and deployment records, and payment, submission, chain forms, and chain composition admission completes before any priced deployment or transaction.
- **Signals:** none technical.
- **Open questions:** which jurisdictions; whether the reference client and protocol libraries carry different licenses.

---

## Risk
**R-11. First Finder bootstrap fails, duplicates, or races incorrectly.** Two finders ingest the same version and produce different ciphertexts; a loser fails to destroy its issuance secret; a bootstrap job completes twice or never after the initiating process exits.

## Impact
Medium. Duplicate deployments or parameter sets fragment the swarm; a retained loser issuance secret is plaintext-equivalent capability outside custody rules; a never-completing job means the asset never reaches the swarm.

## Likelihood
Low. State-locked registration on the universal 64-byte `CT-MERKLE-512-4K-V1` `asset_root` (Option C1), loser destruction, and durable idempotent jobs are specified with explicit proofs (FF-03, FF-05, FF-07, AS-10, AS-12, AS-18).

## Mitigation
The first state-locked registration on the `CT-MERKLE-512-4K-V1` `asset_root` wins — the winner and loser outcomes carried as owning identifiers; the loser destroys ciphertext, sidecar, issuance secret, cipher state, and keystream, its destruction result typed, and resolves the winner; jobs are checkpointed and idempotent with checkpoint states as owning identifiers; the universal `asset_root` proves the loser's discarded object was the same content regardless of per-deployment `commitment_scheme_id` (Option C1). The ingest, custody, registry, and seed-host composition is admitted before registration or seeding side effects.

## Seed Examples
- Two CI runners in one organization install the same new version within the same block.
- The daemon is killed between encryption and registration and restarts with a second deployment identifier, refused as a typed duplicate-deployment outcome.

## Mitigation Plan
- Race the demonstration harness's independent finders and inspect chain state, stores, and secret lifecycle.
- Terminate at every checkpoint and prove single completion.

## Notes
- **Affected components:** First Finder workflow, registry contract, custody, seed host.
- **Dependencies:** registry contract's state lock.
- **Sequencing:** the First Finder engine milestone.
- **Guardrails:** one canonical asset record per `CT-MERKLE-512-4K-V1` `asset_root` from bootstrap.
- **Signals:** any race loser retaining secret state, chain-state, store, and lifecycle comparisons preserving the outcome identifiers.
- **Open questions:** none.

---

## Risk
**R-12. Launch-chain properties change under the deployment.** `Base` — a chain-family network identifier — is the initial public-plaintext launch network. Its centralized sequencer, L1 data-fee pricing, precompile pricing, settlement latency at each settlement-tier identifier, and RPC availability are outside the project's control. A sequencer outage stalls mints, grants, and transfers on `Base` while reads continue from configured nodes; a fee or precompile repricing changes classical delivery cost; a censoring RPC denies reads, its outcome carried as a typed identifier.

## Impact
Medium. Reads are protected by 2-of-3 quorum views and continue through a sequencer outage; settlement stalls delay new grants on `Base` without affecting cached installs; cost changes affect the subsidy. Long-term chain sovereignty and post-quantum durability are resolved by migrating via canonical `HARD`-finalized `B_freeze` snapshot to first-party **`Chain_PQ`** (`S43`).

## Likelihood
Medium. OP Stack upgrades are routine. EIP-2537 (`BLS12-381`) and `RIP-7212` (`P-256`) are live on `Base`; unconfirmed networks remain excluded from declared sets until a real confirmed member provides them.

## Mitigation
Chain behind an adapter with settlement expressed through settlement-tier identifiers rather than confirmation counts; 2-of-3 quorum state views failing closed on divergence (`XA-06`); composition admission across `chain-forms`, `chain`, and any required collaborator families before deployment or mutation; gas instrumented; and Day-1 `bytes64` `pq_key_commitment` (`ML-DSA-87`, rotation-guarded by self-signed `ML-DSA-87` calldata signature) anchors on `Base` enabling non-deniable `HARD` `B_freeze` snapshot migration to `Chain_PQ` (`R-26`).

## Seed Examples
- Base's sequencer stalls; mints, grants, and transfers wait while reads continue from configured nodes until the freshest agreeing view ages past `τ_soft`.
- A hard fork changes pairing precompile gas and the free path's cost per mint on `Base` doubles.

## Mitigation Plan
- Measure precompile pricing on `Base` Sepolia at the harness and monitor gas against the dogfood baseline.
- Enforce Day-1 `bytes64` `pq_key_commitment` anchors on `Base` so `B_freeze` snapshot cutover to `Chain_PQ` requires zero `Base` contract redesign.

## Notes
- **Affected components:** `chain/base`, `chain/pq`, `submission`, `pairing` (on `Base`), relayer.
- **Dependencies:** `R-26` for `Chain_PQ` cutover.
- **Sequencing:** the harness and ongoing.
- **Guardrails:** attempts proceed with one node failed; halt on disagreement.
- **Signals:** rising `PENDING_SETTLEMENT` dwell; gas deviation from baseline.
- **Open questions:** none.

---

## Risk
**R-13. An escrow-salt custodian would leave a record unclaimable or reintroduce a dependency; the escrow record therefore carries no maintainer commitment and no custodian exists.** Siting a salt with the First Finder would make a claim depend on a party designed to be unnecessary; siting it with the claim verifier would make a lost salt a permanently unclaimable record; and the commitment confers nothing the attestor verifier can use. The verifier establishes the claim set from upstream metadata at verification time; a commitment is reopened only with a ZK-Email verifier that computes its own at claim without a custodian — a member excluded from the claim-verifier family's current declared set until a real member provides it, its composition admitted before any commitment-reopening or claim effect.

## Impact
None. A custodian would be a contract-level change once deployments exist, which is why the record's form is fixed before the registry contracts grouping.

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
- **Sequencing:** the registry contracts milestone.
- **Guardrails:** claim completes with the First Finder and any portal-like component absent.
- **Signals:** none until the surface exists.
- **Open questions:** none.

---

## Risk
**R-14. Governance of the adapter registry and centralization scaffolding.** Adapters are resolved from a governance-controlled on-chain `AdapterRegistry`, immutable once bound, governed in the MVP by a single project-held key recorded as scaffolding.

The registry binds the identity adapters, the signature adapter per signature-scheme identifier, the attestation verifier per attestation-source identifier, the entitlement-form identifier, the delivery verifier per delivery-version and verifier-form identifiers, and the payment-asset adapter per payment-asset identifier — every registry value provider-owned and typed, admitted before binding with no consumer-owned enumeration, and requiring no change to the registry, lock, or entitlement contracts when further adapters are bound; the same key updates the upstream source-key table (`LC08`). The relayer, project seed host, and claim verifier are centralized conveniences the project operates off the read path.

## Impact
Medium. For a decentralization thesis, a single governing key over adapter resolution and source keys is scaffolding that must be replaced; captured scaffolding could become authoritative in practice if clients default to it.

## Likelihood
Medium. The scaffolding is bounded by design, none is on a client's critical path, and the verifier key is revocable on chain.

## Mitigation
Keep every service behind an interface with a documented replacement path over `XA-11` TLS 1.3 (`0x11ED`/`0x11EC`); the seed host is a convenience no client depends on, the verifier is one implementation with a revocable key, the relayer covers the free path only, and the `AdapterRegistry` governance key's multi-party replacement path is tracked as an explicit post-MVP governance requirement ([cryptography.md, Population Strategy](../research/cryptography.md#population-strategy-breakdown)).

## Seed Examples
- The governing key is compromised and rebinds every new escrow contract's adapters, or admits a source key that forges attestations, so the on-chain attestation check is only as strong as that key's custody.
- Clients ship with the project's discovery endpoint as the only configured source and the swarm degrades when it is down.

## Mitigation Plan
- Hold the governing key under issuance-grade custody discipline and design its multi-sig / stake-conditioned replacement before moving beyond scaffolding.
- Ship default configuration with more than one discovery source and at least three state-read nodes (`XA-06`), each configured list admitted name by name through its owner.
- Publish the replacement path for each service in the business case.

## Notes
- **Affected components:** adapter registry contract, factory, source-key table, relayer, seed host, claim verifier, default configuration.
- **Dependencies:** none.
- **Sequencing:** before the registry contracts milestone.
- **Guardrails:** protocol resolves with every project-run service unreachable.
- **Signals:** any acceptance scenario that passes only with a project service reachable.
- **Open questions:** how governance moves off the single key.

---

## Risk
**R-15. Settlement reversal.** A settlement included below `SETTLED` is reverted after a buyer read its envelope, leaving the buyer one entitlement's credential without a settled transfer, or after a seller's transfer, which under the attempt rule leaves the seller still able to read.

## Impact
Low. The exposure is one entitlement's credential held by a non-holder, the same bounded quantity a seller could produce by leaking its own; forward-only, non-compounding, self-healing, and the seller may re-post.

## Likelihood
Low for public free packages reading at the chain family's `INCLUDED` settlement-tier identifier, which accept a higher frequency of an already-accepted failure; lower for priced deployments declaring a deeper tier identifier.

## Mitigation
Reads at the declared settlement-tier identifier, destruction at its `HARD` member, the tier declared per deployment and immutable; scarcity is ordered by the ledger, never by a credential (LC-04, LC-05, AS-19).

## Seed Examples
- A reorganization on the L2 reverts a transfer after the buyer decrypted; the buyer holds a working credential and no entitlement; the seller re-posts and the sale completes.

## Mitigation Plan
- Exercise included, pending, reorganized, stale, and insufficient-tier references through the attempt rule as typed reference identifiers preserved in attempt-rule records and comparisons (LC-04).
- Declare and justify a deeper tier for the priced dogfood deployment.

## Notes
- **Affected components:** settlement adapter, attempt rule, destruction logic.
- **Dependencies:** chain tier mapping.
- **Sequencing:** the credential delivery milestone.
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
On-chain verifier-key rotation and revocation, explicit `voucher_nonce` spending (`X33`), dual-signed `ML-DSA-87` archival on `Base`, and claimant-identity binding.

## Seed Examples
- A leaked verifier key signs a voucher claiming a popular package's escrow records to an attacker address before revocation lands.

## Mitigation Plan
- Hold verifier signing keys under issuance-grade custody discipline.
- Exercise key rotation, revocation, and signature-malleation replay refusal (`X33`) in the acceptance run.
- Admit future ZK-Email or DNSSEC verifiers as further `IClaimVerifierAdapter` concretes post-MVP without contract storage changes.

## Notes
- **Affected components:** claim verifier, escrow contract, verifier key registry.
- **Dependencies:** none.
- **Sequencing:** the claim milestone.
- **Guardrails:** revoked key's vouchers and replayed `voucher_nonce` values rejected (`X33`).
- **Signals:** any voucher signed outside the verifier's audited path.
- **Open questions:** none for the MVP.

---

## Risk
**R-17. Secret leakage through storage, logs, diagnostics, or crash artifacts.** Decrypted credentials, piece-group keys, cipher state, keystream, issuance secrets (`[MP12]` trapdoor `T_0` or `α`), `holder_seed`, or recipient envelope secrets written where they should not be, or Setup failing to erase `R_Z` in `kem/c12_mp`.

## Impact
High if realized; a persisted decrypted credential defeats interval-end destruction, and a logged issuance secret or un-erased `R_Z` is plaintext-equivalent capability for the asset.

## Likelihood
Low by design, since the specification mandates memory-only material and zeroization at every transition; Medium in practice, since this is a common implementation failure.

## Mitigation
Secret lifecycle services that minimize copies, exclude secrets from logs, erase `R_Z` at `C12-MP` setup and `dk_pair` / coin `m` immediately after `Q17g` pairing, and zeroize at success, interval-end, cancellation, loss, and error transitions (CR-07); custody surfaces inspected before and after decryption and after a transfer out (IW-04); telemetry scanned for sensitive fields (RO-03, AS-20). Logs and diagnostics render only canonical identifier spellings at output boundaries, never `Debug` or `Display` text as names and never secret values.

## Seed Examples
- A crash dump after a failed decryption contains expanded AES key schedules.
- A debug log line prints an envelope's unwrapped canonical field sequence.

## Mitigation Plan
- Instrument lifecycle boundaries and crash artifacts in the acceptance run.
- Treat any sensitive field in a telemetry scan as a release-blocking security defect.

## Notes
- **Affected components:** all components handling decrypt-capable material; logging; diagnostics.
- **Dependencies:** none.
- **Sequencing:** the credential delivery milestone and throughout.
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
As specified; proven by injecting failure after every mutating stage and comparing to the pre-install snapshot — platform, redirect-scope, configuration, and service selections carried as typed identifiers, with all required selection and composition admissions completed before the first mutating installation stage.

## Seed Examples
- Installation fails after writing the npm registry configuration — a redirect-scope identifier — and before starting the daemon; every install on the machine fails until the user finds the change.

## Mitigation Plan
- Failure injection at every checkpoint in the acceptance run (AS-04, AS-05).
- Consent trace review for any unexplained interaction (SI-19).

## Notes
- **Affected components:** installer, configuration registry, package-manager configuration.
- **Dependencies:** platform facilities.
- **Sequencing:** the installation coordinator milestone.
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
Disclose the cost at install; run the prefetch in the background at low priority under the bandwidth, metered, and battery settings and the ciphertext store's quota; stop the prefetch, never the install, when the quota is reached — prefetch states as owning identifiers; offer the cache-only installation-mode member, which prefetches nothing.

## Seed Examples
- A developer on a metered connection installs a large project; the prefetch waits for an unmetered connection while the install completes at npm's speed.
- A machine with a small disk hits the ciphertext quota; later assets stay pending under the quota pending-reason identifier, its canonical spelling rendered only at output, and the plaintext install is unaffected.

## Mitigation Plan
- Verify the prefetch obeys each setting and the quota in turn and that the foreground install's latency is unchanged with it stalled (PR-08, PR-11).
- Record first-run disk and bandwidth per closure in the acceptance run alongside idle footprint (RO-07).

## Notes
- **Affected components:** resolution orchestrator, prefetch job, ciphertext store, installer consent flow.
- **Dependencies:** R-06 for the consent step.
- **Sequencing:** with the CAS and package host milestone.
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
`holder_seed` never leaves a root, `Q17g` pairing validates `ek_pair` per `FIPS 203` §7.2, hedges coin `m` (`X33`), confirms local-presence SAS (`XA-02`), and erases `dk_pair` immediately, and every attempt's wallet-control assertion checks that the device key remains admitted on the identity's account in the current state view — revoking a device purges its envelopes and `envelope_secrets` at its next view. Custody upgrades write beside the old blob and retire it only after re-derived public keys match the on-chain binding, `pq_key_commitment`, and envelope-key registration, rolling back on mismatch.

## Seed Examples
- A laptop is stolen; the user revokes it from the workstation; the laptop's client, on its next state read, fails the wallet-control assertion and purges.
- In the anticipated signer-role case, a phone admitted on the identity's contract account with permission to lock payment is compromised; the attacker can approve purchases within that permission until revocation.
- A keystore upgrade derives from a truncated seed; the re-derived handshake key does not match the binding and the job rolls back.

## Mitigation Plan
- Prove revocation and purge at the next state view in the identity and credential delivery milestones.
- Default each contract-signer permission to its narrowest owning permission identifier; require the root custody-role identifier for admission and rescoping, compared with typed identifiers in the current state view.
- Prove the upgrade's rollback on a tampered rewrap.

## Notes
- **Affected components:** custody adapter, identity manager, identity contract account, attempt engine, relayer.
- **Dependencies:** R-19 for non-conforming retention; R-06, since the signer set on chain discloses how many devices an identity has admitted.
- **Sequencing:** the registry contracts and identity and custody milestones.
- **Guardrails:** no authorization without an admitted device key in the current view.
- **Signals:** attempts from a revoked device key; upgrade rollbacks.
- **Open questions:** none.

---

## Risk
**R-25. Retroactive quantum harvest-now-decrypt-later (`S23`) and near-term ~256-bit elliptic-curve cryptanalysis (`Q17a`, `S40`).** Classical pairing sidecars, parameter sets (`hpub = g2^α`), and ledger ElGamal envelopes lose confidentiality retroactively to a quantum adversary from permanent public material alone (`S23`), and NSA Advisory `PP-26-4956` plus Valsorda's analysis (`E66`–`E68`) flag ~256-bit prime-order curves (`Ed25519`, `secp256k1`, `P-256`, `BN254`, `BLS12-381`) as an active classical cryptanalysis watch item.

## Impact
High if confidential content were encrypted under classical pairings or if `secp256k1` controlled post-quantum migration; Low on the classical `Base` launch stage because `Base` carries only `$0.00` already-public plaintext and stores Day-1 `ML-DSA-87` anchors.

## Likelihood
High over long asset lifetimes for quantum adversaries; Low / Undetermined near-term for a practical classical ~256-bit ECDLP break (none published as of `2026-12-04`, `S40`).

## Mitigation
Restrict classical `Base` strictly to `$0.00` already-public plaintext (plus the already-public open-source project dogfood package), holding confidential paid catalogs until `Chain_PQ` + `C12-MP` + `E77`/`E84` (`LC-03`, `S43`); pair all Category 5 hybrid floors strictly with **`P-384`** (`0x11ED`, `0x0051`, OID `.49`, confining `X25519MLKEM768` `0x11EC` to the Category 3 TLS compatibility floor, `S40`); and store Day-1 `bytes64` `pq_key_commitment` (`ML-DSA-87`) anchors on `Base` so any confirmed ~256-bit ECDLP break triggers immediate `HARD` `B_freeze` cutover to `Chain_PQ`.

## Seed Examples
- An adversary archives swarm sidecars today and later computes discrete logarithms; on `Base` every archived object was already public npm plaintext, while confidential catalogs on `Chain_PQ` are protected by `Module-LWE` (`C12-MP` + `MlweEnvelope`).
- A practical classical ~256-bit ECDLP attack is published; the project freezes `Base` at `B_freeze` and activates `Chain_PQ` using the archived `ML-DSA-87` commitments (`X33`).

## Mitigation Plan
- Enforce the `$0.00` public-plaintext restriction on `Base` (`LC-03`) and verify `P-384` / `0x11ED` hybrid-floor configurations (`XA-11`).
- Track peer-reviewed and ePrint cryptanalysis on ~256-bit elliptic curves (`Q17a`) with a pre-rehearsed `B_freeze` emergency cutover runbook.

## Notes
- **Affected components:** `kem`, `envelope`, `proof`, `signature`, `chain/base`, `chain/pq`, endpoint TLS (`XA-11`).
- **Dependencies:** `R-26` (`Chain_PQ` readiness for cutover and confidential catalogs).
- **Sequencing:** policy active from Day 1; `Chain_PQ` before confidential paid catalogs.
- **Guardrails:** zero confidential paid assets registered on classical `Base`; zero ~256-bit curves in Category 5 hybrid floors.
- **Signals:** published cryptanalytic progress reducing ~256-bit ECDLP security margins.
- **Open questions:** none at the specification level.

---

## Risk
**R-26. First-party `Chain_PQ` engineering breadth and `Base → Chain_PQ` `B_freeze` snapshot migration (`Q18`, `S43`, `S45`, `X27`).** Primary source inspection (`E89`–`E92`) proved no surveyed third-party mainnet satisfies `LC01`–`LC09` turnkey (`X27`), requiring ChainTorrent to stand up first-party `Chain_PQ` on `theQRL/go-qrl` `QRVM` (`CSHAKE256_512` opcode, `0x08`–`0x0B` precompiles, `1.5 MiB` `txMaxSize`, `65,536 B` `MaxCodeSize`, ~2 s BFT finality `LC05`, native sponsorship `LC07`) and migrate live `Base` records via a `HARD`-finalized `B_freeze` snapshot.

## Impact
High for unlocking confidential paid catalogs and completing post-quantum ledger migration; Low for initial `$0.00` public-package onboarding on `Base`.

## Likelihood
Medium. `go-qrl` already implements `64 B` addresses, `512`-bit words, `0x03` `ML-DSA-87` (`125k` gas), and `0x06` `SHAKE256` (`E89`), while custom precompiles, ~2 s BFT finality, sponsorship, and state-root snapshot import require dedicated chain engineering.

## Mitigation
Build on open-source `theQRL/go-qrl` rather than starting from scratch; generate `0x09`/`0x0A` verifier vectors from the Rust reference; anchor every `Base` identity, publisher, and claim from Day 1 with `bytes64` `pq_key_commitment` (`ML-DSA-87`); and import the entire `R_Base(B_freeze)` state at `Chain_PQ` genesis so offline holders lose nothing and never need to act before `B_freeze` (`R08`, `R13`, `S43`).

## Seed Examples
- `Chain_PQ` `txMaxSize` is left at a legacy `128 KiB` default and rejects `223–676 KiB` QROM `T3` settlements (`LC02`).
- An offline holder returns months after `B_freeze` and activates seamlessly on `Chain_PQ` by revealing `pk_mldsa87` matching its Day-1 `pq_key_commitment`.

## Mitigation Plan
- Stand up a `Chain_PQ` devnet with `CSHAKE256_512`, `0x08`–`0x0B`, `1.5 MiB` `txMaxSize`, and `65,536 B` `MaxCodeSize`, benchmarking sponsored `T3` settlement fees (`Q15`).
- Rehearse end-to-end `Base → Chain_PQ` `B_freeze` snapshot export/import with active, claimed, escrowed, and offline-holder fixtures.

## Notes
- **Affected components:** `Chain_PQ` node/VM, `chain-forms/pq`, `chain/pq`, `contracts/pq`, `contracts/evm` (`pq_key_commitment` anchors).
- **Dependencies:** `apps/harness-crypto` post-quantum reference vectors.
- **Sequencing:** Day-1 anchors in `contracts/evm`; `Chain_PQ` devnet and fee benchmarks before confidential paid catalogs.
- **Guardrails:** offline holders require zero pre-`B_freeze` action; `secp256k1` carries zero authority on `Chain_PQ` (`X33`).
- **Signals:** `0x0A` execution time or `T3` fee exceeding free-path subsidy targets (`Q15`).
- **Open questions:** live `Chain_PQ` fee schedule setting the held free-path `T3` dollar ceiling (`Q15`).

---

## Risk
**R-27. Post-quantum implementation pitfalls: signature-byte nullifiers, unhedged `ML-KEM` coins, outer Fiat–Shamir repetition, and `pq_key_commitment` rotation hijack (`X31`, `X33`, `S45`).** Four subtle post-quantum hazards break security if implemented naively: `RFC 10073` composite signatures lack quantum `SUF-CMA` (Shor mauls the classical signature half); `ML-KEM.Decaps` recovers encapsulation coin `m` (`RFC 10024` §6); outer `t`-fold parallel repetition `FS[Π^t]` (`t ≥ μ`) of 9-move `E77` suffers exponential `Q^μ` soundness loss (`E83` Thms 5–6, `X31`); and allowing `secp256k1`-only rotation of `pq_key_commitment` on `Base` lets an ECDLP attacker hijack `Chain_PQ` activation.

## Impact
High. Any of the four creates a silent replay, seed-leakage, forged-delivery, or account-takeover vulnerability.

## Likelihood
Low by design, since each is explicitly prohibited in [cryptography.md](../research/cryptography.md) and [MVP Application Requirements](../research/MVP%20Application%20Requirements.md); Medium without dedicated negative tests.

## Mitigation
Key all replay/uniqueness checks strictly on explicit signed nonces and interval counters (`CR-03`, `LC-05`, `LC-13`, `PC-03`); hedge `Q17g` `ML-KEM-1024` coin `m` with CSPRNG + secret salt (`IW-05`); amplify `E77` soundness strictly inside one protocol instance (`|C|`, `λ`, projection rows, `CR-09`); and require a self-signed `ML-DSA-87` calldata signature verified by conforming clients and `Chain_PQ` importers on any `Base` `pq_key_commitment` rotation (`LC-01`).

## Seed Examples
- A contract keys voucher replay on `keccak256(signature)` instead of `voucher_nonce`; a quantum adversary mauls the classical half of a composite signature and replays the claim.
- A root device derives `m = H(holder_seed)` deterministically during `Q17g` pairing; the reader recovers `m` via `Decaps`.

## Mitigation Plan
- Audit every contract and daemon table for signature-hash nullifiers, enforcing explicit nonces/counters everywhere.
- Test signature-malleated voucher/intent replays, unhedged-coin static checks, single-instance `E77` transcripts, and unsigned `pq_key_commitment` rotation rejections in CI (`LC-01`, `IW-05`, `PC-07`).

## Notes
- **Affected components:** `signature`, `custody` (`Q17g`), `proof/lnp22_ve`, `contracts/evm`, `contracts/pq`, claim verifier.
- **Dependencies:** none.
- **Sequencing:** enforced from initial interface and test authoring.
- **Guardrails:** zero signature-byte nullifiers; zero unhedged `ML-KEM.Encaps` calls; zero outer `FS[Π^t]` loops; zero `pq_key_commitment` rotations accepted without valid `ML-DSA-87` signatures.
- **Signals:** any negative replay or rotation guard test failing in CI.
- **Open questions:** none.

---

## Risk
**R-19. Accepted residual: modified-client retention and common piece-group keys.** A modified client can retain a decrypted credential past its interval. Every credential recovers the same encapsulated values, so the piece-group keys are common to every holder and exportable as a payload-proportional key file whose leak is unattributable.

## Impact
Medium for priced content; negligible for the MVP's permissively licensed corpus. A published key set decrypts the swarm copy for everyone at zero marginal cost and attributes to no one.

## Likelihood
High that the capability exists; it is a consequence of one canonical ciphertext under a symmetric cipher without trusted hardware and is recorded as not resolvable with known practical methods.

## Mitigation
Accepted and stated. The piece-group size bounds how much one leaked key unlocks; classical `C11a` and optional `Alternative D` (`C11a` + `C12-MP`) attribute a leaked raw credential to its entitlement against classical coalitions, while pure-PQ `Alternative B` (`C12-MP`) attributes at the asset level (`S27`, `S32`, `X34`); the license makes a non-conforming client a violation; the decapsulation-to-cipher seam is preserved for a future multi-key PRF suite; and per-entitlement variance addresses plaintext attribution against unmodified clients in V2.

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
**R-20. Accepted residual: pre-claim grant liveness and asset-scope attribution.** Under asset-scope suites (escrow suites and pure-PQ `Alternative B`, `S27`, `X34`), any current holder can reissue a grant's credential, so a new identity needs at least one holder online during an upstream outage — stricter than a blind seeder holding only ciphertext — and raw credentials attribute to the asset rather than an individual `tokenId` (explicit publishers wanting classical `tokenId` attribution on `Chain_PQ` may opt into `Alternative D`, `S32`). Availability differs per operation and is stated per operation in the system architecture: cached plaintext needs nobody; an existing holder's encrypted read needs only a quorum state view; a new escrow grant needs one online holder; post-claim issuance follows the publisher's policy.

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
- **Affected components:** credential delivery, seed host, grant service, availability pilot.
- **Dependencies:** none.
- **Sequencing:** the credential delivery milestone.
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
Accepted and bounded at the trust boundary (`S30`): ChainTorrent verifies upstream attestations on chain (`Base` `RIP-7212` `P-256`; `Chain_PQ` `0x0B` `p256`/`p384`, `LC08`) against a governance-rotatable source-key table, checks decrypted bytes against lockfile `integrity` and universal `CT-MERKLE-512-4K-V1` `asset_root` (`PR-02`), holds project artifact-signing keys under `XA-08` custody with rotation/revocation, and admits post-quantum upstream schemes as further `artifact-verifier` and `IAttestationVerifier` concretes as ecosystems adopt them.

## Seed Examples
- `npm` rotates from `ECDSA P-256` to a post-quantum or `P-384` registry key; `AdapterRegistry` and the source-key table bind the new verifier concrete with no change to existing asset roots.

## Mitigation Plan
- Verify forged and mismatched upstream signatures fail closed at both client (`FF-01`) and contract (`PC-02`).
- Rehearse project artifact signing-key rotation and revocation (`XA-08`).

## Notes
- **Affected components:** `artifact-verifier`, `ingest/npm`, `IAttestationVerifier` (`Base` `RIP-7212` and `Chain_PQ` `0x0B`).
- **Dependencies:** upstream ecosystem standards (`S30`).
- **Sequencing:** `XA-08` before first signed release.
- **Guardrails:** tampered artifacts (`SI-04`) and forged attestations (`FF-01`, `PC-02`) always rejected.
- **Signals:** upstream registry key-rotation advisories.
- **Open questions:** upstream `npm` / `Sigstore` post-quantum migration timelines.

---

# Additional Content

## Summary table

This summary is an output document: it renders the risk, impact, likelihood, and owner-role identifiers with their canonical spellings at this boundary only, while risk records and rating or owner comparisons use the identifiers and the typed rating order rather than displayed text.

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
| R-09 | Drafting-gated selections | Medium | Medium | Project lead |
| R-10 | Legal framings, regulation, and cryptographic export review | Medium / High | Medium | Project lead |
| R-11 | First Finder race and job failure | Medium | Low | First Finder implementer |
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
| R-25 | Retroactive quantum HNDL (`S23`) and ~256-bit curve watch (`Q17a`) | High unmitigated / Low under `Base` policy | High (quantum) / Low (classical) | Cryptography & chain lead |
| R-26 | First-party `Chain_PQ` engineering and `B_freeze` snapshot migration | High for confidential catalogs / Low on `Base` | Medium | Chain & VM implementer |
| R-27 | PQ pitfalls (`X31` parallel FS, `X33` sig-nullifiers / `ML-KEM` coin / rotation) | High | Low / Medium | Cryptography & contract implementers |
| R-19 | Accepted residual: modified-client retention and common keys | Medium | High | None |
| R-20 | Accepted residual: pre-claim grant liveness and asset-scope attribution | Low / Medium | High / Low | None |
| R-28 | Accepted residual: external release and upstream registry signing (`S30`) | Medium | High | None |

## Relationship to the other documents

The business case's Risks & Mitigation and SWOT, the critique's Threats and Problems, the technical approach's and technical feasibility's Risk Mitigation tables, and the non-functional requirements' and success metrics' Guardrails and Risk Signals all name subsets of these risks. This register is the consolidated list; where a companion document names a risk not here, the register is incomplete and should be extended rather than the companion trimmed. `R-01`, `R-06`, `R-10`, `R-14`, and `R-25`–`R-28` are inherited directly from the research and specification documents and recorded so every build and launch decision proceeds with them visible.

## What this register does not cover

Deferred V2 items — seeder compensation, retention enforcement, Sybil resistance, per-entitlement variance, streaming, private content, and the post-claim pricing paradox — carry their own risks that the MVP does not encounter. They are out of this register's scope by the same boundary set in [MVP Scope](../research/MVP%20Scope.md) (`Deferred to V2+, but Architecturally Protected`).
