<!-- Template: thesis_feature_spec.md -->
# ChainTorrent MVP Feature Specifications

One instance of the feature spec template per feature. Features are derived from the requirement families and acceptance scenarios of [MVP Application Requirements](../research/MVP%20Application%20Requirements.md), the boundary set by [MVP Scope](../research/MVP%20Scope.md), and the state machine in [MVP Execution Trace](../research/MVP%20Execution%20Trace.md). Acceptance criteria cite requirement identifiers (SI, IC, PR, EC, FF, SW, LC, IW, CR, CD, PC, LI, RO, XA) and release scenarios (AS) so that each criterion is traceable to a proof obligation. Terminology follows [cryptography.md, Terminology](../research/cryptography.md#terminology). This document adds no requirement; where a requirement is ambiguous the source documents govern.

**Personas used in the user stories.** *Developer*: an individual JavaScript developer at a terminal, the adopting population. *CI operator*: someone running unattended builds. *Participant*: any identity running the daemon, who seeds what it holds. *Publisher*: a rights holder registering their own asset explicitly; in the MVP, the project itself. *Maintainer*: the upstream owner of a package that a First Finder escrowed, arriving to claim it. *Buyer* and *seller*: identities on either side of an entitlement transfer. *Operator*: whoever runs the relayer, seed host, or claim verifier. *First Finder*: the automatic role a participant's daemon assumes when it ingests an asset absent from the ledger; it is software, not a person.

---

# Feature Name
Self-Installing Onboarding

## Feature Objective
Turn either supported entry point, the Visual Studio Code extension or `npx chaintorrent`, into a complete working environment on a clean machine with no manual component installation, converging on one Rust installation coordinator and the same post-installation state, with reversible package-manager redirect, durable daemon, idempotent reinstall, repair, signed update, and uninstall.

## User Stories
- As a developer, I install the extension or run one npm command and can install a package through ChainTorrent without downloading, configuring, or starting anything else.
- As a developer, I am asked for consent before my package manager is redirected, I can see what changed, and I can reverse it exactly.
- As a developer, when I reinstall or upgrade, my identity, cached packages, seeding obligations, and background jobs survive.
- As a developer, when something breaks I run one repair operation from the CLI, the desktop app, or the extension and service is restored without losing my state.
- As a developer, when I uninstall, npm works against its prior registry and my identity and plaintext are preserved unless I explicitly ask for their removal.
- As a CI operator, the daemon and its jobs survive reboot without an editor open.
- As a developer, I choose at install whether the daemon requests entitlements and prefetches ciphertext for my dependencies, I am told that a first run roughly doubles disk and bandwidth, and I can choose the cache-only member of the owning installation-mode identifier with no chain identity if I want only the local cache and the registry.

## Acceptance Criteria
- On a clean supported machine either entry point yields a ready environment and a successful package install after only permitted consent (SI-01, SI-02, SI-19; AS-01, AS-02).
- Installation offers the default and cache-only members of the owning installation-mode identifier, the identifier admitted through its owner at the install boundary; the cache-only member creates no chain identity, registers no request, and prefetches nothing; automatic requests and prefetch are consent-item identifiers; and the choices and first-run disk and bandwidth disclosure are preserved as identifiers in the consent trace (SI-19, SI-20; AS-30).
- Platform, architecture, service capabilities, package managers, and custody and wallet integrations are detected as members of closed sets identified by their owning families' identifier types; each configured spelling is admitted by its owning family, the admitted identifiers become selections through family admission — carrying settings admitted through concrete admission where the member has them and refusing supplied settings otherwise — and unknown text is refused with a typed error carrying that text before any installation side effect, producing deterministic adapter selection or an actionable fail-closed result (SI-03).
- Every downloaded native artifact and update is authenticated before execution; tampering halts installation without replacing the working version, and artifact signing keys are held under issuance-grade custody with a documented rotation and revocation path before the first signed release (SI-04, IC-02, XA-08).
- Configuration store, durable job store, plaintext CAS, ciphertext store, IPC endpoint, and logs are created with correct permissions and survive restart (SI-05).
- The daemon is installed, started, and enabled across reboot, or an equivalent persistent user service is used where elevation is unavailable (SI-06, IC-03; AS-18).
- Package-manager redirect is explicit, visible, reversible, backed up, and scoped to the user's choice across a closed-set scope identifier owned by the package-manager configuration family — user, project, workspace, proxy, and custom-registry — with one spelling per real member, carried as an identifier in internal records and comparisons, and rendered by its spelling only in configuration or control-surface documents (SI-07, IC-06).
- Every configuration change is backed up and partial changes roll back on later failure; termination at every durable checkpoint resumes or restores one coherent installation (SI-08, SI-15, IC-07; AS-04).
- The default install includes an owned seed host and working discovery and transport; delegation to third-party software is optional (SI-09).
- Readiness is determined by an active end-to-end health probe and reported consistently across CLI, Tauri, extension, and daemon API (SI-13, IC-08).
- Reinstall is idempotent and preserves identities, custody, CAS contents, ciphertext obligations, and jobs (SI-14; AS-03).
- One repair operation restores missing binaries, services, permissions, configuration, and adapters without discarding user state (SI-16; AS-05).
- Updates are signed, atomic, schema-aware, and reversible with active jobs and populated stores (SI-17; AS-04).
- Uninstall restores package-manager configuration, removes owned services, and preserves identity and plaintext by default (SI-18; AS-05).

## Dependencies
- Adapter composition and capability resolution (SI-10, IC-05), because readiness requires a compatible composition.
- Settings and configuration (ST-07), because installation initializes from the catalogue's defaults and offers path and consent items.
- Identity, wallet, and custody (IW-03), because first run creates or imports an identity.
- Local daemon and package host, seed host, and relayer endpoints, because readiness probes them.
- Platform facilities: service managers, credential stores, firewall controls, application directories.

## Success Metrics
- Clean-install success rate on every supported OS and architecture, both entry points.
- Count of manual interactions per clean install, target equal to the permitted set only.
- Interrupted-install recovery rate at every durable checkpoint.
- Time from entry-point invocation to ready.

---

# Feature Name
Adapter Composition and Capability Resolution

## Feature Objective
Resolve every protocol layer against declared adapter capabilities rather than implementation identity, through each family's factory, which owns the generic interface, the member and value identifiers, and the declaration; a configuration or hash-card first supplies text admitted by the owning family into a member identifier, family selection admission admits the member and carries settings through the concrete's guard and settings admission where the member has them, refusing supplied settings otherwise, declaration lookup reads the selected declaration without construction, and composition admission succeeds before the factory constructs anything or any operation begins, every callee error carried unchanged; and fail closed before any credential is exercised, chain mutation sent, or swarm transfer started.

## User Stories
- As a developer, an incompatible configuration is refused at startup with a message that renders the selected member identifiers and the disagreeing provided or required value identifiers by their canonical spellings or wire codes, never discovered mid-install.
- As a publisher, I can swap a chain, curve, transport, custody, or seed-host implementation for another that declares the same capabilities without touching anything above it.
- As an operator, I can see the resolved capability graph — carrying the selected member identifiers and disagreeing provided or required value identifiers — and compare it across machines, the comparison report rendering canonical spellings or wire codes and never diagnostic formatting as a name or key.

## Acceptance Criteria
- Every adapter declares capabilities, version, `<Family>CollaboratorSet` (where only a subset of family members require a collaborator, injected via `I<Family>Collaborators` visitor bundles with zero `Option` fields, zero placeholder type parameters, and zero concrete names on surfaces), and compatibility (Composition Boundary): each declaration carries its member identifier without a duplicate text name, states provided values in its family's value identifiers and requirements in each composed family's value identifiers, never names another family's member, and is read through the family's declaration lookup without constructing the member (MVP Scope, Adapter Composition; the product requirements' Resolved Positions).
- Every family is a factory crate that owns the generic interface, its identifiers, its collaborator-set and capability-bundle types where applicable, and the declaration; its concretes are private beneath it, and a consumer names only the family-owned surface it consumes — the declaration lookup, selection admission, composition admission, consumer surface, or factory — so adding an implementation updates every family location and no consumer ([families.md](../agents/standards/families.md)).
- Each factory calls composition admission (including comparing `declaration.collaborators == B::SET`) before constructing anything, a side-effecting composition completes every member's admission before its first side effect, and disagreement returns the family's `Incompatible` flavor carrying the member, collaborator-set, and value identifiers involved; the validation harness exercises this over real declared members, excluding mock-only members, for the cryptographic families and the daemon's resolver for the whole composition (IC-05; AS-17).
- Installation resolves a compatible package-host, ingest, chain forms, chain, credential-KEM, key-agreement, delivery-proof, payload-cipher, hashing, KDF, signature, payment-asset, wallet, identity, custody, settlement, entitlement, transport, discovery, and seed-host composition (plus subset-only collaborator families such as `pairing` and `hash-to-scalar` only when a selected member's `<Family>CollaboratorSet` requires them) before reporting ready; substituting one incompatible capability or `<Family>CollaboratorSet` declaration fails readiness before protected operations begin (SI-10; AS-17).
- Invalid compositions create no network, chain, authorization, or secret side effects (IC-05).
- On chain, the adapter registry binds the delivery verifier per delivery-statement version and verifier form beside the identity adapters, the signature adapters per scheme, the attestation verifier per attestation source, the entitlement token form, and the payment-asset adapter per payment-asset identifier — each a typed value identifier owned and exported by its providing family, bound and compared as an identifier, with cross-family requirements stated in those value identifiers rather than provider member names and declared wire codes used only at the contract boundary — each constructor-injected and immutable once bound; the registry contracts reach the verifier only through that binding (LC-01, CD-03).
- The unit of cryptographic composition is an immutable **compatibility statement** (the deployment suite): chaining composition admission across the composed families records each family's member identifier and every compared value identifier (`credential-form`, `identity-scope`, `envelope-algebra`, `delivery-statement-version`, plus subset-only collaborator value identifiers such as `target-group encoding` only when a pairing-collaborator concrete is selected), alongside the live parameter sets (`bytes64` digests), payload cipher and piece-group size, Option C1 commitment decoupling (universal 64-byte `CT-MERKLE-512-4K-V1` `Public` `asset_root` vs. publisher-selectable per-deployment `ciphertext_root` and `sidecar_root` `commitment_scheme_id`), attempt-rule parameters, and settlement-tier identifier (MVP Scope, Adapter Composition).
- Every release carries a per-release compatibility statement — the set of admitted compatibility statements its declared sets admit across classical `Base` and post-quantum `Chain_PQ` suites — and a client meeting a hash-card outside that set fails closed naming the statement before any side effect (IC-09).
- The credential KEM's identity scope is a declared capability fixed by the compatibility statement — a value identifier declared in the credential-KEM family, variants only for scopes real members provide, one spelling and wire code per variant — with **asset scope** for escrow deployments and pure-PQ `Alternative B` (`C12-MP`, including standard explicit-publisher PQ suites) and **entitlement scope** for classical `Base` public-plaintext explicit-publisher deployments (`C11a`) and optional `Alternative D` (`C11a` + `C12-MP`), carried and compared strictly as identifiers (CD-08).
- The configuration registry owns defaults, overrides, secret references, and adapter capabilities without storing raw custody secrets; registry fields, map keys, parameters, payloads, and refusals preserve member and value identifiers rather than text, owner admission accepts configuration spellings, selection admission builds selections, carrying admitted settings only for concretes that have them, with callee errors unchanged, and round-trips render identifiers only at the document boundary, identically through every control surface (IC-04).

## Dependencies
- The authenticated suite and hash-card types, in the modules that implement them.
- Every adapter family, since each must declare before it can be resolved.

## Success Metrics
- Zero protected side effects observed across the invalid-composition matrix.
- Every incompatible pair in the compatibility matrix is refused at resolution, none in operation.

---

# Feature Name
Settings and Configuration

## Feature Objective
Declare every user-configurable value in one catalogue whose setting, scope, apply-mode, and exposure values carry their owning identifier types beside defaults and constraints; store it in the configuration registry; validate every change before it takes effect; back up before and restore exactly after; make every store root a repointable default whose change is a checkpointed migration; and expose the same catalogue with identical behavior through the CLI, desktop application, extension, and IPC, so that the MVP ships few user-facing settings and the whole mechanism, and every later setting is a catalogue entry rather than a retrofit.

## User Stories
- As a developer, I choose where the plaintext cache and the ciphertext store live at install, and I can move either later without losing anything or breaking my projects.
- As a developer, I cap the daemon's upload bandwidth, pause seeding on battery or on a metered connection, set a schedule, and pick a listening port, and the daemon honours each immediately.
- As a developer, I set a quota on the plaintext cache and am warned before anything I could not re-authorize is evicted.
- As a developer, I change a setting in the desktop application, the CLI, or the extension and get the same result and the same validation from each.
- As a developer, I export my settings without any secret and import them on a second machine.
- As a developer, a change that would break the installation is refused with a reason rather than applied.
- As a developer, I can see which surface changed which setting and when.
- As a publisher, my issuance policy is a setting I configure once and the client serves automatically.
- As the project, no setting exists that weakens the protocol's guarantees, and the catalogue proves it.

## Acceptance Criteria
- The catalogue declares every configurable value with its default, constraints, and owning setting, scope, apply-mode, and exposure identifiers; catalogue entries and adapter-selection values carry their owning identifiers and canonical spellings; nothing fixed by a hash-card or the specification is a setting; local policy may only be stricter (ST-01).
- Every store root is a repointable default; a change is a checkpointed reversible migration that moves contents and refuses coinciding roots; nothing links into a store (ST-02).
- Changes are validated against constraints and the composition resolver before effect, an absent adapter member list meaning the family's declared real set and each present name admitted by its owner, with supplied settings admitted through the concrete guard and settings admission where the member has them and refused otherwise before composition and effect with callee errors propagated unchanged; invalid values are refused with no side effect (ST-03).
- Every change is backed up and restorable; export contains no secret and import validates (ST-04).
- All surfaces expose the same catalogue identically; mutations require a control principal and local presence for the machine member of the setting-scope identifier, and every change records its setting, scope, and consent-item identifiers in the consent trace (ST-05).
- Seeding controls are honoured as declared and obligated holdings remain non-evictable (ST-06).
- Installation initializes from defaults, offers path and consent items, and reinstall preserves overrides (ST-07).
- No setting skips the state view, weakens a freshness bound, persists decrypt-capable material, disables destruction at the chain family's `HARD` settlement-tier identifier, or serves unverified plaintext (ST-08).
- The settings round-trip and store migration scenario passes through every packaged surface, with text confined to catalogue import, export, and control-surface boundaries (AS-28).

## Dependencies
- Configuration registry (IC-04) and package-manager configuration (IC-06).
- Composition resolver (IC-05), for validation of adapter-touching changes.
- Durable jobs (XA-03), for store migrations.
- The consent trace (SI-19).
- Custody, since a setting may reference custody and never hold a secret.
- The catalogue's contents are specified in the technical requirements' Settings section.

## Success Metrics
- Surface parity: identical daemon state after the same change from each surface, across the whole catalogue.
- Migration recovery at every checkpoint, with prior projects still installing from the CAS afterward.
- Zero secrets in any export.
- Zero forbidden settings reachable through any surface or the registry store.

---

# Feature Name
Package Serving and Local Content Addressable Storage

## Feature Objective
Serve npm's own registry protocol from a local package host backed by a machine-wide plaintext CAS, trying sources in order and hedged, local plaintext, local or swarm ciphertext under a held credential, then the upstream ingest source, so that a package fetched once is reused by every project on the machine, an install is never slower than npm alone by more than the hedge delay, and a first run leaves the machine independent of the registry and of every other participant for everything it installed.

## User Stories
- As a developer, a package I installed in one project installs into a second project from local plaintext with the registry, the chain, and the swarm all unreachable.
- As a developer, my first install of a project is served at npm's speed, and afterwards the same project installs with npm and every other participant unreachable.
- As a developer, I can see for each dependency whether I am independent of the registry for it or still waiting on a grant, and why.
- As a developer, npm resolves my dependency graph exactly as before; only where the bytes come from has changed.
- As a developer, I can see cache capacity, pins, quota, eviction, and hit rate, and I am warned before evicting anything I could not re-authorize.
- As a developer, `node_modules` is disposable; rebuilding it touches neither the network nor the ledger.

## Acceptance Criteria
- The npm package-host adapter serves compatible metadata and tarball responses while leaving resolution, peer dependencies, workspaces, overrides, and lockfiles to npm; representative projects produce the same resolved graphs and lockfile behavior as upstream (PR-01).
- A request's name, `name@version` for npm, resolves to the canonical 64-byte (`512`-bit) `CT-MERKLE-512-4K-V1` `asset_root` (Option C1 decoupling: `4 KiB` leaves over `cSHAKE256-512` on raw as-served bytes alone, decoupled from per-deployment `ciphertext_root` and `sidecar_root` `commitment_scheme_id`) through the package host's alias lookup in the namespace the package host declares — a value identifier owned and exported by the package-host family, its spelling admitted at the request boundary, unknown namespace text refused with a typed error carrying that text, and the identifier preserved through alias records, lookups, comparisons, and authenticated deployment records.
- An alias entry is selected only on evidence the client holds independently of every registrant: a signed statement checked against the lockfile `integrity` or the source, or an unsigned entry decrypted and compared. Every package manager resolving against one registry reaches the same root on the same evidence; malformed requests are rejected deterministically, and an alias without evidence fails closed naming the competing roots (PR-02).
- Sources are tried in order, local plaintext, local or swarm ciphertext under a held credential, the ingest source, and swarm ciphertext under a grant obtained within a bounded wait only when the ingest source is unavailable — the source kinds and each resolution path and reason carried as owning identifier types with total spellings — each hedged by starting the next in parallel after its configured delay and serving the first plaintext to verify, failing when exhausted with an actionable result that leaves the request pending; an identity without a credential is served by the ingest source while it is available; the path and its reason are recorded as identifiers (PR-03; AS-08, AS-23, AS-24, AS-25).
- For every ledger-known asset the identity does not hold, a durable grant request is registered before or alongside the upstream fetch, batched per install into one sponsored operation, queued behind key registration and while the chain or relayer is unavailable, and fulfillable while the requester is offline; the request's disposition is an owning identifier — no request is made for held, absent, or dead-deployment assets, an explicit-publisher request goes to its issuance policy (restricted strictly to already-public `$0.00` plaintext plus the public open-source project dogfood package on classical `Base`, holding confidential paid catalogs until `Chain_PQ`), and a priced asset becomes a notice (PR-10, LC-03; AS-29).
- While a request is pending the deployment's ciphertext and sidecar are prefetched in the background under the bandwidth, metered, and battery settings and the ciphertext quota, pinned until the grant lands, seeded meanwhile, and matched to the granted set afterwards (PR-11; AS-29).
- Every control surface shows per-asset independence, plaintext, ciphertext, and credential held, or pending with its reason — independence states and pending reasons carried as owning identifiers and rendered by their canonical spellings only in status, API, log, and report documents — and a project's independence as every lockfile asset being independent (PR-12; AS-29).
- The initiating install waits only for the source that served it, never for bootstrap, request registration, prefetch, or grant pickup (PR-08).
- The plaintext CAS uses verified 64-byte `CT-MERKLE-512-4K-V1` content addressing (Option C1) and atomic commit; incomplete or mismatched artifacts are never served under interruption, racing writers, or corruption (PR-04).
- Cache policy exposes capacity, pinning, quota, eviction, hit rate, and cross-project reuse, never deletes ciphertext held under a seed obligation — holding kinds carried as owning identifiers in records, comparisons, refusals, and reason fields — and pins artifacts a live project resolved (PR-05; MVP Scope, Local CAS).
- A plaintext CAS hit serves without swarm, chain, entitlement acquisition, or decryption authorization (PR-06; AS-06).
- Reuse is at the tarball: the CAS holds verified tarballs, package managers extract per project, and nothing links into the store (PR-04; technical requirements, Plaintext CAS layout).
- Ciphertext, local or remote, enters the authorization and decryption workflow before plaintext is committed or served (PR-07).
- The package host keeps no metadata store: packuments are assembled from the npm adapter's alias records and the decrypted tarballs' own `package.json`; tarball URLs stay on the canonical registry host so lockfiles are portable; during an outage every ingested version the client can decrypt is served, ranges included, with dist-tags best effort (PR-09; AS-11, AS-24).
- The local API is authenticated and least-privileged, and the local package host and daemon are documented as a developer-machine supply-chain surface in a release-evidence threat-model statement covering same-user processes, local privilege escalation, artifact substitution, and redirect abuse; the package host confers resolution and serving only, a project process gains no custody, credentials, keys, or authority by requesting a package or by running as the user, and sensitive operations complete only after an interactive confirmation no IPC message can supply (XA-02, XA-09).

## Dependencies
- Encrypted content consumption, for the encrypted-source paths.
- First Finder bootstrap, for the upstream fallback.
- Self-installing onboarding, for the redirect that points npm at the host.

## Success Metrics
- Plaintext CAS hit rate and cross-project reuse count, the MVP's headline adoption metric (RO-03).
- Fraction of a closure independent at the end of its first run, and time to independence for the rest (RO-03; AS-29).
- Interactive install wall-clock and authorization fraction against baseline (RO-06).
- Lockfile and resolved-graph parity with upstream across the representative project set.

---

# Feature Name
Encrypted Content Consumption and Per-Attempt Authorization

## Feature Objective
Authenticate a deployment's record, hash-card, admitted compatibility statement, manifest bounds, and header sidecar before any credential is exercised; acquire and streaming-Merkle-verify ciphertext and sidecar under the deployment's declared `commitment_scheme_id`; hold a fresh state view at the deployment's declared tier before every piece-group key derivation; check and decapsulate capsules, decrypt, verify against the canonical 64-byte `CT-MERKLE-512-4K-V1` plaintext root, commit to CAS, and serve; and stop attempts and destroy decrypt-capable material when the entitlement transfers away.

## User Stories
- As a developer, a package that exists in the swarm installs from peers with my own credential and nothing requested from any service, whenever I already hold the credential and whenever the registry is unavailable.
- As a developer, an entitlement I have held for years still installs, and it never installs on a stale view.
- As a seller, once my transfer settles my client stops decrypting and destroys its keys, and a reorganized transfer never strands me while I still own the entitlement.
- As a developer, a malformed or hostile manifest halts before my credential is touched.

## Acceptance Criteria
- Deployment record, hash-card, admitted compatibility statement across all composed families, manifest bounds, and `bytes64` header sidecar root are authenticated before any credential is exercised; mutating any authenticated field, composed member or value identifier, bound, count, group size, index, or capsule fails closed early (EC-01, CR-06).
- Ciphertext and sidecar acquisition accepts local and remote sources, verifies streaming Merkle paths (`u64le(i)` leaf indices, `u64le(total_len)` in `is_root`, `0`-byte root checks) under the deployment's declared `commitment_scheme_id` (`CT-MERKLE-512-4K-V1` universally for `Public` `asset_root` under Option C1), and shares one object across compatible transport locators carried as the transport family's exported value identifier, compatibility decided from declarations through composition admission with no locator member enumerated in the workflow and no locator form held as text in storage keys, params, payloads, or comparisons; only authenticated bytes enter storage (EC-02).
- Entitlement acquisition and per-attempt authorization are separate; an existing entitlement skips acquisition and never skips the per-attempt view (EC-03).
- Every attempt holds a state view at the chain family's declared settlement-tier identifier no older than `τ_soft` over the complete `AttemptContext`, the tier and view outcomes preserved as their providing families' identifiers in `AttemptContext` with canonical spellings and wire codes declared beside the types, and a wallet-control assertion no older than `τ_wallet` by a device key the identity's account admits in that view; omitting or aging any element, or asserting with a revoked device key, fails closed (EC-04).
- The `AUTHORIZED`, `PENDING_SETTLEMENT`, and `DENIED` decision — a typed identifier, not text — leads to decryption, bounded wait and retry, and terminal refusal respectively, in single and paginated batch evaluation without losing per-context bindings, the decision preserved in batch records, comparisons, and refusals (EC-05, LC-06).
- The envelope is unwrapped only under the identity's own registered recipient envelope keys into its canonical field sequence, the rebuilt credential is validated via `checkCredential`, and each capsule is validated via `checkCapsule` (public check in `bb1_depth_one`; 0-byte `FO` re-encryption check in `c12_mp`); substituted envelopes, credentials, and capsules are rejected (EC-06).
- Decryption decapsulates each group's capsule, derives the set's wrapping key (`KMAC256` under Option H1; `BLAKE3` in legacy classical suites), unwraps the piece-group key, implements AES-256-CTR addressing, verifies plaintext against the canonical 64-byte `CT-MERKLE-512-4K-V1` `asset_root` (`Public` mode), commits atomically, and serves the exact upstream tarball across random ranges and boundaries (EC-07, CR-01).
- Decrypted credential, piece-group keys, cipher state, and keystream are memory-only; attempts stop on a transfer out observed at the declared tier identifier and everything decrypt-capable is destroyed at the `HARD` destruction-reference identifier, canonical spellings and wire codes rendered only at external boundaries; the persistent credential is stored only under custody (EC-08, CR-07; AS-19).
- The state view is a quorum of two of three configured nodes agreeing at a common reference within the freshness bound; a stale or unreachable node does not deny, and the stale, divergent, and over-age view outcomes are carried as owning identifiers, divergence at one reference and an over-age view failing closed (XA-06).
- The local encrypted hit, the remote encrypted hit with the ingest source unavailable, and the interval-end scenarios pass with their denial, stale-view, and interval-end variants (AS-07, AS-08, AS-19).

## Dependencies
- Cryptographic services (CR-01 through CR-10).
- Credential delivery, for the credential that decrypts.
- Ledger, contracts, and settlement, for `evaluateAuthorization` and tier references.
- Swarm transport, discovery, and storage.

## Success Metrics
- State-read volume and latency per install (RO-03).
- Decapsulation time per piece group (RO-03).
- Attempt latency, state read plus decapsulation, reported against the values in force (RO-06).
- Zero persisted decrypt-capable material found in storage or crash artifacts across the lifecycle matrix.

---

# Feature Name
First Finder Bootstrap and Escrow

## Feature Objective
When an asset is absent from the ledger, fetch the exact upstream artifact, verify its integrity attestation, commit and serve it to the initiating install immediately, then as a durable background job generate a random issuance secret and parameter set, encrypt per piece group, construct the sidecar and hash-card, win or lose a state-locked escrow registration, retain the issuance secret as escrow custodian, and seed the ciphertext and sidecar, so that later seekers install without contacting the registry.

## User Stories
- As a developer, installing a package nobody has ingested before is no slower than installing from the registry; the swarm work happens after my install returns.
- As a developer, if I close my editor or my machine restarts mid-bootstrap, the job finishes once and exactly once.
- As a participant whose daemon lost a First Finder race, my copy is destroyed and I follow the winner automatically.
- As a later seeker, I install a package that was ingested by someone else while the registry is down.
- As a publisher, publishing my package puts its entire dependency closure in the swarm.

## Acceptance Criteria
- The npm ingest adapter fetches the immutable tarball as-is and validates the published integrity attestation before commit; mismatched, mutable, truncated, and unavailable responses commit nothing, and the registration carries the canonical 64-byte `CT-MERKLE-512-4K-V1` `asset_root` with an alias entry holding the source's signed statement or its recorded absence — the source carried as the ingest family's source identifier, its configured spelling admitted through the ingest family, and the identifier preserved in alias records, job state, comparisons, and refusals (FF-01).
- Verified upstream plaintext is atomically committed and served to the initiating request before background bootstrap completes, with every background dependency unavailable (FF-02, PR-08; AS-09).
- A durable idempotent job continues parameter-set creation, deployment creation, encryption, registration, and seeding after npm, the editor, the CLI, or the daemon exits, reaching single completion after restart (FF-03; AS-10, AS-18).
- Deployment creation generates a unique deployment identifier, a random issuance secret and parameter set where none is live, a random piece-group key and random capsule coins per piece group and a random IV, encrypts as one continuous stream keyed per group, constructs a sidecar per live set carrying that set's capsule and wrapped piece-group key as its own object with its own `bytes64` root, computes the universal `CT-MERKLE-512-4K-V1` `asset_root` plus per-deployment `commitment_scheme_id` roots (Option C1), and never derives a key from public material (FF-04, CR-05).
- State-locked escrow registration yields one canonical winner per root, finders holding the same bytes reaching the same root, the winner and loser results carried as a typed registration-outcome identifier with its declared wire code used only when records cross the chain boundary; a loser destroys ciphertext, sidecar, issuance secret, derivatives, and keystream, then resolves the winner (FF-05, LC-07; AS-12).
- The winner retains the issuance secret under custody as escrow custodian, authors credentials only for grants the escrow contract authorizes, and erases only after acknowledged handover (FF-06).
- Bootstrap completion requires authenticated parameter-set and deployment registration, sidecar publication, persistent seeding, and the finder's grant of the asset's first entitlement to itself; partial success is a recoverable job with no duplicate deployments, sets, or self-grants (FF-07).
- A later seeker discovers the canonical deployment, leeches ciphertext and sidecar, obtains an entitlement with a credential from any online holder, decrypts, and installs without contacting npm (FF-08; AS-11, AS-24).
- The escrow record carries source provenance, the upstream attestation (verified on chain against the governance-updated source-key table via `Base` `RIP-7212` `P-256` or `Chain_PQ` `0x0B` `p256`/`p384`, or its recorded absence), and the escrow parameter set, carries no maintainer commitment, and the finder gains no publisher rights; correct bytes registered after a dead root become a further alias entry under a different root, the dead root refused at clients (PC-02).
- Explicit publication ingests the dependency closure, bootstrapping absent dependencies and verifying present ones (FF-09; AS-22, AS-23).

## Dependencies
- Cryptographic services, for the KEM setup, cipher, and verified-streaming Merkle commitments.
- Ledger, contracts, and settlement, for registration and the race.
- Swarm, discovery, and seed hosting.

## Success Metrics
- Foreground install latency ends with the upstream response and CAS commit, independent of background progress.
- Bootstrap completion rate after induced termination at every checkpoint, target one completion per asset.
- Ingest bytes per install and swarm bytes per install (RO-03).
- Registry-outage install success for ingested assets (AS-11, AS-24).

---

# Feature Name
Swarm Transport, Peer Discovery, and Seed Hosting

## Feature Objective
Move ciphertext and sidecars between participants by authenticated root through the transport family — transport and discovery configuration naming owning family member identifiers admitted through selection admission, an absent discovery-member list meaning the declared real set, declarations read before construction, and the complete transport, discovery, and seed-host composition admitted before transfers, discovery, or seeding side effects — with BitTorrent through an embedded third-party library behind the transport adapter as the MVP concrete; discover peers through multiple concurrent non-authoritative concretes of the discovery family; and seed persistently from a machine-level host that survives editor and terminal sessions, holding a ciphertext store keyed by root and separately budgeted from the plaintext CAS.

## User Stories
- As a participant, what I seed keeps seeding after I close my editor and after my machine restarts.
- As a participant, I can see my seeding archive, objects, sidecars, sizes, and whether each is obligated or voluntary, as my contribution to the swarm.
- As a participant who already runs a BitTorrent client, I can delegate seeding to it and the protocol verifies what it actually holds rather than trusting its report.
- As a developer, the same deployment is retrievable over more than one transport and it is one object, not two.

## Acceptance Criteria
- Transport concretes transfer ciphertext by authenticated root, verifying every piece against the ciphertext or sidecar Merkle root (`CT-MERKLE-512-4K-V1` or the deployment's declared `commitment_scheme_id`) after any check the underlying library performs; the same deployment retrieved through the owned seed host and through a delegated external client yields identical ciphertext roots (SW-01).
- Multiple discovery concretes run concurrently — discovery sources carried as their providing family's identifiers over a declared set of real members only, aggregation and deduplication keyed by those identifiers — union and deduplicate through the family's aggregation, and treat no source as authoritative; overlapping, conflicting, unavailable, and malicious results aggregate deterministically and safely (SW-02).
- The owned seed host runs independently of editor and CLI sessions and resumes transfers and seeding after restart (SW-03; AS-18).
- A delegated seed host translates roots to external identifiers and verifies custody with random verified-streaming Merkle authentication challenges (`CT-MERKLE-512-4K-V1` or declared `commitment_scheme_id`); a false possession report is detected (SW-04).
- Ciphertext storage is keyed by ciphertext root, shared across transports, separately budgeted from plaintext, and distinguishes voluntary from obligated holdings — the holding kinds carried as owning identifiers in storage records and comparisons (SW-05).
- Transport and storage failures leave resumable jobs without exposing unauthenticated partial data (SW-06).
- The seeding archive is visible through CLI, desktop, and extension — rendering identifier spellings or wire codes only in its output — and matches the seed host's verified contents (SW-07).
- The canonical record's transport locator set is contributed per serving adapter — locator forms typed by the transport family's exported value identifier over real declared members — and a multi-homed deployment carries several locators as one object (MVP Scope, Swarm Transport).

## Dependencies
- Cryptographic services, for verified-streaming Merkle verification and challenges.
- Self-installing onboarding, for daemon lifecycle.
- The ledger's transport locator set and on-chain seeder map.

## Success Metrics
- Seeding continuity across restart, measured as another participant's retrieval success during and after the host's restart.
- Detection rate of false possession reports under delegation.
- Swarm bytes served and received per identity.
- Ciphertext-root identity across transports, target identical.

---

# Feature Name
Entitlement Ledger, Contracts, and Settlement

## Feature Objective
Deploy the contract suite behind the chain family across the two-stage rollout (`Base → Chain_PQ`): first on the classical `Base` launch network (Solidity/EVM, restricted **strictly to already-public `$0.00` plaintext** plus the already-public open-source project dogfood package, holding confidential paid catalogs until `Chain_PQ` is live), and second on the first-party post-quantum **`Chain_PQ`** (`theQRL/go-qrl` `QRVM` substrate: `64 B` native addresses, `512`-bit words, `0x03` `ML-DSA-87`-only tx/precompile verification at `125k` gas, `CSHAKE256_512` opcode, `0x08` `KMAC256`, `0x09` `ctMlwePopVerify`, `0x0A` `ctMlweDeliverVerify`, `0x0B` `p256`/`p384` attestations, `1.5 MiB` `txMaxSize`, `65,536 B` `MaxCodeSize`, ~2 s BFT finality, native sponsorship) via canonical `HARD`-finalized `B_freeze` snapshot migration.
- Every closed-set value — contract-suite language, chain network, parameter-set live or retired state, identity and signature schemes, attestation source, entitlement token form, delivery-statement version and verifier form, and payment asset — is carried as a single providing-family identifier type, with registry and deployment records holding those identifiers and their declared wire codes at the chain boundary, never duplicate text names or consumer-owned copies.
- The suite represents assets keyed by their canonical 64-byte `CT-MERKLE-512-4K-V1` `asset_root` (`ciphertext_root` for private assets) with append-only alias records, authenticated deployments and hash-cards, parameter sets (`bytes64` digests) and their live or retired state, envelope-key registration, asset-bound entitlements with interval counters and `bytes64` envelope digests, issuance and transfer with delivery-proof verification through the `AdapterRegistry`-bound verifier, attestation verification through the bound ingest-source verifier, payment locks settling through the bound payment-asset adapter, escrow, identity bindings (with Day-1 `bytes64` `pq_key_commitment` anchors on `Base`), claims, and administrative authority, exposed through the chain and submission families.

## User Stories
- As a buyer, my payment is locked against the exact entitlement, seller, price, the payment asset the price is denominated in, and expiry, released only when the seller's delivery proof verifies, and refunded if no valid delivery arrives.
- As a seller, I am paid in the same transaction that delivers the buyer's credential; I cannot be paid without delivering and the buyer cannot obtain the credential before locking payment.
- As a developer, my client reads authorization as a view call at the chain family's settlement-tier identifier declared by the deployment, and a dependency closure of a thousand packages is one paginated traversal.
- As a publisher, I mint as many entitlements as I choose at whatever price and in whatever payment asset I set (gated on `Chain_PQ` for confidential paid catalogs), and nobody can price an asset they do not own.

## Acceptance Criteria
- The contract suite represents every state listed in the objective, assets keyed by their canonical 64-byte `CT-MERKLE-512-4K-V1` `asset_root`, and append-only alias records, each entry binding an opaque key to one root with the source's signed statement or its recorded absence and never rebound or removed, and each transition is exercised through the Rust chain adapter with asserted events and view state (LC-01).
- Entitlements remain bound to one asset; cross-asset identifier reuse is rejected by contract and by authorization evaluation (LC-02).
- First Finder issuance is $0.00 and escrowed; on classical `Base`, explicit publishing is restricted strictly to already-public `$0.00` plaintext plus the already-public open-source project dogfood package, holding confidential paid catalogs until `Chain_PQ` + `C12-MP` + `E77`/`E84` are live (LC-03).
- Chain adapters expose the deployment's tier — the chain family's settlement-tier identifier — the references at which the attempt rule reads and destroys, and reference age; the included, pending, reorganized, stale, and insufficient-tier reference outcomes carried as provider-owned identifiers drive the attempt rule correctly (LC-04).
- Transfer verifies the seller's delivery proof through the `AdapterRegistry`-bound verifier (`Lnp22Ve` 1-step unchained `E_n` proof via `0x0A` `ctMlweDeliverVerify` on `Chain_PQ`; `SchnorrFs` proof chained against `E_o` and its stored `bytes64` digest via pairing precompiles on `Base`), and in one transaction advances the interval counter, records the buyer's keys and `bytes64` envelope digest, emits the envelope, transfers the entitlement, and releases payment in the lock's payment-asset identifier through its bound payment-asset adapter; a lock with no valid delivery refunds at expiry, locks naming unbound payment assets are refused, and replay protection keys strictly on interval counters and explicit nonces, never signature bytes (`X33`) (LC-05; AS-13, AS-15).
- Batch and paginated reads preserve every attempt context and never broaden authorization (LC-06).
- State-locked registration and claim settlement are race safe, replay safe, and bound to contract, chain, claimant, asset, and expiry (LC-07).
- Envelope-key registration requires a proof of possession under a wallet/account signature (`0x09` `ctMlwePopVerify` for `MlweEnvelopeAdapter`; Schnorr PoP plus identity-element rejection for `PairingElGamalAdapter`), and mint under `kem/bb1_depth_one` rejects a trivial identity element, all checked in the bound delivery verifier over suite-tagged material (LC-08).
- Parameter sets are registered per asset, marked live at bootstrap and claim, retired only when no live entitlement remains, and a deployment record is rejected unless it carries a sidecar root for every live set; the asset's authority may add a sidecar for a set made live later (LC-09; AS-16).
- Payment locks name the payment asset beside the price — the lock record and every lock, release, and refund parameter or payload carrying the payment-asset family's identifier rather than text — and carry a bounded published expiry; lock, release, and refund move payment only through the registry-bound payment-asset adapter for that asset, the registry binding resolved by declaration lookup and admitted before any payment side effect, the asset's declared wire code rendered only in the on-chain record; relayer-paid mints and zero-price grants are admitted under a global budget and per-identity limits (LC-10; AS-27).
- Ownership changes only through mint, grant, and delivery; the token's standard transfer and approval entry points are disabled and receiver callbacks run after state is final (LC-11; AS-27).
- The identity is an account whose signer set is its device registry, signers keyed by `(scheme_id: uint16, key_commitment: bytes64)` and verified through the signature adapter bound per scheme (`20 B` ERC-1271 / EIP-712 accounts on classical `Base`; `64 B` native `0x03` `ML-DSA-87` accounts on `Chain_PQ`); every identity-bound mutation takes the acting identity and a signed intent over the call's fields, chain, contract, explicit nonce (`X33`), and expiry, verified through the account against a signer whose permissions cover the call, so sponsored and self-funded callers share one entry point (LC-13).
- Suite-specific public material — parameter sets, envelope keys, identity targets, and envelopes — is stored as bytes tagged with the compatibility-statement / suite identifier, with a `bytes64` digest wherever the record binds it, and interpreted only by the bound delivery verifier; deployment records carry the per-deployment `commitment_scheme_id` (Option C1), and on classical `Base` every identity, publisher, and claim record stores a Day-1 `bytes64` `pq_key_commitment` (`ML-DSA-87`, requiring a self-signed `ML-DSA-87` calldata signature on any rotation) for `HARD` `B_freeze` snapshot migration to `Chain_PQ` (`secp256k1` carrying zero migration authority, `X33`) (LC-01).
- All three content roots (`bytes64`) and the plaintext-root disclosure mode are registered, the mode carried as its provider-owned identifier with `Public` and every other real member declared once beside its spelling and wire code; public registries use the `Public` member (MVP Scope, Entitlement Ledger).
- The per-identity binding record stores `(scheme_id: uint16, key_commitment: bytes64)` (`H_512("CT-KEY-COMMIT-V1" ‖ ...)`), the Day-1 `bytes64` `pq_key_commitment` (`Base`), and a `bytes64` `cSHAKE256-512` anchor over the RFC 8785 JCS `DID Document` on chain, with keys travelling in calldata and in the off-chain `DID Document` so stored width is scheme-independent (MVP Scope, Entitlement Ledger).

## Dependencies
- Cryptographic services and the delivery-proof producer within them (CR-09, CR-10), whose mint and transfer proof declarations the bound on-chain verifier checks (`Chain_PQ` `0x09`/`0x0A` for lattice suites; `IPairingAdapter` precompile forms for classical `Base` suites).
- Chain and chain-forms families (`Base` with BLS12-381 primary / BN254 retained for the public-plaintext launch stage; first-party `Chain_PQ` for the post-quantum target stage), consumers depending on exported value identifiers without cycles or local redeclarations.

## Success Metrics
- Delivery-verification gas/CPU for a mint and a transfer across the resolved classical and PQ verifiers (CD-07, RO-03).
- Relayer gas per install (RO-03).
- Zero accepted invalid proofs across the malformed, replayed, cross-entitlement, and record-contradicting sets.
- Refund rate for lapsed locks, target complete.

---

# Feature Name
Identity, Wallet, and Key Custody

## Feature Objective
Create or import a protocol identity on first run as an account (`20 B` ERC-1271 contract account on classical `Base`; `64 B` native `0x03` `ML-DSA-87` account on `Chain_PQ`), bind its `(scheme_id, key_commitment: bytes64)` handshake key, Day-1 `bytes64` `pq_key_commitment` (`ML-DSA-87`), and `bytes64` JCS `DID Document` anchor on chain once through a relayer-paid transaction, register its recipient envelope keys with proofs of possession, keep the holder seed on devices delegated the root member of the custody family's versioned device-role identifier while admitting every other device under its own key with a signer permission on the identity's account, and hold identity keys, `ML-DSA-87` PQ keys, recipient envelope secrets, issuance secrets, publisher seeds, and per-entitlement envelopes under a capability-declaring custody adapter that upgrades in place, with external wallets connecting through EIP-1193 or WalletConnect to sign only.

## User Stories
- As a developer, I get a working identity on first run with no wallet, no gas, and no account creation.
- As a developer with an external wallet, I connect it to sign and my envelope keys are never my wallet keys.
- As a developer adding a laptop, I pair it with my workstation and it reads my entitlements on its own, recovering envelopes from chain history, while my seed stays on the workstation.
- As a developer adding a phone, it approves operations for my identity without holding my seed or any envelope material.
- As a developer who loses a device, I revoke it from a root and it can decrypt nothing further once it next reads chain state.
- As a developer whose root is lost, I recover it on a fresh machine from my seed without becoming a different principal.
- As a developer, when the custody adapter is upgraded my identity is unchanged, and a failed upgrade leaves the old custody working.
- As a publisher, rotating my authority key changes nothing about my parameter sets, my deployments, or my holders' credentials.

## Acceptance Criteria
- Identity, chain signing, handshake signing, envelope keys, custody, and recovery are separate capabilities — each declared as a custody-family value identifier and each consumer's needs stated as requirements in those identifiers — bindable to one principal without matching keys; distinct schemes compose and survive restart (IW-01).
- The custody adapter declares signing, envelope-key, issuance-material, external-key protection, multi-device, recovery, user-presence, and publisher-seed capabilities as custody-family value identifiers, declarations obtained without construction, and the custody, identity, wallet, and chain composition admission completed before adapters are constructed or identity state is created, unsupported combinations returning a typed `Incompatible` refusal before identity creation (IW-02).
- First run creates or imports an identity, completes the relayer-funded `(scheme_id, key_commitment: bytes64)` handshake-key binding, Day-1 `bytes64` `pq_key_commitment` (`ML-DSA-87`, rotation-guarded by a self-signed `ML-DSA-87` calldata signature on `Base`), and `bytes64` RFC 8785 JCS `DID Document` anchor (`W3C CID v1.0` `JsonWebKey` `RFC 9964` `AKP` with `SHA-512` thumbprint and `priv` forbidden, never mixing `publicKeyJwk` and `publicKeyMultibase`, plus `ChainTorrentModuleLweEnvelopeKey2026`) once per identity, and registers recipient envelope keys with proofs of possession before the first acquisition; restarts, reinstalls, and multiple installs yield one identity, one binding, one registration (IW-03; AS-14).
- Custody protects identity keys, `ML-DSA-87` post-quantum keys, recipient envelope secrets, issuance secrets, and publisher derivation seeds, persists the envelope and interval index per entitlement, and never persists the decrypted credential or piece-group keys (IW-04).
- Recovery and multi-device use preserve or explicitly rotate bindings, never silently create a different principal, and recover a missing envelope from chain history (IW-05, CD-04).
- The holder seed stays on devices delegated the root member of the custody family's versioned device-role identifier; its control branch holds the handshake key and authority over binding, rotation, and the device set, and its envelope branch holds the envelope secrets.
- Reader pairing uses a 512-bit QR commitment or commit-then-reveal `ML-KEM-1024` (`0x0042` target / `MLKEM1024-P384` `0x0051` hybrid floor) under `XA-02` local presence, `FIPS 203` §7.2 `ek` validation, mandatory hedged coin `m` (`RFC 10024` §6, `X33`), `AES-256-GCM` wrap of `envelope_secrets` (never `holder_seed`), and immediate `dk_pair` erasure; root and reader are the real MVP members, read-delegate and signer remain anticipated values without admitted variants until real members provide them, and a further root member is added only by a deliberate seed transfer (IW-05).
- Every attempt's wallet-control assertion is made by a device key the account admits in the same state view as the authorization; a revoked device fails its next attempt and its conforming client purges its envelopes and envelope secrets (EC-04, EC-08).
- Custody blobs carry the adapter version, wrapping-key identifier, and derivation parameters — versions and wrapping-key identifiers typed by the custody family's owning identifiers with their declared wire codes; an upgrade reads the new adapter's declaration before rewrapping beside the old blob, verifies the re-derived public keys against the on-chain binding and envelope-key registration, and the upgrade is admitted before the old blob is retired, rolling back on mismatch (IW-02, IW-04).
- Publisher and administrative authority rotation leaves parameter sets, plaintext identity, and asset binding unchanged; existing credentials still decrypt (IW-06).
- External wallets connect through EIP-1193 or WalletConnect — wallet selections carried as the wallet family's member identifiers — and only sign; registrations and bindings are signed intents over the call's fields, chain, contract, explicit nonce (`X33`), and expiry (`chain-forms/evm` EIP-712 on `Base`; `chain-forms/pq` on `Chain_PQ`), and the signature adapter signs the bytes the chain forms family's signed-intent form hands it and owns no message format; the default identity is a local custody-held key; envelope keys are never wallet keys (IW-07).
- Signature services verify over each adapter's own key and signature types behind `SignatureCollaboratorSet` (`None` for deterministic `ed25519`/`secp256k1`, `RandomSource` for hedged `ml_dsa_65`/`ml_dsa_87`), derive no addresses (owned by `chain-forms/evm` `20 B` and `chain-forms/pq` `64 B`), support **`ML-DSA-87` (Category 5 primary target)**, `ML-DSA-65` (Category 3 floor), and `Ed25519` for protocol layers plus `secp256k1` (`Base`) and `ML-DSA-87` (`Chain_PQ` `0x03`) for chain layers with domain `ctx`, and key replay strictly on explicit nonces (`X33`) (CR-03).

## Dependencies
- The custody family, whose factory owns `IKeyCustodyAdapter` with its capability set, holder-seed derivation, device-key generation, and the in-place upgrade, and whose MVP concrete is the local keystore under the OS credential store; the wallet family for signing-only external wallets.
- Relaying, for the binding transaction and device admission and revocation.
- Ledger contracts, for the binding record and envelope-key registry.

## Success Metrics
- One binding transaction and one envelope-key registration per identity across the restart and reinstall matrix.
- A reader device reading alone on a second device profile with the seed never leaving the root, and purging at its next state view after revocation.
- Root recovery on a fresh profile with correct identity and envelope recovery.
- Principal unchanged across an in-place custody upgrade.
- Zero decrypted credentials or piece-group keys found in any custody surface or recovery export.

---

# Feature Name
Cryptographic Services and Validation Harness

## Feature Objective
Implement the capability-only Rust cryptographic families — `cipher` (`AES-256-CTR`), `hashing` and `kdf` (raw `64 B` digests, `SHAKE256` XOF, Option H1 `cSHAKE256-512` + `KMAC256`, and `CT-MERKLE-512-4K-V1` Option C1 decoupling), `signature`, `kem`, `envelope`, and `proof`, with `pairing` (`BN254`, `BLS12-381`) and `hash-to-scalar` injected strictly as subset-only collaborators via `<Family>CollaboratorSet` / `I<Family>Collaborators` visitor bundles — spanning both the post-quantum target suite (`kem/c12_mp`, `envelope/mlwe_envelope`, `proof/lnp22_ve`) and the classical `Base` public-plaintext suite (`kem/bb1_depth_one`, `envelope/pairing_elgamal`, `proof/schnorr_fs`), and ship a validation harness whose measurements record provider-owned identifiers and tune piece-group defaults across both suites.

## User Stories
- As the project, I know the byte, latency, and verification gas/CPU cost of every cryptographic step across both declared classical and post-quantum suites, and I adjust piece-group defaults from that data.
- As a developer, the cryptography I run is the one the specification defines, verified by test vectors, not an approximation.
- As an auditor, the Rust verifier and the bound on-chain verifier agree bit for bit.

## Acceptance Criteria
- The payload cipher implements AES-256-CTR (NIST Category 5) with a random 64-bit IV, 64-bit block counter, one continuous stream keyed per piece group, and the address and extent rules; specification vectors, boundaries, maximum counters, and overflow rejection pass (CR-01).
- Verified-streaming Merkle services implement `CT-MERKLE-512-4K-V1` (`4 KiB` leaves over `cSHAKE256-512`, `u64le(i)` leaf index, `u64le(total_len)` in `is_root`, `0`-byte root verification, `Public`/`Keyed`/`Absent`) universally for `Public` `asset_root` and local CAS under Option C1, plus per-deployment `commitment_scheme_id` verification for `ciphertext_root`, `sidecar_root`, streaming chunks, and random storage challenges (CR-02).
- Envelope services (`IKeyAgreementAdapter` over canonical field sequences and `EnvelopeCollaboratorSet`) implement `MlweEnvelopeAdapter` (`Module-LWE` `(seed_B, t_B)` + mandatory `T1` short-key PoP `0x09` + 1-step `I_ν`-omitted stream mask) and `PairingElGamalAdapter` (independent source-group secrets + Schnorr PoP + identity-element rejection), and round-trip canonical field sequences exactly (CR-04).
- Credential KEM services (`ICredentialKemAdapter` behind capability-only methods and `KemCollaboratorSet`, carrying zero pairing types on the `kem` surface) implement `C12MpKemAdapter` (`[MP12]` `Module-LWE` asset scope `Alternative B`, `I_ν` `a_head` reconstruction, 1D integer coset `reissue` preserving invariants across `∞` resales, 0-byte `FO` `checkCapsule`) and `Bb1DepthOneKemAdapter` (`C11a`/`C11c`, plus optional `Alternative D` `KMAC256` dual-PRF combiner), with non-convertibility proven where entitlement scope is declared (CR-08).
- Delivery proof services (`IDeliveryProofAdapter` over canonical field sequences, secret-typed witness descriptions, and `DeliveryProofCollaboratorSet`) implement `Lnp22VeDeliveryProofAdapter` (`E77` exact `c_bar = 1, α_slack = 1` + `E84` 512-bit round-chained QROM Fiat–Shamir, 1-step unchained `E_n` proof, no outer parallel repetition `X31`) and `SchnorrFsDeliveryProofAdapter`, matching their bound on-chain verifiers bit for bit and rejecting every mutated field or replay (CR-09).
- `IPairingAdapter` (collaborator of pairing-based concretes only) exposes source-group operations, subgroup checks, and pairing-product checks on `BN254` and `BLS12-381` with declared target-group encoding identifiers proven against exact-exponent Miller-loop and CFRG vectors, while `hash-to-scalar` maps domain-tagged bytes into the scalar field its params name rather than an ambient pairing (CR-10).
- Sidecar, digest, and derivation services standardize on raw 64-byte (`512`-bit) non-scalar digests, `SHAKE256` XOF, and Option H1 (`cSHAKE256-512` + `KMAC256`, `SP 800-185`) for piece-group wrapping, `Alternative D` combining, key commitments, and `E84` Fiat–Shamir chains (`BLAKE3` / `keccak256` retained strictly for classical `Base` pairing concretes), frozen with known-answer vectors (CR-11).
- Manifest, hash-card, and sidecar validation admit the compatibility statement across all composed families and reject malformed bounds or capsules before any credential is exercised, with ordering proven by chain and custody spies (CR-06).
- Secret lifecycle services minimize copies, exclude secrets from logs, keep decrypted credentials and keys memory-only, and zeroize at every transition (CR-07).
- The validation harness produces capsule, envelope, and proof sizes, decapsulation time per piece group, proof generation and verification time, and verification gas/CPU across the declared classical (`Base` Sepolia) and post-quantum (`C12-MP` + `E77`/`E84`) suites — each suite member, form, and encoding carried as its provider-owned identifier and rendered by canonical spelling only at the output boundary — recording piece-group defaults (`16 KiB` classical baseline; `4 MiB` PQ scale) in release evidence (CD-07; AS-21).

## Dependencies
- Existing `AES`, `SHAKE256` / `cSHAKE256` / `KMAC256` (`SP 800-185`), `ML-DSA` (`FIPS 204`), `ML-KEM` (`FIPS 203`), lattice/polynomial arithmetic, and classical `Ed25519`, `secp256k1`, `BLAKE3`, and pairing-curve libraries.
- Test-chain / native verifier deployments (`Base` Sepolia and `Chain_PQ` verifier target), for gas/CPU and bit-for-bit measurements.
- None on other MVP features.

## Success Metrics
- Measured capsule, envelope, and proof bytes across declared classical and post-quantum suites.
- Measured decapsulation time per piece group, proof generation and verification time.
- Measured delivery-verification gas/CPU per mint and per transfer.
- The piece-group size defaults in force recorded with those measurements and any adjustment they supported.
- Vector pass rate, target complete, across every service.

---

# Feature Name
Credential Delivery at Mint, Grant, and Sale

## Feature Objective
Deliver each holder's native credential exactly once per ownership interval inside the settlement that creates the interval: the issuer authors it via `issue` under its issuance secret at mint, any current holder reissues it from its own credential without the issuance secret at an asset-scope grant, and the seller reissues and wraps its own at a sale, each posting an envelope and a proof the bound on-chain verifier checks before recording the interval.

## User Stories
- As a buyer, I receive a credential that decrypts every live deployment of the asset, delivered in the same transaction that transfers me the entitlement.
- As a seller, I deliver from a fresh unwrap of my own envelope after a restart, with no persisted offset.
- As a new identity, I obtain a free grant for an escrowed package from any online holder, including while I am offline, since my first run registered the request and my daemon picks the credential up from chain history; the First Finder's permanent absence stops nothing.
- As a holder, my daemon fulfils pending requests for the assets I hold as it seeds them, sponsored by the relayer, without my involvement.
- As a maintainer who claimed my package, my escrow-era holders keep working, my successor deployments carry a sidecar for every live set, and a holder can migrate to my parameter set voluntarily.

## Acceptance Criteria
- Mint delivers the first credential in the mint transaction (`issue`, `wrap` over canonical field sequences, `proveMint`) verified before interval zero is recorded; malformed, replayed, and unregistered-recipient cases record nothing (CD-01; AS-14).
- Sale delivers the buyer's credential in the settlement via `reissue` without the issuance secret, `wrap`, and `proveTransfer` (`Lnp22Ve` proves exact validity of `E_n` directly in 1 step with no `E_o` chain; `SchnorrFs` proves against `E_o` and its stored `bytes64` digest); persisted offsets are never required (CD-02; AS-15).
- The bound on-chain verifier (`Chain_PQ` `0x0A` `ctMlweDeliverVerify` for `Lnp22Ve`; `Base` pairing precompiles for `SchnorrFs`), reached through `AdapterRegistry` for the declared delivery-statement version and verifier-form identifiers, verifies mint and transfer proofs and rejects any statement field the record contradicts (CD-03; AS-13).
- The persistent credential survives restart and is recoverable from chain history; losing recipient envelope secrets stops envelope unwrap (and chained `SchnorrFs` resale on `Base`, while `Lnp22Ve` only needs the credential in memory) without stopping reading while the decrypted credential is held (CD-04).
- Under an asset-scope suite (escrow suites and pure-PQ `Alternative B`), any current holder authors the credential for a newly minted zero-price entitlement via `reissue` — the declared delivery form and credential-KEM identity scope carried as provider-owned identifiers and admitted before recording the interval — the contract records it as interval zero, the conforming client serves pending grant requests automatically under the relayer's policy including for offline requesters, and the First Finder's absence affects nothing (CD-05; AS-26, AS-29).
- The registry holds durable, batched, withdrawable grant requests readable by holders, open until a grant settles and authorizing nothing by themselves (LC-12; AS-29).
- A grant fulfilled in the requester's absence is loaded on its next run from chain history, and the requester then confirms it holds a deployment carrying the granted set (PR-10, PR-11, CD-04; AS-29).
- Holder-assisted grant authorship is refused under the entitlement scope (classical `C11a` and optional `Alternative D`), the refusal preserving the typed scope and the disagreeing provided and required value identifiers (CD-08; AS-26).
- Claim registers the claimant's parameter set, leaves escrow-era credentials working, allows optional encrypted handover of the escrow issuance secret with a compatibility proof, requires later bodies to carry a sidecar per live set, and supports voluntary replacement of escrow-era credentials (CD-06; AS-16).

## Dependencies
- Cryptographic services, for KEM, envelope, and proof.
- Ledger, contracts, and settlement, for verification and interval state.
- Identity, wallet, and custody, for registered envelope keys and the persistent credential.

## Success Metrics
- Proof generation and verification time and gas per mint and per transfer (RO-03).
- Grant fulfilment rate with the First Finder offline, and fulfilment latency from request to credential loaded, measured separately from swarm health.
- Zero accepted deliveries whose envelope fails the recipient's local validity check.

---

# Feature Name
Explicit Publishing and Escrow Claim

## Feature Objective
Let a rights holder register their own asset directly with publisher authority proven by the strongest available proof, deriving keys from their recoverable seed hierarchy, and let an upstream maintainer claim every escrowed record their proof covers in one transaction, receiving complete protocol-level ownership with no rights drift and no dependency on the First Finder.

## User Stories
- As a publisher, I publish a package with proof of my authority (restricted strictly to already-public `$0.00` plaintext plus the public open-source project dogfood package on classical `Base`, holding confidential paid catalogs until `Chain_PQ`) and consumers acquire it through a second identity.
- As a publisher, I recover every parameter set I have ever created from my seed phrase alone.
- As a maintainer of ninety escrowed versions, I make one claim and receive control of all ninety.
- As a maintainer, my claim succeeds with the First Finder gone, I issue under my own parameter set, and my successor deployment is readable by both escrow-era and new credentials.
- As a claimant, an intercepted proof cannot be used by another address.

## Acceptance Criteria
- Explicit publishing proves publisher authority, creates a unique deployment, derives its parameter set and capsule coins from the Option H1 `KMAC256` explicit-publisher hierarchy (`BLAKE3` in legacy classical suites), registers authenticated metadata including the sidecar root and Day-1 `bytes64` `pq_key_commitment` (on `Base`), and seeds; invalid authority is rejected and a second identity consumes the result (PC-01, LC-03; AS-22).
- Publisher proof resolves by strength per package, the proof class an identifier declared in the publisher-proof family with canonical spellings and chain wire codes only for real implemented classes — provenance attestation with repository control and maintainer OAuth, the framed but unimplemented DNS class excluded from the declared set and identifier variants — strength selection derived from declarations rather than text ordering, and the proof class recorded on-chain per record by its declared wire code (MVP Scope, Explicit Publisher Path).
- Publisher-proof and claim-verifier adapters emit `CT-CLAIM-VOUCHER-V1` binding `(chain_id, registry_contract, voucher_nonce, verifier_key_id, claimant_identity, claimant_pq_commitment: bytes64, claimant_param_set_digest: bytes64, proof_class, claim_set_root: bytes64, issued_at, expires_at)` under `ML-DSA-87` (`ctx = "chaintorrent.claim-voucher.v1"`), spending `voucher_nonce` explicitly on chain (`X33`) and dual-signing classical + `ML-DSA-87` on `Base`; replay and redirection fail (PC-03).
- Claim-set verification depends on no party that can be unavailable at claim and on no stored maintainer commitment; the verifier establishes the claim set from upstream metadata at verification time (PC-04).
- A successful claim transfers complete ownership and authority, registers the claimant's parameter set, leaves escrow-era credentials working, and allows successor deployments with the same plaintext root and a sidecar per live set (PC-05; AS-16).
- One verified maintainer proves every covered record without exposing reusable raw proof material; ineligible assets are excluded and replays fail (PC-06).
- The verifier's attestation key is registered on-chain as `(verifier_key_id, scheme_id, key_commitment: bytes64, status, validity_window)`, the key travelling in calldata with rotation and revocation; vouchers verify through the bound signature adapter(s) after composition admission and spend `voucher_nonce`, rejecting revoked keys and signature-malleated replays (`X33`) (PC-07; AS-27).
- Claims are scoped per package and per version and apply to the proof-derived set, not a claimant-chosen set (MVP Scope, Escrow Claim).

## Dependencies
- First Finder bootstrap, which creates the escrow records claims act on.
- Credential delivery, for the claimant's parameter set and voluntary migration.
- Ledger contracts, for claim settlement and the verifier-key registry.
- The claim verifier service.

## Success Metrics
- Claim success with the First Finder absent, target complete.
- Successor deployment readable under every live parameter set.
- Zero accepted redirected or replayed proofs.

---

# Feature Name
Transaction Flow Proof

## Feature Objective
Prove that a nonzero transaction settles by publishing the project's own already-public open-source package through the explicit-publisher path priced trivially above gas (proving nonzero payment lock, delivery proof, and `HARD` destruction mechanics without placing confidential content on classical pairing cryptography), having a funded buyer acquire it, and having that holder resell it, asserting the settlement boundary end to end while the entitlement graph is two identities.

## User Stories
- As the project, I know the price parameter, the payment leg, and the ordering of settlement against authorization actually work before anything real is priced.
- As a buyer, I pay with real funds, decrypt at the declared tier, and resell to another identity.
- As a seller, my client destroys its credential when the transfer reaches hard finality and not before.

## Acceptance Criteria
- Paid acquisition requires real buyer funding in the payment asset the lock names — Base's native asset carried as the payment-asset family's identifier on the launch stage — and is not presented as covered by the free subsidy; the unfunded attempt fails and the funded one completes primary and secondary settlement (RO-02; AS-15).
- On classical `Base`, only the project-owned, already-public open-source dogfood package carries a nonzero price, holding confidential paid catalogs until `Chain_PQ`; First Finder content refuses pricing (LC-03).
- The priced deployment declares and justifies its own settlement tier (`SOFT` or above) as the chain family's settlement-tier identifier rather than inheriting the free-path default, the identifier preserved in the deployment record and compatibility checks (MVP Scope, Native Credentials; LC-04).
- Primary issuance mints priced entitlements and a consumer acquires one; secondary transfer verifies the seller's proof and releases payment in the lock's payment-asset identifier through the bound payment-asset adapter in one transaction — only the declared wire codes serialized at the chain boundary, neither set redeclared or enumerated in the transaction flow — the buyer decrypts at the declared tier identifier, and the seller destroys at `HARD` (MVP Scope, Transaction Flow Proof; AS-15).
- The project's package record carries content terms obligating an entitlement for use and a license per copy sold or bundled, and legal plus cryptographic export/distribution review (`AES-256`, lattice `ML-KEM`/`ML-DSA`/`Module-LWE`, and pairing cryptography across supported platforms) is recorded in release evidence before the transaction flow proof (LI-01, LI-02).

## Dependencies
- Explicit publishing, credential delivery, ledger and settlement, encrypted consumption.
- Licensing decisions, held in the workplan To-Do.

## Success Metrics
- One completed primary and one completed secondary priced settlement with every boundary assertion passing.
- Measured gas for the priced mint and transfer.

---

# Feature Name
Relaying and Free-Path Subsidy

## Feature Objective
Sponsor free entitlement acquisition and the one-time identity binding through a relayer or ERC-4337 paymaster — submission-family member identifiers selected through owner admission and settings-carrying selection, their declarations read and the relayer, chain, custody, and entitlement composition admitted before sponsorship, budget mutation, or transaction submission — funded by a grant pool, with a global per-window budget, a maximum sponsored liability, per-identity rate limits as one layer, explicit failure states, and cost reporting, so a first-run user is never blocked on acquiring gas.

## User Stories
- As a developer, I install free packages without holding any cryptocurrency and without knowing a relayer exists.
- As a developer, my first install registers one request for everything I do not hold, in one sponsored operation, and holders fulfil it while I am offline.
- As an operator, I see what the subsidy costs per install and can deny or exhaust it without producing false authorizations.
- As an operator, a flood of free mints from many fresh identities cannot spend beyond the subsidy budget I configured, and when it is exhausted onboarding fails truthfully rather than authorizing falsely.

## Acceptance Criteria
- The relayer sponsors free entitlement acquisition, batched grant requests and their fulfilling grants, and the single initial binding transaction with abuse controls and explicit failure states — failure states and denial or exhaustion reasons carried as owning identifiers through queued requests and refusals, actionable recovery text rendered only at the API or control-surface boundary, never as false authorization — with requests queued locally until sponsorship returns (RO-01; AS-14, AS-29).
- Zero-price grants, batched requests, and relayer-paid mints are admitted under a global per-window budget and maximum sponsored liability as well as per-identity limits that admit a realistic dependency closure in one batch — budget-check outcomes carried as typed identifiers; a flood of fresh identities never spends beyond the configured budget and exhaustion is an explicit typed failure (LC-10; AS-27).
- No endpoint sponsors a paid acquisition: the relayer refuses it against the payment-asset identifier the lock names, compared by identifier, and the buyer funds it in that asset — its spelling rendered only at the API or control-surface boundary (RO-02).
- Per-attempt state reads never pass through the relayer (MVP Scope, Gas Relayer).
- Relayer gas is recorded per install (RO-03).

## Dependencies
- Ledger contracts and the launch network's account-abstraction support.
- Grant pool funding, held as a decision.

## Success Metrics
- Relayer gas per install.
- Sponsored spend under flood, never above the configured budget.
- Free onboarding success rate.

---

# Feature Name
Observability, Diagnostics, and Cost Instrumentation

## Feature Objective
Record the metrics that make the MVP's economics measurable, correlate one package request across every subsystem, expose degraded dependencies and recovery actions consistently through every control surface, and report attempt latency and install wall-clock against the configured values in force, all without recording secrets.

## User Stories
- As the project, I obtain cost per install, state-read cost, cryptographic cost, and CAS reuse as measured numbers rather than estimates.
- As a developer, when something fails I am told which capability failed and what to do, never a secret and never an insecure bypass.
- As an operator, I reconstruct any single install's path across package host, CAS, swarm, chain, custody, decryption, and background work.

## Acceptance Criteria
- Metrics record CAS hit and cross-project reuse, resolution path and its reason, request and grant timing, the fraction of a closure independent after its first run and time to independence, install wall-clock, state-read volume and latency, decapsulation time per group, proof generation and verification time and gas, swarm bytes, ingest bytes, relayer gas, job outcome, and adapter health — resolution paths and reasons, job outcomes, and adapter-health states carried as owning identifier types and retained as metric keys — without secrets; every acceptance path reconciles with induced activity (RO-03; AS-20).
- Structured logs and traces correlate one request across all subsystems under concurrent installs, trace fields carrying the owning identifiers and rendering canonical spellings only at the document boundary (RO-04).
- Health and diagnostics expose degraded dependencies, compatibility decisions, job state, and recovery actions — each carried as its owning identifier and rendered by canonical spelling or wire code — consistently through CLI, Tauri, extension, and API (RO-05).
- Attempt latency and whole-command time are measured and reported against the configured values in force, and injected delay is reflected accurately (RO-06).
- Failure messages identify the failed capability — a provider-owned identifier preserved as refusal data — and safe recovery without exposing secrets, suggesting bypasses, or using `Debug` or `Display` text as a name (XA-04).
- All external inputs are untrusted until validated at their boundary; fuzzing yields bounded failure with no protected side effects, and every retry loop across pending settlement, discovery, transport, and chain reads uses bounded exponential backoff with declared ceilings recorded in the configuration registry (XA-01, XA-10).
- Daemon cold-start time from reboot to the package host serving and idle CPU, memory, and upload bandwidth under default and tightened limits are measured and reported on each supported platform (RO-07, RO-08).

## Dependencies
- Every other feature, since each emits the metrics and traces this feature collects.
- The configured defaults in force, which the reported values are compared against.

## Success Metrics
- Every metric in RO-03 reconciled against induced activity.
- Zero sensitive fields found in telemetry scans.
- Attempt latency and install wall-clock reported against the values in force.

---

# Feature Name
Test Facilities and Demonstration Harness

## Feature Objective
Ship unit, integration, and end-to-end test facilities including a demonstration harness that creates controlled participants, services, wallets, chain state, and failures, so that every requirement's proof class maps to a facility and every acceptance scenario runs reproducibly through the packaged applications.

## User Stories
- As the project, every requirement identifier reconciles with a passing proof in CI on a clean machine.
- As a reviewer, I can rerun any acceptance scenario, including induced failures and races, and get the same result.
- As a user, the packaged MVP runs on a machine with no Rust, no Solidity tooling, and no repository source.

## Acceptance Criteria
- The repository ships unit, integration, and end-to-end facilities including the demonstration harness, and every requirement's proof class maps to one (XA-07).
- Durable workflows are idempotent, observable, cancellable where safe, and recoverable, proven by termination at every persisted transition (XA-03).
- The packaged MVP runs without a developer toolchain on supported machines (XA-05).
- Every acceptance scenario passes through the packaged applications with no test-only bypass of onboarding, the package host, capability resolution, or the deployed verifier (MVP Acceptance Scenarios, Completion Boundary).
- The demonstration harness supplies deliberately incompatible adapter declarations constructed by varying the declarations of real declared members — never mock-only members or test-only values added to production identifier types or declared sets — and the incompatibility scenario proves refusal occurs in composition admission before construction and before any protected side effect (XA-07; AS-17).

## Dependencies
- Every feature above; this is the completion gate.

## Success Metrics
- Requirement-to-proof reconciliation, target every identifier.
- Acceptance scenario pass rate on clean machines, target every scenario.

---

# Feature Name
Project Seed Host and Site

## Feature Objective
Run a persistent first seeder of the core packages and their dependency closure, optionally hosting the relayer and a discovery endpoint, with a site carrying the education tier, explanation, a browser demonstration built from the client's own Rust crates compiled to WebAssembly against a sample deployment, and the download, so the swarm has a seed from day one and a prospective developer can see the protocol work before installing, while no client depends on any of it and no account exists.

## User Stories
- As a new participant, the core packages are available in the swarm the day I install, before any other participant is online.
- As a prospective developer, I read what the protocol does and watch real resolution, verification, and decapsulation run in my browser against sample content, with nothing to sign up for.
- As a developer, the installer shows me an account-link step that is unavailable in the MVP, so I know it is coming and know it is not required.
- As the project, nothing I run is on any client's critical path; a build platform can supersede it.

## Acceptance Criteria
- The seed host persistently seeds the core packages and their dependency closure after swarm-native publication (FF-09; AS-22).
- Any API it exposes is a convenience a client may use and never a component a client must reach; the protocol resolves without it (MVP Scope, Project Seed Host and Site).
- The seed host holds an entitlement, and so a credential, for every asset it seeds; a new identity obtains a grant from it with every other holder offline, and resolution proceeds with it unreachable (SW-08).
- The browser demonstration is built from the same crates as the client, runs against a sample deployment with a sample credential, performs no network, chain, or swarm access on the read path, and states that seeding and the CAS do not run in a browser (MVP Scope, Project Seed Host and Site).
- The installer's consent flow presents the account-link step as reserved and unavailable, and the consent trace records that it was shown and not acted on (MVP Scope, Website, Account, and Remote Head).
- Every asset record carries content terms and packaged applications ship under the chosen license (LI-01).
- Project-operated web, RPC, relayer, seed-host, and claim-verifier endpoints negotiate TLS 1.3 (`RFC 10024`) with `SecP384r1MLKEM1024` (`0x11ED`) primary and `X25519MLKEM768` (`0x11EC`) Category 3 floor, `TLS_AES_256_GCM_SHA384`, classical-only ECDHE and `KyberDraft` disabled, `FIPS 203` §7.2 `ek` validation, and pinned pure `ML-DSA-87` keys on daemon/relayer channels (XA-11).

## Dependencies
- Swarm transport and seed hosting.
- Explicit publishing, for the dogfood publication that produces the content it seeds.
- License text, held in the workplan To-Do.

## Success Metrics
- Core dependency closure availability in the swarm from first publication.
- Zero client dependencies on the host, proven by resolution with it unreachable.

---

## Additional Content

**Cross-feature dependencies and build order.** The Application Requirements fix the dependency direction: every producer precedes its consumers, and every providing family's value identifier precedes each family that consumes it. The sequence below orders producer stages by dependency role rather than numbered ordinals: when features exchange distinct producer outputs, those stages are separated at their declared interfaces. A concrete with settable values has its settings-document guard and settings admission precede selection; a concrete with none refuses supplied settings; declaration lookup, selection admission, and composition admission (comparing `declaration.collaborators == B::SET`) sit between their last producer and first consumer; and a factory constructs only after composition admission. Existing nodes are revised at their dependency positions, and a completed node whose content changes returns to unbuilt for file rebuilding.
The validation harness is the first cryptographic work and gates nothing, because the piece-group size and attempt-rule parameters are hash-card fields with configured defaults that every node reads from the deployment record. Its measurement and report stage follows the test-chain and native-verifier deployments it measures, while no downstream node waits for an adjustment to those configured defaults.

- **Foundation and family producers.** Build protocol and domain types (including 64-byte root/commitment types), authenticated compatibility-statement and hash-card types, platform facilities, durable-job and consent-trace primitives, observability and test-facility instrumentation, and existing cryptographic library bindings. As each family appears, its first ticket is the first source file that needs its types and creates its crate; a concrete with a settable value follows its settings-document guard and settings admission, while a concrete with none, including a chain forms concrete, has no settings module and its family's selection admission refuses any supplied setting; member, value, and collaborator-set identifiers, declarations, and declared sets are authored by their first consumers, and each family's declaration lookup, selection admission, composition admission, and factory are authored once in dependency order.
- **Harness generation and cryptographic producers.** Build the capability-only `cipher` (`AES-256-CTR`), `hashing` and `kdf` (Option H1 `cSHAKE256-512` + `KMAC256`, `CT-MERKLE-512-4K-V1` Option C1), `signature` (`SignatureCollaboratorSet`, including `ml_dsa_87`), `kem` (`KemCollaboratorSet`), and `envelope` (`EnvelopeCollaboratorSet`) producers, with `pairing` and `hash-to-scalar` built as subset-only collaborators ahead of the pairing-based concretes (`kem/bb1_depth_one`, `envelope/pairing_elgamal`, `proof/schnorr_fs`) while pure-PQ concretes (`kem/c12_mp`, `envelope/mlwe_envelope`, `proof/lnp22_ve`) depend on lattice/sponge collaborators alone.
  - Build `chain-forms/evm` and `chain-forms/pq` beneath the chain forms family's declaration lookup, selection admission, composition admission, and `chain-forms/factory`, then build the capability-only `proof` statements, challenges, concretes, and `proof/factory`.
  - Build `chain/base/settings` and `chain/base` (plus `chain/pq` for the post-quantum target stage), binding resolved forms through the chain family's declaration lookup, selection admission, composition admission, and `chain/factory` ahead of `apps/harness-crypto`'s verifier clients, configuration, and run, writing generated constants before the contracts that verify signed intents read them.
- **Resolution, configuration, ledger, and relay producers.** Build Adapter Composition and Capability Resolution after the compatibility-statement and hash-card types and every adapter family's declaration. Build Settings and Configuration after the composition resolver, configuration registry, package-manager configuration, durable jobs, consent trace, and custody declarations. Build Entitlement Ledger, Contracts, and Settlement (`contracts/evm` on public-plaintext `Base` with Day-1 `bytes64` `pq_key_commitment` anchors, and `contracts/pq` on `Chain_PQ` with `0x08`–`0x0B` verifiers and `B_freeze` snapshot import) after the cryptographic and delivery-proof producers; deploy the verifiers and run the harness's gas/CPU and bit-for-bit measurements. Build Relaying and Free-Path Subsidy after the ledger contracts, sponsorship support, and grant-pool configuration.
- **Identity and onboarding producers.** Build Identity, Wallet, and Key Custody after the custody and wallet families, Relaying, and Ledger Contracts. Then build Self-Installing Onboarding's initial installation, daemon-lifecycle, and package-manager redirect producers after Adapter Composition, Settings, Identity, and the platform facilities; reserve its readiness completion for the publishing, transaction, seed-site, and onboarding completion stage.
- **Swarm and First Finder producers.** Build Swarm Transport, Peer Discovery, and Seed Hosting after the cryptographic services, onboarding's daemon-lifecycle producer, and the ledger's transport locator set and on-chain seeder map. Build First Finder Bootstrap and Escrow after the cryptographic services, Ledger, and Swarm.
- **Credential and encrypted-consumption workflows.** Build Credential Delivery at Mint, Grant, and Sale after the cryptographic services, Ledger, and Identity, retaining the proof producers from the harness generation and cryptographic producers stage as producers for the contracts in the resolution, configuration, ledger, and relay producers stage. Build Encrypted Content Consumption and Per-Attempt Authorization after the cryptographic services, Credential Delivery, Ledger, and Swarm.
- **Package serving and daemon workflows.** Build Package Serving and Local Content Addressable Storage after Encrypted Content Consumption, First Finder Bootstrap, and onboarding's package-manager redirect producer; complete the local daemon and package-host endpoints that onboarding's readiness probes consume.
- **Publishing, transaction, seed-site, and onboarding completion.** Build the claim verifier service (`CT-CLAIM-VOUCHER-V1`), then Explicit Publishing and Escrow Claim after First Finder, Credential Delivery, and Ledger Contracts. Build Transaction Flow Proof after Explicit Publishing, Credential Delivery, Ledger, Encrypted Consumption, and the licensing and export-review decisions. Build Project Seed Host and Site (`XA-11` TLS 1.3 `0x11ED`/`0x11EC`) after Swarm, Explicit Publishing, and the license text. Complete Self-Installing Onboarding's readiness and shells after Adapter Composition, Settings, Identity, the local daemon and package host, seed-host endpoints, and relayer endpoints.
- **Demonstration-harness execution.** After all product-feature producers and Transaction Flow Proof, use the Test Facilities and the observability instrumentation to run every packaged acceptance scenario, including Project Seed Host and Site, and emit the harness's job outcomes, metrics, and traces; reserve its completion-gate proof for the completion gate stage.
- **Observability reconciliation.** After every other feature, including demonstration-harness execution, has emitted its metrics and traces, reconcile them with induced activity and the configured defaults in force; complete health, diagnostics, and cost reporting.
- **Completion gate.** After observability reconciliation and every feature above, complete the requirement-to-proof reconciliation and the Test Facilities and Demonstration Harness completion proof.

**Features deliberately absent.** Git commit wrapping, an email bot for escrow, general paid monetization (with confidential paid catalogs strictly gated on `Chain_PQ` + `C12-MP` + `E77`/`E84`, `S23`, `S43`), a version alignment engine, arbitrary media and streaming, content flagging and advisory surfaces, per-entitlement variance, composable container objects, partial encryption, seeder compensation, retention enforcement, Sybil-resistant stake, and the website account, remote head, and hosted instance are deferred to V2 and architecturally protected as recorded in MVP Scope. None is a hidden dependency of any feature above.

**Deferred feature, recorded for its protection: website account, remote head, and hosted instance.**
- *Objective and ownership:* Let a person create a website account with a familiar sign-in, see and manage their local installation from that account, and, as a separate product mode, use a hosted instance without a local install. The account owns onboarding state, preferences, a roster of linked identities and devices, and optionally an end-to-end encrypted recovery backup of the holder seed under a user-held secret — never an entitlement.
- *User stories:* Link an installation by a signed challenge to view status, seeding archive, jobs, footprint, and diagnostics or start a repair from any browser; require local presence at the machine for transfer, key export, binding changes, and uninstall; view and revoke admitted devices from a browser while requiring a root device for admission.
- *Acceptance criteria and MVP protection:* Outbound-only rendezvous over `RFC 10024` `0x11ED`/`0x11EC` TLS 1.3; end-to-end encryption under a daemon-pinned pure `ML-DSA-87` key; keys never leaving the daemon; local presence (`XA-02`) for value-moving operations; consent-trace surface recording; account-to-identity mapping kept off chain and optional; hosted instance declared as its own adapter with a read-path service. Protected in the MVP by the reserved installer consent step, the holder seed's control and envelope branches with account device admission (`IW-02`, `IW-05`), authenticated daemon IPC (`XA-02`), and the shared-crate browser demonstration.

**Open selections that features depend on.** Custody recovery UX and the license text remain open; the attempt-rule parameters and piece-group size are hash-card fields with configured defaults that the harness and the dogfood run measure and adjust (and sponsored free-path `T3` dollar fee ceilings on `Chain_PQ` remain held on live `Chain_PQ` deployment fee data under `Q15`). Each feature that depends on an open one names it under Dependencies.

**Anticipated capability, unimplemented in the MVP: the travelling developer.** Recorded so that no MVP choice accidentally blocks or complicates it. Nothing below is an MVP requirement; every item under "what the MVP must preserve" is a recorded decision, and the list exists so an implementer can check a choice against the story.

The story. A developer's workstation hosts their seeded packages, including their git repositories. Travelling, they work on a laptop already paired to the same identity; the laptop seeds too, but less, because it is often on battery and not always available. They finish a sprint and commit; the commit syncs to the workstation and to their git host and starts a CI pipeline. At dinner, away from every machine, the pipeline fails: the commit imports a package it never used before, the package is priced, and the identity holds no entitlement to it. The developer's phone, running the mobile client, shows the alert with the price. They approve. The entitlement is minted and its credential delivered to their identity. The pipeline resumes and completes, and the phone shows the success.

What each step needs, and where it is recorded:
- *Workstation, laptop, and git:* The workstation is the identity's root holding `holder_seed`; the laptop is a reader holding its own admitted `ML-DSA-87` device key and the `envelope_secrets` transferred over the `Q17g` commit-then-reveal `ML-KEM-1024` (`0x0042` / `0x0051`) paired channel with hedged coin `m` (`X33`), reading alone while `holder_seed` never leaves the workstation and seeding under per-device footprint limits (retention standing stays per identity). Git repositories as swarm objects are the deferred Git commit wrapping item, and confidential priced third-party packages run on `Chain_PQ`.
- *CI runner, phone, and automated settlement:* The CI runner is an anticipated `read-delegate` device holding an admitted device key and memory-only decrypted credentials supplied by the workstation under handshake-key delegation, reading without being able to transfer. The phone is an anticipated `signer` device holding only its admitted device key with permission to lock payment via a signed intent (`XA-02` local presence satisfied at the phone). Minting completes automatically under the publisher's configured issuance policy (`MVP Scope, Paid Monetization`), delivering the credential to the identity's registered envelope keys for the workstation to open and supply to the runner over the deferred rendezvous notification channel.

What the MVP must preserve so the story stays possible:
- Domain-separated control and envelope branches on `holder_seed`, so devices join via signer admission and `Q17g` `envelope_secrets` transfer without moving `holder_seed` or registering per-device envelope keys.
- A versioned, provider-owned custody capability identifier (`root` and `reader` in the MVP declared set; `read-delegate` and `signer` reserved without admitted variants until real members provide them), together with strict separation between the memory-only decrypted credential and the persistent credential.
- Per-attempt wallet-control assertions satisfied by any device key the identity's account (`20 B` ERC-1271 on `Base`; `64 B` native `ML-DSA-87` on `Chain_PQ`) admits in the same state view, automatic publisher issuance-policy capabilities, the reserved installer account-link step, authenticated local daemon IPC, and per-device footprint settings.

What would block it, stated so it is not chosen by accident. Per-device envelope key registration. Requiring the seed on a device in order to admit it. An identity held as an externally owned account, which has no signer set to admit devices to. A custody adapter whose capability declaration is a fixed enum or a text-keyed set rather than a versioned, provider-owned identifier. Persisting the decrypted credential as part of the persistent credential, or requiring the persistent credential for reading. A wallet-control check that requires the identity's handshake key on every device rather than an admitted device key. A mint path that requires a person to act. A consent or presence rule that names the workstation rather than any device holding the identity. Retention standing computed per device rather than per identity.
