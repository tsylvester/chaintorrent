<!-- Template: thesis_feature_spec.md -->
# ChainTorrent MVP Feature Specifications

One instance of the feature spec template per feature. Features are derived from:
- the owner concept record [concept.md](concept.md) (`UC-*`, `US-*`, `CRQ-*`, `PCN-*`, `Constraints`, and `Answers to Document Questions`, which keep [private-projects.md](features/private-projects.md) deferred outside this active MVP planning pass);
- the preserved business-case records ([business-case.md](business-case.md) and [business-case-revised.md](business-case-revised.md));
- the requirement families and acceptance scenarios of [MVP Application Requirements](../research/MVP%20Application%20Requirements.md), the boundary set by [MVP Scope](../research/MVP%20Scope.md), and the state machine in [MVP Execution Trace](../research/MVP%20Execution%20Trace.md);
- the settled cryptography and blockchain conclusions ([cryptography.md](../research/cryptography.md), [post-quantum-transition.md](../research/post-quantum-transition.md), [PQ Rederivation Summary Conclusion.md](<../research/PQ Rederivation Summary Conclusion.md>), [blockchain.md](../research/blockchain.md), [network-deferred-requirements.md](../research/network-deferred-requirements.md), and [application-deferred-requirements.md](../research/application-deferred-requirements.md)); and
- repository engineering standards ([best-practices.md](../agents/standards/best-practices.md) and [families.md](../agents/standards/families.md)).

Acceptance criteria and user stories trace to owner concept identifiers (`UC-*`, `US-*`, `CRQ-*`, `PCN-*`), operational requirement identifiers (`SI`, `IC`, `ST`, `PR`, `EC`, `FF`, `SW`, `LC`, `IW`, `CR`, `CD`, `PC`, `LI`, `RO`, `XA`), release scenarios (`AS`), and governing best-practices standards so that each criterion maps to a verifiable obligation. Terminology follows [cryptography.md, Terminology](../research/cryptography.md#terminology). This document adds no unsourced requirement; where a requirement is refined by repository governance, [best-practices.md](../agents/standards/best-practices.md) and the current owner and research records govern.

**Personas used in the user stories.** *Developer*: an individual JavaScript developer at a terminal, the adopting population. *CI operator*: someone running unattended builds. *Participant*: any identity running the daemon, who seeds what it holds. *Publisher*: a rights holder registering their own asset explicitly (on classical `Base`, restricted to already-public `$0.00` plaintext, with nonzero pricing limited to the project's own public open-source dogfood package until `Chain_PQ` is live). *Maintainer*: the upstream owner of a package that a First Finder escrowed, arriving to claim it. *Buyer* and *seller*: identities on either side of an entitlement transfer. *Operator*: whoever runs the relayer, seed host, or claim verifier. *First Finder*: the automatic role a participant's daemon assumes when it ingests an asset absent from the ledger; it is software, not a person.

---

# Feature Name
Self-Installing Onboarding

## Feature Objective
Turn either supported entry point, the Visual Studio Code extension or `npx chaintorrent`, into a complete working environment on a clean machine with no manual component installation, converging on one Rust installation coordinator and the same post-installation state, with reversible package-manager redirect, durable daemon, idempotent reinstall, repair, signed update, and uninstall.

## User Stories
- As a developer, I install the extension or run one npm command and can install a package through ChainTorrent without downloading, configuring, or starting anything else (`UC-DEVELOPER`, `US-DEV-SELF-HOST`).
- As a developer, I am asked for consent before my package manager is redirected, I can see what changed, and I can reverse it exactly.
- As a developer, when I reinstall or upgrade, my identity, cached packages, seeding obligations, and background jobs survive.
- As a developer, when something breaks I run one repair operation from the CLI, the desktop app, or the extension and service is restored without losing my state.
- As a developer, when I uninstall, npm works against its prior registry and my identity and plaintext are preserved unless I explicitly ask for their removal.
- As a CI operator, the daemon and its jobs survive reboot without an editor open.
- As a developer, I choose at install whether the daemon requests entitlements and prefetches ciphertext for my dependencies, I am told that a first run roughly doubles disk and bandwidth, and I can choose the cache-only member of the owning installation-mode identifier with no chain identity if I want only the local cache and the registry (`UC-DEVELOPER`, `US-DEV-SELF-HOST`, `PCN-CACHE-ONLY-MODE`).

## Acceptance Criteria
- On a clean supported machine, both entry points (`npx chaintorrent` with no `postinstall` script or unstated second command, or the Visual Studio Code extension) converge on one Rust bootstrap coordinator executing a shared durable installation plan and yield an identical resolved capability graph, machine state, ready environment, and successful package install after only permitted consent (`CRQ-LOCAL-HOST-SWARM-FALLBACK`; SI-01, SI-02, SI-19, IC-01; AS-01, AS-02).
- Installation offers the default and cache-only members of the owning installation-mode identifier, the identifier admitted through its owner at the install boundary; the cache-only member creates no chain identity, registers no request, prefetches nothing, produces zero chain, relayer, or swarm traffic, and routes local CAS misses straight to the upstream ingest source; automatic requests and prefetch are consent-item identifiers; and the choices and first-run disk and bandwidth disclosure are preserved as identifiers in the consent trace (`PCN-CACHE-ONLY-MODE`; SI-19, SI-20; AS-30).
- Platform, architecture, service capabilities, package managers, and custody and wallet integrations are detected as members of closed sets identified by their owning families' identifier types; plan intake enforces declared document size bounds before parsing, maps each configured spelling to its owning family's member identifier, runs each selected concrete's or adapter's settings admission (applying declared bounds and defaults or refusing extra settings where the member declares none), and refuses unknown spellings or invalid settings as typed `ConfigurationRefusal` errors before the DAG fold or any installation side effect (SI-03; [configuration-intake.md](../agents/standards/families/configuration-intake.md)).
- Every downloaded native artifact and update is authenticated before execution; tampering halts installation without replacing the working version, and artifact signing keys are held under issuance-grade custody with a documented rotation and revocation path before the first signed release (SI-04, IC-02, XA-08).
- Configuration store, durable job store, plaintext CAS, ciphertext store, IPC endpoint, and logs are created with correct permissions and survive restart, with each holder's injected adapter handle scoped at the composition root solely to the paths, namespaces, and operations its declaration names (SI-05; [least-authority.md](../agents/standards/code/dependency-injection/least-authority.md)).
- The daemon is installed, started, and enabled across reboot (or an equivalent persistent user service where elevation is unavailable), and on shutdown stops driving adapters from accepting work, drains in-flight family calls up to its configured drain deadline (abandoning unsettled calls without lease renewal so records lapse to reconciliation), disposes constructed members in reverse construction order each once, and flushes the instrumentation collector last (SI-06, IC-03; AS-18; [composition-root-lifecycle.md](../agents/standards/code/dependency-injection/composition-root-lifecycle.md)).
- Package-manager redirect is explicit, visible, reversible, backed up, and scoped to the user's choice across a closed-set scope identifier owned by the package-manager configuration family — user, project, workspace, proxy, and custom-registry — with one spelling per real member, carried as an identifier in internal records and comparisons, and rendered by its spelling only in configuration or control-surface documents (SI-07, IC-06).
- Every mutating configuration or installation stage runs under an issue-time-carrying run/stage idempotency key with durable store custody and declared `compensable`, `resumable`, or `terminal` finality verified by the pre-run DAG fold, backing up every change and running wired compensations in reverse topological order on later refusal so termination at every durable checkpoint resumes or restores one coherent installation (SI-08, SI-15, IC-07; AS-04; [irreversible-effects.md](../agents/standards/families/irreversible-effects.md)).
- The default install includes an owned seed host and working discovery and transport; delegation to third-party software is optional (SI-09).
- Outside `PCN-CACHE-ONLY-MODE`, installation creates or imports a protocol identity, binds required keys, initializes the selected custody and recovery path, and configures the free relayer without exposing secret material (SI-11; AS-14).
- Installation configures usable default chain, discovery, relay, and ingest endpoints while allowing later replacement through capability resolution (SI-12).
- Readiness is determined by an active end-to-end health probe running under declared adapter deadlines, and health reporting distinguishes `installed`, `configured`, `degraded`, `incompatible`, and `ready` members of an owning health-state identifier, exposing identical facts across CLI, Tauri, extension, and daemon API (SI-13, IC-08; [bounded-calls.md](../agents/standards/families/bounded-calls.md)).
- Reinstall is idempotent and preserves identities, custody, CAS contents, ciphertext obligations, and jobs (SI-14; AS-03).
- One repair operation restores missing binaries, services, permissions, configuration, and adapters without discarding user state (SI-16; AS-05).
- Updates are signed, atomic, additive-version-aware across every retained configuration and store record version, and reversible with active jobs and populated stores (SI-17; AS-04; [versioned-encodings.md](../agents/standards/families/versioned-encodings.md)).
- Uninstall restores package-manager configuration, removes owned services, and preserves identity and plaintext by default (SI-18; AS-05).
- The Tauri desktop application and the Visual Studio Code extension's webviews meet platform accessibility baselines on every supported operating system, verified by platform accessibility audits recorded in release evidence (IC-10).

## Dependencies
- Adapter composition and capability resolution (SI-10, IC-05), because readiness requires a fold-admitted composition.
- Settings and configuration (ST-07), because installation initializes from the catalogue's defaults and offers path and consent items.
- Identity, wallet, and custody (IW-03), because first run creates or imports an identity (except in `PCN-CACHE-ONLY-MODE`).
- Local daemon and package host, seed host, and relayer endpoints, because readiness probes them.
- Operating-system and process-boundary adapter ports — service managers, credential stores, firewall controls, file system, clock, entropy, durable idempotency store, at-rest secret cipher, and driven operator-escalation channel — each backed by a stateful port substitute in `test-support` ([process-boundary-sources.md](../agents/standards/code/dependency-injection/process-boundary-sources.md)).

## Success Metrics
- Clean-install success rate on every supported OS and architecture, both entry points.
- Count of manual interactions per clean install, target equal to the permitted set only.
- Interrupted-install recovery rate at every durable checkpoint.
- Time from entry-point invocation to ready.

---

# Feature Name
Adapter Composition and Capability Resolution

## Feature Objective
Resolve every protocol layer against declared forms and capabilities rather than implementation identity across the three-ring hexagonal package architecture (`shared-product` and `algebraic-capability` packages → `family` port packages → separate thin `concrete` and `adapter` packages wired only at composition roots; `CRQ-PQ-MODULAR-SUITES`, `CRQ-PROTOCOL-EXTENSIBILITY`; [families.md](../agents/standards/families.md)).
- Plan intake narrows versioned configuration or hash-card documents into owning family member identifiers (`ConfigurationRefusal`), walks the declaration graph for cycles (`CompositionRefusal`), runs each selected member's settings admission (`ConfigurationRefusal`), collects static declarations without constructing members (reading only service-varying declarations pre-fold, `ServiceDeclarationRefusal`), and completes the pre-run DAG fold (`CompositionRefusal`) before constructing remaining members or exercising any credential, chain mutation, or swarm transfer ([composition-root-lifecycle.md](../agents/standards/code/dependency-injection/composition-root-lifecycle.md)).

## User Stories
- As a developer, an incompatible configuration is refused at startup with a message that renders the selected member identifiers and the disagreeing form-descriptor or value identifiers by their canonical spellings or wire codes, never discovered mid-install.
- As a publisher, I can swap a chain, curve, transport, custody, or seed-host implementation for another that declares compatible forms and capabilities without touching anything above it (`CRQ-PQ-MODULAR-SUITES`, `CRQ-PROTOCOL-EXTENSIBILITY`, `PCN-PROTOCOL-NOT-PLATFORM`).
- As an operator, I can see the resolved capability and declaration graph — carrying the selected member identifiers and disagreeing provided or required form-descriptor identifiers — and compare it across machines, the comparison report rendering canonical spellings or wire codes and never diagnostic formatting as a name or key.

## Acceptance Criteria
- Every concrete and adapter package exports a static declaration (or pre-fold service-declaration reader where forms vary with an outside service) stating accepted input slot forms, governing plan parameters, cross-slot relations, fixed inner family selections, irreversible-effect finality (`compensable`, `resumable`, or `terminal`) and crash-repetition behavior, and post-admission refusal capability:
  - Each declaration carries its member identifier without a duplicate text name, states capability choices (including selectable algebraic-capability properties such as curve or target-group encoding) as closed bounded form-descriptor properties rather than naming another family's member, and is read ahead of the fold without constructing non-service-reading members (MVP Scope, Adapter Composition; [declarations-and-forms.md](../agents/standards/families/declarations-and-forms.md)).
- Every bounded product transform is a family port package stated in application terms — owning its product boundary wrappers (private canonical encodings constructed only through encoders and read only through conformance-checking receipt decoders), member identifiers, cohesive `dyn`-compatible port interface implemented whole by every member, single acceptance function, and single family call returning output or concrete-independent family error disposition plus opaque member source directly ([placement.md](../agents/standards/structure/boundaries/placement.md), [cohesive-traits.md](../agents/standards/families/cohesive-traits.md)).
  - Shared operations over value types (such as pairing arithmetic and hash-to-scalar) live in algebraic-capability packages below the concretes that use them, and each concrete or adapter lives in its own separate thin package imported in production code only by composition roots ([family-and-capability.md](../agents/standards/families/family-and-capability.md)).
- Adding a further concrete or adapter adds only its own package, its identifier with its canonical spelling in the family package, and its arm at the composition root's exhaustive selecting `match` or `switch` (with wildcard arms over closed sets prohibited so compilation fails at every unhandled site); no consumer, product type, port interface, acceptance function, family call, or other member changes (`CRQ-PROTOCOL-EXTENSIBILITY`; [further-member.md](../agents/standards/families/further-member.md), [closed-set-matches.md](../agents/standards/code/types/closed-set-matches.md)).
- Before constructing non-service-reading members or performing any side effect, the composition root verifies the declaration graph is cycle-free, runs settings admission (`ConfigurationRefusal`), reads any service-varying adapter declarations (`ServiceDeclarationRefusal`), and folds the plan DAG in dependency order — running each family's acceptance function to compute output forms and verify cross-stage form properties, enforcing single-use single-consumer rules, crash-repetition admission, and irreversible-effect finality ordering, and refusing at the first violation with a typed `CompositionRefusal` (IC-05; AS-17; [acceptance-and-fold.md](../agents/standards/families/acceptance-and-fold.md)).
  - Only after fold admission does the composition root construct remaining members deepest inner selection first with narrow `deps` and least-authority scoped adapter handles, exercised over real declared members (excluding mock-only members) in the validation harness and daemon resolver ([composition-root-lifecycle.md](../agents/standards/code/dependency-injection/composition-root-lifecycle.md), [least-authority.md](../agents/standards/code/dependency-injection/least-authority.md)).
- Installation resolves a fold-admitted package-host, ingest, chain forms, chain, credential-KEM, key-agreement, delivery-proof, payload-cipher, hashing, KDF, signature, payment-asset, wallet, identity, custody, pairing-stage, consumption-stage, settlement, entitlement, transport, discovery, and seed-host composition (with `pairing` and `hash-to-scalar` — `cshake256_scalar` wide reduction plus classical `Base` `keccak256_scalar` — consumed strictly as algebraic-capability packages inside pairing-based concretes and checked via product form descriptors in the fold) before reporting ready; substituting one incompatible form property or declaration fails fold admission and readiness before protected operations begin (SI-10; AS-17).
- Invalid compositions create no network, chain, authorization, or secret side effects (IC-05).
- On chain, the adapter registry binds the delivery verifier per delivery-statement version and verifier form beside the identity adapters, the signature adapters per scheme, the attestation verifier per attestation source, the entitlement token form, and the payment-asset adapter per payment-asset identifier — each a typed value identifier owned and exported by its providing family, bound and compared as an identifier, with cross-family requirements stated in those value identifiers rather than provider member names and declared wire codes used only at the contract boundary — each constructor-injected and immutable once bound; the registry contracts reach the verifier only through that binding (LC-01, CD-03).
- The unit of cryptographic composition is an immutable **compatibility statement** (the deployment suite): folding acceptance across the composed families records each family's member identifier and every compared form-descriptor or value identifier (`credential-form`, `identity-scope`, `envelope-algebra`, `delivery-statement-version`, plus algebraic-capability form properties such as curve and target-group encoding when a pairing-based concrete is selected), alongside the live parameter sets (`bytes64` digests), payload cipher and piece-group size, Option C1 commitment decoupling (universal 64-byte `CT-MERKLE-512-4K-V1` `Public` `asset_root` vs. publisher-selectable per-deployment `ciphertext_root` and `sidecar_root` `commitment_scheme_id`), attempt-rule parameters, and settlement-tier identifier (`CRQ-PQ-MODULAR-SUITES`; MVP Scope, Adapter Composition).
- Every release carries a per-release compatibility statement — the set of admitted compatibility statements its declared sets admit across classical `Base` and post-quantum `Chain_PQ` suites — and a client meeting a hash-card outside that set fails closed naming the statement before any side effect (IC-09).
- The credential KEM's identity scope is a declared capability fixed by the compatibility statement — a value identifier declared in the credential-KEM family, variants only for scopes real members provide, one spelling and wire code per variant — with **asset scope** for escrow deployments and pure-PQ `Alternative B` (`C12-MP`, including standard explicit-publisher PQ suites) and **entitlement scope** for classical `Base` public-plaintext explicit-publisher deployments (`C11a`) and optional `Alternative D` (`C11a` + `C12-MP`), carried and compared strictly as identifiers (CD-08).
- The versioned configuration registry owns defaults, overrides, secret references, and adapter selections without storing raw custody secrets; registry fields, map keys, parameters, payloads, and refusals preserve member and form-descriptor identifiers rather than text, plan intake enforces document size bounds and schema versions before mapping canonical spellings to owning identifiers, each concrete's or adapter's settings admission applies declared bounds and defaults (refusing extra settings where none are declared) with errors surfaced intact as `ConfigurationRefusal`, and round-trips render identifiers only at the document boundary, identically through every control surface (IC-04; [configuration-intake.md](../agents/standards/families/configuration-intake.md)).

## Dependencies
- The authenticated suite, compatibility-statement, and hash-card product types, in the shared-product or family packages that own them.
- Every family port package, algebraic-capability package, and concrete or adapter declaration wired at the composition root.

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
- As a publisher, my issuance policy is a setting I configure once and the client serves automatically (`UC-PUBLISHER`, `US-PUB-SUPPLY-PRICING`).
- As the project, no setting exists that weakens the protocol's guarantees, and the catalogue proves it.

## Acceptance Criteria
- The catalogue declares every configurable value — including per-adapter process-boundary deadlines, bounded retry attempts with backoff and jitter, outside-fed queue/buffer/document size bounds, and composition-root drain deadlines — with its shipped default, bounds, and owning setting, scope, apply-mode, and exposure identifiers (ST-01; [bounded-calls.md](../agents/standards/families/bounded-calls.md)).
  - Catalogue entries and adapter-selection values carry their owning identifiers and canonical spellings; nothing fixed by a hash-card or the specification is a setting; local policy may only be stricter; production code supplies zero defaults outside declared member settings admissions; all quota and bound arithmetic uses explicit checked overflow handling; and shipped defaults are adjusted from operational instrumentation measurements ([no-production-defaults.md](../agents/standards/code/types/no-production-defaults.md), [integer-arithmetic.md](../agents/standards/code/types/integer-arithmetic.md)).
- Every store root — configuration, plaintext CAS, owned ciphertext store, job store, logs and metrics, and temporary directory — is a repointable default; changing a root is a checkpointed reversible migration job that moves contents and refuses coinciding roots; nothing links into a store (ST-02).
- Configuration documents carry an explicit additive schema version and enforce declared document size ceilings before parsing (`ConfigurationRefusal`); changes are validated through plan intake, each selected concrete's or adapter's settings admission (narrowing untrusted input on entry, applying declared bounds/defaults, and refusing extra settings where none are declared), and the pre-run DAG fold (`CompositionRefusal`) before taking effect, surfacing member errors intact and refusing invalid values with no side effect (ST-03; [configuration-intake.md](../agents/standards/families/configuration-intake.md)).
- Every change is backed up and restorable; export produces an explicitly schema-versioned document containing no secret (only custody references), and import validates every admitted schema version while refusing unknown versions as `ConfigurationRefusal` (ST-04; [versioned-encodings.md](../agents/standards/families/versioned-encodings.md)).
- All surfaces — CLI, desktop application, extension, and IPC — expose the same catalogue identically; mutations require a control principal and local presence both for the machine member of the setting-scope identifier and for any setting the catalogue marks `presence-required`, and every change records surface, principal, setting, scope, and consent-item identifiers plus old and new values in the consent trace (ST-05).
- Seeding controls — upload and download bandwidth limits, idle CPU limit, schedule windows, pause on battery and on metered connections, listening port and interface, port mapping, seed-host mode, and per-object seed or do-not-seed — are honoured per their declared apply modes while obligated holdings remain non-evictable regardless of settings (ST-06).
- Installation initializes from defaults, offers path and consent items, and reinstall preserves overrides (ST-07).
- No setting skips the state view, weakens a freshness bound, persists decrypt-capable material, disables destruction at the chain family's `HARD` settlement-tier identifier, or serves unverified plaintext (ST-08).
- The settings round-trip and store migration scenario passes through every packaged surface, with text confined to catalogue import, export, and control-surface boundaries (AS-28).

## Dependencies
- Configuration registry (IC-04) and package-manager configuration (IC-06).
- Composition resolver (IC-05), for validation of adapter-touching changes.
- Durable jobs (XA-03), for store migrations.
- The consent trace (SI-19).
- Custody, since a setting may reference custody and never hold a secret.
- The catalogue's contents and constraints ([MVP Application Requirements, Settings](../research/MVP%20Application%20Requirements.md), ST-01 through ST-08).

## Success Metrics
- Surface parity: identical daemon state after the same change from each surface, across the whole catalogue.
- Migration recovery at every checkpoint, with prior projects still installing from the CAS afterward.
- Zero secrets in any export.
- Zero forbidden settings reachable through any surface or the registry store.

---

# Feature Name
Package Serving and Local Content Addressable Storage

## Feature Objective
Serve npm's own registry protocol from a local package host backed by a machine-wide plaintext CAS, trying sources in strict hedged order — local plaintext CAS, local ciphertext under a held credential, swarm ciphertext under a held credential, the upstream ingest source, and swarm ciphertext under a bounded-wait grant only when the ingest source is unavailable — so that a package fetched once is reused by every project on the machine, an install is never slower than npm alone by more than the hedge delay, and a first run leaves the machine independent of the registry and of every other participant for everything it installed.

## User Stories
- As a developer, a package I installed in one project installs into a second project from local plaintext with the registry, the chain, and the swarm all unreachable (`UC-DEVELOPER`, `US-DEV-SELF-HOST`, `PCN-ANALOG-HOLE`).
- As a developer, my first install of a project is served at npm's speed, and afterwards the same project installs with npm and every other participant unreachable (`UC-DEVELOPER`, `US-DEV-SELF-HOST`, `US-DEV-SWARM-FALLBACK`).
- As a developer, I can see for each dependency whether I am independent of the registry for it or still waiting on a grant, and why.
- As a developer, npm resolves my dependency graph exactly as before; only where the bytes come from has changed.
- As a developer, I can see cache capacity, pins, quota, eviction, and hit rate, and I am warned before evicting anything I could not re-authorize.
- As a developer, `node_modules` is disposable; rebuilding it touches neither the network nor the ledger (`US-DEV-SELF-HOST`, `PCN-ANALOG-HOLE`).

## Acceptance Criteria
- The npm package-host driving adapter serves compatible metadata and tarball responses under a fold-admitted intake form, refusing inbound requests or payloads past declared size bounds as `ValueRefusal` before parsing while leaving resolution, peer dependencies, workspaces, overrides, and lockfiles to npm; representative projects produce the same resolved graphs and lockfile behavior as upstream (`CRQ-LOCAL-HOST-SWARM-FALLBACK`, `CRQ-PROTOCOL-EXTENSIBILITY`; PR-01; [bounded-calls.md](../agents/standards/families/bounded-calls.md)).
- A request's name, `name@version` for npm, resolves to the canonical 64-byte (`512`-bit) `CT-MERKLE-512-4K-V1` `asset_root` (Option C1 decoupling: `4 KiB` leaves over `cSHAKE256-512` on raw as-served bytes alone, decoupled from per-deployment `ciphertext_root` and `sidecar_root` `commitment_scheme_id`) through the package host's alias lookup in the namespace the package host declares — a value identifier owned and exported by the package-host family, its spelling admitted at the request boundary, unknown namespace text refused with a typed error carrying that text, and the identifier preserved through alias records, lookups, comparisons, and authenticated deployment records.
- An alias entry is selected only on evidence the client holds independently of every registrant: a signed statement checked against the lockfile `integrity` or the source, or an unsigned entry decrypted and compared. Every package manager resolving against one registry reaches the same root on the same evidence; malformed requests are rejected deterministically, and an alias without evidence fails closed naming the competing roots (PR-02).
- Sources are tried in strict five-stage order with no source skipped or reordered — local plaintext CAS, local ciphertext under a held credential, swarm ciphertext under a held credential, the upstream ingest source, and swarm ciphertext under a grant obtained within a bounded wait only when the ingest source is unavailable — the source kinds and each resolution path and reason carried as owning identifier types with total spellings (`CRQ-LOCAL-HOST-SWARM-FALLBACK`; PR-03; AS-08, AS-23, AS-24, AS-25).
  - Each source runs under a declared cancel-safe adapter deadline and is hedged by starting the next in parallel after its configured delay, serving the first plaintext to verify, cancelling superseded inner calls cleanly, holding zero lock guards across `await` points, and failing when exhausted with an actionable result that leaves the request pending and acquisition running; an identity without a credential is served by the ingest source while it is available ([bounded-calls.md](../agents/standards/families/bounded-calls.md), [concurrent-calls.md](../agents/standards/families/concurrent-calls.md)).
- For every ledger-known asset the identity does not hold, a durable grant request is registered before or alongside the upstream fetch, batched per install into one sponsored operation, queued behind identity binding and envelope-key registration and while the chain, relayer, or budget is unavailable, and fulfillable while the requester is offline, with the request's disposition carried as an owning identifier: no request is made for held, absent, or dead-deployment assets; an explicit-publisher request routes to its issuance policy (restricted strictly to already-public `$0.00` plaintext plus the public open-source project dogfood package on classical `Base`, holding confidential paid catalogs until `Chain_PQ` per `PCN-PHASED-CHAIN-ROLLOUT`) with refusal treated as discretion; and a priced asset produces a notice with no automatic transaction (PR-10, LC-03; AS-29).
  - When verified upstream bytes for a ledger-known asset disagree with the canonical `CT-MERKLE-512-4K-V1` `asset_root` or selected alias digest (`DEPLOYMENT_DEAD`), the daemon marks that root dead, withdraws any request against its set, commits and serves the verified upstream bytes, and bootstraps a fresh escrow deployment as a further alias entry under the verified bytes' root (PR-10, PC-02; [MVP Execution Trace](../research/MVP%20Execution%20Trace.md)).
- While a request is pending, the deployment's ciphertext and sidecar are prefetched in the background at low priority under the bandwidth, metered, and battery settings and the ciphertext quota, pinned until the grant lands, seeded meanwhile, and checked against the granted parameter set once the grant lands, fetching a deployment carrying the granted set if the prefetched copy is under another live set (PR-11; AS-29).
- Every control surface shows per-asset independence, plaintext, ciphertext, and credential held, or pending with its reason — independence states and pending reasons carried as owning identifiers and rendered by their canonical spellings only in status, API, log, and report documents — and a project's independence as every lockfile asset being independent (PR-12; AS-29).
- The initiating install waits only for the source that served it, never for bootstrap, request registration, prefetch, or grant pickup (PR-08).
- The plaintext CAS uses verified 64-byte `CT-MERKLE-512-4K-V1` content addressing (Option C1) and atomic commit; incomplete or mismatched artifacts are never served under interruption, racing writers, or corruption (PR-04).
- Cache policy exposes capacity, pinning, quota, eviction, hit rate, and cross-project reuse, never deletes ciphertext held under a seed obligation — holding kinds carried as owning identifiers in records, comparisons, refusals, and reason fields — and pins artifacts a live project resolved (PR-05; MVP Scope, Local CAS).
- A plaintext CAS hit serves without swarm, chain, entitlement acquisition, or decryption authorization (PR-06; AS-06).
- Reuse is at the tarball: the CAS holds verified tarballs, package managers extract per project, and nothing links into the store (PR-04, ST-02; MVP Scope, Local CAS).
- Ciphertext, local or remote, enters the authorization and decryption workflow before plaintext is committed or served (PR-07).
- The package host keeps no metadata store: packuments are assembled from the npm adapter's alias records and the decrypted tarballs' own `package.json`; tarball URLs stay on the canonical registry host so lockfiles are portable; during an outage every ingested version the client can decrypt is served, ranges included, with dist-tags best effort (PR-09; AS-11, AS-24).
- The local API is authenticated and least-privileged, with the package-host driving adapter wired at the composition root solely with resolution and CAS-serving handles (holding zero custody, signing, or settings-mutation handles), and the local package host and daemon are documented as a developer-machine supply-chain surface in a release-evidence threat-model statement covering same-user processes, local privilege escalation, artifact substitution, and redirect abuse; the package host confers resolution and serving only, a project process gains no custody, credentials, keys, or authority by requesting a package or by running as the user, and sensitive operations complete only after an interactive confirmation no IPC message can supply (XA-02, XA-09; [least-authority.md](../agents/standards/code/dependency-injection/least-authority.md)).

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
- As a developer or entitlement holder, a package that exists in the swarm installs and decrypts locally from peers with my own credential and nothing requested from any central host, threshold network, or live publisher, whenever I already hold the credential and whenever the registry is unavailable (`UC-DEVELOPER`, `US-DEV-SWARM-FALLBACK`, `UC-HOLDER`, `US-HOLDER-INDEPENDENT-DECRYPT`, `PCN-LOCAL-DECRYPTION`).
- As a developer, an entitlement I have held for years still installs, and it never installs on a stale view.
- As a seller, once my transfer settles my client stops decrypting and destroys its keys, and a reorganized transfer never strands me while I still own the entitlement.
- As a developer, a malformed or hostile manifest halts before my credential is touched.

## Acceptance Criteria
- Deployment record, hash-card, fold-admitted compatibility statement across all composed families, manifest bounds (checked with explicit overflow-safe integer arithmetic across piece size, piece-group size, total extent, and block counters), and `bytes64` header sidecar root are authenticated and decoded through owning receipt decoders before any credential is exercised; mutating any authenticated field, composed member or form-descriptor identifier, bound, count, group size, index, or capsule fails closed early as a `ValueRefusal` (EC-01, CR-06; [boundary-products.md](../agents/standards/families/boundary-products.md), [integer-arithmetic.md](../agents/standards/code/types/integer-arithmetic.md)).
- Ciphertext and sidecar acquisition accepts local and remote sources, verifies streaming Merkle paths (`u64le(i)` leaf indices, `u64le(total_len)` in `is_root`, `0`-byte root checks) under the deployment's declared `commitment_scheme_id` (`CT-MERKLE-512-4K-V1` universally for `Public` `asset_root` under Option C1), and shares one object across compatible transport locators carried as the transport family's exported form/value identifier, compatibility decided from declarations through family acceptance and the pre-run DAG fold with no locator member enumerated in the workflow and no locator form held as text in storage keys, params, payloads, or comparisons; only authenticated bytes enter storage (`CRQ-ENCRYPTED-SWARM`, `CRQ-INDEPENDENT-LOCAL-DECRYPT`; EC-02; [acceptance-and-fold.md](../agents/standards/families/acceptance-and-fold.md)).
- Entitlement acquisition and per-attempt authorization are separate; an existing entitlement skips acquisition and never skips the per-attempt view (EC-03).
- Every attempt holds a state view at the chain family's declared settlement-tier identifier no older than `τ_soft` over the complete `AttemptContext`, the tier and view outcomes preserved as their providing families' identifiers in `AttemptContext` with canonical spellings and wire codes declared beside the types, and a wallet-control assertion no older than `τ_wallet` by a device key the identity's account admits in that view; omitting or aging any element, or asserting with a revoked device key, fails closed (EC-04).
- The `AUTHORIZED`, `PENDING_SETTLEMENT`, and `DENIED` decision — a typed identifier, not text — leads to decryption, bounded wait and retry with exponential backoff and jitter, and terminal refusal respectively, in single and paginated batch evaluation without losing per-context bindings, the decision preserved in batch records, comparisons, and refusals (EC-05, LC-06; [bounded-calls.md](../agents/standards/families/bounded-calls.md)).
- On the cohesive non-irreversible read-path `consumption-stage` family (separated from pre-decapsulation `sidecar-stage` validation and write-path irreversible `delivery-stage` mint/transfer per [cohesive-traits.md](../agents/standards/families/cohesive-traits.md)), the envelope is unwrapped only under the identity's own registered recipient envelope keys into its canonical field sequence, the rebuilt credential is validated via `checkCredential`, and each capsule is validated via `checkCapsule` (public check in `bb1_depth_one`; 0-byte `FO` re-encryption check in `c12_mp`); substituted envelopes, credentials, and capsules are rejected (EC-06).
- Decryption decapsulates each group's capsule independently with no live publisher or threshold service on the read path, derives the set's wrapping key (`KMAC256` under Option H1; `BLAKE3` in legacy classical suites), unwraps the piece-group key, implements AES-256-CTR addressing with checked block-counter arithmetic, verifies plaintext against the canonical 64-byte `CT-MERKLE-512-4K-V1` `asset_root` (`Public` mode), commits atomically, and serves the exact upstream tarball across random ranges and boundaries (`CRQ-INDEPENDENT-LOCAL-DECRYPT`, `PCN-LOCAL-DECRYPTION`, `PCN-ANALOG-HOLE`; EC-07, CR-01).
- Decrypted credential, piece-group keys, cipher state, and keystream remain memory-only inside zeroizing secret wrappers that render only form descriptors to formatting and instrumentation; attempts stop on a transfer out observed at the declared tier identifier and everything decrypt-capable is zeroized at the `HARD` destruction-reference identifier, canonical spellings and wire codes rendered only at external boundaries, while the persistent credential is stored only under custody (EC-08, CR-07; AS-19; [secret-and-single-use-products.md](../agents/standards/families/secret-and-single-use-products.md)).
- The state view is a quorum of two of three configured nodes agreeing at a common reference within the freshness bound under declared per-call adapter deadlines; a stale or unreachable node does not deny, and the stale, divergent, and over-age view outcomes are carried as owning identifiers, divergence at one reference and an over-age view failing closed (XA-06; [bounded-calls.md](../agents/standards/families/bounded-calls.md)).
- The local encrypted hit, the remote encrypted hit with the ingest source unavailable, and the interval-end scenarios pass with their denial, stale-view, and interval-end variants (AS-07, AS-08, AS-19).

## Dependencies
- Cryptographic services (CR-01 through CR-11).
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
- As a developer, installing a package nobody has ingested before is no slower than installing from the registry; the swarm work happens after my install returns (`UC-DEVELOPER`, `US-DEV-SELF-HOST`).
- As a developer, if I close my editor or my machine restarts mid-bootstrap, the job finishes once and exactly once.
- As a participant whose daemon lost a First Finder race, my copy is destroyed and I follow the winner automatically.
- As a later seeker, I install a package that was ingested by someone else while the registry is down (`UC-DEVELOPER`, `US-DEV-SWARM-FALLBACK`).
- As a publisher, publishing my package puts its entire dependency closure in the swarm (`UC-PUBLISHER`, `US-PUB-ENCRYPTED-SWARM`).

## Acceptance Criteria
- The npm ingest adapter fetches the immutable tarball as-is under declared call deadlines, bounded retries with backoff and jitter, and response size ceilings, and validates the published integrity attestation before commit; mismatched, mutable, truncated, and unavailable responses commit nothing, and the registration carries the canonical 64-byte `CT-MERKLE-512-4K-V1` `asset_root` with an alias entry holding the source's signed statement or its recorded absence — the source carried as the ingest family's source identifier, its configured spelling admitted through plan intake, and the identifier preserved in alias records, job state, comparisons, and refusals (`CRQ-DIRECT-PUBLISH-ESCROW`; FF-01; [bounded-calls.md](../agents/standards/families/bounded-calls.md)).
- Verified upstream plaintext is atomically committed and served to the initiating request before background bootstrap completes, with every background dependency unavailable (FF-02, PR-08; AS-09).
- A durable idempotent saga continues parameter-set creation, deployment creation, encryption, registration, and seeding under an issue-time-carrying run/stage idempotency key, keyed input digest fingerprints, monotonic fencing-token in-flight store leases (`LiveLeaseConflict`), encrypted-at-rest secret custody via an injected cipher port, data-only outcome records (holding zero stored errors or error codes), and `ResumeByKey` plus background completer reconciliation (escalating unresolvable records through a driven operator-escalation adapter port) after npm, the editor, the CLI, or the daemon exits, reaching single completion after restart (FF-03; AS-10, AS-18; [irreversible-effects.md](../agents/standards/families/irreversible-effects.md), [outcome-records.md](../agents/standards/code/errors-and-returns/outcome-records.md)).
- Deployment creation obtains a registry-assigned, globally unique, non-reusable `deployment_id` under state lock (held in a move-only single-use wrapper) and draws entropy strictly through an injected entropy adapter port for a random issuance secret and parameter set where none is live, random piece-group keys and single-use capsule coins per piece group, and a single-use random 64-bit IV (enforced by the DAG fold's single-consumer check and pre-effect by-move recovery) (`CRQ-ENCRYPTED-SWARM`; FF-04, CR-05; [secret-and-single-use-products.md](../agents/standards/families/secret-and-single-use-products.md), [process-boundary-sources.md](../agents/standards/code/dependency-injection/process-boundary-sources.md)).
  - It encrypts as one continuous stream keyed per group, constructs a header sidecar per live set carrying that set's capsule and wrapped piece-group key as its own object with its own `bytes64` root and locator, computes the universal `CT-MERKLE-512-4K-V1` `asset_root` plus per-deployment `commitment_scheme_id` roots (Option C1), and never derives a key from public material (FF-04, CR-05; [MVP Execution Trace](../research/MVP%20Execution%20Trace.md)).
- State-locked escrow registration yields one canonical winner per root, finders holding the same bytes reaching the same root, the winner and loser results carried as a typed registration-outcome identifier with its declared wire code used only when records cross the chain boundary; a loser destroys ciphertext, sidecar, issuance secret, derivatives, and keystream, then resolves the winner (FF-05, LC-07; AS-12).
- The winner retains the issuance secret under custody as escrow custodian, authors credentials only for grants the escrow contract authorizes, and erases only after acknowledged handover (FF-06).
- Bootstrap completion requires authenticated parameter-set and deployment registration, sidecar publication, persistent seeding, and the finder's grant of the asset's first entitlement to itself; partial success is a recoverable job with no duplicate deployments, sets, or self-grants (FF-07).
- A later seeker discovers the canonical deployment, leeches ciphertext and sidecar, obtains an entitlement with a credential from any online holder, decrypts, and installs without contacting npm (FF-08; AS-11, AS-24).
- The escrow record carries source provenance, the upstream attestation (verified on chain against the governance-updated source-key table via `Base` `RIP-7212` `P-256` or `Chain_PQ` `0x0B` `p256`/`p384`, or its recorded absence), and the escrow parameter set, carries no maintainer commitment, grants the finder no publisher rights, and admits a later escrow deployment of the same asset holding the same bytes from another First Finder under its own escrow set; correct bytes registered after a dead root become a further alias entry under a different root, with the dead root refused at clients and its alias entry never rebound or removed so the alias is never poisoned (PC-02).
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
Move ciphertext and sidecars between participants by authenticated root through the transport family port — plan intake mapping configured member spellings to owning family identifiers, running each selected adapter's settings admission, collecting declarations ahead of the fold, and completing the pre-run DAG fold over the transport, discovery, and seed-host adapters before construction or any transfer, discovery, or seeding side effect (`CRQ-ENCRYPTED-SWARM`, `CRQ-PROTOCOL-EXTENSIBILITY`; [families.md](../agents/standards/families.md)).
- Ship BitTorrent via an admitted embedded third-party library kept private inside its separate transport adapter package, discover peers concurrently through multiple non-authoritative discovery adapter packages, and seed persistently from a machine-level host that survives editor and terminal sessions, holding a ciphertext store keyed by root and separately budgeted from the plaintext CAS ([ports.md](../agents/standards/families/ports.md), [third-party-capabilities.md](../agents/standards/families/third-party-capabilities.md)).

## User Stories
- As a participant or publisher, what I publish and seed keeps seeding encrypted ciphertext after I close my editor and after my machine restarts, while peers learn nothing about the plaintext (`UC-PUBLISHER`, `US-PUB-ENCRYPTED-SWARM`).
- As a participant, I can see my seeding archive, objects, sidecars, sizes, and whether each is obligated or voluntary, as my contribution to the swarm.
- As a participant who already runs a BitTorrent client, I can delegate seeding to it and the protocol verifies what it actually holds rather than trusting its report.
- As a developer, the same deployment is retrievable over more than one transport and it is one object, not two (`UC-DEVELOPER`, `US-DEV-SWARM-FALLBACK`).

## Acceptance Criteria
- Transport adapters transfer ciphertext by authenticated root under declared per-call deadlines, cancel safety, and inbound piece/message size bounds enforced before parsing or buffering, verifying every piece against the ciphertext or sidecar Merkle root (`CT-MERKLE-512-4K-V1` or the deployment's declared `commitment_scheme_id`) after any check the underlying library performs; the same deployment retrieved through the owned seed host and through a delegated external client yields identical ciphertext roots (`CRQ-ENCRYPTED-SWARM`; SW-01; [bounded-calls.md](../agents/standards/families/bounded-calls.md)).
- Multiple discovery adapters run concurrently under declared deadlines and bounded retries with backoff and jitter — discovery sources carried as their providing family's identifiers over a declared set of real members only, holding zero lock guards across `await` points and zero blocking calls inside async futures — union and deduplicate through the family's aggregation, and treat no source as authoritative; overlapping, conflicting, unavailable, and malicious results aggregate deterministically and safely (SW-02; [concurrent-calls.md](../agents/standards/families/concurrent-calls.md)).
- The owned seed host runs independently of editor and CLI sessions and resumes transfers and seeding after restart, draining and tearing down adapters in reverse construction order on shutdown (SW-03; AS-18; [composition-root-lifecycle.md](../agents/standards/code/dependency-injection/composition-root-lifecycle.md)).
- A delegated seed host translates roots to external identifiers and verifies custody with random verified-streaming Merkle authentication challenges (`CT-MERKLE-512-4K-V1` or declared `commitment_scheme_id`); a false possession report is detected (SW-04).
- Ciphertext storage is keyed by ciphertext root, shared across transports, separately budgeted from plaintext, and distinguishes voluntary from obligated holdings — the holding kinds carried as owning identifiers in storage records and comparisons (SW-05).
- Transport and storage failures leave resumable jobs without exposing unauthenticated partial data (SW-06).
- The seeding archive is visible through CLI, desktop, and extension — rendering identifier spellings or wire codes only in its output — and matches the seed host's verified contents (SW-07).
- The canonical record's transport locator set is contributed per serving adapter — locator forms typed by the transport family's exported value identifier over real declared members — and a multi-homed deployment carries several locators as one object (MVP Scope, Swarm Transport).

## Dependencies
- Cryptographic services, for verified-streaming Merkle verification and challenges.
- Self-installing onboarding, for daemon lifecycle.
- The ledger's authenticated deployment transport locator set and magnet-sufficient `Hash-Card` hints (MVP Scope, Swarm Transport; keeping volatile `ip:port` endpoints and live seeder-map discovery off Layer 1 on `Chain_PQ` per [blockchain.md](../research/blockchain.md), `BS20`, `BX09`, `BX12`).
- Admitted third-party embedded BitTorrent library inside the BitTorrent transport adapter package, meeting workspace license compatibility, zero published advisories, un-yanked and maintained status, minimal enabled features, and lockfile pinning ([third-party-capabilities.md](../agents/standards/families/third-party-capabilities.md)).

## Success Metrics
- Seeding continuity across restart, measured as another participant's retrieval success during and after the host's restart.
- Detection rate of false possession reports under delegation.
- Swarm bytes served and received per identity.
- Ciphertext-root identity across transports, target identical.

---

# Feature Name
Entitlement Ledger, Contracts, and Settlement

## Feature Objective
Deploy the contract suite behind the chain family across the two-stage rollout (`Base → Chain_PQ`): first on the classical `Base` launch network (Solidity/EVM, restricted **strictly to already-public `$0.00` plaintext** plus the already-public open-source project dogfood package, holding confidential paid catalogs until `Chain_PQ` is live), and second on the first-party post-quantum **`Chain_PQ`** via canonical `HARD`-finalized `B_freeze` snapshot migration ([blockchain.md](../research/blockchain.md)).
- `Chain_PQ` runs on the `theQRL/go-qrl` `QRVM` substrate: `64 B` native addresses, `512`-bit words, `0x03` `ML-DSA-87`-only tx/precompile verification at `125k` gas, `CSHAKE256_512` opcode, `0x06` `shake256hash`, `0x08` `KMAC256`, `0x09` `ctMlwePopVerify`, `0x0A` `ctMlweDeliverVerify`, `0x0B` `p256`/`p384` attestations, V2+ `0x0C` `pqStarkVerify` seam, `0x0D` `sha512hash`, `0x0E` `ctRandaoBeacon` + bounded system `EndBlock` hooks, conjunctive-only `0x10`–`0x19` `Alternative D` pairing precompiles with standalone classical `0x01`/`0x07` disabled from genesis, `1.5 MiB` `txMaxSize`, and `65,536 B` `MaxCodeSize`.
- `Chain_PQ` settles under single-slot `CometBFT` `ABCI 2.0` (~1.5–2.0 s `HARD` finality) with non-PoW/non-PoS `IValidatorPowerAdapter` Era-1 PoA across `N >= 21` operators (`< 1/3` power per operator), 3D vector metering `[exec_gas, transient_witness_bytes, archive_bytes]` + `StateSlotQuota`, segregated permanent `tx_envelope_root_64B` `E_n` archive vs. post-`HARD` prunable `witness_root_64B` `π` proofs, and native `LC07` sponsorship.
- Every closed-set value — contract-suite language, chain network, parameter-set live or retired state, identity and signature schemes, attestation source, entitlement token form, delivery-statement version and verifier form, and payment asset — is carried as a single providing-family identifier type, with registry and deployment records holding those identifiers and their declared wire codes at the chain boundary, never duplicate text names or consumer-owned copies.
- The suite represents assets keyed by their canonical 64-byte `CT-MERKLE-512-4K-V1` `asset_root` (`ciphertext_root` for private assets) with append-only alias records, authenticated deployments and hash-cards, parameter sets (`bytes64` digests) and their live or retired state, envelope-key registration, asset-bound entitlements with interval counters and `bytes64` envelope digests, issuance and transfer with delivery-proof verification through the `AdapterRegistry`-bound verifier, attestation verification through the bound ingest-source verifier, payment locks settling through the bound payment-asset adapter, escrow, identity bindings (with Day-1 `bytes64` `pq_key_commitment` anchors on `Base`), claims, and administrative authority, exposed through the chain and submission families.

## User Stories
- As a buyer or entitlement holder, my payment is locked against the exact entitlement, seller, price, the payment asset the price is denominated in, and expiry, released only when the seller's delivery proof verifies, and refunded if no valid delivery arrives (`UC-HOLDER`, `US-HOLDER-RESELL-TRANSFER`).
- As a seller, I resell or give away my unrevocable public-content entitlement at any agreed price and am paid in the same transaction that delivers the buyer's credential; I cannot be paid without delivering, the buyer cannot obtain the credential before locking payment, and the publisher cannot revoke or block the transfer (`UC-HOLDER`, `US-HOLDER-RESELL-TRANSFER`, `CRQ-PUBLIC-UNREVOCABLE-TRANSFER`).
- As a developer, my client reads authorization as a view call at the chain family's settlement-tier identifier declared by the deployment, and a dependency closure of a thousand packages is one paginated traversal.
- As a publisher, I mint as many or as few entitlements as I choose at whatever first-sale price (including `$0.00`) and in whatever payment asset I set (gated on `Chain_PQ` for confidential paid catalogs per `PCN-PHASED-CHAIN-ROLLOUT`), and nobody can price an asset they do not own (`UC-PUBLISHER`, `US-PUB-SUPPLY-PRICING`, `CRQ-SUPPLY-AND-PRICING`).

## Acceptance Criteria
- Each contract suite (`contracts/evm` in Solidity on `Base`; `contracts/pq` in `Hyperion` PQ Solidity on `Chain_PQ`) is owned privately as an external-runtime counterpart inside its respective chain adapter package (`chain/base`, `chain/pq`), verified through its contract toolchain from that package's test target without leaking vendor or contract types across the `chain` family port, and exercises every state listed in the objective — assets keyed by their canonical 64-byte `CT-MERKLE-512-4K-V1` `asset_root` and append-only alias records never rebound or removed — with asserted events and view state (LC-01; [ports.md](../agents/standards/families/ports.md), [placement.md](../agents/standards/structure/boundaries/placement.md)).
- Entitlements remain bound to one asset; cross-asset identifier reuse is rejected by contract and by authorization evaluation (LC-02).
- First Finder issuance is $0.00 and escrowed; on classical `Base`, explicit publishing is restricted strictly to already-public `$0.00` plaintext plus the already-public open-source project dogfood package, holding confidential paid catalogs until `Chain_PQ` + `C12-MP` + `E77`/`E84` are live (`PCN-PHASED-CHAIN-ROLLOUT`; LC-03).
- Chain adapters expose the deployment's declared minimum tier — the chain family's settlement-tier identifier (`SOFT` or above for priced deployments; `INCLUDED` permitted for zero-price deployments) — the references at which the attempt rule reads (that declared tier) and destroys (`HARD`), and reference age for `τ_soft` under declared process-boundary call deadlines; the included, pending, reorganized, stale, and insufficient-tier reference outcomes carried as provider-owned identifiers drive the attempt rule correctly (LC-04; [bounded-calls.md](../agents/standards/families/bounded-calls.md)).
- Transfer verifies the seller's delivery proof through the `AdapterRegistry`-bound verifier (`Lnp22Ve` 1-step unchained `E_n` proof via `0x0A` `ctMlweDeliverVerify` on `Chain_PQ`; `SchnorrFs` proof chained against `E_o` and its stored `bytes64` digest via pairing precompiles on `Base`), and in one atomic transaction advances the interval counter, records the buyer's keys and `bytes64` envelope digest, emits the envelope, transfers the unrevocable entitlement, and releases payment in the lock's payment-asset identifier through its bound payment-asset adapter; a lock with no valid delivery refunds at expiry, locks naming unbound payment assets are refused, and replay protection keys strictly on interval counters and explicit nonces, never signature bytes (`X33`) (`CRQ-PUBLIC-UNREVOCABLE-TRANSFER`; LC-05; AS-13, AS-15).
- Batch and paginated reads preserve every attempt context and never broaden authorization, verifying `CT-JMT-512` `ct_getProof` state proofs and `receipts_root_64B` event proofs against quorum headers on `Chain_PQ` (LC-06; [blockchain.md](../research/blockchain.md), `BS23`, `BS30`).
- State-locked registration and claim settlement are race safe, replay safe, and bound to contract, chain, claimant, asset, and expiry (LC-07).
- Envelope-key registration requires a proof of possession under a wallet/account signature (`0x09` `ctMlwePopVerify` for `MlweEnvelopeAdapter`; Schnorr PoP plus identity-element rejection for `PairingElGamalAdapter`), and mint under `kem/bb1_depth_one` rejects a trivial identity element, all checked in the bound delivery verifier over suite-tagged material (LC-08).
- Parameter sets are registered per asset, marked live at bootstrap and claim, retired only when no live entitlement remains, and a deployment record is rejected unless it carries a sidecar root for every live set; the asset's authority may add a sidecar for a set made live later (LC-09; AS-16).
- Payment locks name the publisher-selected `CAIP-19`-mapped `bytes64` payment-asset identifier beside the price — the lock record and every lock, release, and refund parameter or payload carrying the payment-asset family's identifier rather than text (`payment/native` on `Base` and Era-2 `Chain_PQ`; publisher-named `payment/contract_asset` fungible token contracts on tokenless Era-1 `Chain_PQ`, `BS28`) — and carry a bounded published expiry (`CRQ-SUPPLY-AND-PRICING`; LC-10; AS-27).
  - Lock, release, and refund move payment only through the registry-bound payment-asset adapter with explicit checked integer arithmetic, resolved through pre-fold declaration collection and admitted by the pre-run DAG fold before construction or any payment side effect, rendering the asset's declared wire code only in the on-chain record; relayer-paid mints and zero-price grants are admitted under a global budget and per-identity limits ([acceptance-and-fold.md](../agents/standards/families/acceptance-and-fold.md), [integer-arithmetic.md](../agents/standards/code/types/integer-arithmetic.md)).
- Ownership changes only through mint, grant, and delivery; the token's standard transfer and approval entry points are disabled, receiver callbacks run after state is final under a reentrancy guard, and no transition leaves a holder without a credential envelope recorded for its interval (LC-11; AS-27).
- The identity is an account whose signer set is its device registry, signers keyed by `(scheme_id: uint16, key_commitment: bytes64)` and verified through the signature adapter bound per scheme (`20 B` ERC-1271 / EIP-712 accounts on classical `Base`; `64 B` native `0x03` `ML-DSA-87` accounts on `Chain_PQ`); every identity-bound mutation takes the acting identity and a signed intent over the call's fields, chain, contract, explicit nonce (`X33`), and expiry, verified through the account against a signer whose permissions cover the call, so sponsored and self-funded callers share one entry point (LC-13).
- Suite-specific public material — parameter sets, envelope keys, identity targets, and envelopes — is stored in canonical deterministic wire serialization (`BS33`) as bytes tagged with the compatibility-statement / suite identifier, with a `bytes64` digest wherever the record binds it, and interpreted only by the bound delivery verifier; deployment records carry the per-deployment `commitment_scheme_id` (Option C1) (`CRQ-PQ-MODULAR-SUITES`; LC-01).
  - On classical `Base`, every identity, publisher, and claim record stores a Day-1 `bytes64` `pq_key_commitment` (`ML-DSA-87`, requiring a self-signed `ML-DSA-87` calldata signature on any rotation) for `HARD` `B_freeze` snapshot migration to `Chain_PQ` (`secp256k1` carrying zero migration authority, `X33`), requiring zero pre-`B_freeze` action from offline holders, auto-refunding in-flight `Base` locks lacking `T3` delivery, and preserving existing swarm ciphertexts without re-encryption per `LC09`, `R11`, `R13` (LC-01; [blockchain.md](../research/blockchain.md)).
- All three content roots (`bytes64`) and the plaintext-root disclosure mode are registered, the mode carried as its provider-owned identifier with `Public` and every other real member declared once beside its spelling and wire code; public registries use the `Public` member (MVP Scope, Entitlement Ledger).
- The per-identity binding record stores `(scheme_id: uint16, key_commitment: bytes64)` (`H_512("CT-KEY-COMMIT-V1" ‖ ...)`), the Day-1 `bytes64` `pq_key_commitment` (`Base`), and a `bytes64` `cSHAKE256-512` anchor over the RFC 8785 JCS `DID Document` on chain, with keys travelling in calldata and in the off-chain `DID Document` so stored width is scheme-independent (MVP Scope, Entitlement Ledger).

## Dependencies
- Cryptographic services and the delivery-proof family within them (CR-09, CR-10), whose mint and transfer proof declarations the bound on-chain verifier checks (`Chain_PQ` `0x09`/`0x0A` for lattice suites; pairing-curve algebraic capabilities inside classical `Base` concretes).
- Chain and chain-forms family port packages and their separate adapter/concrete packages (`chain/base` with BLS12-381 primary / BN254 retained for the public-plaintext launch stage; `chain/pq` for first-party `Chain_PQ`), consumers depending only on family and shared-product packages without cycles or local redeclarations ([placement.md](../agents/standards/structure/boundaries/placement.md)).
- Pre-work disposition of inherited native `QRVM` low-address utility precompiles (`0x02` `sha256`, `0x04` `identity`, `0x05` `modexp`, distinct from disabled classical authority slots `0x01` and `0x07`) — deciding whether each is retained, adapted/repriced for 512-bit `QRVM` semantics, or removed before freezing the `Chain_PQ` precompile table or compiling contract libraries targeting them ([blockchain.md, Open Problems](../research/blockchain.md#open-problems)).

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
- As a developer adding a laptop, I pair it with my workstation and it reads my entitlements on its own, recovering envelopes from chain history, while my seed stays on the workstation (`PCN-KEY-CUSTODY`).
- As a developer adding a phone, it approves operations for my identity without holding my seed or any envelope material (`PCN-KEY-CUSTODY`).
- As a developer who loses a device, I revoke it from a root and it can decrypt nothing further once it next reads chain state (`PCN-KEY-CUSTODY`).
- As a developer whose root is lost, I recover it on a fresh machine from my seed without becoming a different principal (`PCN-KEY-CUSTODY`).
- As a developer, when the custody adapter is upgraded my identity is unchanged, and a failed upgrade leaves the old custody working.
- As a publisher, rotating my authority key changes nothing about my parameter sets, my deployments, or my holders' credentials (`PCN-KEY-CUSTODY`).

## Acceptance Criteria
- Identity, chain signing, handshake signing, envelope keys, custody, and recovery are separate capabilities — each declared as a custody-family form/value identifier and each consumer's needs stated as requirements in those identifiers — bindable to one principal without matching keys; distinct schemes compose and survive restart (`CRQ-PQ-MODULAR-SUITES`, `PCN-KEY-CUSTODY`; IW-01).
- Each custody adapter package exports a static declaration stating signing, envelope-key, issuance-material, external-key protection, multi-device, `device-role`, `device-admission`, recovery, `in-place-upgrade`, user-presence, and publisher-seed capabilities as custody-family form/value identifiers, collected ahead of the fold without constructing non-service-reading members, and the pre-run DAG fold admits the custody, identity, wallet, and chain composition before adapters are constructed or identity state is created, returning a typed `CompositionRefusal` on unsupported combinations (IW-02; [acceptance-and-fold.md](../agents/standards/families/acceptance-and-fold.md)).
- First run creates or imports an identity, completes the relayer-funded `(scheme_id, key_commitment: bytes64)` handshake-key binding, Day-1 `bytes64` `pq_key_commitment` (`ML-DSA-87`, rotation-guarded by a self-signed `ML-DSA-87` calldata signature on `Base`), and `bytes64` RFC 8785 JCS `DID Document` anchor (`W3C CID v1.0` `JsonWebKey` `RFC 9964` `AKP` with `SHA-512` thumbprint and `priv` forbidden, never mixing `publicKeyJwk` and `publicKeyMultibase`, plus `ChainTorrentModuleLweEnvelopeKey2026`) once per identity, and registers recipient envelope keys with proofs of possession before the first acquisition; restarts, reinstalls, and multiple installs yield one identity, one binding, one registration (IW-03; AS-14).
- Custody protects identity keys, `ML-DSA-87` post-quantum keys, recipient envelope secrets, issuance secrets, and publisher derivation seeds behind least-authority scoped handles and zeroizing secret wrappers, persists the envelope and interval index per entitlement, and never persists the decrypted credential or piece-group keys (IW-04; [least-authority.md](../agents/standards/code/dependency-injection/least-authority.md), [secret-and-single-use-products.md](../agents/standards/families/secret-and-single-use-products.md)).
- Recovery and multi-device use preserve or explicitly rotate bindings, never silently create a different principal, and recover a missing envelope from chain history (`PCN-KEY-CUSTODY`; IW-05, CD-04).
- The holder seed stays on devices delegated the root member of the custody family's versioned device-role identifier; its control branch holds the handshake key and authority over binding, rotation, and the device set, and its envelope branch holds the envelope secrets.
- Reader pairing runs on a cohesive in-process `pairing-stage` family (separated from persistent process-boundary `custody` per [cohesive-traits.md](../agents/standards/families/cohesive-traits.md)), using a 512-bit QR commitment or `Q17g` commit-then-reveal `ML-KEM-1024` (`0x0042` target / `MLKEM1024-P384` `0x0051` hybrid floor) under `XA-02` local presence, `FIPS 203` §7.2 `ek` validation, mandatory hedged coin `m` (`RFC 10024` §6, `X33`) drawn via an injected entropy adapter port, `AES-256-GCM` wrap of `envelope_secrets` (never `holder_seed`), and immediate `dk_pair` zeroization; `root` and `reader` are the real MVP device-role members, `read-delegate` and `signer` remain anticipated values without admitted variants until real members provide them, and a further `root` member is added only by a deliberate seed transfer (IW-05).
- Every attempt's wallet-control assertion is made by a device key the account admits in the same state view as the authorization; a revoked device fails its next attempt and its conforming client purges its envelopes and envelope secrets (EC-04, EC-08).
- Custody blobs carry an explicit additive encoding/adapter version, wrapping-key identifier, and derivation parameters — versions and wrapping-key identifiers typed by the custody family's owning identifiers with their declared wire codes and every retained version readable by its decoder; an in-place upgrade runs as a checkpointed idempotent job that reads the new adapter's declaration before rewrapping beside the old blob, verifies the re-derived public keys against the on-chain binding and envelope-key registration and verifies that any held envelope decrypts to a valid credential, and retires the old blob and wrapping key only on verification, compensating cleanly on mismatch (IW-02, IW-04; [versioned-encodings.md](../agents/standards/families/versioned-encodings.md), [irreversible-effects.md](../agents/standards/families/irreversible-effects.md)).
- Publisher and administrative authority rotation leaves parameter sets, plaintext identity, and asset binding unchanged; existing credentials still decrypt (IW-06).
- External wallets connect through EIP-1193 or WalletConnect (`eip155` EIP-712 typed intents on `Base`; `CAIP-2`/`CAIP-10` `chainpq:<chain_id>` `WalletConnect v2` `ct_signIntent` under `ML-DSA-87` on `Chain_PQ`, `BS32`) — wallet selections carried as the wallet family's member identifiers — and only sign; registrations and bindings are signed intents over the call's fields, chain, contract, explicit nonce (`X33`), and expiry (`chain-forms/evm` on `Base`; `chain-forms/pq` on `Chain_PQ`), and the signature concrete signs the bytes the chain-forms family's signed-intent product hands it and owns no message format; the default identity is a local custody-held key; envelope keys are never wallet keys (IW-07).
- Signature concretes verify over boundary-encoded key and signature products behind the cohesive `signature` family port (carrying zero subset-only public-key recovery and deriving zero addresses, owned by `chain-forms/evm` `20 B` and `chain-forms/pq` `64 B`): hedged concretes (`ml_dsa_87`, `ml_dsa_65`, `composite_mldsa87_p384`, and `composite_mldsa65_p384`, with `RFC 10073` `.49`/`.46` forbidding component-key reuse `S40`) receive an injected entropy adapter port handle in narrow `deps`, while deterministic concretes (`ed25519`, `secp256k1`, `p256`, and `p384`) hold none.
  - They support **`ML-DSA-87` (Category 5 primary target)**, `ML-DSA-65` (Category 3 floor), `RFC 10073` `P-384` composites (`.49`/`.46` hybrid floor), `Ed25519`, and `P-256`/`P-384` (authenticator and `LC08`/`PC-02` attestation verification) alongside `secp256k1` (`Base`) and `ML-DSA-87` (`Chain_PQ` `0x03`) for chain layers with domain `ctx`, keying replay strictly on explicit nonces (`X33`) (CR-03; [cohesive-traits.md](../agents/standards/families/cohesive-traits.md), [further-member.md](../agents/standards/families/further-member.md), [standalone-signature.md](../agents/standards/code/composition/standalone-signature.md), [process-boundary-sources.md](../agents/standards/code/dependency-injection/process-boundary-sources.md)).

## Dependencies
- The persistent `custody` family port package (owning the cohesive `IKeyCustodyAdapter` port, boundary product forms, acceptance function, and family call) and its separate local-keystore adapter package backed by the injected OS credential-store port; the separate cohesive in-process `pairing-stage` family port and `Q17g` concrete package; and the `wallet` family port and external-wallet adapter packages ([cohesive-traits.md](../agents/standards/families/cohesive-traits.md), [placement.md](../agents/standards/structure/boundaries/placement.md)).
- Relaying, for the binding transaction and device admission and revocation.
- Ledger contracts, for the binding record and envelope-key registry.
- Custody recovery UX, held as an open planning selection ([MVP Application Requirements, Capability Disposition](../research/MVP%20Application%20Requirements.md)).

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
Implement the Rust cryptographic family port packages — `cipher` (`AES-256-CTR`), `hashing` and `kdf` (raw `64 B` digests, `SHAKE256` XOF, Option H1 `cSHAKE256-512` + `KMAC256`, and `CT-MERKLE-512-4K-V1` Option C1 decoupling), `signature`, `kem`, `envelope`, and `proof` — and their separate thin concrete packages spanning the post-quantum target suite (`kem/c12_mp`, `envelope/mlwe_envelope`, `proof/lnp22_ve`) and the classical `Base` and `Alternative D` suites (`kem/bb1_depth_one`, `envelope/pairing_elgamal`, `proof/schnorr_fs`).
- Consume `pairing` (`BN254`, `BLS12-381`) and `hash-to-scalar` (`cshake256_scalar` wide reduction for `Chain_PQ` `Alternative D` and `keccak256_scalar` strictly for classical `Base`, carrying zero `pairing` dependency) as cohesive algebraic-capability packages strictly below the pairing-based concretes (`CRQ-PQ-MODULAR-SUITES`; [cohesive-traits.md](../agents/standards/families/cohesive-traits.md), [family-and-capability.md](../agents/standards/families/family-and-capability.md), [placement.md](../agents/standards/structure/boundaries/placement.md)).
- Ship the validation harness (`apps/harness-crypto`) as a driving composition root over those application families and plans — owning zero application transforms or requirements of its own — whose measurements record provider-owned identifiers and tune piece-group defaults across both suites ([placement.md](../agents/standards/structure/boundaries/placement.md)).

## User Stories
- As the project, I know the byte, latency, and verification gas/CPU cost of every cryptographic step across both declared classical and post-quantum suites, and I adjust piece-group defaults from that data.
- As a developer, the cryptography I run is the one the specification defines, verified by test vectors, not an approximation (`CRQ-PQ-MODULAR-SUITES`, `PCN-LOCAL-DECRYPTION`).
- As an auditor, the Rust verifier and the bound on-chain verifier agree bit for bit.

## Acceptance Criteria
- The payload cipher implements AES-256-CTR (NIST Category 5) with a random 64-bit IV, 64-bit block counter, one continuous stream keyed per piece group, and checked integer arithmetic across all piece offsets, block counters, and extent bounds; specification vectors, boundaries, maximum counters, and overflow rejection pass (CR-01; [integer-arithmetic.md](../agents/standards/code/types/integer-arithmetic.md)).
- Verified-streaming Merkle services implement `CT-MERKLE-512-4K-V1` (`4 KiB` leaves over `cSHAKE256-512`, `u64le(i)` leaf index, `u64le(total_len)` in `is_root`, `0`-byte root verification, `Public`/`Keyed`/`Absent`, with checked length and index arithmetic) universally for `Public` `asset_root` and local CAS under Option C1, plus per-deployment `commitment_scheme_id` verification for `ciphertext_root`, `sidecar_root`, streaming chunks, and random storage challenges (CR-02).
- Envelope services (`IKeyAgreementAdapter` cohesive `dyn`-compatible port over closed bounded form descriptors and canonical product encodings, with zero pairing or lattice concrete types on the family surface) are implemented by separate thin concrete packages `MlweEnvelopeAdapter` (`Module-LWE` `(seed_B, t_B)` + mandatory `T1` short-key PoP `0x09` + 1-step `I_ν`-omitted stream mask), `PairingElGamalAdapter` (independent source-group secrets + Schnorr PoP + identity-element rejection), and pairwise `Q17g` `ML-KEM-1024` (`0x0042`) / `MLKEM1024-P384` (`0x0051`) concretes consumed by cohesive `pairing-stage`, round-tripping canonical field sequences exactly (CR-04, IW-05; [boundary-products.md](../agents/standards/families/boundary-products.md), [cohesive-traits.md](../agents/standards/families/cohesive-traits.md)).
- Credential KEM services (`ICredentialKemAdapter` cohesive `dyn`-compatible port carrying zero pairing or lattice concrete types on the `kem` surface) are implemented by separate thin concrete packages `C12MpKemAdapter` (`[MP12]` `Module-LWE` asset scope `Alternative B`, `I_ν` `a_head` reconstruction, 1D integer coset `reissue` preserving invariants across `∞` resales, 0-byte `FO` `checkCapsule`) and `Bb1DepthOneKemAdapter` (`C11a`/`C11c`, plus optional `Alternative D` `KMAC256` dual-PRF combiner paired with conjunctive `AND` `T3` settlement verification over one shared `bytes64` transcript digest, `S32`), with non-convertibility proven where entitlement scope is declared (`CRQ-INDEPENDENT-LOCAL-DECRYPT`, `CRQ-PQ-MODULAR-SUITES`; CR-08, CR-09).
- Delivery proof services (`IDeliveryProofAdapter` cohesive `dyn`-compatible port over canonical product encodings and secret-wrapped witness products) are implemented by separate thin concrete packages `Lnp22VeDeliveryProofAdapter` (`E77` exact `c_bar = 1, α_slack = 1` + `E84` 512-bit round-chained QROM Fiat–Shamir, 1-step unchained `E_n` proof, no outer parallel repetition `X31`) and `SchnorrFsDeliveryProofAdapter` (plus conjunctive `Alternative D` `T3` verification over one shared `bytes64` transcript digest, `S32`), matching their bound on-chain verifiers bit for bit and rejecting every mutated field or replay (CR-09).
- Pairing (`BN254`, `BLS12-381`) and `hash-to-scalar` live in algebraic-capability packages below pairing-based concretes only, consumed via cohesive generic capability traits with curve, scalar-hash, and target-group encoding choices checked as product form properties in the DAG fold and zero algebraic values crossing family boundaries outside product encodings (CR-10; [cohesive-traits.md](../agents/standards/families/cohesive-traits.md), [family-and-capability.md](../agents/standards/families/family-and-capability.md)).
  - `pairing` exposes source-group operations, subgroup checks, and pairing-product checks proven against exact-exponent `(p^12 - 1) / r` Miller-loop and CFRG vectors, while `hash-to-scalar` carries zero `pairing` dependency and maps domain-tagged bytes into a `params`-named scalar modulus via `cshake256_scalar` wide (`>= 512`-bit) XOF reduction for `Chain_PQ` `Alternative D` and `keccak256_scalar` strictly for classical `Base` (CR-10, CR-11).
  - Each plan-selectable algebraic instantiation across `BN254`, `BLS12-381`, and selectable PQ Category 3 vs. Category 5 or `Alternative D` instantiations has its own concrete identifier and its own thin concrete package per consuming family (`kem`, `envelope`, `proof`), wired solely at the composition root ([family-and-capability.md](../agents/standards/families/family-and-capability.md), [further-member.md](../agents/standards/families/further-member.md)).
  - All suites obey the normative `Post-Quantum Security & Hybrid Policy` (`S40`, `Q17a`): NIST Category 5 is the primary target and Category 3 is the minimum floor, pure post-quantum is the primary target and classical+PQ hybrid is the minimum floor, Category 5 classical+PQ hybrids pair `ML-KEM-1024` or `ML-DSA-87` strictly with `P-384` and never ~256-bit curves (`X25519MLKEM768` `0x11EC` confined to the Category 3 TLS floor), and `RFC 10073` composite component-key reuse is forbidden ([cryptography.md](../research/cryptography.md)).
- Sidecar, digest, and derivation services standardize on raw 64-byte (`512`-bit) non-scalar digests, `SHAKE256` XOF, and Option H1 (`cSHAKE256-512` + `KMAC256`, `SP 800-185`) for piece-group wrapping, `Alternative D` combining, key commitments, `E84` Fiat–Shamir chains, and `cshake256_scalar` wide scalar reduction (`BLAKE3` and `keccak256_scalar` retained strictly for classical `Base` pairing concretes), frozen with known-answer vectors (CR-11).
- Manifest, hash-card, and sidecar receipt decoders carry explicit additive encoding versions, run coverage-guided fuzz targets seeded from owning malformed-encoding generators, admit the compatibility statement across all composed families via the pre-run DAG fold, and reject malformed bounds or capsules as `ValueRefusal` before any credential is exercised, with ordering proven by chain and custody port substitutes (CR-06; [versioned-encodings.md](../agents/standards/families/versioned-encodings.md), [fuzz.md](../agents/standards/testing/scopes/fuzz.md)).
- Secret and single-use product wrappers zeroize secret bytes on drop, render only form descriptors in `Debug`/`Display` and logs, enforce constant-time equality only under `test` configuration, keep decrypted credentials and piece-group keys memory-only, and enforce single-consumer move semantics and pre-effect by-move recovery on single-use coins and nonces (CR-07; [secret-and-single-use-products.md](../agents/standards/families/secret-and-single-use-products.md)).
- The validation harness (`apps/harness-crypto`) runs as a driving composition root to produce capsule, envelope, and proof sizes, decapsulation time per piece group, proof generation and verification time, and verification gas/CPU across the declared classical (`Base` Sepolia) and post-quantum (`C12-MP` + `E77`/`E84`) suites — each suite member, form, and encoding carried as its provider-owned identifier and rendered by canonical spelling only at the output boundary — recording piece-group defaults (`16 KiB` classical baseline; `4 MiB` PQ scale) in release evidence (CD-07; AS-21).

## Dependencies
- Admitted third-party `AES`, `SHAKE256` / `cSHAKE256` / `KMAC256` (`SP 800-185`), `ML-DSA` (`FIPS 204`), `ML-KEM` (`FIPS 203`), lattice/polynomial arithmetic, and classical `Ed25519`, `secp256k1`, `P-256`/`P-384`, `BLAKE3`, and pairing-curve packages consumed inside concrete packages without reimplementation — each verified for workspace license compatibility, zero published advisories, un-yanked and maintained status, minimal enabled features, and lockfile version pinning ([third-party-capabilities.md](../agents/standards/families/third-party-capabilities.md)).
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
- As a buyer or entitlement holder, I receive a credential that decrypts every live deployment of the asset with no live publisher or read-path service, delivered in the same transaction that transfers me the unrevocable entitlement (`UC-HOLDER`, `US-HOLDER-INDEPENDENT-DECRYPT`, `US-HOLDER-RESELL-TRANSFER`).
- As a seller, I deliver from a fresh unwrap of my own envelope after a restart, with no persisted offset (`UC-HOLDER`, `US-HOLDER-RESELL-TRANSFER`).
- As a new identity, I obtain a free grant for an escrowed package from any online holder, including while I am offline, since my first run registered the request and my daemon picks the credential up from chain history; the First Finder's permanent absence stops nothing (`UC-HOLDER`, `US-HOLDER-INDEPENDENT-DECRYPT`).
- As a holder, my daemon fulfils pending requests for the assets I hold as it seeds them, sponsored by the relayer, without my involvement.
- As a maintainer who claimed my package, my escrow-era holders keep working, my successor deployments carry a sidecar for every live set, and a holder can migrate to my parameter set voluntarily.

## Acceptance Criteria
- Mint delivers the first credential in the mint transaction (`issue`, `wrap` over canonical product encodings with move-only single-use wrapping coins recovered by move on pre-effect refusal, `proveMint`) verified before interval zero is recorded; malformed, replayed, and unregistered-recipient cases record nothing (`CRQ-INDEPENDENT-LOCAL-DECRYPT`; CD-01; AS-14; [secret-and-single-use-products.md](../agents/standards/families/secret-and-single-use-products.md)).
- Sale delivers the buyer's credential in the settlement via `reissue` without the issuance secret, `wrap`, and `proveTransfer` (`Lnp22Ve` proves exact validity of `E_n` directly in 1 step with no `E_o` chain; `SchnorrFs` proves against `E_o` and its stored `bytes64` digest); persisted offsets are never required (`CRQ-PUBLIC-UNREVOCABLE-TRANSFER`; CD-02; AS-15).
- The bound on-chain verifier (`Chain_PQ` `0x0A` `ctMlweDeliverVerify` for `Lnp22Ve`; `Base` pairing precompiles for `SchnorrFs`), reached through `AdapterRegistry` for the declared delivery-statement version and verifier-form identifiers, verifies mint and transfer proofs and rejects any statement field the record contradicts (CD-03; AS-13).
- The persistent credential survives restart and is recoverable from chain history; losing recipient envelope secrets stops envelope unwrap (and chained `SchnorrFs` resale on `Base`, while `Lnp22Ve` only needs the credential in memory) without stopping reading while the decrypted credential is held (CD-04).
- Under an asset-scope suite (escrow suites and pure-PQ `Alternative B`), any current holder authors the credential for a newly minted zero-price entitlement via `reissue` — the declared delivery form and credential-KEM identity scope carried as provider-owned form/value identifiers and admitted by the pre-run DAG fold before recording the interval — the contract records it as interval zero, the conforming client serves pending grant requests automatically under the relayer's policy including for offline requesters, and the First Finder's absence affects nothing (CD-05; AS-26, AS-29).
- The registry holds durable, batched, withdrawable grant requests readable by holders, open until a grant settles and authorizing nothing by themselves (LC-12; AS-29).
- A grant fulfilled in the requester's absence is loaded on its next run from chain history, and the requester then confirms it holds a deployment carrying the granted set (PR-10, PR-11, CD-04; AS-29).
- Holder-assisted grant authorship is refused under the entitlement scope (classical `C11a` and optional `Alternative D`), the `CompositionRefusal` preserving the typed scope and the disagreeing form-descriptor identifiers (CD-08; AS-26; [acceptance-and-fold.md](../agents/standards/families/acceptance-and-fold.md)).
- Claim registers the claimant's parameter set, leaves escrow-era credentials working, allows existing live escrow deployments to gain a sidecar under the claimant's set by sidecar addition without re-encryption, allows optional encrypted handover of the escrow issuance secret with a compatibility proof, requires later bodies to carry a sidecar per live set, supports voluntary replacement of escrow-era credentials in one superseding settlement, and retires a set only when no live entitlement remains under it (CD-06, LC-09; AS-16).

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
- As a developer or publisher, I publish my package to the decentralized swarm with proof of my authority and control its entitlement supply and pricing (restricted strictly to already-public `$0.00` plaintext plus the public open-source project dogfood package on classical `Base`, holding confidential paid catalogs until `Chain_PQ` per `PCN-PHASED-CHAIN-ROLLOUT`), and consumers acquire it through a second identity (`UC-DEVELOPER`, `US-DEV-PAID-PUBLISH`, `UC-PUBLISHER`, `US-PUB-ENCRYPTED-SWARM`, `US-PUB-SUPPLY-PRICING`).
- As a publisher, I recover every parameter set I have ever created from my seed phrase alone (`PCN-KEY-CUSTODY`).
- As a maintainer of ninety escrowed versions, I make one claim and receive control of all ninety (`CRQ-DIRECT-PUBLISH-ESCROW`).
- As a maintainer, my claim succeeds with the First Finder gone, I issue under my own parameter set, and my successor deployment is readable by both escrow-era and new credentials.
- As a claimant, an intercepted proof cannot be used by another address.

## Acceptance Criteria
- Explicit publishing proves publisher authority, creates a unique deployment, derives its parameter set, piece-group keys, and capsule coins from the Option H1 `KMAC256` explicit-publisher hierarchy (`BLAKE3` in legacy classical suites) domain-separated by the registry-assigned non-reusable `deployment_id` and piece-group index, registers authenticated metadata including the sidecar root and Day-1 `bytes64` `pq_key_commitment` (on `Base`), and seeds; invalid authority is rejected and a second identity consumes the result (`CRQ-ENCRYPTED-SWARM`, `CRQ-DIRECT-PUBLISH-ESCROW`, `CRQ-SUPPLY-AND-PRICING`; PC-01, CR-05, LC-03; AS-22).
- Publisher proof resolves by strength per package, the proof class an identifier declared in the publisher-proof family with canonical spellings and chain wire codes only for real implemented classes — provenance attestation with repository control and maintainer OAuth, the framed but unimplemented DNS class excluded from the declared set and identifier variants — strength selection derived from declarations rather than text ordering, and the proof class recorded on-chain per record by its declared wire code (MVP Scope, Explicit Publisher Path).
- Publisher-proof and claim-verifier adapters run upstream verification calls under declared deadlines, bounded retries with backoff and jitter, and response size bounds, and emit versioned `CT-CLAIM-VOUCHER-V1` encodings binding `(chain_id, registry_contract, voucher_nonce, verifier_key_id, claimant_identity, claimant_pq_commitment: bytes64, claimant_param_set_digest: bytes64, proof_class, claim_set_root: bytes64, issued_at, expires_at)` under `ML-DSA-87` (`ctx = "chaintorrent.claim-voucher.v1"`), spending `voucher_nonce` explicitly on chain (`X33`) and dual-signing classical + `ML-DSA-87` on `Base`; replay and redirection fail (PC-03; [bounded-calls.md](../agents/standards/families/bounded-calls.md), [versioned-encodings.md](../agents/standards/families/versioned-encodings.md)).
- Claim-set verification depends on no party that can be unavailable at claim and on no stored maintainer commitment; the verifier establishes the claim set from upstream metadata at verification time (PC-04).
- A successful claim transfers complete ownership and authority, registers the claimant's parameter set, leaves escrow-era credentials working, and allows successor deployments with the same plaintext root and a sidecar per live set (PC-05; AS-16).
- One verified maintainer proves every covered record without exposing reusable raw proof material; ineligible assets are excluded and replays fail (PC-06).
- The verifier's attestation key is registered on-chain as `(verifier_key_id, scheme_id, key_commitment: bytes64, status, validity_window)`, the key travelling in calldata with rotation and revocation; vouchers verify through the bound signature adapter(s) after pre-run DAG fold admission and spend `voucher_nonce`, rejecting revoked keys and signature-malleated replays (`X33`) (PC-07; AS-27; [acceptance-and-fold.md](../agents/standards/families/acceptance-and-fold.md)).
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
- As a developer or publisher, I prove that attaching a nonzero price to my published package settles primary purchase and secondary resale end to end before confidential catalogs launch (`UC-DEVELOPER`, `US-DEV-PAID-PUBLISH`, `UC-PUBLISHER`, `US-PUB-SUPPLY-PRICING`).
- As a buyer, I pay with real funds, decrypt locally at the declared tier, and resell my unrevocable entitlement to another identity (`UC-HOLDER`, `US-HOLDER-INDEPENDENT-DECRYPT`, `US-HOLDER-RESELL-TRANSFER`).
- As a seller, my client destroys its credential when the transfer reaches hard finality and not before (`UC-HOLDER`, `US-HOLDER-RESELL-TRANSFER`).

## Acceptance Criteria
- Paid acquisition requires real buyer funding in the payment asset the lock names — Base's native asset carried as the payment-asset family's identifier on the launch stage — and is not presented as covered by the free subsidy; the unfunded attempt fails and the funded one completes primary and secondary settlement (`CRQ-SUPPLY-AND-PRICING`, `CRQ-PUBLIC-UNREVOCABLE-TRANSFER`; RO-02; AS-15).
- On classical `Base`, only the project-owned, already-public open-source dogfood package carries a nonzero price, holding confidential paid catalogs until `Chain_PQ`; First Finder content refuses pricing (`PCN-PHASED-CHAIN-ROLLOUT`; LC-03).
- The priced deployment declares and justifies its own settlement tier (`SOFT` or above) as the chain family's settlement-tier identifier rather than inheriting the free-path default, the identifier preserved in the deployment record and compatibility checks (MVP Scope, Native Credentials; LC-04).
- Primary issuance mints priced entitlements and a consumer acquires one; secondary transfer verifies the seller's proof and releases payment in the lock's payment-asset identifier through the bound payment-asset adapter in one transaction — only the declared wire codes serialized at the chain boundary, neither set redeclared or enumerated in the transaction flow — the buyer decrypts at the declared tier identifier, and the seller destroys at `HARD` (MVP Scope, Transaction Flow Proof; AS-15).
- The project's package record carries content terms obligating an entitlement for use and a license per copy sold or bundled, and legal plus cryptographic export/distribution review (`AES-256`, lattice `ML-KEM`/`ML-DSA`/`Module-LWE`, and pairing cryptography across supported platforms) is recorded in release evidence before the transaction flow proof (LI-01, LI-02).

## Dependencies
- Explicit publishing, credential delivery, ledger and settlement, encrypted consumption.
- Licensing and export-review decisions, held as open planning selections ([MVP Scope, Distribution and Client License](../research/MVP%20Scope.md); LI-01, LI-02).

## Success Metrics
- One completed primary and one completed secondary priced settlement with every boundary assertion passing.
- Measured gas for the priced mint and transfer.

---

# Feature Name
Relaying and Free-Path Subsidy

## Feature Objective
Sponsor free entitlement acquisition and the one-time identity binding through a relayer or paymaster (`ERC-4337` on `Base`; native `LC07` `Sponsorship Envelope`s and `QuotaAllowance`s on `Chain_PQ`, `BS06`, `BS22`) — plan intake mapping configured submission-family member spellings to owning identifiers, running settings admission, collecting declarations ahead of the fold, and completing the pre-run DAG fold across the submission, chain, custody, and entitlement adapters before construction or any sponsorship, budget mutation, or transaction submission — funded by a grant pool with a global per-window budget, a maximum sponsored liability, per-identity rate limits, explicit failure states, and cost reporting, so a first-run user is never blocked on acquiring gas ([families.md](../agents/standards/families.md)).

## User Stories
- As a developer, I install free packages without holding any cryptocurrency and without knowing a relayer exists (`UC-DEVELOPER`, `US-DEV-SELF-HOST`, `US-DEV-SWARM-FALLBACK`).
- As a developer, my first install registers one request for everything I do not hold, in one sponsored operation, and holders fulfil it while I am offline.
- As an operator, I see what the subsidy costs per install and can deny or exhaust it without producing false authorizations.
- As an operator, a flood of free mints from many fresh identities cannot spend beyond the subsidy budget I configured, and when it is exhausted onboarding fails truthfully rather than authorizing falsely.

## Acceptance Criteria
- The relayer driving adapter enforces declared inbound request size bounds before parsing (`ValueRefusal`) and sponsors free entitlement acquisition, batched grant requests and their fulfilling grants, and the single initial binding transaction under issue-time-carrying run/stage idempotency keys, declared process-boundary deadlines, abuse controls, and explicit failure states — failure states and denial or exhaustion reasons carried as owning identifiers through queued requests and refusals, actionable recovery text rendered only at the API or control-surface boundary, never as false authorization — with requests queued locally until sponsorship returns (RO-01; AS-14, AS-29; [bounded-calls.md](../agents/standards/families/bounded-calls.md), [irreversible-effects.md](../agents/standards/families/irreversible-effects.md)).
- Zero-price grants, batched requests, and relayer-paid mints are admitted under a global per-window budget and maximum sponsored liability as well as per-identity limits that admit a realistic dependency closure in one batch, evaluated with explicit checked integer arithmetic — budget-check outcomes carried as typed identifiers; a flood of fresh identities never spends beyond the configured budget and exhaustion is an explicit typed failure (LC-10; AS-27; [integer-arithmetic.md](../agents/standards/code/types/integer-arithmetic.md)).
- No endpoint sponsors a paid acquisition: the relayer refuses it against the payment-asset identifier the lock names, compared by identifier, and the buyer funds it in that asset — its spelling rendered only at the API or control-surface boundary (RO-02).
- Per-attempt state reads never pass through the relayer (MVP Scope, Gas Relayer).
- Relayer gas is recorded per install (RO-03).

## Dependencies
- Ledger contracts, `Base` account-abstraction / paymaster support, and `Chain_PQ` native `LC07` sponsorship (`Sponsorship Envelope`s and `QuotaAllowance`s).
- Grant pool funding and sizing, plus live `Chain_PQ` deployment fee-parameter calibration for dollar-denominated sponsored free-path `T3` ceilings (`Q15`), held as open selections ([post-quantum-transition.md](../research/post-quantum-transition.md)).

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
- Through the direct instrumentation facade, every family call, process-boundary port call, irreversible effect, and reconciliation runs inside a span carrying `(run_key, stage_id, member_id)`; every outcome emits a structured event carrying duration and, on error, its concrete-independent failure disposition (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`) and refusal detail rendered as identifiers and form descriptors; and every elapsed deadline, retry, reached bound, and lapsed lease emits a structured event naming the governing setting so configured defaults are tuned from operational measurements ([required-instrumentation.md](../agents/standards/code/instrumentation/required-instrumentation.md)).
- Metrics record CAS hit and cross-project reuse, resolution path and its reason, request and grant timing, the fraction of a closure independent after its first run and time to independence, install wall-clock, state-read volume and latency, decapsulation time per group, proof generation and verification time and gas, swarm bytes, ingest bytes, relayer gas, job outcome, and adapter health — resolution paths and reasons, job outcomes, and adapter-health states carried as owning identifier types and retained as metric keys — without secrets, flushing the instrumentation collector last on orderly shutdown; every acceptance path reconciles with induced activity (RO-03; AS-20; [composition-root-lifecycle.md](../agents/standards/code/dependency-injection/composition-root-lifecycle.md)).
- Structured logs and traces correlate one request across all subsystems under concurrent installs, trace fields carrying the owning identifiers and rendering canonical spellings only at the document boundary (RO-04).
- Health and diagnostics expose degraded dependencies, compatibility decisions, job state, and recovery actions — each carried as its owning identifier and rendered by canonical spelling or wire code — consistently through CLI, Tauri, extension, and API (RO-05).
- Attempt latency and whole-command time are measured and reported against the configured values in force, and injected delay is reflected accurately (RO-06).
- Failure messages surface typed two-arm error values intact, identifying the failed capability and concrete-independent disposition — a provider-owned identifier preserved as refusal data with opaque member error sources recoverable by reference — and safe recovery without exposing secrets, suggesting bypasses, or using `Debug` or `Display` text as a name (XA-04; [family-errors.md](../agents/standards/code/errors-and-returns/family-errors.md)).
- All external inputs are untrusted until narrowed once at their entry boundary: every outside-fed queue, buffer, configuration document, and inbound payload enforces its declared size bound before parsing (`ConfigurationRefusal` or `ValueRefusal`), every untrusted intake surface has a coverage-guided fuzz target seeded from its owning package's malformed-encoding generators with reduced failing cases persisted as replayed unit-test regression fixtures, and every non-irreversible retry loop across pending settlement, discovery, transport, and chain reads uses bounded attempts spaced by exponential backoff with jitter on declared transient failures (XA-01, XA-10; [bounded-calls.md](../agents/standards/families/bounded-calls.md), [fuzz.md](../agents/standards/testing/scopes/fuzz.md)).
- The daemon enforces configured upload bandwidth and idle CPU limits, and daemon cold-start time from reboot to the package host serving plus idle CPU, memory, and upload bandwidth under default and tightened limits are measured and reported on each supported platform (RO-07, RO-08).

## Dependencies
- Every other feature, since each emits the metrics and traces this feature collects.
- The configured defaults in force, which the reported values are compared against.

## Success Metrics
- Every metric in RO-03 and every required span/event across family calls, port calls, deadlines, retries, reached bounds, and lapsed leases reconciled against induced activity.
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
- The repository ships unit, executable-doctest, TypeScript interface/guard, contract/port/plan integration, coverage-guided fuzz, and end-to-end facilities including the demonstration harness (built as a driving composition root over the application's families and plans, owning zero application requirements of its own), and every requirement's proof class and `Covers:` contract header maps to one in bottom-up TDD order (`interface → builders → tests → conformance checks/guards & implementation`), probed per test block against test derangements (XA-07; [tdd-ordering.md](../agents/standards/structure/tdd-ordering.md), [derangements.md](../agents/standards/testing/tests/derangements.md), [placement.md](../agents/standards/structure/boundaries/placement.md)).
- Behind `test-support` (excluded from production binaries and bundles), product and family packages export multi-sample seeded form builders, malformed-encoding generators with shrinking and persisted regression replay, stateful process-boundary port substitutes, and reusable producer, consumer, and port contract test runners — with zero tests naming producer-consumer stage pairs — while every node folder's module documentation states explicit cross-references, `Requirements:` tags, branch contracts, and declarative rationale for non-obvious choices ([product-form-generators.md](../agents/standards/testing/mocks/product-form-generators.md), [contract-tests.md](../agents/standards/testing/scopes/integration/contract-tests.md), [executable-spec.md](../agents/standards/structure/workplan-structure/executable-spec.md)).
- Durable workflows and sagas are idempotent under issue-time-carrying keys with keyed input fingerprints, monotonic fencing-token in-flight leases (`LiveLeaseConflict`), data-only outcome records (holding zero stored errors or error codes), observable spans/events, cancel safety, and `ResumeByKey` plus background completer reconciliation (escalating unresolvable records via the driven operator-escalation adapter port) across `compensable`, `resumable`, and `terminal` finality modes, proven by termination and lease-lapse reconciliation at every persisted transition (XA-03; [irreversible-effects.md](../agents/standards/families/irreversible-effects.md), [outcome-records.md](../agents/standards/code/errors-and-returns/outcome-records.md)).
- Every admitted third-party build-manifest dependency passes workspace license compatibility, zero published security advisories, un-yanked and maintained registry checks, minimal enabled feature verification, and committed lockfile pinning ([third-party-capabilities.md](../agents/standards/families/third-party-capabilities.md)).
- The packaged MVP runs without a developer toolchain on supported machines (XA-05).
- Every acceptance scenario passes through the packaged applications with no test-only bypass of onboarding, the package host, capability resolution, or the deployed verifier (MVP Acceptance Scenarios, Completion Boundary).
- The demonstration harness supplies deliberately incompatible declarations constructed by varying the declarations of real declared members — never mock-only members or test-only values added to production identifier types or declared sets — and the incompatibility scenario proves refusal occurs in the pre-run DAG fold (`CompositionRefusal`) before post-fold construction and before any protected side effect (XA-07; AS-17; [acceptance-and-fold.md](../agents/standards/families/acceptance-and-fold.md)).

## Dependencies
- Every feature above; this is the completion gate.

## Success Metrics
- Requirement-to-proof and `Covers:` branch-tag reconciliation, target every identifier with zero test derangements.
- Producer/consumer/port contract-runner, fuzz-regression, and lockfile dependency-advisory pass rate, target complete.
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
- The browser demonstration is built as a driving composition root over the same family port and concrete crates as the client, runs against a sample deployment with a sample credential, performs no network, chain, or swarm access on the read path, and states that seeding and the CAS do not run in a browser (`PCN-LOCAL-DECRYPTION`; MVP Scope, Project Seed Host and Site; [placement.md](../agents/standards/structure/boundaries/placement.md)).
- The installer's consent flow presents the account-link step as reserved and unavailable, and the consent trace records that it was shown and not acted on (MVP Scope, Website, Account, and Remote Head).
- Every asset record carries content terms and packaged applications ship under the chosen license (LI-01).
- Project-operated web, RPC, relayer, seed-host, and claim-verifier endpoints enforce inbound request size bounds before parsing (`ValueRefusal`), reject `0-RTT` replay on state-mutating endpoints (`Q17h`), negotiate TLS 1.3 (`RFC 10024`) with `SecP384r1MLKEM1024` (`0x11ED`) primary and `X25519MLKEM768` (`0x11EC`) Category 3 floor, `TLS_AES_256_GCM_SHA384`, classical-only ECDHE and `KyberDraft` disabled, `FIPS 203` §7.2 `ek` validation, and pinned pure `ML-DSA-87` keys on daemon/relayer channels, and tear down cleanly in reverse construction order after draining in-flight calls (`PCN-PROTOCOL-NOT-PLATFORM`; XA-11; [bounded-calls.md](../agents/standards/families/bounded-calls.md), [composition-root-lifecycle.md](../agents/standards/code/dependency-injection/composition-root-lifecycle.md)).

## Dependencies
- Swarm transport and seed hosting.
- Explicit publishing, for the dogfood publication that produces the content it seeds.
- License text, held as an open planning selection ([MVP Scope, Distribution and Client License](../research/MVP%20Scope.md); LI-01).

## Success Metrics
- Core dependency closure availability in the swarm from first publication.
- Zero client dependencies on the host, proven by resolution with it unreachable.

---

## Additional Content

**Cross-feature dependencies and build order.** Repository governance ([placement.md](../agents/standards/structure/boundaries/placement.md), [tdd-ordering.md](../agents/standards/structure/tdd-ordering.md), [families.md](../agents/standards/families.md), and [composition-root-lifecycle.md](../agents/standards/code/dependency-injection/composition-root-lifecycle.md)) and the Application Requirements fix the dependency direction: every producer precedes its consumers, every shared-product and algebraic-capability package precedes the family port and concrete/adapter packages that consume it, every family port package precedes its separate thin concrete and adapter packages, and only driving or orchestrating composition roots import concrete or adapter packages.
- Within every node folder, files execute strictly in TDD dependency order (`interface → builders → tests → conformance checks/guards & implementation`), with module documentation stating explicit cross-references, `Requirements:` tags, branch contracts, and declarative rationale ([executable-spec.md](../agents/standards/structure/workplan-structure/executable-spec.md)).
- Each separate concrete or adapter package keeps concrete I/O types, third-party vendor types, and external-runtime contract suites private, exporting only its constructor, static declaration (or pre-fold service-declaration reader), settings admission (applying declared bounds/defaults or refusing extra settings where none are declared), member error type, and public signature types ([configuration-intake.md](../agents/standards/families/configuration-intake.md)).
- Every composition root runs plan intake (`ConfigurationRefusal`), declaration-graph cycle check (`CompositionRefusal`), member settings admissions (`ConfigurationRefusal`), pre-fold service-declaration reads (`ServiceDeclarationRefusal`), and the pre-run DAG fold (`CompositionRefusal`) before constructing remaining members deepest inner selection first with least-authority scoped handles, and tears down in reverse construction order after draining to its configured deadline and flushing instrumentation last.
The validation harness (`apps/harness-crypto`) is a driving composition root built as the first cryptographic milestone and gates nothing, because the piece-group size and attempt-rule parameters are hash-card fields with configured defaults that every node reads from the deployment record. Its measurement and report stage follows the test-chain and native-verifier deployments it measures, while no downstream node waits for an adjustment to those configured defaults.

- **Foundation, shared-product, and family-port producers.** Build shared-product and domain types (including 64-byte root/commitment types, versioned canonical encodings with encoders/receipt decoders, and secret and move-only single-use wrappers), authenticated compatibility-statement and hash-card product packages, injected OS/process-boundary adapter ports (entropy, clock, file system, credential store, service manager, firewall controls, durable idempotency store, at-rest cipher, and driven operator-escalation channel) with `test-support` port substitutes, direct instrumentation facade primitives, and admitted third-party cryptographic dependencies.
  - Build each family port package in permanent location ahead of its dependents — ordered internally from leaf product and form-descriptor folders to member identifiers/declarations, cohesive `dyn`-compatible port interface, single acceptance function, single family call, reconciliation entrypoint (where irreversible), and `test-support` form builders, malformed-encoding generators, and producer/consumer/port contract runners.
- **Harness generation and cryptographic producers.** Build the `cipher` (`AES-256-CTR`), `hashing` and `kdf` (Option H1 `cSHAKE256-512` + `KMAC256`, `CT-MERKLE-512-4K-V1` Option C1), `signature` (hedged `ml_dsa_87`, `ml_dsa_65`, `composite_mldsa87_p384`, and `composite_mldsa65_p384` concretes receiving the injected entropy port in narrow `deps` with `RFC 10073` `.49`/`.46` forbidding component-key reuse `S40`, and deterministic `ed25519`, `secp256k1`, `p256`, and `p384` concretes holding none), `kem`, and `envelope` family port packages and separate thin concrete packages (one thin concrete package per plan-selectable algebraic instantiation across `BN254`, `BLS12-381`, and selectable PQ/hybrid profiles).
  - Build `pairing` (`BN254`, `BLS12-381`) and `hash-to-scalar` (`cshake256_scalar` wide reduction for `Chain_PQ` `Alternative D` and `keccak256_scalar` strictly for classical `Base`, carrying zero `pairing` dependency) as cohesive algebraic-capability packages ahead of the classical `Base` and `Alternative D` pairing-based concretes (`kem/bb1_depth_one`, `envelope/pairing_elgamal`, `proof/schnorr_fs`), while pure-PQ concretes (`kem/c12_mp`, `envelope/mlwe_envelope`, `proof/lnp22_ve`) depend on lattice and sponge packages alone.
  - Build the `chain-forms` family port package and its separate `chain-forms/evm` and `chain-forms/pq` concrete packages, then build the `proof` family port package and its separate `proof/schnorr_fs` and `proof/lnp22_ve` concrete packages.
  - Build the `chain` family port package and its separate `chain/base` and `chain/pq` adapter packages (each owning its settings admission and private external-runtime contract suite `contracts/evm` or `contracts/pq`), wired at the `apps/harness-crypto` driving composition root ahead of its verifier clients, configuration intake, pre-run DAG fold, and measurement run, writing generated constants before the contracts that verify signed intents read them.
- **Resolution, configuration, ledger, and relay producers.** Build Adapter Composition and Capability Resolution (plan intake, cycle checker, settings admission orchestration, pre-fold declaration collector, and DAG fold) after the compatibility-statement and hash-card products and every family's port and declarations.
  - Build Settings and Configuration after the DAG fold resolver, configuration registry, package-manager configuration, durable jobs, consent trace, and custody declarations.
  - Complete Entitlement Ledger, Contracts, and Settlement (`contracts/evm` inside `chain/base` on public-plaintext `Base` with Day-1 `bytes64` `pq_key_commitment` anchors, and `contracts/pq` inside `chain/pq` on `Chain_PQ` with `0x06`, `0x08`–`0x0B`, `0x0D`, `0x0E`, and conjunctive `0x10`–`0x19` verifiers plus `B_freeze` snapshot import, gated on inherited `QRVM` utility-precompile disposition) after the cryptographic and delivery-proof producers; deploy the verifiers and run the harness's gas/CPU and bit-for-bit measurements.
  - Build Relaying and Free-Path Subsidy after the ledger contracts, sponsorship support, and grant-pool configuration.
- **Identity and onboarding producers.** Build Identity, Wallet, and Key Custody after the persistent `custody`, cohesive in-process `pairing-stage` (`Q17g`), and `wallet` family ports and implementations, Relaying, and Ledger Contracts. Then build Self-Installing Onboarding's initial installation, daemon-lifecycle, and package-manager redirect producers after Adapter Composition, Settings, Identity, and the injected OS/platform adapter ports; reserve its readiness completion for the publishing, transaction, seed-site, and onboarding completion stage.
- **Swarm and First Finder producers.** Build Swarm Transport, Peer Discovery, and Seed Hosting after the cryptographic services, onboarding's daemon-lifecycle producer, and the ledger's authenticated transport locator set and magnet-sufficient `Hash-Card` hints. Build First Finder Bootstrap and Escrow after the cryptographic services, Ledger, and Swarm.
- **Credential and encrypted-consumption workflows.** Build Credential Delivery at Mint, Grant, and Sale (write-path irreversible `delivery-stage`) after the cryptographic services, Ledger, and Identity, retaining the proof producers from the harness generation and cryptographic producers stage as producers for the contracts in the resolution, configuration, ledger, and relay producers stage. Build Encrypted Content Consumption and Per-Attempt Authorization (pre-decapsulation `sidecar-stage` and separate cohesive non-irreversible read-path `consumption-stage`) after the cryptographic services, Credential Delivery, Ledger, and Swarm.
- **Package serving and daemon workflows.** Build Package Serving and Local Content Addressable Storage after Encrypted Content Consumption, First Finder Bootstrap, and onboarding's package-manager redirect producer; complete the local daemon and package-host driving composition root that onboarding's readiness probes consume.
- **Publishing, transaction, seed-site, and onboarding completion.** Build the claim verifier service (`CT-CLAIM-VOUCHER-V1`), then Explicit Publishing and Escrow Claim after First Finder, Credential Delivery, and Ledger Contracts. Build Transaction Flow Proof after Explicit Publishing, Credential Delivery, Ledger, Encrypted Consumption, and the licensing and export-review decisions. Build Project Seed Host and Site (`XA-11` TLS 1.3 `0x11ED`/`0x11EC`) after Swarm, Explicit Publishing, and the license text. Complete Self-Installing Onboarding's readiness and thin TypeScript/Tauri/CLI shells after Adapter Composition, Settings, Identity, the local daemon and package host, seed-host endpoints, and relayer endpoints.
- **Demonstration-harness execution.** After all product-feature producers and Transaction Flow Proof, run every packaged acceptance scenario through the demonstration harness (wired as a driving composition root) and observability instrumentation, including Project Seed Host and Site, emitting job outcomes, spans, events, and metrics; reserve its completion-gate proof for the completion gate stage.
- **Observability reconciliation.** After every other feature, including demonstration-harness execution, has emitted its spans, events, metrics, and traces, reconcile them with induced activity and the configured defaults in force; complete health, diagnostics, and cost reporting.
- **Completion gate.** After observability reconciliation and every feature above, complete the requirement-to-proof, `Covers:` branch-tag, contract-runner, fuzz-regression, and third-party dependency-admission reconciliation and the Test Facilities and Demonstration Harness completion proof.

**Features deliberately absent.** Per the owner's explicit answer in [concept.md](concept.md#answers-to-document-questions), revocable private git repositories and Dropbox/Box/OneDrive-style tracked folders ([private-projects.md](features/private-projects.md), serving the private-content slice of `UC-PUBLISHER`, `US-PUB-PRIVATE-REVOKE`, and `CRQ-PRIVATE-REVOCABLE`) are kept deferred outside this active MVP planning chain pass, keeping Stage-1 `Base` launch restricted strictly to already-public `$0.00` plaintext plus the public open-source dogfood transaction proof (`PCN-PHASED-CHAIN-ROLLOUT`) while protecting private-project seams via `Keyed`/`Absent` `CT-MERKLE-512-4K-V1` commitment modes, modular `kem`/`envelope`/`chain` family ports, and multi-device account custody.
- Likewise, git commit wrapping, an email bot for escrow, general paid monetization (with confidential paid catalogs strictly gated on `Chain_PQ` + `C12-MP` + `E77`/`E84`, `S23`, `S43`, `PCN-PHASED-CHAIN-ROLLOUT`), a version alignment engine, arbitrary media and streaming, content flagging and advisory surfaces, per-entitlement variance, composable container objects, partial encryption, seeder compensation, retention enforcement, Sybil-resistant stake, and the website account, remote head, and hosted instance are deferred to V2+ and architecturally protected behind open/closed family ports (`CRQ-PROTOCOL-EXTENSIBILITY`, `PCN-PROTOCOL-NOT-PLATFORM`).
- The consolidated Layer-2 network backlog (`UN-01`–`UN-05.5` in [network-deferred-requirements.md](../research/network-deferred-requirements.md)) and Layer-3 application and vertical backlog (`UA-01`–`UA-08.3` in [application-deferred-requirements.md](../research/application-deferred-requirements.md)) across the three-layer protocol firewall ([blockchain.md](../research/blockchain.md)) remain deferred on the same non-blocking seams. None is a hidden dependency of any feature above.

**Deferred feature, recorded for its protection: website account, remote head, and hosted instance.**
- *Objective and ownership:* Let a person create a website account with a familiar sign-in, see and manage their local installation from that account, and, as a separate product mode, use a hosted instance without a local install. The account owns onboarding state, preferences, a roster of linked identities and devices, and optionally an end-to-end encrypted recovery backup of the holder seed under a user-held secret — never an entitlement.
- *User stories:* Link an installation by a signed challenge to view status, seeding archive, jobs, footprint, and diagnostics or start a repair from any browser; require local presence at the machine for transfer, key export, binding changes, and uninstall; view and revoke admitted devices from a browser while requiring a root device for admission.
- *Acceptance criteria and MVP protection:* Outbound-only rendezvous over `RFC 10024` `0x11ED`/`0x11EC` TLS 1.3; end-to-end encryption under a daemon-pinned pure `ML-DSA-87` key; keys never leaving the daemon; local presence (`XA-02`) for value-moving operations; consent-trace surface recording; account-to-identity mapping kept off chain and optional; hosted instance declared as its own adapter with a read-path service. Protected in the MVP by the reserved installer consent step, the holder seed's control and envelope branches with account device admission (`IW-02`, `IW-05`), authenticated daemon IPC (`XA-02`), and the shared-crate browser demonstration.

**Open selections that features depend on.** Custody recovery UX ([MVP Application Requirements, Capability Disposition](../research/MVP%20Application%20Requirements.md)), the software license text, OSI disposition, and cryptographic export/distribution review ([MVP Scope, Distribution and Client License](../research/MVP%20Scope.md); LI-01, LI-02), relayer grant-pool funding and sizing, and the pre-work disposition of inherited native `QRVM` low-address utility precompiles (`0x02` `sha256`, `0x04` `identity`, `0x05` `modexp`; [blockchain.md, Open Problems](../research/blockchain.md#open-problems)) remain open planning selections.
- Meanwhile, the attempt-rule parameters and piece-group size are hash-card fields with configured defaults that the harness and the dogfood run measure and adjust, and dollar-denominated sponsored free-path `T3` fee ceilings on `Chain_PQ` remain held on live `Chain_PQ` deployment fee-parameter calibration (`Q15`, [post-quantum-transition.md](../research/post-quantum-transition.md)). Each feature that depends on an open selection names it under Dependencies.

**Anticipated capability, unimplemented in the MVP: the travelling developer.** Recorded so that no MVP choice accidentally blocks or complicates it. Nothing below is an MVP requirement; every item under "what the MVP must preserve" is a recorded decision, and the list exists so an implementer can check a choice against the story.

The story. A developer's workstation hosts their seeded packages, including their git repositories. Travelling, they work on a laptop already paired to the same identity; the laptop seeds too, but less, because it is often on battery and not always available. They finish a sprint and commit; the commit syncs to the workstation and to their git host and starts a CI pipeline. At dinner, away from every machine, the pipeline fails: the commit imports a package it never used before, the package is priced, and the identity holds no entitlement to it. The developer's phone, running the mobile client, shows the alert with the price. They approve. The entitlement is minted and its credential delivered to their identity. The pipeline resumes and completes, and the phone shows the success.

What each step needs, and where it is recorded:
- *Workstation, laptop, and git:* The workstation is the identity's root holding `holder_seed`; the laptop is a reader holding its own admitted `ML-DSA-87` device key and the `envelope_secrets` transferred over the cohesive `Q17g` `pairing-stage` commit-then-reveal `ML-KEM-1024` (`0x0042` / `0x0051`) channel with hedged coin `m` (`X33`), reading alone while `holder_seed` never leaves the workstation and seeding under per-device footprint limits (retention standing stays per identity). Git repositories as swarm objects are the deferred Git commit wrapping item, and confidential priced third-party packages run on `Chain_PQ`.
- *CI runner, phone, and automated settlement:* The CI runner is an anticipated `read-delegate` device holding an admitted device key and memory-only decrypted credentials supplied by the workstation under handshake-key delegation, reading without being able to transfer. The phone is an anticipated `signer` device holding only its admitted device key with permission to lock payment via a signed intent (`XA-02` local presence satisfied at the phone). Minting completes automatically under the publisher's configured issuance policy (`MVP Scope, Paid Monetization`), delivering the credential to the identity's registered envelope keys for the workstation to open and supply to the runner over the deferred rendezvous notification channel.

What the MVP must preserve so the story stays possible:
- Domain-separated control and envelope branches on `holder_seed`, so devices join via signer admission and `Q17g` `pairing-stage` `envelope_secrets` transfer without moving `holder_seed` or registering per-device envelope keys.
- A versioned, provider-owned custody capability identifier (`root` and `reader` in the MVP declared set; `read-delegate` and `signer` reserved without admitted variants until real members provide them), together with strict separation between the memory-only decrypted credential and the persistent credential.
- Per-attempt wallet-control assertions satisfied by any device key the identity's account (`20 B` ERC-1271 on `Base`; `64 B` native `ML-DSA-87` on `Chain_PQ`) admits in the same state view, automatic publisher issuance-policy capabilities, the reserved installer account-link step, authenticated local daemon IPC, and per-device footprint settings.

What would block it, stated so it is not chosen by accident. Per-device envelope key registration. Requiring the seed on a device in order to admit it. An identity held as an externally owned account, which has no signer set to admit devices to. A custody adapter whose capability declaration is a fixed enum or a text-keyed set rather than a versioned, provider-owned identifier. Persisting the decrypted credential as part of the persistent credential, or requiring the persistent credential for reading. A wallet-control check that requires the identity's handshake key on every device rather than an admitted device key. A mint path that requires a person to act. A consent or presence rule that names the workstation rather than any device holding the identity. Retention standing computed per device rather than per identity.
