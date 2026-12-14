<!-- Template: concept_record.md -->
# ChainTorrent

## Concept

ChainTorrent is a distributed, decentralized, secure, encrypted content protocol that enables anyone to publish secure encrypted public or private content to the swarm and control access to the content. Publishers can sell or give away access entitlements to the content; access entitlements to public content cannot be revoked by the publisher and can be transacted or given away by the holder. Private content can have access entitlement revoked. Publishers can create as many or as few access entitlements as they desire, and price the first sale of the entitlement as they see fit.

## Users and Problem

**Users:**

- **Developers** who want to self-host their own package dependencies locally, re-access missing package dependencies from the distributed swarm so they can always access the packages they need even when a central package host is unavailable, and publish their own free or priced packages directly to the swarm.
- **Publishers** who publish encrypted public or private content to the swarm, create as many or as few access entitlements as they desire, set first-sale pricing (or give entitlements away for free), and grant or revoke access entitlements on private content.
- **Entitlement Holders / Buyers** who acquire access entitlements by purchase or grant, download and decrypt content from the swarm without central-host or live-publisher dependency, and resell or give away unrevocable public-content entitlements at any agreed price.
- **Later protocol adopters** across git repository storage, generalized Dropbox/Box/OneDrive-style tracked file and folder hosting ([private-projects.md](features/private-projects.md)), additional package managers and repository hosts, and protocol-level (rather than platform-level) digital content and social media hosting.

**Problem:**

Developers and content consumers rely on centralized package registries, repository hosts, and content platforms that act as single points of failure, censorship or outage bottlenecks, and rent-extracting silos. At the same time, open-source maintainers and digital creators lack a protocol-level way to distribute encrypted content over a peer-to-peer swarm where anyone can host and share ciphertext, only entitlement holders can decrypt, creators control supply and first-sale pricing to get paid directly, buyers truly own transferable public access rights that creators cannot revoke, and teams can collaborate on revocable private repositories and folders over the same decentralized infrastructure.

## Use Cases

- **`UC-DEVELOPER` (Developer — package dependency resiliency and direct swarm package publishing):** A developer wants to self-host their application's dependencies locally and access any missing dependencies from a distributed swarm so builds continue even when the central package host is unavailable. The same developer also wants to publish their own packages directly to the decentralized swarm and attach a price to the package for anyone who wants to include it.
- **`UC-PUBLISHER` (Publisher — encrypted public and private content distribution and entitlement control):** A publisher encrypts public or private content and publishes it to the decentralized swarm so peers can distribute the ciphertext without reading the plaintext. For public or priced content, the publisher mints as many or as few unrevocable access entitlements as they desire and prices the first sale (or gives entitlements away for free). For private content (such as private git repositories or shared folders), the publisher grants access entitlements to collaborators and revokes an entitlement when a participant's access ends.
- **`UC-HOLDER` (Entitlement Holder / Buyer — independent decryption and secondary transfer):** An entitlement holder or buyer acquires an access entitlement to encrypted content — either by purchasing it or receiving it as a free grant — downloads the encrypted content from the distributed swarm, and decrypts it without relying on a central host or live publisher cooperation. When they no longer need a public-content entitlement (or wish to trade it), they resell or give it away directly to another party for whatever price they agree on, knowing the publisher cannot revoke, reclaim, or block that entitlement.

## User Stories

| ID | User story | Use case |
| --- | --- | --- |
| `US-DEV-SELF-HOST` | As a developer, I self-host my application's package dependencies locally, so that I retain and serve the dependencies my builds rely on without depending on a central host. | `UC-DEVELOPER` |
| `US-DEV-SWARM-FALLBACK` | As a developer, I access missing package dependencies from the distributed swarm, so that I can always install the packages I need even when the central package host is unavailable. | `UC-DEVELOPER` |
| `US-DEV-PAID-PUBLISH` | As a developer, I publish my own packages to the decentralized swarm and attach a price to their access entitlements, so that I am paid when others include my packages. | `UC-DEVELOPER` |
| `US-PUB-ENCRYPTED-SWARM` | As a publisher, I publish encrypted public or private content to the distributed swarm, so that peers can host and distribute the ciphertext while only entitlement holders can decrypt it. | `UC-PUBLISHER` |
| `US-PUB-SUPPLY-PRICING` | As a publisher, I create as many or as few access entitlements as I desire and set their first-sale price (or give them away for free), so that I control supply and compensation for my content. | `UC-PUBLISHER` |
| `US-PUB-PRIVATE-REVOKE` | As a publisher of private content, I grant and revoke access entitlements, so that only currently authorized participants retain access to private repositories or folders. | `UC-PUBLISHER` |
| `US-HOLDER-INDEPENDENT-DECRYPT` | As an entitlement holder, I acquire an access entitlement by purchase or grant and decrypt the encrypted content fetched from the swarm without central-host or live-publisher dependency, so that my access survives host outages and publisher unavailability. | `UC-HOLDER` |
| `US-HOLDER-RESELL-TRANSFER` | As a holder of a public-content access entitlement, I resell or give away my entitlement to another party at any agreed price without publisher revocation or interference, so that my purchased access right behaves as a true transferable asset. | `UC-HOLDER` |

## Outcomes Sought

- **Resilient local and swarm package management with direct paid package publishing (MVP):** Developers self-host dependencies locally, transparently fetch missing dependencies from the encrypted swarm when npm is unavailable, and publish free or priced packages directly to the swarm — reached via a self-installing local Rust daemon, reversible package-manager redirect, content-addressed encrypted swarm storage and transport, and ledger-backed entitlement minting and settlement behind modular family ports.
- **Decentralized encrypted content access with publisher-controlled supply and pricing, unrevocable transferable public entitlements, and revocable private entitlements:** Content decryption requires no threshold key-provisioning network and no live publisher cooperation on reads while enforcing post-quantum cryptographic security — reached via the entitlement cryptography and Layer-1/multi-chain protocol constructions established in [cryptography.md](../research/cryptography.md), [post-quantum-transition.md](../research/post-quantum-transition.md), and [blockchain.md](../research/blockchain.md).
- **Protocol-level extensibility across git repositories, tracked folders, package managers, and general digital content:** The protocol extends beyond npm to private and public git repositories and Dropbox/Box/OneDrive-style tracked folders ([private-projects.md](features/private-projects.md)), additional package managers and repository hosts, and eventually general digital content and social media at the protocol level rather than platform silos — reached via capability-isolated family ports, thin selectable concretes and adapters, and composable container and project records.

## Requirements

| ID | Requirement | Owner's statement |
| --- | --- | --- |
| `CRQ-ENCRYPTED-SWARM` | Encrypted swarm content publication | Anyone can publish encrypted public or private content to the distributed swarm so any peer can store and share ciphertext while only entitlement holders can decrypt plaintext. |
| `CRQ-SUPPLY-AND-PRICING` | Publisher-controlled entitlement supply and pricing | Publishers mint as many or as few access entitlements as they desire and set the first-sale price for each entitlement, including free (`$0.00`) giveaways. |
| `CRQ-PUBLIC-UNREVOCABLE-TRANSFER` | Unrevocable, freely transferable public entitlements | Access entitlements to public content cannot be revoked, reclaimed, or invalidated by the publisher, and holders can resell or give them away to another party at any agreed price. |
| `CRQ-PRIVATE-REVOCABLE` | Revocable private-content entitlements | Access entitlements to private content (such as private repositories and shared folders) are non-transferable and can be granted and revoked by project owners. |
| `CRQ-LOCAL-HOST-SWARM-FALLBACK` | Local package self-hosting and swarm fallback (MVP) | Developers self-host their application package dependencies locally via a zero-friction self-installing daemon and reversible package-manager redirect, and transparently fetch missing packages from the swarm when the central package host is unavailable. |
| `CRQ-DIRECT-PUBLISH-ESCROW` | Direct paid package publishing and First Finder escrow (MVP) | Developers and maintainers publish free or priced packages directly to the swarm, and participants can bootstrap missing public packages via First Finder escrow with later cryptographic claim and authority handover to the upstream maintainer. |
| `CRQ-INDEPENDENT-LOCAL-DECRYPT` | Independent local decryption with no read-path intermediary | Once an entitlement is held, decryption requires no live publisher cooperation and no threshold key-provisioning network, while preserving seekable and incremental piece verification and decryption. |
| `CRQ-PQ-MODULAR-SUITES` | Post-quantum cryptographic readiness and modular suite composition | Cryptographic and external touchpoints compose as replaceable family capabilities under immutable deployment compatibility statements, enforcing post-quantum confidentiality for private and priced content and a clean migration path to a post-quantum chain. |
| `CRQ-PROTOCOL-EXTENSIBILITY` | Multi-surface protocol foundation | The same identities, daemon, encrypted swarm storage, and ledger abstractions extend cleanly from npm packages to git repositories, tracked folders, other package managers and repository hosts, and protocol-level digital and social content. |

## Constraints

- Rust for all core protocol libraries, cryptographic concretes, daemon, CLI, relayer, seed-host, installer, and desktop back end; TypeScript restricted to thin outer editor and CLI bootstrap shells (VS Code extension, `npx` launcher).
- Strict three-ring hexagonal architecture (shared-product and algebraic-capability packages → family port packages → thin concrete and adapter packages wired only at composition roots), satisfying open/closed extension (a new member adds only its package, family identifier spelling, and composition-root match arm) and interface segregation (cohesive traits and explicit narrow `deps`).
- Least authority and resource bounds: every adapter handle is scoped to its holder's declared resources and operations; every process-boundary call and outside-fed buffer enforces explicit configured deadlines, bounded retries with backoff and jitter, and size ceilings, tuned from direct instrumentation measurements.
- Orderly lifecycle, safe concurrency, and totality: composition roots complete DAG fold admission before constructing non-declaration-reading members or performing side effects, and on shutdown stop intake, drain in-flight calls to a configured deadline, dispose members in reverse construction order, and flush instrumentation last; no lock guard is held across an await point; all production integer arithmetic states explicit overflow behavior; all closed-set matches are exhaustive.
- Format evolution, dependency admission, verification, and decision recording: all persisted and wire encodings carry explicit additive versions; third-party dependencies require license compatibility, zero advisories, un-yanked and maintained status, minimal features, and lockfile pinning; every untrusted intake surface has a coverage-guided fuzz target seeded from malformed-encoding generators; non-obvious design choices carry declarative rationale in place.
- No proprietary TEEs or hardware DRM, and no threshold decryption or live key-provisioning network on the read path.

## Preferences, Concessions and Non-Goals

| ID | Topic | Disposition | Owner's statement |
| --- | --- | --- | --- |
| `PCN-ANALOG-HOLE` | Off-protocol plaintext redistribution (analog hole) | Concession / Non-Goal | Once an authorized holder decrypts plaintext, preventing off-protocol redistribution or deleting already-saved local plaintext is outside the protocol's claim; DRM/plaintext-control machinery and proprietary TEEs are non-goals. |
| `PCN-KEY-CUSTODY` | Key custody and forced transfer | Concession / Non-Goal | Key custody is the holder's responsibility, like a physical possession; forced protocol-level seizure or involuntary transfer is a non-goal, while holder-controlled multi-device signing, rotation, and recovery are supported. |
| `PCN-PHASED-CHAIN-ROLLOUT` | Phased chain rollout toward post-quantum settlement | Preference / Concession | Launch initially behind `chain-port` on `Base` (supporting `$0.00` public packages and post-quantum owner-issued private projects per [private-projects.md](features/private-projects.md)), while gating on-chain-settled priced confidential catalogs on a post-quantum verifier / `Chain_PQ` adapter rather than exposing classical pairing secrets to future quantum adversaries. |
| `PCN-PROTOCOL-NOT-PLATFORM` | Protocol substrate rather than centralized platform | Preference / Non-Goal | ChainTorrent is an open decentralized protocol and local/swarm client substrate, not a custodial SaaS platform; git hosting, tracked folders, additional package managers, and future social/media use cases are built as protocol-level adapters rather than centralized platform silos. |
| `PCN-CACHE-ONLY-MODE` | Optional identity-free cache-only mode | Preference | Developers who want local package caching and upstream-registry access without creating an on-chain identity, wallet, or swarm/ledger footprint can install and run in cache-only mode. |
| `PCN-LOCAL-DECRYPTION` | Local algorithmic decryption over network round-trips | Preference | Decryption by an entitlement holder is preferentially an independent local algorithmic operation with minimal network latency and compact swarm-propagated helpers rather than full-sized per-holder payloads. |

## Research Areas

| Area | Outcome without a known method | Gated document |
| --- | --- | --- |
| `cryptography` | Distinct per-holder decryption material per entitlement window over a single common ciphertext without a threshold key-provisioning network or live publisher read-path dependency, with post-quantum confidentiality (settled in [cryptography.md](../research/cryptography.md), [post-quantum-transition.md](../research/post-quantum-transition.md), and [PQ Rederivation Summary Conclusion.md](<../research/PQ Rederivation Summary Conclusion.md>)) | `technical_approach` |
| `blockchain` | Post-quantum native Layer-1 and capability-isolated multi-chain settlement, entitlement-state, account key-custody, and bandwidth-voucher protocol design (settled in [blockchain.md](../research/blockchain.md) and [blockchain-research-notebook.md](../research/blockchain-research-notebook.md)) | `technical_approach` |

## Answers to Document Questions

| Document | Question | Owner's answer |
| --- | --- | --- |
| All chain documents (`docs/planning/*`) | Single-author layout and preserved business-case records | Multi-author is optional and is not used in this project: every chain document lives directly at `docs/planning/<output>` (plus `docs/planning/dependency-map/*.md` for the regenerated dependency map) with no `authors/` subdirectories or `.json` comparison/synthesis artifacts, and `business-case.md`, `business-case-critique.md`, and `business-case-revised.md` are preserved as-is without revision. |
| All chain documents (`docs/planning/*`) | Disposition of `docs/planning/features/private-projects.md` during this planning pass | Focus this planning pass strictly on `docs/planning/concept.md` and the new `docs/agents/standards/best-practices.md` requirements; keep `docs/planning/features/private-projects.md` deferred outside the active MVP planning chain pass. |
| All chain documents (`docs/planning/*`) | Precedence between `docs/planning/concept.md` and existing planning documents | Because `docs/planning/concept.md` was written last in an out-of-order authoring flow unique to this repository, `docs/planning/concept.md` is non-authoritative against the existing planning documents: whenever an existing planning document conflicts with `docs/planning/concept.md`, the existing planning document prevails. |
| `docs/planning/technical-approach.md` and downstream architecture / dependency-map documents | Product-package dependencies on fixed canonical format and wrapper-mechanics packages (`placement.md`) | A product-owning package may depend on a package supplying its fixed canonical format or wrapper mechanics (admitting `canonical-codec`, `boundary-wrappers`, `zeroize`, and `tiny-keccak` inside product packages), provided no plan selects among implementations of it and its vendor types stay private; anything a plan selects stays behind a family and selectable algebraic-capability packages stay below concretes and adapters. |

# References

- [private-projects.md](features/private-projects.md) — private git repository and tracked-folder feature owner record
- [cryptography.md](../research/cryptography.md), [post-quantum-transition.md](../research/post-quantum-transition.md), and [PQ Rederivation Summary Conclusion.md](<../research/PQ Rederivation Summary Conclusion.md>) — settled entitlement cryptography and post-quantum suite specifications
- [blockchain.md](../research/blockchain.md), [network-deferred-requirements.md](../research/network-deferred-requirements.md), and [application-deferred-requirements.md](../research/application-deferred-requirements.md) — settled Layer-1 chain specification and deferred network/application backlogs
- [MVP Scope.md](<../research/MVP Scope.md>), [MVP Application Requirements.md](<../research/MVP Application Requirements.md>), and [MVP Execution Trace.md](<../research/MVP Execution Trace.md>) — MVP boundary, requirement families, and execution state machine
- [index.md](../agents/index.md) and [best-practices.md](../agents/standards/best-practices.md) — repository engineering and architectural governance standards



