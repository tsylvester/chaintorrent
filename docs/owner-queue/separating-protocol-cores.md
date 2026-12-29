# Handoff: separating the protocol cores, host platform, products and development harness

## 1. Purpose

This is input for a research project. The research takes each open question and proposes a compatible, industry-standard practice, with citations and evidence from comparable systems. This handoff describes the problems, the desired end state and some leads. It does not specify a solution.

**How to read it**
- **Owner:** stated by the owner.
- **Verified:** read from the files named.
- **Lead:** an unproven idea to test. Comparables named as leads come from general knowledge and need sources.

**Repos**
- `I:\Coding\ChainTorrent`: content protocol and its first implementation. 
- `I:\Coding\torrentchain`: sibling project. Its file listing showed documents and agent tooling, but no Cargo manifest.
- `I:\Coding\paynless`: where the shared rules, prompts, workflows, scripts and templates are held.

## The projects

- **ChainTorrent** is a distributed, encrypted content protocol. Publishers put encrypted content into a swarm and control access through entitlements (`I:\Coding\ChainTorrent\docs\planning\concept.md`).
- **Its first implementation** is an npm interceptor and mirror. It seeds open source packages into the swarm, keeps a local store shared across a user's projects so that the user never has to redownload a package they've already used, and preferentially serves packages from the swarm when they are populated. When the package is not populated in the swarm, it is taken from npm and added to the swarm so that the next user will find it in the swarm.
- **TorrentChain** is a post-quantum block mesh, intended as ChainTorrent's native chain. It embodies the `Chain_PQ` specified in `blockchain.md` (`I:\Coding\torrentchain\docs\planning\concept.md`).
- **Paynless** supplies the development harness the other projects use. (`I:\Coding\paynless`)
- **Anticipated implementations (Owner):**
  - Paynless: Any repo, by and for any developer. 
  - ChainTorrent and/or TorrentChain: 
    - other Node package managers, and other languages such as Rust and Python
    - GitHub project mirroring
    - Dropbox-style storage and private collaboration
    - social media applications similar to YouTube, Twitter/Bluesky, LinkedIn, Facebook, Instagram and Reddit

  Many will use the same core with a different GUI and UX. 

## Desired end state (Owner)

- ChainTorrent core has no implicit coupling to npm or to its first implementation.
- There are clear lines between protocol core, host platform and products.
- The developer product can add other npm registry heads (pnpm, yarn, bun) as adapters.
- ChainTorrent's `package-host-port` can support Rust, Python and further ecosystems as adapters.
- GitHub can share the developer product's interface once the project and membership model exists within ChainTorrent.
- Parts used by both ChainTorrent and TorrentChain are split out as a shared foundation.
- A shared daemon is extensible. Each implementation adds its own extension, so users install only what their applications need. A social-only user should not be obliged to run an npm registry server to obtain social features, while a developer should not be obliged to run a Dropbox or reddit clone to obtain developer features.
- Each repo owns one thing, publishes versions of it, and consumes published versions of the others. Paynless, the cores and the implementations develop independently and pick up semver changes when published.
- Every project has a released package, its own development material, and a website. Consumers receive only the package.

| Project | Released package | Website, not distributed with it |
|---|---|---|
| Paynless, without its own development paths | yes | yes |
| Shared foundation | yes | yes |
| ChainTorrent core | yes | yes |
| TorrentChain core | yes | yes |
| Each implementation | yes | yes |

**Owner's risk position:** the decoupling must be completed now. The existing rules were intended to prevent this coupling but were not successful. Ergo, the rules themselves (inherited from `Paynless`) either permitted the coupling, or required it, and thus the rules themselves are suspect.

**Owner's daemon concept, explicitly speculative:** ChainTorrent's daemon core (content provider and consumer) is likely to be separate from TorrentChain's (blockchain node and verifier). The owner also favours one extensible daemon per machine. How these ideas fit together is open and subject to existing industry best practices laid against evidence from comparables. 

## Problems and evidence

### ChainTorrent core code is bound to npm

**Verified:**

| Location | Coupling |
|---|---|
| `packages/plan-orchestrator` | Closed 46-family set, including ingest, package host, redirect, resolution and install. See `src/plan_intake/interface_selection.rs:107`, `src/declaration_graph/interface_static.rs:53`, `src/saga_runner/interface_deps.rs:74`, and the 18 irreversible families in `src/completer/interface.rs:90`. Its `Cargo.toml` depends on all of those ports. |
| `packages/settings-catalogue` | npm is the default redirect member and upstream registry (`src/declaration/catalogue_defaults.rs:98-101`). It imports a type from `package-host-port` (`src/admission/interface_values_policies.rs:14`). |
| `packages/install-stage-port` | In `src/declaration/interface_identifiers_core.rs`: only VS Code and npm entry surfaces (191), a Tauri control surface (204), a package-manager redirect checkpoint (256), and npm as the only package manager (392). |
| `packages/package-host-port` | In `src/declaration/interface_identifiers.rs`: npm name limits, SemVer, dist-tags, `package.json` and packuments (20-72), npm-only member and namespace (177, 219), sha512-only integrity (377). |
| `packages/ingest-port` | npm is the only member (`src/declaration/interface_identifiers.rs:136`). It depends on `package-host-port`. |
| `packages/cas-port` | Artifacts are "tarballs", with package-oriented size presets and a 1 GiB ceiling (`src/declaration/interface.rs:53, 343`). |
| `packages/filesystem-port` | Package-manager configuration scope (`src/declaration/interface_identifiers.rs:157`). |
| `packages/operator-escalation-port` | Package-manager redirect capability (`src/declaration/interface.rs:335`). |
| `packages/first-finder-stage-port` | npm wording in documentation and recovery text, and a 1 GiB tarball ceiling. |

**Consequences**
- A new family needs an edit to the shared orchestrator, so another repo cannot add one independently.
- Every application using the orchestrator compiles the package-specific ports. The planned relayer is one (`docs/planning/dependency-map/shells-services-and-release.md`).
- `docs/agents/standards/families/further-family.md` prescribes this central wiring, so the rule is part of the problem.
- `docs/research/MVP Scope.md` calls PyPI, crates.io and others peers behind the same interface. The port as written does not support that.

**Possible starting points**
- A search of `protocol-products` found no npm terms.
- `chain-port` uses bounded text namespaces.
- npm behaviour is already in separate adapters: `adapter-ingest-npm`, `adapter-package-host-npm`, `adapter-redirect-npm`.
- `MVP Scope.md` says npm, pnpm, yarn and bun share one registry namespace, which suggests they differ mainly in client redirection.
- `docs/planning/features/private-projects.md` describes the git front end as using the same adapter pattern, and defines the project and membership model it depends on.

**Significant discrepancy:** `ingest-port` caps upstream tarballs at 512 KiB (`interface_identifiers.rs:9`), while the CAS allows 1 GiB. Any cap, and any description of the content as a tarball, are flaws against ChainTorrent's stated purpose. Reread ChainTorrent's stated purpose under `## The Projects`: How can that purpose as a universal secure distributed content distribution protocol be delivered if content is an obligate tarball with a size cap? If these are obligations *for an implementation*, they are settings for an adapter that the implementation provides, not hard-coded limitations in the protocol core. 

### Rules drift because they are copied

- **Owner:** the rules are held in Paynless, and there is no clean way to keep consumers synchronized.
- **Verified:** ChainTorrent, TorrentChain and Paynless each hold a `docs/agents` tree. A search of ChainTorrent's found no mention of ChainTorrent, TorrentChain or npm, so it appears reusable as is.
- **Verified:** Paynless's `docs` folder also holds its own concept, planning and research, which consumers importing Paynless to help in their own application development, should not receive.
- The harness extends beyond `docs/agents` to templates, prompts, guards and per-tool configuration. Some of it, such as toolchain bindings, worktree settings and owner queues, may be local to each project. Importing Paynless must not overwrite the existing repo toolchain bindings, worktree settings, or other local settings and preferences like .gitignore. 

### Research specs are copied

This is the same synchronization problem, applied to research.

- **Verified:** `cryptography.md`, `blockchain.md` and related notebooks exist under both `docs/research` trees. Their contents were not compared.
- **Verified:** TorrentChain's concept says `cryptography.md` belongs to ChainTorrent, yet has its own research area for keeping `blockchain.md` current. ChainTorrent also cites `blockchain.md` as settled. It needs one owner.

### The cores depend on each other without a shared foundation

- **Verified, at concept level:** ChainTorrent implies an intent, via Chain_PQ, to eventually use TorrentChain as its post-quantum chain. TorrentChain uses ChainTorrent's HashCard method and cryptography, as those methods exist to enable the use of ChainTorrent to register assets and asset entitlements on a blockchain (whether TorrentChain or other).
- If each core consumed the other directly, they could not version independently.

### Packages, development material and websites are not separated

- **Verified:** the ChainTorrent static site is planned as part of `apps/seed-host`.
- **Verified:** the browser demo, `apps/wasm-demo`, is planned for the project site and built from the workspace's own crates.
- Both are described in `shells-services-and-release.md`. `apps/` and `shells/` do not exist yet. Their development was halted when these couplings were located. 

### The daemon, extensions and services have no assigned owner

- **Verified:** `apps/daemon` and `apps/installer` are planned as single composition roots that include npm behaviour (`docs/planning/dependency-map/workflows-and-composition.md`).
- **Verified:** `MVP Scope.md` specifies one daemon instance per machine.
- The relayer, seed host and claim verifier are operated services, neither packages nor websites. The claim verifier may belong to a product, because it attests package maintainership. But how is this extended for future claims? An owner of a song or a video will not have a package associated with that asset. The verification of the claim for package maintainership is distinct from verification of a claim against another asset type, but the existing design binds all assets to a package maintainer proof. 

### One daemon must serve applications built on different core versions

Independent releases mean applications built against different versions can meet on one machine. Compatibility therefore covers the daemon interface, extensions, stored data and network protocol as well as library APIs.

### The cores cannot be redistributed as they stand

- **Verified:** in the root `Cargo.toml`, the workspace sets `publish = false` (126) and patches `halo2curves`, `librqbit` and `tracing-core` to git forks (192-196). The tracing patch is marked temporary.
- Cargo applies patches only from the top-level workspace, so consumers would not inherit those fixes. Confirm this against Cargo's documentation.
- Licensing for redistribution also needs settling. `docs/research/license_model.md` exists but was not reviewed. Development of an applicable license for redistribution is explicitly *not* your scope, as you are not an IP attorney. 

## Research questions and leads

| Question | Leads and possible comparables |
|---|---|
| **Layer boundaries:** what belongs to foundation, protocol core, host platform and product? | Classify every package by who needs it. Compare at least libp2p, IPFS and Polkadot SDK. |
| **Open composition:** how can other repos add families while keeping exhaustive matching and refusal of unknown members? | A generic plan engine, with each application owning its closed family list. Compare plugin registries and Rust framework composition. |
| **Package ecosystem model:** what is common across npm, Cargo, PyPI and git hosting? | Separate registry protocol, client redirection, naming, versioning and integrity. Compare Pulp, Artifactory, Nexus and Package URL. |
| **Neutral artifacts:** what names and limits suit packages, files and media? | Product-chosen limits within a core maximum. Compare OCI registries and IPFS. |
| **Installation and settings:** what is common, and what does each product add? | A neutral base install, with extensions contributing steps, consent items and settings. |
| **Daemon topology:** one daemon, or separate content and chain daemons, and how do they relate? | Compare Ethereum's separate execution and consensus clients, and Docker with containerd. |
| **Extension model:** how are extensions installed, isolated, authorized, updated and removed? | Compare separate processes, WebAssembly and compiled-in modules, including VS Code and Terraform providers. The workspace forbids `unsafe` code, and keys need protection. |
| **Version compatibility:** what does each version number promise, and how do mixed versions coexist? | Version negotiation and support windows. Compare Docker's API and Kubernetes. |
| **Shared foundation:** what do both cores need? | Candidates: cryptography, HashCard, canonical formats and their specs. Compare RustCrypto and multiformats. |
| **Harness distribution:** how do consumers receive versioned rules and tooling, keep local settings and avoid editing shared content? | Compare registry packages, git submodules or subtrees, and template updaters such as Copier. |
| **Specification ownership:** how are shared specs owned, versioned and cited across repos? | Compare IETF RFCs, Ethereum EIPs and versioned specification repos. |
| **Repo and release structure:** how are package, development material and website kept apart, and which need separate repos? | Package allowlists, and sites that consume released packages like any outside user. |
| **Redistribution:** how should forks, registries and licences be handled? | Upstream the fixes, or publish renamed forks. |
| **Service ownership:** who owns the relayer, seed host and claim verifier? | Assign by which layer needs each one. |
| **Transition:** in what order can the separation happen without deepening the coupling? | Consider which planned work, especially the relayer, daemon, installer and shells, would build on the current edges. Whether to hold it is the owner's decision. |

## Constraints on the answers

- Paynless is a development dependency, while the cores are product dependencies. A repo should not inherit its Paynless version through a core.
- Core-to-product dependencies are not allowed, and neither are cycles between projects.
- Existing standards still apply unless the research shows one must change: ports and adapters, least authority, closed-set matching, versioned formats and dependency admission, among others. The list is not exhaustive, the existing rules have many standards you can review. Start with `docs/agents/index.md`, `docs/agents/standards/structure/boundaries/placement.md` and `docs/agents/standards/families/`.
- Any rule change belongs in Paynless, not in one consumer's copy.
- Follow `docs/agents/standards/planning/research.md` and `docs/templates/research/`. Keep the owner's statements distinct from the leads here.

## What a complete result provides

- An answer to each question, with citations, comparables, rejected alternatives and remaining risks.
- An ownership map covering every existing package, planned application, service, specification and harness component.
- A dependency diagram of the projects, with no cycles.
- A definition of what each project releases, and what its version promises.
- Checks that would prove the end state, such as building the core with no product code present, adding an ecosystem without editing the core, and consuming each package from outside its repo.