<!-- Template: parenthesis_technical_requirements.md -->
# Index

The gating technical requirements for the ChainTorrent MVP and its reconciled post-quantum transition (`Log 57`). New material owned by this document: the complete subsystem register, the process and contract API surfaces, the on-chain and local database schemas, the proposed workspace file tree realizing the repository's element rules ([docs/agents](../agents/)), the delta summary, and the iteration notes. Every other section states the position reached in an ancestor or peer document and cites it rather than repeating it.

- Executive Summary
- Subsystems
- APIs
- Database Schemas
- Proposed File Tree
- Architecture Overview
- Delta Summary
- Iteration Notes
- Feature Scope
- Feasibility Insights
- Non-Functional Alignment
- Outcome Alignment, North Star Metric, Primary KPIs, Guardrails, Measurement Plan
- Architecture Summary, Architecture, Services, Components, Data Flows, Interfaces, Integration Points, Dependency Resolution
- Security Measures, Observability Strategy, Scalability Plan, Resilience Strategy
- Frontend Stack, Backend Stack, Data Platform, DevOps Tooling, Security Tooling, Shared Libraries, Third Party Services

Sources: [post-quantum-transition.md](../research/post-quantum-transition.md), [cryptography.md](../research/cryptography.md), [MVP Scope](../research/MVP%20Scope.md), [MVP Application Requirements](../research/MVP%20Application%20Requirements.md), [MVP Execution Trace](../research/MVP%20Execution%20Trace.md), [cryptography-critical-path.md](../research/cryptography-critical-path.md), [cryptography-pq-credential-kem-derivation.md](../research/cryptography-pq-credential-kem-derivation.md), [docs/agents](../agents/), and the completed planning set: [feature spec](feature-spec.md), [technical approach](technical-approach.md), [technical feasibility](technical-feasibility.md), [non-functional review](non-functional-requirements.md), [risk register](risk-register.md), [success metrics](success-metrics.md), [product requirements](product-requirements.md), [system architecture](system-architecture.md), and [tech stack](tech-stack.md).

# Executive Summary

The system is a Rust protocol client and its supporting services across a two-stage chain rollout (`Base → Chain_PQ`). A single machine-level daemon serves npm's registry protocol from whichever of a 64-byte `CT-MERKLE-512-4K-V1` plaintext CAS, a peer swarm, or the upstream registry delivers within the source deadline — never slower than the registry alone by more than the hedge delay — while registering batched sponsored grant requests and prefetching ciphertext in the background so a first run leaves the machine independent (`AS-29`).

Every decryption attempt is authorized locally from a fresh 2-of-3 quorum view of consensus state (`XA-06`, `ct_getProof`, and `receipts_root_64B` event proofs `BS30`) and decrypted with a native credential delivered inside settlement. Every external touchpoint is a capability-only adapter family crate with private concretes and `<Family>CollaboratorSet` visitor bundles (`composition.md`, `families.md`).

Stage 1 deploys `contracts/evm` (Solidity on `Base`) strictly for `$0.00` already-public plaintext plus the public open-source project dogfood package (`LC-03`, `S23`), storing Day-1 `bytes64` `pq_key_commitment` (`ML-DSA-87`) anchors; Stage 2 deploys `contracts/pq` on first-party **`Chain_PQ`** (`theQRL/go-qrl` `QRVM` / `Hyperion` + PQ stdlib with V2+ `WASM`/multi-VM seams: `64 B` addresses, `512`-bit words, `0x03` `ML-DSA-87`/`65` at `125k` gas, `CSHAKE256_512`, `0x08`–`0x0E` & conjunctive `0x10`–`0x19`, `1.5 MiB` `txMaxSize`, `65,536 B` `MaxCodeSize`, ~2 s BFT, native sponsorship), importing live state at `HARD` `B_freeze` and unlocking confidential paid catalogs in publisher-named `IPaymentAssetAdapter` assets (`BS28`).

What must function across families: clean-machine onboarding on Windows, macOS, and Linux via VS Code extension or `npx chaintorrent` (`SI-01`–`SI-20`, including zero-chain-footprint cache-only mode); hedged package serving over an atomic `CT-MERKLE-512-4K-V1` CAS (`PR-01`–`PR-12`); fail-closed compatibility-statement admission (`IC-05`, `IC-09`) and 2-of-3 quorum per-attempt authorization (`EC-01`–`EC-08`); non-blocking First Finder bootstrap and state-locked race resolution (`FF-01`–`FF-09`); and persistent swarm seeding and Merkle custody challenges (`SW-01`–`SW-08`).

Equally required: verified mint, grant, and sale credential delivery (`CD-01`–`CD-08`, `LC-01`–`LC-13`, `X33` explicit nonces); `root`-confined `holder_seed` custody with `Q17g` hedged `ML-KEM-1024` reader pairing (`IW-01`–`IW-07`); `CT-CLAIM-VOUCHER-V1` publishing and claims (`PC-01`–`PC-07`); budgeted sponsorship, `XA-11` TLS 1.3 (`0x11ED`/`0x11EC`), and secret-free telemetry (`RO-01`–`RO-08`); and clean-machine acceptance (`AS-01`–`AS-30`).

# Subsystems

The [system architecture](system-architecture.md) breaks the daemon into its subsystems with responsibilities, ownership, and defining rows. This register lists every subsystem across all deployables, the ring it lives in, and the crate that will hold it under the proposed tree. An adapter row names the family, what its factory owns, and its concretes; the crate is the factory and the concretes are private modules beneath it.

| Subsystem | Deployable | Ring | Crate | Defined by |
| --- | --- | --- | --- | --- |
| Domain types & 64-byte root/digest/suite identifiers implemented by `domain` itself | all | Protocol and domain | `crates/domain` | Composition Boundary |
| Non-formattable, non-serializable `zeroize`-on-drop secret wrapper | all | Protocol and domain | `crates/domain` | CR-07, IW-04 |
| Encoding family: `IEncoderAdapter`, `IDecoderAdapter`, versioned encoding identifier, format-free encoding and canonical-field contracts (carrying credential, key, and envelope field sequences across decoupled families), type-name table, and upstream descriptions (`root` first); `encoding/abi` over `alloy` EVM ABI and 64-byte-word `QRVM` ABI | all | Adapter | `adapters/encoding` | CR-03, CR-04, CR-09 |
| Randomness family: byte-filling CSPRNG interface, member identifier, and no-settings admission; `random/os` over `rand_core`/`getrandom` | all | Adapter | `adapters/random` | CR-05 |
| Package host family: `IPackageHostAdapter`, package-namespace identifier, and evidence-checked name-to-root alias lookup; `package-host/npm` serving local registry responses and assembling packuments from alias records and decrypted tarballs with zero metadata store | daemon | Adapter | `adapters/package-host` | PR-01, PR-02, PR-09 |
| IPC family: authenticated transport interface, length-prefixed framing, principal capability rules, and `XA-02` local-presence dispatch server; `ipc/unix_socket` and `ipc/named_pipe` | daemon | Adapter | `adapters/ipc` | XA-02, RO-05 |
| Resolution orchestrator (`resolve`), grant-request job (`request`), prefetch job (`prefetch`), and independence status (`health`) | daemon | Workflow | `crates/workflows` | PR-03, PR-06 to PR-12, LC-03, LC-12 |
| Plaintext CAS family: tarball store interface (commit, serve, pin, quota, eviction, reuse metrics); `cas/filesystem` keyed universally by 64-byte `CT-MERKLE-512-4K-V1` `asset_root` | daemon | Adapter | `adapters/cas` | PR-04 to PR-06 |
| Deployment gate (`gate`) and sidecar layer (`sidecar`: `DerivationContext`, Option H1 `KMAC256` / legacy `BLAKE3` piece-group key wrap/unwrap, multi-set sidecars, validation ordering) | daemon, harness | Workflow | `crates/workflows` | EC-01, CR-06, CR-11, FF-04 |
| Swarm transport family: `ISwarmTransportAdapter`, locator and engine-capability value identifiers; `transport/rqbit` over embedded `librqbit` soft-fork (`MerkleStreamNative` reserved for V2) | daemon, seed host | Adapter | `adapters/transport` | SW-01, SW-06, EC-02 |
| Peer discovery family: `IPeerDiscoveryAdapter`, `admit_peers`, `locator_of`, and concurrent non-authoritative `aggregate`; `discovery/dht`, `pex`, `tracker`, `local`, `seeder_map` | daemon, seed host | Adapter | `adapters/discovery` | SW-02 |
| Seed host family: `ISeedHostAdapter` and holding-kind (`obligated` / `voluntary`) declarations; `seed-host/owned` root-keyed ciphertext store and `seed-host/rqbit` HTTP API delegated store verified by random streaming Merkle challenges | daemon, seed host | Adapter | `adapters/seed-host` | SW-03 to SW-05, SW-07 |
| Storage engine family: transactional key-value store with tables and checkpoints; `storage/redb` | daemon, installer, relayer, verifier | Adapter | `adapters/storage` | XA-03, IC-04, PR-04, SW-05 |
| Chain forms & chain families: see [chain family ownership](#chain-family-ownership) (`chain-forms/evm` & `chain-forms/pq`; `chain/base` & `chain/pq` with 2-of-3 `quorum_view`) | daemon, relayer, verifier, harness | Adapter | `adapters/chain-forms`, `adapters/chain` | CR-09, LC-04, LC-06, XA-06, CD-04 |
| Submission family: signed-intent submission interface and sponsorship-path identifier; `submission/self_funded`, `submission/paymaster`, `submission/relayer` (depending on zero `apps/relayer` modules) | daemon, relayer | Adapter | `adapters/submission` | LC-13, RO-01 |
| Custody family: `IKeyCustodyAdapter`, versioned capabilities, device-role (`root`, `reader`), `holder_seed`, `device_key`, `Q17g` pairing, and `upgrade`; `custody/local_keystore` over `keyring` | daemon | Adapter | `adapters/custody` | IW-02, IW-04, IW-05 |
| Wallet family: signing-only external wallet interface; `wallet/eip1193` and `wallet/walletconnect` (`eip155` on `Base`; `CAIP-2` `chainpq:<chain_id>` `ct_signIntent` on `Chain_PQ`, `BS32`) | daemon | Adapter | `adapters/wallet` | IW-07 |
| Identity family: `IIdentityAdapter` and `W3C CID v1.0` / `RFC 9964` `AKP` + `ChainTorrentModuleLweEnvelopeKey2026` `bytes64` JCS `DID Document` schema; `identity/publisher_authority`, `identity/escrow` | daemon | Adapter | `adapters/identity` | IW-01, IW-03, PC-01, PC-02 |
| Payment family: `IPaymentAssetAdapter` and `CAIP-19`-mapped `bytes64` `payment_asset_id`; `payment/native` (`Base`/Era-2) and `payment/contract_asset` (tokenless Era-1 `Chain_PQ` publisher-named `token_xyz`, `BS28`) | daemon | Adapter | `adapters/payment` | LC-05, LC-10, RO-02 |
| Identity, acquisition, credential, attempt, decrypt, interval-end, First Finder, publisher, grant, claim, job, compose, config, settings, and install workflows | daemon, installer | Workflow | `crates/workflows` | SI, IC, EC, FF, CD, PC, XA |
| Telemetry family: secret-free metric/trace exporter and `tracing` correlation; `telemetry/local_metrics` and `telemetry/opentelemetry` | all | Adapter | `adapters/telemetry` | RO-03 to RO-08 |
| Service lifecycle (`lock`, `systemd`, `launchd`, `windows_service`, `scheduled_task`), platform paths (`linux`, `macos`, `windows`), artifact verifier (`sigstore`, `authenticode`, `apple_notarization`), and redirect (`npm`) families | daemon, installer | Adapter | `adapters/lifecycle`, `platform-paths`, `artifact-verifier`, `redirect` | SI-04 to SI-07, IC-02, IC-03, IC-06, ST-02 |
| Payload cipher family: `IPayloadCipherAdapter` and counter/extent declarations; `cipher/aes_ctr` (`AES-256-CTR`, `64`-bit IV ‖ `64`-bit counter) | daemon, harness, site demo | Adapter | `adapters/cipher` | CR-01 |
| Hashing family: verified-streaming Merkle interface, 64-byte root type, outboard, slice verification, storage challenges, raw `bytes64` digests, and `SHAKE256` XOF; **`hashing/ct_merkle_512_4k`** (`CT-MERKLE-512-4K-V1`, universal for `Public` `asset_root` & CAS under Option C1) and legacy `hashing/blake3_bao` | daemon, harness, site demo | Adapter | `adapters/hashing` | CR-02, CR-11, PR-02 |
| KDF family: domain-separated KDF/PRF interface and context types; **`kdf/kmac256`** (`NIST SP 800-185` Option H1 default) and legacy `kdf/blake3_keyed` | daemon, harness | Adapter | `adapters/kdf` | CR-05, CR-11 |
| Pairing family (**subset-only collaborator** of pairing-based concretes): `IPairingAdapter`, `IPairingReference`, curve/verifier-form/target-group-encoding identifiers; `bls12_381_arkworks`, `bls12_381_halo2curves`, `bn254_arkworks`, `bn254_halo2curves` (`CR-10` exact `(p^12 - 1)/r` & CFRG vectors) | harness, daemon | Adapter | `adapters/pairing` | CR-10 |
| Hash-to-scalar family (**subset-only collaborator** of pairing-based concretes): maps domain-tagged bytes into the scalar field its `params` name; `hash-to-scalar/keccak256` | harness, daemon | Adapter | `adapters/hash-to-scalar` | CR-08, CR-10 |
| Credential KEM family: capability-only `ICredentialKemAdapter`, `credential-form` and `identity-scope` value identifiers, and `KemCollaboratorSet` (`None`, `PairingAndHashToScalar`, `LatticeXof`); **`kem/c12_mp`** (`[MP12]` `Module-LWE` asset scope `Alternative B` primary PQ target) and `kem/bb1_depth_one` (`Base` & optional `Alternative D` `KMAC256` combiner) | daemon, harness, site demo | Adapter | `adapters/kem` | CR-08, CD-08 |
| Envelope family: capability-only `IKeyAgreementAdapter` over canonical field sequences, `envelope-algebra` identifier, and `EnvelopeCollaboratorSet` (`None`, `Pairing`, `Lattice`); **`envelope/mlwe_envelope`** (`(seed_B, t_B)` + `0x09` `T1` PoP + stream mask), `envelope/pairing_elgamal`, and `envelope/ml_kem_pairwise` (`Q17g` `ML-KEM-1024` / `0x0051`) | daemon, harness | Adapter | `adapters/envelope` | CR-04, IW-05 |
| Delivery proof family: capability-only `IDeliveryProofAdapter` over canonical field sequences and secret-typed witness descriptions, `delivery-statement-version` identifier, and `DeliveryProofCollaboratorSet` (`None`, `Pairing`, `Lattice`); **`proof/lnp22_ve`** (`E77` exact `c_bar = 1` + `E84` 512-bit round-chained QROM FS, 1-step unchained `E_n`) and `proof/schnorr_fs` (`E_o`-chained) | daemon, harness | Adapter | `adapters/proof` | CR-09, CD-01 to CD-03 |
| Signature family: `ISignatureAdapter` with `SignatureCollaboratorSet` (`None` deterministic, `RandomSource` hedged) and `scheme_id: uint16`; **`signature/ml_dsa_87`** (Category 5 primary target), `signature/ml_dsa_65` (Category 3 floor), `signature/composite_mldsa_p384` (`RFC 10073` `.49`/`.46` floor), `signature/ed25519`, and `signature/secp256k1` (`Base` chain layer) | daemon, verifier, relayer | Adapter | `adapters/signature` | CR-03 |
| Ingest (`ingest/npm`), publisher-proof (`provenance`, `maintainer_oauth`), and claim-verifier client (`claim-verifier/attestor` emitting `CT-CLAIM-VOUCHER-V1`) families | daemon, verifier | Adapter | `adapters/ingest`, `publisher-proof`, `claim-verifier` | FF-01, PC-02 to PC-07 |
| Relayer (`apps/relayer` + `bundler` family), claim verifier (`apps/claim-verifier`), validation harness (`apps/harness-crypto`), and demonstration harness (`apps/harness-demo`) | services & harnesses | App | `apps/*` | RO-01, PC-04, CD-07, XA-07, XA-11 |
| Two-stage contract suites: Stage 1 `contracts/evm` (Solidity/Foundry on `Base` `$0.00` public plaintext + Day-1 `bytes64` `pq_key_commitment` anchors) and Stage 2 `contracts/pq` (`theQRL/go-qrl` `QRVM` / Hyperion + PQ stdlib with `CSHAKE256_512`, `0x03` `ML-DSA-87`/`65`, `0x08`–`0x0E`, conjunctive `0x10`–`0x19`, `receipts_root_64B`, and `B_freeze` snapshot importer) | chain | Contracts | `contracts/evm`, `contracts/pq` | LC-01 to LC-13, CD-03, PC-02 |
| Daemon (`apps/daemon`), installer (`apps/installer`), CLI (`apps/cli`), Tauri 2 desktop (`apps/desktop`), VS Code extension (`shells/vscode-extension`), npm bootstrap (`shells/npm-bootstrap`), and site + WASM demo (`site`, `apps/wasm-demo`) | user & web surfaces | App / Shell | `apps/*`, `shells/*`, `site` | SI-01, SI-02, SI-16, IC-08, XA-11 |

#### Chain family ownership

- `adapters/chain-forms` owns `IChainForms` (`identity`, `entitlement`, `interval`, `chain_id`, block/`txid` reference, and `signed_intent` forms over `encoding`'s canonical-field contract), no-settings selection admission, declaration lookup, composition admission, and `chain-forms/factory` over a borrowed encoder.
- `chain-forms/evm` implements `20 B` (`bytes20`) EVM address derivation, `32 B` block/`txid` hashes, and EIP-712 signed intents on `Base`, while **`chain-forms/pq`** implements native `64 B` (`bytes64`) address derivation, `64 B` `cSHAKE256-512` block/`txid` hashes, and `ML-DSA-87` signed intents (`CAIP-2` `chainpq:<chain_id>` compatible, `BS32`) on `Chain_PQ` (`LC04`, `X32`); both consume `signature`'s exported `scheme_id: uint16` with zero signature-crate dependencies and precede `adapters/proof`.
- `adapters/chain` owns `ISettlementAdapter`, `IEntitlementStateAdapter`, `AttemptContext` (consuming `domain/handshake_key_commitment` `bytes64`), forms-associated `SettlementReference` and `RecoveredEnvelope` hashes, `ct_getProof` and `receipts_root_64B`-verified `ct_getEvents` hooks (`BS23`, `BS30`), estimated-fee descriptions, the family-owned 2-of-3 `quorum_view` (`XA-06`), settings-carrying selection admission, forms-binding composition admission, and `chain/factory`.
- `chain/base` (with `chain/base/settings`) binds `contracts/evm` on `Base` (`INCLUDED`, `SOFT`, `HARD`, `SETTLED`, Day-1 `pq_key_commitment` anchors), and **`chain/pq`** (with `chain/pq/settings`) binds `contracts/pq` on first-party `Chain_PQ` (`theQRL/go-qrl` `QRVM`, ~2 s BFT finality, `B_freeze` snapshot state), both preceding `apps/harness-crypto`'s verifier clients.

#### Validation harness ownership

- `apps/harness-crypto` owns `delivery` (`mint` and `transfer` over capability-only `kem`, `envelope`, and `proof` surfaces), `benchmark` and `measure` (timing `prove_mint`, `prove_transfer`, `verify`, and `decapsulate` and sizing capsules, envelopes, and proofs across declared classical and post-quantum `c12_mp` + `mlwe_envelope` + `lnp22_ve` suites), `report`, `config`, `run`, `output`, and `main`.
- Its `generate` family (`solidity` for `contracts/evm` and **`qrvm`** for `contracts/pq`) emits ABI-encoded vector files and constants, and its `verifier` family (`evm` over `alloy` against `anvil`/`Base` Sepolia; **`qrvm`** against `Chain_PQ` `0x09`/`0x0A` `ctMlwePopVerify`/`ctMlweDeliverVerify`) measures verification cost and bit-for-bit parity.
- `run` completes selection and composition admission across all families before any side effect, routing subset-only collaborators (`pairing`, `hash-to-scalar`, `random`, sponge/XOF) per cell strictly by `declaration.collaborators` rather than invoking `pairing` unconditionally.

## Settings service and catalogue

Every user-configurable value is declared once in a single catalogue (`ST-01`–`ST-08`), stored in the configuration registry with its default, override, and scope preserved as typed identifiers, admitted through its owning family's settings admission and the composition resolver (`IC-05`) before taking effect, backed up and restorable (`ST-04`), and exposed identically across the CLI, Tauri 2 desktop, VS Code extension, and IPC (`ST-05`).

The installer binary supplies catalogue defaults to the installation coordinator, which presents path and `SI-20` consent items at onboarding. The daemon composition authors the complete catalogue after every module whose settings it carries, passing settings strictly as typed `params` from the composition root (and supplying none to `chain-forms`).

**Rules that apply to every setting.**

- **Nothing protocol-fixed is a setting.** A value the deployment's hash-card fixes, the piece-group size, the IV, `τ_soft`, `τ_wallet`, `minSettlementTier`, the suite, is read from the record as the identifier the deployment declares and never from configuration. A client may apply a *stricter* local policy where the specification says a limit is conforming-client policy, never a looser one.
- **Scope is declared.** The catalogue owns the setting-scope identifier, one canonical spelling per member: machine, identity, or project. Machine settings need local presence and a control principal; identity settings follow the identity across its admitted devices; project settings live with the package-manager redirect scope.
- **Presence-required settings are marked.** A setting that names a chain, relayer, discovery, or wallet endpoint, the custody member, the redirect scope or the package managers redirected, the upstream registry URL, update verification, or the request and prefetch consent items requires local presence whatever its scope, and the catalogue marks it, each adapter and endpoint selection carried as its owning family's member or value identifier.
- **Paths are repointable.** Every store root is a setting with a platform default; changing one is a durable job that migrates contents, is checkpointed and reversible, and refuses to point two stores at one location. Nothing in this document is a fixed path; every path shown is the default.
- **Validation before effect.** A change is validated against the catalogue's constraints and, where it touches an adapter, admitted through the owning family's settings admission and the composition resolver's composition admission before it takes effect; an invalid value or an incompatible composition is refused as a typed error carrying the reason, with no side effect.
- **Restart requirements are declared.** A setting states its apply mode — live, next job, or after daemon restart — as the catalogue's apply-mode identifier with one canonical spelling per member, and the surface says so.
- **Secrets are never settings.** A setting may reference custody; it never holds a key, a seed, or a credential.
- **Export and import** produce a versioned document without secrets, for backup and for a second machine, subject to the same validation on import, the identifiers rendered to their canonical spellings only at that document boundary.
- **Every change is traced**: surface, principal, old and new value preserved as their typed identifiers in the consent trace and diagnostics and rendered to canonical spellings only at the output boundary, so a rerouted toolchain is always explainable.

**Catalogue, by category.** Columns: setting, default, scope, applies, MVP exposure. Scope, applies, and exposure are the catalogue's own closed-set identifiers, each with one canonical spelling per member; adapter, endpoint, holding-policy, network-profile, device-role, wallet-provider, telemetry-level, and consent-item values are carried as their owning families' member or value identifiers, the table rendering their canonical spellings. "Exposed" means visible and editable in the MVP surfaces; "mechanism only" means declared and stored but shown only under advanced or diagnostics, so it exists to be exposed later.

| Category | Setting | Default | Scope | Applies | MVP |
| --- | --- | --- | --- | --- | --- |
| Paths | Configuration directory | Platform application-config directory | Machine | Restart | Exposed at install |
| Paths | Plaintext CAS root | Platform application-data directory, `cas` | Machine | Migration job | Exposed at install and settings |
| Paths | Ciphertext store root, owned mode | Platform application-data directory, `swarm` | Machine | Migration job | Exposed at install and settings |
| Paths | Job store, logs and metrics, temporary directory | Platform defaults under the data directory | Machine | Restart | Exposed |
| Storage | Plaintext CAS quota | Unbounded | Machine | Live | Exposed |
| Storage | Ciphertext store capacity | Unbounded | Machine | Live | Exposed |
| Storage | Pin artifacts a live project resolved; warn before evicting anything not re-authorizable | On; on | Machine | Live | Exposed |
| Storage | Voluntary holdings policy as the seed-host family's holding-kind identifier: keep own closure, keep everything fetched, keep nothing beyond obligation | Keep own closure | Identity | Live | Exposed |
| Storage | Prefetch ciphertext while grant requests are pending, a consent item under the catalogue's consent-item identifier | On | Identity | Live | Exposed at install and settings, as a consent item; presence-required |
| Chain | Automatic grant requests for every unheld ledger-known asset, a consent item under the catalogue's consent-item identifier | On | Identity | Live | Exposed at install and settings, as a consent item; presence-required |
| Chain | Cache-only mode: no chain identity, no request, no prefetch | Off | Machine | Restart | Exposed at install and settings |
| Package host | Hedge delay per source, after which the next source starts in parallel; source deadline; bounded wait for a grant when upstream is unavailable | Shipped defaults, tuned from telemetry | Machine | Live | Exposed under advanced |
| Seeding | Upload bandwidth limit; download bandwidth limit | Unlimited; unlimited | Machine | Live | Exposed |
| Seeding | Idle CPU limit; schedule windows; pause on battery; pause on metered connection | None; none; on; on | Machine | Live | Exposed |
| Seeding | Listening port and interface; port mapping | Random; all; on | Machine | Restart | Exposed |
| Seeding | Seed host member through the seed-host family's member identifier, owned or rqbit, and the rqbit application's endpoint | Owned | Machine | Restart | Exposed; presence-required |
| Seeding | Per-object seed or do not seed; obligated holdings visible and not evictable | Seed all held | Identity | Live | Exposed |
| Network | Transport members enabled through the transport family's member identifier | BitTorrent, the only real declared MVP member | Machine | Restart | Mechanism only until a second transport exists |
| Network | Discovery members enabled through the discovery family's member identifier — DHT, tracker, PEX, local, on-chain seeder map, an absent list meaning the real declared set; tracker URLs | All; project tracker | Machine | Restart | Exposed; presence-required |
| Network | Peer connection limits; encryption requirement for compatibility peers | Adapter defaults | Machine | Live | Mechanism only |
| Chain | Network profile as the chain family's network identifier: `Base` mainnet (`$0.00` public stage), `Base` Sepolia, local `Anvil`, `Chain_PQ` mainnet/testnet/devnet | `Base` mainnet (Stage 1) / `Chain_PQ` (Stage 2) | Machine | Restart | Exposed under advanced; presence-required |
| Chain | RPC endpoints, at least three, two of which must agree at a common reference; archive endpoint for envelope recovery; prefer own node | Three providers; provider; off | Machine | Live | Exposed; presence-required |
| Chain | Contract addresses per network-profile identifier | From the release's deployment record | Machine | Restart | Mechanism only |
| Chain | Relayer endpoint | Project relayer | Machine | Live | Exposed under advanced; presence-required |
| Chain | Stricter local settlement policy: read no earlier than a tier above the deployment's declared settlement-tier identifier | Off | Identity | Live | Mechanism only |
| Package host | Loopback port; redirect scope as the redirect family's redirect-scope identifier: user, project, workspace; package managers redirected; upstream registry URL for fallback; scoped or private registries passed through untouched | Random fixed at install; user; npm; npm; passthrough | Machine and project | Restart for port, live for scope | Exposed at install and settings; presence-required |
| Package host | Upstream fallback allowed; First Finder bootstrap allowed | On; on | Identity | Live | Exposed |
| Identity | Custody member through the custody family's member identifier; this device's role through the custody family's device-role identifier | Local keystore; root on the installing device, reader on a paired device | Machine | Restart | Exposed; presence-required |
| Identity | Pair a new device; admit, re-scope, or revoke a device's signer | — | Identity | Live | Exposed on a root; presence-required |
| Identity | External wallet provider through the wallet family's member identifier: none, EIP-1193 provider, WalletConnect | None | Identity | Live | Exposed; presence-required |
| Identity | Recovery method the admitted custody member's declaration provides | Admitted member's declaration | Identity | Live | Exposed |
| Publisher | Issuance policy: available for sale, price, limits, per-request approval (`$0.00` public-plaintext restriction enforced on Stage 1 `Base`, `LC-03`) | Not available | Identity | Live | Mechanism only; the dogfood publisher uses it |
| Publisher | Publisher seed custody and proof-class preference through the publisher-proof family's proof-class identifier | Custody member; strongest declared proof class | Identity | Live | Mechanism only |
| Privacy | Prefer own-node state reads; telemetry level through the telemetry family's level identifier: off, local only, export | Off; local only | Identity | Live | Exposed |
| Privacy | Show first-run disclosure again | — | Machine | — | Exposed |
| Updates | Update channel; automatic update; artifact verification policy through the artifact-verifier family's scheme identifier | Stable; on; required | Machine | Live | Exposed; presence-required |
| Consent | Account-link step, a consent item under the catalogue's consent-item identifier | Unavailable in the MVP | Identity | — | Shown, not editable |
| Diagnostics | Log level; trace export target through the telemetry family's export-target value identifier; metrics retention | Info; none; admitted member's declaration | Machine | Live | Exposed |
| Advanced | Attempt worker pool size; decryption pool size; job concurrency; backoff ceilings per adapter member; IPC socket path | Adapter defaults | Machine | Restart | Mechanism only |

Settings the specification forbids the client from offering (`ST-08`, `X33`, `XA-11`): anything that skips the per-attempt state view, weakens a freshness bound below the deployment's, persists decrypt-capable material, disables destruction at `HARD`, serves ciphertext-derived plaintext before verification, enables classical-only ECDHE or `KyberDraft` on `XA-11` endpoints, or keys replay protection on signature bytes (`X33`). These are not "advanced"; they do not exist.

# APIs

Five API surfaces exist. The specification fixes the adapter interface signatures, reproduced in the system architecture's Interfaces section; this section covers the surfaces that cross a process or network boundary.

**Package host, npm registry protocol, served by the daemon on a loopback port.** The request's package name is admitted into the package-host family's namespace identifier at the request boundary, unknown text refused by a typed error carrying it, and the identifier preserved through the alias records the response is assembled from. `GET /{package}` returns the packument assembled from the npm adapter's alias records on the ledger, the decrypted tarballs' own `package.json`, and each entry's signed statement, with no local metadata store and no capture at upstream resolution; every ingested version the client can decrypt is listed, so the packument is complete with upstream unavailable, and dist-tags, the source's mutable state, are served best effort.

`dist.tarball` URLs stay on the canonical registry host so a committed lockfile carries no machine-specific port and stays portable; npm's registry-host replacement maps them to the local host, where `GET /{package}/-/{name}-{version}.tgz` returns the exact upstream bytes from the CAS after resolution. `GET /-/ping` serves readiness, with no write endpoints (publishing goes through the CLI). Responses carry the upstream integrity value so npm's own verification passes unchanged after the daemon verifies the bytes against the attested digest and 64-byte `CT-MERKLE-512-4K-V1` `asset_root`. During an outage every ingested version the client can decrypt resolves from ledger and swarm alone, semver ranges included, with dist-tags marked best effort (`PR-09`).

**Daemon IPC, authenticated, local-only (`XA-02`).** A control principal is the installing user (verified via OS peer credentials or a user-only per-installation token file), while a package caller is any local loopback caller. Request classes owned by `apps/daemon`:
- *Any caller:* `package.resolve`, `package.status`.
- *Control principal:* `status.health`, `status.jobs`, `status.archive`, `status.footprint`, `status.independence`, `status.diagnostics`, `settings.schema`, `settings.get`, `settings.export` (secret-free), `job.repair`, and `settings.set` / `settings.reset` on non-presence-required identity/project settings.
- *Control principal + interactive `XA-02` local presence:* `settings.set` / `settings.reset` on machine-scoped or presence-required settings, `settings.import`, `job.cancel`, `identity.create`, `identity.import`, `identity.rotatePqCommitment` (`ML-DSA-87` calldata signature), `identity.registerEnvelopeKeys`, `identity.connectWallet`, `identity.export`, `identity.upgradeCustody`, `device.pair` (`Q17g` commit-then-reveal `ML-KEM-1024` + SAS confirmation), `device.admit`, `device.rescope`, `device.revoke`, `entitlement.acquire`, `entitlement.transfer`, `publish.package`, `claim.submit`, and `admin.uninstall`.

Framing uses length-prefixed `encoding/abi` messages over `ipc/unix_socket` (macOS/Linux) or `ipc/named_pipe` (Windows), carrying a correlation ID and idempotency key on mutations. Because every process of the installing user shares one OS principal (`XA-09`), every `XA-02` presence-required call issues a pending nonce and executes only after confirmation through a daemon-owned dialog or native OS prompt that no IPC message or lifecycle script can satisfy alone, recording surface, principal, and nonce confirmation in `consent_trace`.

**Contract suites (`contracts/evm` on Stage 1 `Base` EVM and `contracts/pq` on Stage 2 `Chain_PQ` `QRVM`).** Every closed-set value (`suiteId`, `sourceId`, `commitmentSchemeId`, `paymentAsset`, `statementVersion`, `verifierForm`, `schemeId: uint16`, `role`, `minSettlementTier`) renders on chain solely by its provider-owned wire code, resolved via `AdapterRegistry`:
- *Registry & Option C1 deployments (`LC-01`, `LC-03`, `LC-09`):* `registerAsset` (keyed by 64-byte `CT-MERKLE-512-4K-V1` `asset_root`, appending `(root, signedStatementOrAbsence)` to `AliasRecord`), `registerDeployment` (enforcing sidecar-per-live-set coverage, `$0.00` public-plaintext restriction on `Base` `LC-03`, and upstream attestation verification via `IAttestationVerifier` — `RIP-7212` `P-256` at `0x100` on `Base`; `0x0B` `p256`/`p384` on `Chain_PQ` `LC08`), `addSidecar`, `registerParameterSet`, `retireParameterSet`, `rotateSourceKey`, `revokeSourceKey`, and paginated `resolve` / `resolveBatch`.
- *Envelope keys & settlements (`LC-05`, `LC-08`, `LC-10`–`LC-12`):* `registerEnvelopeKeys(suiteId, keys, popProof, intentSig)` (`0x09` `ctMlwePopVerify` short-key PoP on `Chain_PQ`; Schnorr PoP + identity-element rejection on `Base`); `mint`, `lock(entitlement, seller, price, paymentAsset, expiry)` via `IPaymentAsset`, `deliver` (`1`-step unchained `(entitlement, newEnvelope, transferProof)` via `0x0A` `ctMlweDeliverVerify` under `lnp22_ve` on `Chain_PQ`; `(entitlement, previousEnvelope, newEnvelope, transferProof)` via pairing precompiles under `schnorr_fs` on `Base`), `withdrawLapsed`, `grant` (`1`-step unchained under `c12_mp` / `lnp22_ve`; `authorEnvelope`-checked under `schnorr_fs`), `replace`, `requestGrants`, `withdrawRequests`, `openRequests`, and disabled direct `ERC-721` transfer/approval entry points (`LC-11`).
- *Authorization, escrow, claims, identity, & `B_freeze` migration (`LC-06`, `LC-07`, `LC-13`, `PC-03`, `PC-07`, `S43`, `X33`):* `evaluateAuthorization` and `evaluateAuthorizationBatch`; `registerEscrow`, `submitClaim(claimSet, voucher)` verifying `CT-CLAIM-VOUCHER-V1` (`ML-DSA-87`, explicit `voucher_nonce` `X33`, dual-signed on `Base`), `transferAuthority`, `rotateVerifierKey(keyId, schemeId, keyCommitment, window)`, and `revokeVerifierKey`; account-based `IdentityAccount` (`20 B` `ERC-1271` + EIP-712 on `Base`; `64 B` native `0x03` `ML-DSA-87` on `Chain_PQ`) exposing `bindHandshakeKey(schemeId, keyCommitment, pqKeyCommitment, anchorHash, intentSig)`, `rotatePqKeyCommitment(newPqCommitment, mldsa87SelfSig, intentSig)`, `admitDevice`, `rescopeDevice`, `revokeDevice`, and `isDeviceAdmitted` — every mutation taking explicit signed nonces (`X33`), plus `importFrozenSnapshot` at `Chain_PQ` genesis for `HARD` `R_Base(B_freeze)` migration.

**Relayer service (`XA-11` TLS 1.3 `0x11ED`/`0x11EC`, pinned `ML-DSA-87`).** `POST /sponsor/binding`, `POST /sponsor/device`, `POST /sponsor/requests`, and `POST /sponsor/mint` enforce global per-window expenditure budgets and maximum sponsored liabilities ahead of per-identity limits (`LC-10`, `RO-01`), routing via `bundler` (`Base` ERC-4337) or native `Chain_PQ` sponsorship (`LC07`) and refusing all nonzero purchases (`RO-02`); `GET /cost` and `GET /budget` report spend and remaining capacity.

**Claim verifier service (`XA-11` TLS 1.3 `0x11ED`/`0x11EC`).** `POST /claim/verify` runs Sigstore provenance-then-OAuth verification and emits `CT-CLAIM-VOUCHER-V1` binding `(chain_id, registry_contract, voucher_nonce, verifier_key_id, claimant_identity, claimant_pq_commitment: bytes64, claimant_param_set_digest: bytes64, proof_class, claim_set_root: bytes64, issued_at, expires_at)` under `ML-DSA-87` (`ctx = "chaintorrent.claim-voucher.v1"`, dual-signed on `Base`, `PC-03`, `X33`); `GET /key` returns the active `(verifier_key_id, scheme_id, key_commitment: bytes64)`.

**Harness run output & release-evidence report.** Every `apps/harness-crypto` invocation writes typed pair/cell outcomes (completed, incompatible, or refused, rendered solely as canonical spellings or wire codes) to configured stdout/file destinations, emitting per-cell JSON release-evidence records of capsule/envelope/proof byte sizes, per-group decapsulation and proof timings, verifier gas/CPU (`Base` Sepolia and `Chain_PQ` `0x09`/`0x0A`), and piece-group defaults in force (`16 KiB` classical; `4 MiB` PQ, `CD-07`, `AS-21`).

# Database Schemas

**On-chain state (`contracts/evm` on Stage 1 `Base` and `contracts/pq` on Stage 2 `Chain_PQ`).** Protocol digests, Merkle roots, and key commitments standardize on **`bytes64`** (`64`-byte / `512`-bit raw non-scalar digests: represented as `bytes32[2]` / `64`-byte ABI slices on 32-byte `Base` EVM and as a single native `64`-byte word on `Chain_PQ` `QRVM`), `schemeId` uses **`uint16`**, and `IdentityId` uses `20 B` `address` (`bytes20` in transcripts) on `Base` and native `64 B` (`bytes64`) account addresses on `Chain_PQ` (`LC04`, `S41`, `S42`, `X32`):

- `Asset`: `root bytes64` (universal `CT-MERKLE-512-4K-V1` `asset_root` in `Public` mode; `ciphertextRoot` in `Keyed`/`Absent` mode), `authority IdentityId`, `authorityPqCommitment bytes64` (Day-1 `ML-DSA-87` commitment on `Base`), `proofClass uint8`, `entitlementAdapter IdentityId`, `issuanceAuthority IdentityId`, `liveParameterSets bytes64[]`, `deployments bytes64[]`.
- `Deployment`: `deploymentId bytes64`, `compatibilityStatementId bytes64` (admitted suite/compatibility statement, `IC-05`, `IC-09`), `cipherId uint8`, `counterLayout uint8`, `iv bytes`, `pieceSize uint32`, `pieceGroupSize uint32`, `totalExtent uint64`, `commitmentSchemeId uint8` (per-deployment publisher-selectable scheme for `ciphertextRoot` & `sidecar.root`, Option C1), `sidecars (parameterSetId bytes64, root bytes64, locator bytes)[]`, `kdfId uint8`, `encodingId uint8`, `formsId uint8`, `statementVersion uint16`, optional pairing-collaborator tags `(hasPairingCollaborators bool, hashToScalarId uint8, targetGroupEncodingId uint8)` (populated only when a pairing-collaborator concrete is selected), `tauSoft uint32`, `tauWallet uint32`, `minSettlementTier uint8`, `ciphertextRoot bytes64`, `plaintextRootMode uint8` (`Public`, `Keyed`, `Absent`), `plaintextRoot bytes64`, `locators bytes[]`, `advisoryRoot bytes64`.
- `ParameterSet`: `id bytes64` (`cSHAKE256-512` parameter-set digest), `asset bytes64`, `compatibilityStatementId bytes64`, `material bytes` (`(A, u, z_pub)` in `c12_mp`; `(g1, u0, u1, g2, hpub)` in `bb1_depth_one`), `credentialForm uint8`, `identityScope uint8` (`asset` vs. `entitlement`), `live bool`.
- `EnvelopeKeys`: `identity IdentityId`, `compatibilityStatementId bytes64`, `keys bytes` (`Module-LWE` `(seed_B, t_B)` with `0x09` `T1` PoP; `(pk1, pk2)` with Schnorr PoP), `digest bytes64`.
- `Entitlement`: delivery-gated bearer token (`ERC-721` on `Base`; native delivery-gated token on `Chain_PQ`); `asset bytes64`, `parameterSet bytes64`, `interval uint64`, `holderKeys bytes`, `envelopeDigest bytes64`.
- `Lock`: `entitlement uint256`, `buyer IdentityId`, `seller IdentityId`, `price uint256`, `paymentAsset bytes32`, `expiry uint64`.
- `AliasRecord`: keyed by `(namespaceId bytes32, opaqueKey bytes)` (`name@version` for npm); append-only entries `(root bytes64, statement bytes)` carrying the signed upstream statement or explicit absence flag, never rebound or removed.
- `SourceKey`: `sourceId uint8`, `schemeId uint16`, `keyId bytes64`, `key bytes`, `activeFrom uint64`, `revokedAt uint64` (`P-256` / `P-384` source keys `LC08`).
- `Escrow`: keyed by `deploymentId bytes64`; `asset bytes64`, `provenance bytes`, `attestation bytes`, `parameterSet bytes64` (zero maintainer commitment `PC-02`).
- `Binding`: `identity IdentityId`, `schemeId uint16`, `handshakeKeyCommitment bytes64` (`H_512("CT-KEY-COMMIT-V1" ‖ ...)`), `pqKeyCommitment bytes64` (Day-1 `ML-DSA-87` commitment on `Base`, rotation-guarded by self-signed `ML-DSA-87` calldata signature), `anchorHash bytes64` (`cSHAKE256-512` over RFC 8785 JCS `DID Document`).
- `IntentNonce` & `VoucherNonce` (`X33`): `IntentNonce` keyed by `identity IdentityId` (`uint64` monotonic counter); `VoucherNonce` keyed by `(verifierKeyId bytes64, voucherNonce uint64)` (`bool` spent flag, never signature bytes).
- `DeviceSigner`: keyed by `(identity IdentityId, keyCommitment bytes64)`; `schemeId uint16`, `role uint8`, `permissions uint256`, `admittedAt uint64`, `revokedAt uint64`.
- `Request`: keyed by `(identity IdentityId, asset bytes64)`; `openedAt uint64`, `closedAt uint64`, `closedBy uint8`.
- `VerifierKey`: `verifierKeyId bytes64`, `schemeId uint16`, `keyCommitment bytes64`, `status uint8`, `activeFrom uint64`, `expiresAt uint64`, `revokedAt uint64` (`PC-07`).
- Settlement calldata and events carry full `E_n` (plus `E_o` only in chained `schnorr_fs`) and delivery proofs (`1.5 MiB` `txMaxSize` on `Chain_PQ`).

**Daemon local stores, tables of the storage-engine family, `storage/redb` in the MVP.** Keys and values under the encoding family's adapter; no consumer names the store library. Every closed-set field below is preserved as its owning identifier type — job kind and state, resolution path and outcome, holding reason, request state and pending reason, health and view outcome, settings scope and apply mode, consent operation, and metric category — as storage keys and values, never text, and rendered to canonical spellings only in exports and diagnostics.

- `jobs`: key job id; value kind and state as their typed job identifiers, checkpoint, idempotency key, created, updated, error.
- `resolutions`: key request correlation id; value path chosen and outcome as their typed resolution identifiers, timings.
- `ciphertext_index`: key ciphertext root; value size, transports and locators as the transport family's member and locator identifiers, holding reason as the seed-host family's holding-kind identifier — obligated or voluntary, sidecar roots held.
- `cas_index`: key content hash; value size, upstream integrity, resolving projects, pinned, last used.
- `entitlements`: key entitlement id; value asset, parameter set, interval index, envelope digest, custody reference to the persistent credential; never the decrypted credential.
- `requests`: key asset; value state as its typed request-state identifier — queued, submitted, open, fulfilled, withdrawn, or refused — with the batch's transaction reference, the reason as its typed pending-reason identifier when pending, and timestamps.
- `independence`: key asset; value plaintext held, ciphertext held with its parameter sets, credential held with its set, independent or pending as its typed independence-state identifier with its reason identifier, and the projects whose lockfiles name the asset.
- `state_views`: key node id and reference; value tier as the chain family's settlement-tier identifier, timestamp, result cache bounded by `τ_soft`.
- `settings`: key catalogue path; value schema version, default, user override, scope and restart requirement as the catalogue's scope and apply-mode identifiers, constraint reference, last changed by surface and principal; secrets only as custody references.
- `health`: key subsystem; value state as its typed health identifier and last probe.
- `consent_trace`: key event id; value surface, principal, and operation as its typed consent-operation identifier, shown-and-acted flags, timestamp.

**Plaintext CAS layout (`cas/filesystem`).** Under the repointable CAS root (default platform app-data `cas`): `{cas_root}/{root_hex[0..2]}/{root_hex[2..4]}/{root_hex}/` keyed universally by the 64-byte `CT-MERKLE-512-4K-V1` `asset_root` (Option C1), holding the verified `.tgz` tarball and manifest, with `{cas_root}/tmp/` on the same volume for atomic temp-then-rename commit (`PR-04`).

**Ciphertext store layout (`seed-host/owned`).** Under the repointable swarm root (default platform app-data `swarm`): `{swarm_root}/{root_hex[0..2]}/{root_hex}/` keyed by `bytes64` ciphertext or sidecar root, holding pieces and the verified-streaming Merkle outboard (`3.125%` under `CT-MERKLE-512-4K-V1` or declared `commitment_scheme_id`). Under `seed-host/rqbit` the `rqbit` concrete translates roots to external client paths and audits possession via random Merkle challenges (`SW-04`).

**Custody store (`custody/local_keystore`).** One OS credential-store wrapping key per identity (`keyring`) encrypting version-headed blobs (`member_id`, `version_id`, `wrapping_key_id`, derivation params) on disk: `root` devices hold `holder_seed`, handshake key, and `ML-DSA-87` PQ anchor key; every device holds its own `ML-DSA-87` device key and role delegation; `root`/`reader` devices hold `envelope_secrets` (`dk_pair` and hedged coin `m` erased immediately after `Q17g` pairing); and issuers/holders store issuance secrets (`[MP12]` `T_0` with `R_Z` erased, or `α`), publisher seeds, and per-entitlement `(envelope, interval)` records — never decrypted credentials or piece-group keys (`IW-04`).

**Metrics schema.** One secret-free record per install keyed by correlation ID (`RO-03`–`RO-08`): resolution path/reason, CAS hit, cross-project reuse, batched request/grant timing, independent closure fraction, install wall-clock, authorization fraction, state-read count/latency, per-group decapsulation and proof timings, verifier gas/CPU, swarm/ingest bytes, relayer gas, job outcomes, and adapter health.

**Sample deployment for the site demonstration.** A small deterministic sample plaintext, ciphertext, `CT-MERKLE-512-4K-V1` outboard, sidecar, parameter set, and sample credential bundled into `apps/wasm-demo` for zero-network browser execution.

# Proposed File Tree

Module and file structure follows [workplan-structure.md](../agents/workplan-structure.md), [boundaries.md](../agents/boundaries.md), [composition.md](../agents/composition.md), and [families.md](../agents/families.md): each Rust function module directory holds `interface.rs`, `interaction.spec.md`, `mock.rs` (behind `mocks`), `test.rs` (`#[cfg(test)]`), `mod.rs`, `provides.rs` (the module's sole `pub mod`), and — where it closes an in-crate chain — `integration_test.rs` (`#[cfg(test)]`), while each public crate entry hosts `tests/[module]_integration_test.rs`.

Every adapter family is a direct child crate under `adapters/` (`crates/*`, `adapters/*`, `apps/*` workspace globs): `src/factory/` owns the capability-only generic trait, associated types, member/value identifiers, `<Family>CollaboratorSet` and `I<Family>Collaborators` visitor bundles where only a subset of concretes require a collaborator, capability declaration, and factory function; `src/lib.rs` keeps every concrete directory private and re-exports only `factory::provides` and family-owned admission functions (`lookup_<family>_declaration`, `admit_<family>_selection`, `admit_<family>_composition`). Contract suites live under `contracts/evm/` (Solidity/Foundry on `Base`) and `contracts/pq/` (`theQRL/go-qrl` `QRVM`/Hyperion on `Chain_PQ`), consuming ABI-encoded vector files and constants generated from `apps/harness-crypto`.

```
ChainTorrent/
  Cargo.toml                          workspace: crates/*, adapters/*, apps/* globs, lint table, librqbit [patch.crates-io] overlay
  rust-toolchain.toml
  deny.toml                           cargo-deny license/advisory gates and allowed librqbit overlay source
  .gitignore                          /target; Cargo.lock tracked
  crates/
    domain/                           protocol & domain ring: zero host, chain SDK, wallet, transport, or storage deps
      src/
        lib.rs
        secret/                       non-formattable, non-serializable zeroize-on-drop secret wrapper
          interface.rs  interaction.spec.md  mock.rs  test.rs  mod.rs  provides.rs
        suite/  hash_card/  attempt/  …   64-byte compatibility-statement, hash-card, and domain-rule modules
    workflows/                        application ring: consumes adapter admission & factory surfaces only, never concretes
      src/
        jobs/  config/  settings/     durable job engine, configuration registry, and settings catalogue over storage & encoding
        sidecar/                      DerivationContext + Option H1 KMAC256 / legacy BLAKE3 piece-group key wrap & unwrap
        resolve/  gate/  request/  prefetch/  acquire/  attempt/  decrypt/  interval_end/
        first_finder/  publish/  grant/  claim/  identity/  compose/  health/  install/
  adapters/                           adapter ring: one factory crate per family, concretes private under src/
    <family>/
      Cargo.toml
      src/
        lib.rs                        barrel: concretes private; re-exports factory & family-owned admission provides only
        factory/                      generic trait, identifiers, <Family>CollaboratorSet & I<Family>Collaborators, declaration, factory
          interface.rs  interaction.spec.md  mock.rs  test.rs  integration_test.rs  mod.rs  provides.rs
        lookup_<family>_declaration/  admit_<family>_selection/  admit_<family>_composition/
        <concrete>/                   private concrete adapter (+ settings/ submodule only when settable values exist)
          interface.rs  interaction.spec.md  mock.rs  test.rs  mod.rs  provides.rs
      tests/
        [module]_integration_test.rs  public integration test per public crate entry
    encoding/         canonical_field_reader/  abi/  root/  <type>/   IEncoderAdapter/IDecoderAdapter + canonical-field contract (alloy EVM & 64 B QRVM ABI)
    random/           os/             OS CSPRNG byte-filling family (rand_core / getrandom)
    cipher/           aes_ctr/        IPayloadCipherAdapter: AES-256-CTR (64-bit IV || 64-bit block counter)
    hashing/          ct_merkle_512_4k/  blake3_bao/   64 B root type, CT-MERKLE-512-4K-V1 (Option C1 universal asset_root), raw bytes64 digests, SHAKE256
    kdf/              kmac256/  blake3_keyed/          Option H1 KMAC256 (SP 800-185) canonical default + legacy BLAKE3 keyed mode
    pairing/          bls12_381_arkworks/  bls12_381_halo2curves/  bn254_arkworks/  bn254_halo2curves/   subset-only collaborator of pairing concretes
    hash-to-scalar/   keccak256/      subset-only collaborator mapping domain-tagged bytes into params-named scalar field
    kem/              c12_mp/  bb1_depth_one/          ICredentialKemAdapter + KemCollaboratorSet (C12-MP Alternative B PQ target; BB1 Base & Alternative D)
    envelope/         mlwe_envelope/  pairing_elgamal/  ml_kem_pairwise/   IKeyAgreementAdapter + EnvelopeCollaboratorSet (0x09 MLWE, ElGamal, Q17g ML-KEM-1024)
    proof/            mint_statement/  transfer_statement/  lnp22_ve/  schnorr_fs/   IDeliveryProofAdapter + DeliveryProofCollaboratorSet (E77+E84 QROM VE & Schnorr)
    signature/        ml_dsa_87/  ml_dsa_65/  composite_mldsa_p384/  ed25519/  secp256k1/   ISignatureAdapter + SignatureCollaboratorSet (scheme_id: uint16)
    chain-forms/      evm/  pq/  lookup_chain_forms_declaration/  admit_chain_forms_selection/  admit_chain_forms_composition/  factory/   20 B EVM & 64 B Chain_PQ forms
    chain/            quorum_view/  base/  pq/  lookup_chain_declaration/  admit_chain_selection/  admit_chain_composition/  factory/      Base & Chain_PQ clients
    submission/       self_funded/  paymaster/  relayer/   signed-intent submission family
    ingest/           npm/            as-is tarball + ECDSA P-256 attestation (LC08)
    package-host/     npm/            local npm registry protocol + evidence-checked alias lookup
    payment/          native/         IPaymentAssetAdapter
    custody/          holder_seed/  device_key/  pairing_q17g/  upgrade/  local_keystore/   root-only holder_seed, Q17g hedged ML-KEM-1024, keyring blobs
    wallet/           eip1193/  walletconnect/
    identity/         publisher_authority/  escrow/   W3C CID v1.0 / RFC 9964 AKP + ChainTorrentModuleLweEnvelopeKey2026 JCS DID schema
    publisher-proof/  provenance/  maintainer_oauth/
    claim-verifier/   attestor/       CT-CLAIM-VOUCHER-V1 client adapter
    transport/        rqbit/          embedded librqbit soft-fork + streaming Merkle piece verification
    discovery/        admit_peers/  locator_of/  aggregate/  dht/  pex/  tracker/  local/  seeder_map/
    storage/          redb/           transactional embedded B-tree store
    seed-host/        owned/  rqbit/  root-keyed ciphertext store + random Merkle custody challenges
    cas/              filesystem/     64 B CT-MERKLE-512-4K-V1 tarball CAS
    lifecycle/        lock/  systemd/  launchd/  windows_service/  scheduled_task/
    platform-paths/   linux/  macos/  windows/
    artifact-verifier/ sigstore/  authenticode/  apple_notarization/
    redirect/         npm/
    ipc/              framing/  principals/  server/  unix_socket/  named_pipe/
    telemetry/        tracing/  local_metrics/  opentelemetry/
  apps/
    daemon/           single-instance daemon composition root & XA-02 IPC routing
    cli/              Rust clap CLI
    desktop/          Tauri 2 desktop app (src-tauri/ + plain TS UI)
    installer/        Rust installation coordinator entrypoint
    harness-crypto/   harness.toml  benchmark/  delivery/  generate/ (solidity/, qrvm/)  verifier/ (evm/, qrvm/)  measure/  report/  config/  run/  output/  main.rs
    harness-demo/     multi-participant, fault-injecting acceptance harness (AS-01..AS-30)
    relayer/          bundler/        XA-11 TLS 1.3 relayer/paymaster service + bundler provider family
    claim-verifier/   XA-11 TLS 1.3 CT-CLAIM-VOUCHER-V1 attestor service
    wasm-demo/        sample_deployment/   wasm-bindgen browser read-path demo
  contracts/
    evm/              Stage 1 Base Solidity/Foundry suite ($0.00 public plaintext + Day-1 bytes64 pq_key_commitment anchors)
      abi/            language-neutral ABI descriptions (IDeliveryVerifier.json, Registry.json, IEntitlement.json)
      foundry.toml    fs_permissions restricted to abi/, generated/, deployments/; ffi = false; via_ir = true
      src/            Registry, ParameterSets, EnvelopeKeys, Erc721Entitlement, Locks, Escrow, Claims, Binding, IdentityAccount, VerifierKeys, P256AttestationVerifier, AdapterRegistry, PairingLib, DeliveryVerifier
      test/           Foundry unit, guard, integration, mutation, and X33 replay/rotation suites
      script/         Anvil & Base Sepolia deployment scripts emitting typed deployment records
      generated/      committed ABI-encoded hex-line vector files (<cell>/*), Constants.sol, and VectorRecords.sol emitted by harness-crypto
    pq/               Stage 2 first-party Chain_PQ suite on theQRL/go-qrl QRVM (64 B 0x03 ML-DSA-87 accounts, CSHAKE256_512, 0x08-0x0B precompiles, 1.5 MiB txMaxSize, ~2 s BFT, native sponsorship, B_freeze snapshot importer)
      abi/  src/  test/  script/  generated/   QRVM/Hyperion contracts, B_freeze state importer, and Rust-generated lattice/sponge vector files
  shells/
    vscode-extension/ thin TypeScript VS Code extension shell over IPC
    npm-bootstrap/    postinstall-free npx chaintorrent shim invoking signed Rust installer
  site/               static education site embedding apps/wasm-demo
  docs/               research, agents, templates, project-planning
  .github/workflows/  ephemeral Windows/macOS/Linux CI for Rust, Solidity/Foundry, Chain_PQ QRVM, TypeScript, cargo-fuzz, and packaged E2E
```

# Architecture Overview

Three inward-pointing dependency rings; every external touchpoint a capability-only adapter family crate owning its generic interface, identifiers, `<Family>CollaboratorSet` / `I<Family>Collaborators` visitor bundles, and admission functions with private concretes beneath it; immutable compatibility statements (`IC-05`, `IC-09`) and Option C1 64-byte `CT-MERKLE-512-4K-V1` `asset_root` decoupling; zero read-path services; a single `tokio` daemon with npm-registry and `XA-02` IPC ingress; and a two-stage ledger (`contracts/evm` on `$0.00` public-plaintext `Base` with Day-1 `bytes64` `pq_key_commitment` anchors migrating via `HARD` `B_freeze` snapshot to `contracts/pq` on first-party `Chain_PQ`). Full diagrams live in [system-architecture.md](system-architecture.md).

# Delta Summary

What this document specifies concretely over the upstream research and peer planning documents:
- the complete subsystem-to-crate register across `crates/domain`, `crates/workflows`, `adapters/*`, `apps/*`, `contracts/evm`, `contracts/pq`, `shells/*`, and `site`, with `<Family>CollaboratorSet` / `I<Family>Collaborators` visitor bundles (`composition.md`) and private concretes (`families.md`);
- the user-facing and mechanism-only settings catalogue (`ST-01`–`ST-08`), including `SI-20` cache-only mode, two-stage `Base` / `Chain_PQ` network profiles, `$0.00` public-plaintext policy enforcement on Stage 1 `Base` (`LC-03`), and forbidden settings (`ST-08`, `X33`, `XA-11`);
- the process and network APIs across the loopback npm package host, `XA-02` local-presence IPC (including `identity.rotatePqCommitment` and `Q17g` `device.pair`), two-stage contract entry points (`contracts/evm` and `contracts/pq`, including 1-step unchained `lnp22_ve` delivery and `importFrozenSnapshot`), `XA-11` relayer and `CT-CLAIM-VOUCHER-V1` claim-verifier services, and `apps/harness-crypto` release-evidence JSON;
- the `bytes64` (`512`-bit), `uint16` `schemeId`, and `20 B` (`Base`) / `64 B` (`Chain_PQ`) `IdentityId` on-chain schemas (Option C1 `commitmentSchemeId`, Day-1 `pqKeyCommitment`, explicit `IntentNonce` and `VoucherNonce` `X33`) alongside `redb`, `CT-MERKLE-512-4K-V1` CAS, ciphertext, and `local_keystore` storage layouts; and
- the workspace file tree mapping Rust private (`src/<module>/integration_test.rs`) and public (`tests/[module]_integration_test.rs`) test tiers (`workplan-structure.md`), `contracts/evm/generated/`, and `contracts/pq/generated/`.

# Iteration Notes

None outstanding (`Log 57`).

# Feature Scope

The 17 MVP features, user stories, and requirement-traced acceptance criteria in [feature-spec.md](feature-spec.md); deferred V2 items (including confidential third-party paid catalogs prior to `Chain_PQ` and the website account/remote-head tier) architecturally protected in [MVP Scope](../research/MVP%20Scope.md).

# Feasibility Insights

Both classical (`C11` + `SchnorrFs`) and post-quantum (`C12-MP` + `MlweEnvelope` + `Lnp22Ve` `E77`+`E84`, Option H1 `Keccak-f[1600]`, `CT-MERKLE-512-4K-V1`) suites are proved, Core-SVP BKZ sized (`E93`), and confirmed within `< 5.1%` (`E94`), while Stage 1 `Base` (`$0.00` public plaintext) + Stage 2 first-party `Chain_PQ` (`theQRL/go-qrl` `QRVM`) avoids third-party chain blockers (`X27`); `apps/harness-crypto` calibrates build velocity across the 3-OS packaging and `Chain_PQ` VM tracks. Detail in [technical-feasibility.md](technical-feasibility.md).

# Non-Functional Alignment

Security (`NF-S01`–`NF-S21`), performance (`NF-P01`–`NF-P11`), reliability (`NF-R01`–`NF-R12`), scalability (`NF-SC01`–`NF-SC09`), maintainability (`NF-M01`–`NF-M12`), compliance (`NF-C01`–`NF-C10`), and usability (`NF-U01`–`NF-U08`), including `XA-08`–`XA-11`, `IC-09`–`IC-10`, `RO-07`–`RO-08`, `SI-20`, and `LI-01`–`LI-02`, in [non-functional-requirements.md](non-functional-requirements.md).

# Outcome Alignment

Three outcomes — the benefit is felt, the lifecycle and post-quantum transition are proven, and the economics are measurable — per [success-metrics.md](success-metrics.md).

# North Star Metric

Plaintext CAS reuse: fraction of installs served from the local 64-byte `CT-MERKLE-512-4K-V1` plaintext CAS with zero network, chain, swarm, or authorization work, and projects per machine sharing each artifact.

# Primary KPIs

Interactive install wall-clock and authorization fraction against baseline (`RO-06`); clean-install success across Windows, macOS, and Linux via both entry points; registry-outage install success; `AS-01`–`AS-30` passing; per-install relayer gas and swarm bandwidth; and decapsulation/proof timings plus verifier gas/CPU across classical (`Base` Sepolia) and post-quantum (`C12-MP` + `E77`/`E84` / `Chain_PQ` `0x0A`) suites (`CD-07`, `RO-03`).

# Guardrails

Zero secrets in telemetry, logs, storage, or crash dumps; zero authorizations without a fresh quorum view; zero accepted invalid or replayed deliveries/vouchers and zero signature-byte nullifiers (`X33`); zero confidential paid catalogs on classical `Base` prior to `Chain_PQ` and zero `Base` bindings without Day-1 `bytes64` `pq_key_commitment` (`ML-DSA-87` rotation guard); zero side effects from invalid compatibility statements or `<Family>CollaboratorSet` mismatches; exact package-manager parity and redirect restoration; enforced `LC-10` sponsorship caps; `XA-11` TLS 1.3 (`0x11ED`/`0x11EC`, pinned `ML-DSA-87`); and external cryptographic plus `LI-01`/`LI-02` legal/export sign-off before priced deployment.

# Measurement Plan

Configured defaults (`16 KiB` classical and `4 MiB` PQ piece-group sizes, `τ_soft`, `τ_wallet`, hedge delays); `apps/harness-crypto` across declared classical (`Base` Sepolia) and post-quantum (`Chain_PQ` `0x09`/`0x0A`) suites; packaged `AS-01`–`AS-30` acceptance runs with `RO-03`–`RO-08` reconciliation and secret scanning; dogfood baseline; and adopting-population reporting (with `Chain_PQ` free-path dollar fee ceilings held on live `Chain_PQ` fee parameters under `Q15`).

# Architecture Summary

One canonical ciphertext plus one sidecar per live parameter set per deployment, Option C1 64-byte `CT-MERKLE-512-4K-V1` `asset_root` identity, two-stage `Base → Chain_PQ` bearer entitlements, settlement-verified native credential delivery, local 2-of-3 quorum per-attempt authorization, and a hedged local npm package host ending in first-run independence. In [system-architecture.md](system-architecture.md).

# Architecture

Decentralization boundary, three inward-pointing rings, capability-only adapter factories with `<Family>CollaboratorSet` visitor bundles, context view, and classical + post-quantum cryptographic constructions (`Log 57`). In [system-architecture.md](system-architecture.md).

# Services

Local daemon/package host, `XA-11` relayer/paymaster, `XA-11` `CT-CLAIM-VOUCHER-V1` claim verifier, `SW-08` project seed host and site, `apps/harness-crypto`, and `apps/harness-demo`, plus bounded V2 account/rendezvous/remote-head seams. In [system-architecture.md](system-architecture.md).

# Components

Domain ring, workflow ring, capability-only adapter ring (classical and post-quantum concretes), thin host shells, and local daemon breakout. In [system-architecture.md](system-architecture.md).

# Data Flows

Package-request state machine ([MVP Execution Trace](../research/MVP%20Execution%20Trace.md)), `Chain_PQ` (`1`-step unchained `lnp22_ve`) and `Base` (`E_o`-chained `schnorr_fs`) sale settlement sequence, First Finder bootstrap, and `root`/`reader` `Q17g` device-role graph. In [system-architecture.md](system-architecture.md).

# Interfaces

Capability-only signatures for `ISettlementAdapter`, `ISignatureAdapter`, `IPairingAdapter` (pairing collaborator only), `IKeyAgreementAdapter`, `ICredentialKemAdapter`, `IDeliveryProofAdapter`, and `IEntitlementStateAdapter` ([cryptography.md](../research/cryptography.md)), four-slot function contracts (`composition.md`), and the process/contract APIs in `# APIs` above. In [system-architecture.md](system-architecture.md).

# Integration Points

Cross-boundary integration contracts spanning factory/collaborator admission, Rust-to-`Base` and Rust-to-`Chain_PQ` (`0x08`–`0x0E` & conjunctive `0x10`–`0x19`) verifier parity, `LC-13`/`X33` signed intents, `B_freeze` snapshot migration, Option H1/C1 streaming decryption, `Q17g` pairing, `CT-CLAIM-VOUCHER-V1` claims, and `XA-11` TLS 1.3. In [system-architecture.md](system-architecture.md).

# Dependency Resolution

Declaration lookup without construction, settings admission only where settable values exist, composition and `<Family>CollaboratorSet` admission (`declaration.collaborators == B::SET`) before construction or side effects, immutable compatibility statements (`IC-05`, `IC-09`), active readiness probes (`SI-13`), and immutable constructor-injected `AdapterRegistry` bindings on `Base` and `Chain_PQ`. In [system-architecture.md](system-architecture.md).

# Security Measures

Category 5 post-quantum target / `P-384`-only Cat 5 hybrid floor (`P16`, `S40`), `$0.00` public-plaintext-only Stage 1 `Base` (`LC-03`, `S23`), QROM delivery soundness (`S24`, `S37`–`S39`, zero outer `FS[Π^t]` `X31`), explicit-nonce replay (`X33`), `zeroize`-on-drop memory secrets (`R_Z` and `dk_pair`/coin `m` erased), `XA-02` local presence, `XA-08` artifact custody, `XA-11` TLS 1.3, and `B_freeze` migration continuity. In [system-architecture.md](system-architecture.md).

# Observability Strategy

Secret-free `RO-03`–`RO-08` telemetry, `tracing` request correlation, active-probe health parity across surfaces, install wall-clock and attempt-latency reporting, and automated telemetry secret scanning. In [system-architecture.md](system-architecture.md).

# Scalability Plan

Constant credential size across `∞` resales (`R09`), `3.125%` `CT-MERKLE-512-4K-V1` outboard, `~0.8–1.4%` classical (`16 KiB` groups) and `~1.5–1.8%` `C12-MP` (`4 MiB` groups) sidecars (`E93`), constant per-interval storage (`bytes64`), `1.5 MiB` `Chain_PQ` `txMaxSize` (`~2 s` BFT `LC05`), paginated batch views, and `LC-10` sponsorship caps (`Q15` `Chain_PQ` dollar ceiling held on live fee data). In [system-architecture.md](system-architecture.md).

# Resilience Strategy

Durable `redb`-checkpointed jobs, reboot-persistent daemon/seed host, 2-of-3 quorum views (`XA-06`) with `XA-10` backoff, holder-assisted asset-scope grants (`SW-08`), First-Finder-independent claims, `HARD`-gated zeroization, archive calldata recovery, and zero-pre-action `B_freeze` offline-holder migration. In [system-architecture.md](system-architecture.md).

# Frontend Stack

Tauri 2 stable + plain TypeScript webview for desktop, TypeScript VS Code extension shell, `postinstall`-free `npx chaintorrent` bootstrap, Rust `clap` CLI, and static site + `wasm-bindgen` shared-crate read-path demo (`CT-MERKLE-512-4K-V1`, `c12_mp`, `bb1_depth_one`, `aes_ctr`). In [tech-stack.md](tech-stack.md).

# Backend Stack

Rust on `tokio`, capability-only family crates with `<Family>CollaboratorSet` visitor bundles, `unix_socket`/`named_pipe` `XA-02` IPC, `rustls` (`aws-lc-rs`) `XA-11` `RFC 10024` `0x11ED`/`0x11EC` TLS 1.3 + pinned `ML-DSA-87`, `alloy` 2.5.0 + Solidity/Foundry on Stage 1 `Base`, open-source `theQRL/go-qrl` `QRVM` / Hyperion + PQ stdlib (`CSHAKE256_512`, `0x03`, `0x08`–`0x0E`, conjunctive `0x10`–`0x19`, V2+ `WASM`/multi-VM seams) on Stage 2 `Chain_PQ`, `encoding/abi`, and `tracing`. In [tech-stack.md](tech-stack.md).

# Data Platform

`storage/redb` 4.3.0 for job/config/index tables, `cas/filesystem` keyed by 64-byte `CT-MERKLE-512-4K-V1` `asset_root`, `seed-host/owned` and `seed-host/rqbit`, `custody/local_keystore` over `keyring` 4.2.0, 2-of-3 quorum RPC and archive calldata reads across `chain/base` and `chain/pq`, and `telemetry/local_metrics`. In [tech-stack.md](tech-stack.md).

# DevOps Tooling

`cargo-dist` 0.32.0 + Tauri bundler, `lifecycle` (`systemd`, `launchd`, `windows_service`, `scheduled_task`), Apple/Authenticode/Sigstore signing (`artifact-verifier`, `XA-08`), ephemeral 3-OS GitHub Actions CI, `anvil` + `Base` Sepolia + `Chain_PQ` `QRVM` devnet + `B_freeze` rehearsal, and read-only `cargo clippy` / `forge build` / `eslint` / `tsc --noEmit` checks. In [tech-stack.md](tech-stack.md).

# Security Tooling

`zeroize` (`Drop` on all secrets including `R_Z` and `dk_pair`/coin `m`), `subtle` + constant-time lattice/curve paths, `cargo-audit` + `cargo-deny`, `cargo-fuzz`, Foundry fuzz/invariants + `Slither` + differential Rust-vs-`Chain_PQ` `0x08`–`0x0E`/`0x10`–`0x19` + negative `R-27` (`X31`/`X33`) suites, telemetry secret scanning, and `XA-08`/`XA-11` checks. In [tech-stack.md](tech-stack.md).

# Shared Libraries

`Keccak-f[1600]` (`sha3`/`tiny-keccak` `SHAKE256`, `cSHAKE256-512`, `KMAC256`), repo-authored `ct_merkle_512_4k` (`CT-MERKLE-512-4K-V1`) plus legacy `blake3` 1.8.7 / `bao` 0.13.1, RustCrypto `aes`/`ctr`/`aes-gcm`, `fips204` 0.5.0 (`ml_dsa_87` Cat 5 target & `ml_dsa_65` floor), RustCrypto `p384`/`p256`/`sha2` (`RFC 10073` & `LC08`), `ed25519-dalek`, `k256`/`alloy`, RustCrypto `ml-kem` (`Q17g` `ML-KEM-1024`), repo-authored pure-Rust `c12_mp` / `mlwe_envelope` / `lnp22_ve` structured-lattice modules, `ark-bn254`/`ark-bls12-381` 0.6.0 + `halo2curves` 0.10.0 (`num-bigint` 0.4.8 in tests), `rand_core`/`getrandom`, `serde` + `serde_json_canonicalizer` + `base64ct` (`W3C CID v1.0` `RFC 9964` `AKP`), and `OpenZeppelin` / EntryPoint v0.7 / `QRVM` precompile bindings. In [tech-stack.md](tech-stack.md).

# Third Party Services

3-node quorum RPC + archive endpoints on `Base` and `Chain_PQ` (`XA-06`, `XA-11`, `ct_getProof`, `receipts_root_64B` `ct_getEvents`), `ERC-4337` bundler providers (`Pimlico`/`Alchemy`/`Coinbase` on `Base`) and native `Chain_PQ` sponsorship (`LC07`), `WalletConnect` (`eip155` & `CAIP-2` `chainpq:<chain_id>`) and `EIP-1193` (`Frame`), Sigstore + GitHub OAuth + npm metadata, Apple/Microsoft/Sigstore artifact signing (`S30`), `librqbit` 9.0.1 soft-fork (`https://github.com/tsylvester/rqbit`) + `rqbit` HTTP API, public DHT/PEX/trackers, and zero MVP sign-in providers. In [tech-stack.md](tech-stack.md).
