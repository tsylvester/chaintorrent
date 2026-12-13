<!-- Template: parenthesis_technical_requirements.md -->
# Index

The gating technical requirements for the ChainTorrent MVP and its post-quantum transition. New material owned by this document: the complete three-ring package and subsystem register, the process and contract counterpart API surfaces, the on-chain and local durable-custody/database schemas, the workspace package and flat node-folder tree realizing the repository's governance standards ([docs/agents](../agents/index.md)) with requirement identifiers per unit, the delta summary, and the iteration notes. Every other section states the position reached in an ancestor or peer document and cites it rather than repeating it.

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

Sources: [post-quantum-transition.md](../research/post-quantum-transition.md), [cryptography.md](../research/cryptography.md), [MVP Scope](../research/MVP%20Scope.md), [MVP Application Requirements](../research/MVP%20Application%20Requirements.md), [MVP Execution Trace](../research/MVP%20Execution%20Trace.md), [cryptography-critical-path.md](../research/cryptography-critical-path.md), and [cryptography-pq-credential-kem-derivation.md](../research/cryptography-pq-credential-kem-derivation.md).
Governed by [docs/agents/index.md](../agents/index.md): [workplan-structure.md](../agents/standards/structure/workplan-structure.md), [tdd-ordering.md](../agents/standards/structure/tdd-ordering.md), [boundaries.md](../agents/standards/structure/boundaries.md), [families.md](../agents/standards/families.md), [composition.md](../agents/standards/code/composition.md), [dependency-injection.md](../agents/standards/code/dependency-injection.md), [types.md](../agents/standards/code/types.md), [guards.md](../agents/standards/code/guards.md), [errors-and-returns.md](../agents/standards/code/errors-and-returns.md), [debugging.md](../agents/process/proof/debugging.md), [instrumentation.md](../agents/standards/code/instrumentation.md), [linting-proof.md](../agents/process/proof/linting-proof.md), [terminal-policy.md](../agents/process/terminal-policy.md), [mocks.md](../agents/standards/testing/mocks.md), [tests.md](../agents/standards/testing/tests.md), [integration.md](../agents/standards/testing/scopes/integration.md), and [e2e.md](../agents/standards/testing/scopes/e2e.md).
Synthesizes the settled planning baseline: [business-case-revised.md](business-case-revised.md), [feature-spec.md](feature-spec.md), [technical-approach.md](technical-approach.md), [technical-feasibility.md](technical-feasibility.md), [non-functional-requirements.md](non-functional-requirements.md), [risk-register.md](risk-register.md), [success-metrics.md](success-metrics.md), [dependency-map.md](dependency-map.md) (and [dependency-map/README.md](dependency-map/README.md)), [product-requirements.md](product-requirements.md), [system-architecture.md](system-architecture.md), and [tech-stack.md](tech-stack.md).

# Executive Summary

The system is a Rust protocol client and its supporting off-read-path services shipping full post-quantum cryptography alongside the public-plaintext `Base` launch ledger. A single machine-level daemon (`apps/daemon`) serves npm's registry protocol from whichever of a 64-byte `CT-MERKLE-512-4K-V1` plaintext CAS, a peer swarm, or the upstream registry delivers within the source deadline — never slower than the registry alone by more than the hedge delay — while registering batched sponsored grant requests and prefetching ciphertext in the background so a first run leaves the machine independent (`AS-29`).

Every decryption attempt is authorized locally from a fresh 2-of-3 quorum view of consensus state (`chain-port/quorum_view`, `XA-06`) and decrypted with a native credential delivered inside settlement.
Packages partition strictly across three dependency rings of flat child node folders (`src/lib.rs` in Rust; `src/` in TypeScript; zero nested folders, zero `provides`/`index` barrels, zero root re-exports): upstream shared-product (`boundary-wrappers`, `protocol-products`), algebraic-capability (`canonical-codec`, `lattice-capability`, `pairing-capability`, `hash-to-scalar-capability`, `pairing-protocol-capability`), and `dyn`-compatible `*-port` packages; separate thin per-identifier `concrete-*` and process-boundary `adapter-*` packages imported solely by composition roots; and `plan-orchestrator` (`plan_intake`, `fold`, `saga_runner`, `completer`), `settings-catalogue`, `apps/*`, and `shells/*` ([boundaries.md](../agents/standards/structure/boundaries.md), [families.md](../agents/standards/families.md)).

The public-plaintext `Base` launch deployment (`adapter-chain-base`, privately owning the EVM Solidity Foundry counterpart suite) admits strictly `$0.00` already-public plaintext plus the public open-source project dogfood package (`LC-03`, `S23`) and stores mandatory initial `bytes64` `pq_key_commitment` (`ML-DSA-87` rotation-guarded, `X33`) anchors, while post-quantum target-chain (`Chain_PQ`) integration and confidential paid catalogs remain deferred to V2+ behind `chain-port` and `chain-forms-port`.

What must function across packages: clean-machine onboarding on Windows, macOS, and Linux via `shells/vscode-extension` or `shells/npm-bootstrap` (`npx chaintorrent`, `SI-01`–`SI-20`, including zero-chain-footprint cache-only mode); hedged package serving over an atomic `CT-MERKLE-512-4K-V1` CAS (`PR-01`–`PR-12`); pre-fold DAG fold and `protocol-products/compatibility_suite` admission (`IC-05`, `IC-09`, `SI-10`) plus 2-of-3 quorum per-attempt authorization (`EC-01`–`EC-08`); lease-fenced non-blocking First Finder bootstrap and state-locked race resolution (`FF-01`–`FF-09`, `XA-03`); and persistent swarm seeding and Merkle custody challenges (`SW-01`–`SW-08`).

Equally required: verified mint, grant, and sale credential delivery (`CD-01`–`CD-06`, `CD-08`, `LC-01`–`LC-13`, `X33` explicit nonces); `root`-confined `holder_seed` custody with `Q17g` hedged `ML-KEM-1024` reader pairing (`IW-01`–`IW-07`); `CT-CLAIM-VOUCHER-V1` publishing and claims (`PC-01`–`PC-07`); budgeted sponsorship, `XA-11` TLS 1.3 (`0x11ED`/`0x11EC`), and direct workspace instrumentation (`RO-01`–`RO-08`, [instrumentation.md](../agents/standards/code/instrumentation.md)); per-folder `bench.rs` microbenchmarks (`E93`) and unshipped downstream `apps/calibration` (`CD-07`, `AS-21`); and clean-machine acceptance (`apps/harness-demo`, `AS-01`–`AS-30`).

# Subsystems

The [system architecture](system-architecture.md) breaks `apps/daemon` into its subsystems, responsibilities, and defining requirements, and [dependency-map.md](dependency-map.md) partitions every package across the three architectural rings. This register lists every subsystem across all deployables, its architectural ring, and the exact packages that own its upstream port/product surface and separate implementation concretes/adapters. Upstream `*-port` packages hold flat leaf-to-entry folders (`declaration` → `error` → `dyn`-compatible `port` → `acceptance` → `call` → `reconcile` where irreversible → `test-support` `port_substitute`); separate thin `concrete-*` and `adapter-*` packages (`settings` → `declaration` or `service_declaration` → `error` → `concrete` or `adapter`) are imported solely by composition roots.

| Subsystem | Consumers / roots | Ring | Owning package(s) | Defined by |
| --- | --- | --- | --- | --- |
| Secret, single-use, & idempotency boundary wrappers (`secret_wrapper` zeroizing + keyed digest + form-descriptor-only rendering, `!Clone` `single_use_wrapper`, `idempotency_primitives`) | all Rust packages | Shared-product (upstream) | `boundary-wrappers` | CR-07, IW-04, XA-03 |
| Canonical byte & ABI codecs (`field_frame`, `evm_abi` over pure-data `alloy-primitives` + `alloy-sol-types` — algebraic capability, never a family) | products, concretes, adapters | Algebraic-capability (upstream) | `canonical-codec` | XA-01, CR-03, CR-04, CR-09, LC-13 |
| Multi-family protocol boundary products (`deployment_identity` including `PrincipalId`/`EntitlementId`/`IntervalIndex`/`ContentTermsProduct` `LI-01`, `piece_geometry`, `merkle_commitment`, `key_commitment` including `TlsProfileDescriptor` `XA-11`, `swarm_locators`, `credential_forms`, `capsule_and_key_forms`, `envelope_and_pop_forms`, `delivery_statements`, `intent_and_voucher_forms`, `compatibility_suite` + `test-support` form generators) | all ports, concretes, adapters, roots | Shared-product (upstream) | `protocol-products` | XA-01, XA-11, IC-05, IC-09, CR-01, CR-02, CR-04, CR-06 to CR-09, CD-08, SW-01, SW-02, LC-08, LC-13, PC-03, LI-01, S32, S42, X33 |
| Post-quantum structured-lattice algebraic capability (`ntt_ring` `bench.rs`, `discrete_gaussian` `bench.rs`, `mp12_trapdoor` `bench.rs`, `c12_mp_kem`, `abdlop_commitment`, `mlwe_envelope_pop`, `lnp22_ve_prover`, `lnp22_ve_verifier` — zero `pairing-capability` dep, never a family) | PQ & `Alternative D` concretes | Algebraic-capability (upstream) | `lattice-capability` | CR-04, CR-07 to CR-09, CR-11, CD-01 to CD-03, CD-08, LC-08, X29, X31, E93, E94 |
| Classical pairing & scalar algebraic capabilities (`pairing-capability` `{bn254,bls12_381}_{arkworks,halo2curves}` `bench.rs`, `hash-to-scalar-capability` `keccak256_scalar` `bench.rs`, `pairing-protocol-capability` `{bb1_kem,elgamal_envelope,schnorr_prover,schnorr_verifier}` — never families) | classical & `Alternative D` concretes, `adapter-chain-base` | Algebraic-capability (upstream) | `pairing-capability`, `hash-to-scalar-capability`, `pairing-protocol-capability` | CR-04, CR-08 to CR-11, CD-01 to CD-03, CD-08, LC-08, E93 |
| OS process-boundary ports & adapters: CSPRNG (`IEntropyPort`), monotonic/wall clock (`IClockPort`), and principal-permissioned atomic temp-then-rename filesystem (`IFilesystemPort` + `reconcile`) | concretes, adapters, `apps/*` | Family port + Adapter | `{entropy,clock,filesystem}-port`; `adapter-{entropy,clock,filesystem}-os` | CR-05, XA-06, XA-10, SI-05, PR-04 |
| Saga-custody ports & adapters: monotonic `FencingToken` lease & data-only outcome store (`IIdempotencyStorePort`), custody encryption (`IAtRestCipherPort`), and unresolvable-lease alerts (`IOperatorEscalationPort` + `reconcile`) | irreversible adapters/stages, `plan-orchestrator`, `apps/*` | Family port + Adapter | `{idempotency-store,at-rest-cipher,operator-escalation}-port`; `adapter-idempotency-store-redb`, `adapter-at-rest-cipher-aes-gcm`, `adapter-operator-escalation-ipc` | XA-03, XA-04, CR-07, IW-05, RO-05 |
| Package host (`IPackageHostPort` loopback npm registry, evidence-checked `name@version` → `bytes64` alias lookup, zero metadata store), local `XA-02` IPC (`IIpcPort`), atomic `CT-MERKLE-512-4K-V1` CAS (`ICasPort`), and upstream ingest (`IIngestPort`, `ECDSA P-256` `LC08`) | `apps/daemon`, control roots | Family port + Adapter | `{package-host,ipc,cas,ingest}-port`; `adapter-package-host-npm`, `adapter-ipc-{unix-socket,named-pipe}`, `adapter-cas-filesystem`, `adapter-ingest-npm` | XA-01, PR-01, PR-02, PR-04 to PR-06, PR-09, FF-01, LC08, XA-02, XA-09, RO-05 |
| Header sidecar & manifest gate (`ISidecarStagePort`, `DerivationContext`, `NIST SP 800-185` `KMAC256` / classical `BLAKE3` piece-group key wrap/unwrap `bench.rs`, pre-decapsulation root validation) | stages, `apps/{daemon,seed-host,wasm-demo,calibration}` | Family port + Concrete | `sidecar-stage-port`; `concrete-sidecar-stage` | CR-05, CR-06, CR-08, CR-11, EC-01, FF-04 |
| Swarm transport (`ITransportPort`, `librqbit` soft-fork + post-SHA-1 `piece_verifier`, zero leaked engine handle), peer discovery (`IDiscoveryPort`, `admit_peers`, `aggregate`, `seeder-map` reading `Deployment.locators` `BS20` with zero Layer-1 `ip:port` `BX09`/`BX12`), ciphertext seed host (`ISeedHostPort`, `obligated`/`voluntary` + random Merkle challenges), and embedded tables (`IStoragePort`) | `apps/{daemon,installer,relayer,claim-verifier,seed-host}` | Family port + Adapter | `{transport,discovery,seed-host,storage}-port`; `adapter-transport-rqbit`, `adapter-discovery-{local,dht,pex,tracker,seeder-map}`, `adapter-seed-host-{owned,rqbit}`, `adapter-storage-redb` | SW-01 to SW-07, EC-02, PR-05, XA-03, XA-10, BS20 |
| Chain forms & chain ports/adapters (including private EVM Solidity contract counterpart): see [chain-forms and chain family ownership](#chain-forms-and-chain-family-ownership) | stages, `apps/{daemon,installer,relayer,claim-verifier,seed-host,wasm-demo,calibration,harness-demo}` | Family port + Concrete / Adapter | `chain-forms-port`, `chain-port`; `concrete-chain-forms-evm`, `adapter-chain-base` | CR-09, LC-01 to LC-13, CD-03, CD-04, PC-02, PC-03, PC-07, LI-01, XA-06, XA-10, XA-11, BS20, S32, X33 |
| Explicit-`IntentNonce` submission (`ISubmissionPort`), `CAIP-19` `bytes64` payment-asset settlement (`IPaymentPort`), publisher-authority proofs (`IPublisherProofPort`), and `CT-CLAIM-VOUCHER-V1` vouchers (`IClaimVerifierPort`) | stages, `apps/{daemon,relayer,claim-verifier}` | Family port + Adapter | `{submission,payment,publisher-proof,claim-verifier}-port`; `adapter-submission-{self-funded,paymaster,relayer}`, `adapter-payment-{native,contract-asset}`, `adapter-publisher-proof-{provenance,maintainer-oauth}`, `adapter-claim-verifier-attestor` | LC-05, LC-10, LC-13, RO-01, RO-02, PC-01 to PC-07, XA-11, X33 |
| Custody (`ICustodyPort` `root`-only `holder_seed` & `Q17g` pairing), signing-only external wallets (`IWalletPort` `eip155` EIP-712), and `W3C CID v1.0`/`RFC 9964` `AKP` JCS `bytes64` DID identity (`IIdentityPort`) | stages, `apps/daemon` | Family port + Concrete / Adapter | `{custody,wallet,identity}-port`; `adapter-custody-keyring`, `concrete-custody-q17g-pairing`, `adapter-wallet-{eip1193,walletconnect}`, `concrete-identity-{publisher-authority,escrow}` | IW-01 to IW-07, PC-01, PC-02, S42, X33 |
| Host paths (`IPlatformPathsPort`), OS service lifecycle (`ILifecyclePort`), signed-artifact verification (`IArtifactVerifierPort`, `S30`), and compensable package-manager redirect (`IRedirectPort`) | `concrete-install-stage`, `apps/{installer,daemon}` | Family port + Adapter | `{platform-paths,lifecycle,artifact-verifier,redirect}-port`; `adapter-platform-paths-{linux,macos,windows}`, `adapter-lifecycle-{systemd,launchd,windows-service,scheduled-task}`, `adapter-artifact-verifier-{sigstore,authenticode,apple-notarization}`, `adapter-redirect-npm` | SI-03 to SI-07, IC-02, IC-03, IC-06, ST-02, XA-08 |
| Foundational cryptographic & cipher transforms (`ICipherPort` `AES-256-CTR`, `IHashingPort` `CT-MERKLE-512-4K-V1` & classical `BLAKE3`/`Bao`, `IKdfPort` `KMAC256` & classical `BLAKE3`, `ISignaturePort` `uint16` `SignatureSchemeId`) | concretes, adapters, `apps/*` | Family port + Thin concretes | `{cipher,hashing,kdf,signature}-port`; `concrete-cipher-aes-256-ctr`, `concrete-hashing-{ct-merkle,blake3-bao}`, `concrete-kdf-{kmac256,blake3-keyed}`, `concrete-signature-{ml-dsa-87,ml-dsa-65,composite-mldsa87-p384,ed25519,secp256k1}` (`bench.rs`) | CR-01 to CR-03, CR-05, CR-11, PR-02, S40, X33, E93 |
| Credential KEM, recipient envelope, & delivery-proof transforms (`IKemPort`, `IEnvelopePort`, `IDeliveryProofPort` with zero leaked algebraic types; pure-PQ concretes carry zero `pairing-capability` dep) | stages, chain adapters, `apps/*` | Family port + Thin concretes | `{kem,envelope,proof}-port`; `concrete-kem-{c12-mp,dual-c12-bls12-381}`, `concrete-kem-bb1-{bls12-381,bn254}-{arkworks,halo2curves}`, `concrete-envelope-{mlwe,ml-kem-pairwise,dual-mlwe-elgamal-bls12-381}`, `concrete-envelope-elgamal-{bls12-381,bn254}-{arkworks,halo2curves}`, `concrete-proof-{lnp22-ve,dual-lnp22-schnorr-bls12-381}`, `concrete-proof-schnorr-{bls12-381,bn254}-{arkworks,halo2curves}` (`bench.rs`) | CR-04, CR-08, CR-09, CD-01 to CD-03, CD-08, LC-08, IW-05, S32, X29, X31, X33, E93, E94 |
| Application plan-stage families (`identity`, `first-finder`, `delivery`, `resolution`, `install`, `publish`, `claim`) | `plan-orchestrator`, `apps/{installer,daemon,seed-host,wasm-demo,calibration,harness-demo}` | Family port + Stage concretes | `{identity,first-finder,delivery,resolution,install,publish,claim}-stage-port`; `concrete-{identity,first-finder,resolution,install,publish,claim}-stage`, `concrete-delivery-{mint-transfer,attempt-decrypt}` | SI-01 to SI-20, IC-01 to IC-08, PR-03, PR-06 to PR-12, EC-01 to EC-08, FF-01 to FF-09, CD-01 to CD-06, CD-08, IW-01 to IW-07, PC-01 to PC-07, CR-05, CR-07, LC-03, LI-01 |
| Pre-fold DAG fold orchestrator (`error`, `plan_intake`, `declaration_graph`, `fold`, `saga_runner`, `completer`), unified `settings-catalogue` (`declaration`, `error`, `admission`, `document_codec`, `catalogue`), and direct workspace instrumentation facade (`tracing` spans & `RO-03`–`RO-08` metrics, zero `telemetry` wrapper family) | all `apps/*` & `shells/*` | Orchestrator / direct facade | `plan-orchestrator`, `settings-catalogue` (plus direct workspace instrumentation facade configured at `apps/*`) | XA-01, IC-04, IC-05, IC-09, SI-10, SI-17, SI-19, ST-01 to ST-08, RO-03 to RO-08, XA-03, XA-04 |
| Shipped & unshipped composition roots: see [microbenchmarks and downstream calibration ownership](#microbenchmarks-and-downstream-calibration-ownership) | user, service, & dev entrypoints | Composition-root | `apps/{daemon,installer,cli,desktop,relayer,claim-verifier,seed-host,wasm-demo}`, `shells/{vscode-extension,npm-bootstrap}`, `site`, unshipped `apps/{calibration,harness-demo}` (`publish = false`) | SI-01, SI-02, SI-16, ST-05, IC-08, IC-10, RO-01, RO-02, SW-08, LI-01, CD-07, XA-05, XA-07, XA-11, AS-01 to AS-30 |

#### Chain-forms and chain family ownership

- `chain-forms-port` (`declaration`, `error`, `dyn`-compatible `IChainFormsPort` in `port`, `acceptance`, `call`) defines chain-canonical transcript, identity-derivation, and explicit-`IntentNonce` (`X33`) signed-intent product transforms over `protocol-products`, with zero dependency on signature concretes.
- `concrete-chain-forms-evm` (`20 B` `bytes20` EVM address derivation, `32 B` block/`txid` hashes, EIP-712 explicit-nonce signed intents, and `ChainedSchnorr`/`UnchainedLnp22`/`AlternativeDConjunctive` delivery-statement transcripts) is a thin concrete package exporting a zero-setting admission refusing extra configuration keys (`ConfigurationRefusal`).
- `chain-port` (`declaration`, `error` including `ServiceDeclarationRefusal`, `dyn`-compatible `IChainPort` in `port`, `acceptance`, `call`, 2-of-3 `quorum_view` `XA-06` via `clock-port`, and stateful `port_substitute`) abstracts authorization views, `LI-01` `ContentTermsProduct` & `BS20` `Deployment.locators` reads, proof verification, archive envelope recovery, and fee estimation.
- `adapter-chain-base` (`settings`, pre-fold read-only `service_declaration`, `error`, `rpc_transport`, `abi_bindings`, `archive_decoder`, `adapter`) privately owns and verifies the EVM Solidity Foundry counterpart suite on public-plaintext `Base` (`INCLUDED`/`SOFT`/`HARD`/`SETTLED`, `$0.00` public-only policy `LC-03`, mandatory `LI-01` `contentTerms`, mandatory initial `bytes64` `pq_key_commitment` anchors with `ML-DSA-87` rotation guard `X33`), while V2+ post-quantum target-chain integration sits cleanly behind `chain-port` and `chain-forms-port`.

#### Microbenchmarks and downstream calibration ownership

- Deterministic synchronous CPU and throughput microbenchmarks (`E93`) live directly on their owning algebraic-capability and concrete node folders as external `harness = false` `src/<folder>/bench.rs` targets (`criterion` strictly in `dev-dependencies`, zero `mod bench;` in `mod.rs`, exercising public and `test-support` surfaces only).
- `apps/calibration` (`publish = false`, excluded from end-user installers) sits strictly downstream of every application family port, concrete, adapter, and named plan it drives, owning zero parallel transforms, zero hex vector generators, and zero `CR-*` application requirements ([boundaries.md](../agents/standards/structure/boundaries.md), [workplan-structure.md](../agents/standards/structure/workplan-structure.md)). It drives async multi-plan sweeps through `plan-orchestrator` across classical and post-quantum suites and `Base` Sepolia, capturing workspace instrumentation timings/sizes, verifier gas, and `16 KiB` / `4 MiB` piece-group defaults into deterministic JSON release-evidence reports (`CD-07`, `AS-21`).
- `apps/harness-demo` (`publish = false`) runs isolated full-stack multi-participant `Anvil` / `Base` Sepolia scenarios, fault injection, Day-1 `bytes64` `pq_key_commitment` & `ML-DSA-87` rotation-guard checks, and clean-machine `AS-01`–`AS-30` verification outside package checks ([e2e.md](../agents/standards/testing/scopes/e2e.md), `XA-05`, `XA-07`).

## Settings service and catalogue

Every user-configurable value is declared once in `settings-catalogue/catalogue` (`ST-01`–`ST-08`), stored via `storage-port` with its default, override, and scope preserved as typed identifiers, admitted through its owning member's `settings` admission and `plan-orchestrator` (`plan_intake` and `plan-orchestrator/fold`, `IC-05`, `IC-09`) before taking effect, backed up and restorable without secrets (`ST-04`), and exposed identically across `apps/cli`, `apps/desktop`, `shells/vscode-extension`, and `ipc-port` (`ST-05`).

`apps/installer` supplies `settings-catalogue` defaults to `concrete-install-stage`, which presents path and `SI-20` consent items at onboarding. `apps/daemon` composes `settings-catalogue` over upstream ports, supplying operational settings strictly to post-fold member constructors after `plan-orchestrator/fold` admits the plan (while zero-setting concretes such as `concrete-chain-forms-evm` refuse extra configuration keys via their zero-setting admissions).

**Rules that apply to every setting.**

- **Nothing protocol-fixed is a setting.** A value the deployment's hash-card fixes, the piece-group size, the IV, `τ_soft`, `τ_wallet`, `minSettlementTier`, the suite, is read from the record as the identifier the deployment declares and never from configuration. A client may apply a *stricter* local policy where the specification says a limit is conforming-client policy, never a looser one.
- **Scope is declared.** The catalogue owns the setting-scope identifier, one canonical spelling per member: machine, identity, or project. Machine settings need local presence and a control principal; identity settings follow the identity across its admitted devices; project settings live with the package-manager redirect scope.
- **Presence-required settings are marked.** A setting that names a chain, relayer, discovery, or wallet endpoint, the custody member, the redirect scope or the package managers redirected, the upstream registry URL, update verification, or the request and prefetch consent items requires local presence whatever its scope, and the catalogue marks it, each adapter and endpoint selection carried as its owning family's member or value identifier.
- **Paths are repointable.** Every store root is a setting with a platform default (`platform-paths-port`); changing one runs a lease-fenced `plan-orchestrator` saga that migrates contents, is reversible via compensation, and refuses to point two stores at one location (`ST-03`). Nothing in this document is a fixed path; every path shown is the default.
- **Validation before effect.** A change is validated against `settings-catalogue` constraints and, where it touches an adapter or concrete, admitted through that member's `settings` admission and `plan-orchestrator/fold` (`IC-05`, `IC-09`) before taking effect; an invalid value or incompatible DAG is refused as a typed `ConfigurationRefusal` or `CompositionRefusal` with no side effect.
- **Restart requirements are declared.** A setting states its apply mode — live, next job, or after daemon restart — as the catalogue's apply-mode identifier with one canonical spelling per member, and the surface says so.
- **Secrets are never settings.** A setting may reference custody; it never holds a key, a seed, or a credential.
- **Export and import** produce a versioned document without secrets, for backup and for a second machine, subject to the same validation on import, the identifiers rendered to their canonical spellings only at that document boundary.
- **Every change is traced**: surface, principal, old and new value preserved as their typed identifiers in the consent trace and diagnostics and rendered to canonical spellings only at the output boundary, so a rerouted toolchain is always explainable.

**Catalogue, by category.** Columns: setting, default, scope, applies, MVP exposure. Scope, applies, and exposure are the catalogue's own closed-set identifiers, each with one canonical spelling per member; adapter, endpoint, holding-policy, network-profile, device-role, wallet-provider, instrumentation-level, and consent-item values are carried as their owning packages' member or value identifiers, the table rendering their canonical spellings. "Exposed" means visible and editable in the MVP surfaces; "mechanism only" means declared and stored but shown only under advanced or diagnostics, so it exists to be exposed later.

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
| Package host | Hedge delay per source, after which the next source starts in parallel; source deadline; bounded wait for a grant when upstream is unavailable | Shipped defaults, tuned from instrumentation | Machine | Live | Exposed under advanced |
| Seeding | Upload bandwidth limit; download bandwidth limit | Unlimited; unlimited | Machine | Live | Exposed |
| Seeding | Idle CPU limit; schedule windows; pause on battery; pause on metered connection | None; none; on; on | Machine | Live | Exposed |
| Seeding | Listening port and interface; port mapping | Random; all; on | Machine | Restart | Exposed |
| Seeding | Seed host member through the seed-host family's member identifier, owned or rqbit, and the rqbit application's endpoint | Owned | Machine | Restart | Exposed; presence-required |
| Seeding | Per-object seed or do not seed; obligated holdings visible and not evictable | Seed all held | Identity | Live | Exposed |
| Network | Transport members enabled through the transport family's member identifier | BitTorrent, the only real declared MVP member | Machine | Restart | Mechanism only until a second transport exists |
| Network | Discovery members enabled through the discovery family's member identifier — DHT, tracker, PEX, local, on-chain seeder map, an absent list meaning the real declared set; tracker URLs | All; project tracker | Machine | Restart | Exposed; presence-required |
| Network | Peer connection limits; encryption requirement for compatibility peers | Adapter defaults | Machine | Live | Mechanism only |
| Chain | Network profile as `chain-port`'s network identifier: `Base` mainnet (`$0.00` public launch), `Base` Sepolia, local `Anvil` | `Base` mainnet (public-plaintext launch) | Machine | Restart | Exposed under advanced; presence-required |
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
| Publisher | Issuance policy: available for sale, price, limits, per-request approval (`$0.00` public-plaintext restriction enforced on `Base`, `LC-03`) | Not available | Identity | Live | Mechanism only; the dogfood publisher uses it |
| Publisher | Publisher seed custody and proof-class preference through the publisher-proof family's proof-class identifier | Custody member; strongest declared proof class | Identity | Live | Mechanism only |
| Privacy | Prefer own-node state reads; instrumentation level through `settings-catalogue`'s instrumentation-level identifier: off, local only, export | Off; local only | Identity | Live | Exposed |
| Privacy | Show first-run disclosure again | — | Machine | — | Exposed |
| Updates | Update channel; automatic update; artifact verification policy through the artifact-verifier family's scheme identifier | Stable; on; required | Machine | Live | Exposed; presence-required |
| Consent | Account-link step, a consent item under the catalogue's consent-item identifier | Unavailable in the MVP | Identity | — | Shown, not editable |
| Diagnostics | Log level; trace export target through `settings-catalogue`'s export-target identifier (`XA-11` TLS 1.3 where exported); metrics retention | Info; none; collector default | Machine | Live | Exposed |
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

Framing uses length-prefixed `canonical-codec` messages over `adapter-ipc-unix-socket` (macOS/Linux) or `adapter-ipc-named-pipe` (Windows), carrying a correlation ID and `StageIdempotencyKey` on mutations. Because every process of the installing user shares one OS principal (`XA-09`), every `XA-02` presence-required call issues a pending nonce and executes only after confirmation through a daemon-owned dialog or native OS prompt that no IPC message or lifecycle script can satisfy alone, recording surface, principal, and nonce confirmation in `consent_trace`.

**Private chain-adapter contract counterpart (`adapter-chain-base` EVM Solidity suite on public-plaintext `Base`).** Every closed-set value (`suiteId`, `sourceId`, `commitmentSchemeId`, `paymentAsset`, `statementVersion`, `verifierForm`, `schemeId: uint16`, `role`, `minSettlementTier`) renders on chain solely by its provider-owned wire code, resolved via `AdapterRegistry`:
- *Registry & decoupled commitment deployments (`LC-01`, `LC-03`, `LC-09`):* `registerAsset` (keyed by 64-byte `CT-MERKLE-512-4K-V1` `asset_root`, appending `(root, signedStatementOrAbsence)` to `AliasRecord`), `registerDeployment` (enforcing sidecar-per-live-set coverage, `$0.00` public-plaintext restriction on `Base` `LC-03`, and upstream attestation verification via `IAttestationVerifier` — `RIP-7212` `P-256` at `0x100`, `LC08`), `addSidecar`, `registerParameterSet`, `retireParameterSet`, `rotateSourceKey`, `revokeSourceKey`, and paginated `resolve` / `resolveBatch`.
- *Envelope keys & settlements (`LC-05`, `LC-08`, `LC-10`–`LC-12`):* `registerEnvelopeKeys(suiteId, keys, popProof, intentSig)` (Schnorr PoP + identity-element rejection on `Base`); `mint`, `lock(entitlement, seller, price, paymentAsset, expiry)` via `IPaymentAsset` (`paymentAsset: bytes64` `CAIP-19`), `deliver` (`(entitlement, previousEnvelope, newEnvelope, transferProof)` via pairing precompiles under `schnorr_fs` on `Base`; 1-step unchained `(entitlement, newEnvelope, transferProof)` under `lnp22_ve` verified natively in Rust), `withdrawLapsed`, `grant`, `replace`, `requestGrants`, `withdrawRequests`, `openRequests`, and disabled direct `ERC-721` transfer/approval entry points (`LC-11`).
- *Authorization, escrow, claims, & Day-1 PQ identity anchors (`LC-06`, `LC-07`, `LC-13`, `PC-03`, `PC-07`, `X33`):* `evaluateAuthorization` and `evaluateAuthorizationBatch`; `registerEscrow`, `submitClaim(claimSet, voucher)` verifying `CT-CLAIM-VOUCHER-V1` (`ML-DSA-87`, explicit `voucher_nonce` `X33`, dual-signed on `Base`), `transferAuthority`, `rotateVerifierKey(keyId, schemeId, keyCommitment, window)`, and `revokeVerifierKey`; account-based `IdentityAccount` (`20 B` `ERC-1271` + EIP-712 on `Base`) exposing `bindHandshakeKey(schemeId, keyCommitment, pqKeyCommitment, anchorHash, intentSig)`, `rotatePqKeyCommitment(newPqCommitment, mldsa87SelfSig, intentSig)`, `admitDevice`, `rescopeDevice`, `revokeDevice`, and `isDeviceAdmitted` — every mutation taking explicit signed nonces (`X33`).

**Relayer service (`apps/relayer`, `XA-11` TLS 1.3 `0x11ED`/`0x11EC`, pinned `ML-DSA-87`).** `POST /sponsor/binding`, `POST /sponsor/device`, `POST /sponsor/requests`, and `POST /sponsor/mint` enforce global per-window expenditure budgets and maximum sponsored liabilities ahead of per-identity limits (`LC-10`, `RO-01`), routing via `submission-port` (`adapter-submission-paymaster` `Base` ERC-4337 bundler/paymaster and `adapter-submission-relayer`) and refusing all nonzero purchases (`RO-02`); `GET /cost` and `GET /budget` report spend and remaining capacity.

**Claim verifier service (`apps/claim-verifier`, `XA-11` TLS 1.3 `0x11ED`/`0x11EC`).** `POST /claim/verify` runs Sigstore provenance-then-OAuth verification and emits `CT-CLAIM-VOUCHER-V1` binding `(chain_id, registry_contract, voucher_nonce, verifier_key_id, claimant_identity, claimant_pq_commitment: bytes64, claimant_param_set_digest: bytes64, proof_class, claim_set_root: bytes64, issued_at, expires_at)` under `ML-DSA-87` (`ctx = "chaintorrent.claim-voucher.v1"`, dual-signed on `Base`, `PC-03`, `X33`); `GET /key` returns the active `(verifier_key_id, scheme_id, key_commitment: bytes64)`.

**Empirical calibration output & release-evidence report (`apps/calibration`, `publish = false`).** Complementing per-folder `bench.rs` microbenchmarks (`E93`), every `apps/calibration` sweep writes typed plan-cell outcomes (completed, incompatible, or refused, rendered solely as canonical spellings or wire codes) to configured stdout/file destinations, emitting JSON release-evidence records of capsule/envelope/proof byte sizes, per-group decapsulation and proof timings across classical and post-quantum suites, live `Base` Sepolia verifier gas, and piece-group defaults in force (`16 KiB` classical; `4 MiB` PQ, `CD-07`, `AS-21`).

# Database Schemas

**On-chain state (`adapter-chain-base` private EVM Solidity suite on `Base`).** Protocol digests, Merkle roots, payment-asset identifiers, and key commitments standardize on **`bytes64`** (`64`-byte / `512`-bit raw non-scalar values stored as `bytes32[2]` / `64`-byte ABI slices on 32-byte `Base` EVM), `schemeId` uses **`uint16`**, and `IdentityId` uses `20 B` `address` (`bytes20` in transcripts) on `Base` (`S41`, `S42`):

- `Asset`: `root bytes64` (universal `CT-MERKLE-512-4K-V1` `asset_root` in `Public` mode; `ciphertextRoot` in `Keyed`/`Absent` mode), `authority IdentityId`, `authorityPqCommitment bytes64` (mandatory initial `ML-DSA-87` commitment on `Base`), `proofClass uint8`, `entitlementAdapter IdentityId`, `issuanceAuthority IdentityId`, `contentTerms bytes` (`ContentTermsProduct`, mandatory rights-holder content terms enforced on publication per `LI-01`), `liveParameterSets bytes64[]`, `deployments bytes64[]`.
- `Deployment`: `deploymentId bytes64`, `compatibilityStatementId bytes64` (admitted `protocol-products/compatibility_suite` statement, `IC-05`, `IC-09`), `cipherId uint8`, `counterLayout uint8`, `iv bytes`, `pieceSize uint32`, `pieceGroupSize uint32`, `totalExtent uint64`, `commitmentSchemeId uint8` (per-deployment publisher-selectable scheme for `ciphertextRoot` & `sidecar.root` decoupled from universal `Public` `asset_root`), and `sidecars (parameterSetId bytes64, root bytes64, locator bytes)[]`.
  Also carries `kdfId uint8`, `codecId uint8`, `formsId uint8`, `statementVersion uint16`, optional pairing-capability curve/scalar tags `(usesPairingAlgebra bool, hashToScalarId uint8, targetGroupEncodingId uint8)` (populated only when a pairing-based concrete is selected), `tauSoft uint32`, `tauWallet uint32`, `minSettlementTier uint8`, `ciphertextRoot bytes64`, `plaintextRootMode uint8` (`Public`, `Keyed`, `Absent`), `plaintextRoot bytes64`, `locators bytes[]`, and `advisoryRoot bytes64`.
- `ParameterSet`: `id bytes64` (`cSHAKE256-512` parameter-set digest), `asset bytes64`, `compatibilityStatementId bytes64`, `material bytes` (`(A, u, z_pub)` in `c12_mp`; `(g1, u0, u1, g2, hpub)` in `bb1`), `credentialForm uint8`, `identityScope uint8` (`asset` vs. `entitlement`), `live bool`.
- `EnvelopeKeys`: `identity IdentityId`, `compatibilityStatementId bytes64`, `keys bytes` (`Module-LWE` `(seed_B, t_B)` with `T1` PoP; `(pk1, pk2)` with Schnorr PoP), `digest bytes64`.
- `Entitlement`: delivery-gated bearer token (`ERC-721` on `Base` behind `IEntitlement`); `asset bytes64`, `parameterSet bytes64`, `interval uint64`, `holderKeys bytes`, `envelopeDigest bytes64`.
- `Lock`: `entitlement uint256`, `buyer IdentityId`, `seller IdentityId`, `price uint256`, `paymentAsset bytes64` (`CAIP-19`-mapped `payment_asset_id`), `expiry uint64`.
- `AliasRecord`: keyed by `(namespaceId bytes32, opaqueKey bytes)` (`name@version` for npm); append-only entries `(root bytes64, statement bytes)` carrying the signed upstream statement or explicit absence flag, never rebound or removed.
- `SourceKey`: `sourceId uint8`, `schemeId uint16`, `keyId bytes64`, `key bytes`, `activeFrom uint64`, `revokedAt uint64` (`P-256` source keys `LC08`).
- `Escrow`: keyed by `deploymentId bytes64`; `asset bytes64`, `provenance bytes`, `attestation bytes`, `parameterSet bytes64` (zero maintainer commitment `PC-02`).
- `Binding`: `identity IdentityId`, `schemeId uint16`, `handshakeKeyCommitment bytes64` (`H_512("CT-KEY-COMMIT-V1" ‖ ...)`), `pqKeyCommitment bytes64` (mandatory initial `ML-DSA-87` commitment on `Base`, rotation-guarded by self-signed `ML-DSA-87` calldata signature), `anchorHash bytes64` (`cSHAKE256-512` over RFC 8785 JCS `DID Document`).
- `IntentNonce` & `VoucherNonce` (`X33`): `IntentNonce` keyed by `identity IdentityId` (`uint64` monotonic counter); `VoucherNonce` keyed by `(verifierKeyId bytes64, voucherNonce uint64)` (`bool` spent flag, never signature bytes).
- `DeviceSigner`: keyed by `(identity IdentityId, keyCommitment bytes64)`; `schemeId uint16`, `role uint8`, `permissions uint256`, `admittedAt uint64`, `revokedAt uint64`.
- `Request`: keyed by `(identity IdentityId, asset bytes64)`; `openedAt uint64`, `closedAt uint64`, `closedBy uint8`.
- `VerifierKey`: `verifierKeyId bytes64`, `schemeId uint16`, `keyCommitment bytes64`, `status uint8`, `activeFrom uint64`, `expiresAt uint64`, `revokedAt uint64` (`PC-07`).
- Settlement calldata and events carry full `E_n` (plus `E_o` in chained `schnorr_fs`) and delivery proofs (`CD-04`).

**Idempotency & saga custody store (`idempotency-store-port` / `adapter-idempotency-store-redb` + `at-rest-cipher-port` / `adapter-at-rest-cipher-aes-gcm`, `XA-03`).** Dedicated durable tables enforcing lease-fenced irreversible effects and saga recovery ([families.md](../agents/standards/families.md), [errors-and-returns.md](../agents/standards/code/errors-and-returns.md)):

- `stage_leases_and_outcomes`: key `StageIdempotencyKey` (carrying issue time); value monotonic `FencingToken` (incremented on every grant; superseded renewals/writes rejected; retries while live refused as `LiveLeaseConflict`), lease expiry via `clock-port`, keyed-digest `InputFingerprint` (`KeyPayloadMismatch` on mismatch), at-rest `AES-256-GCM`-encrypted in-flight `single_use_wrapper` custody (erased on commit/claim or expiry; duplicate claims refused as `AlreadyClaimedSingleUseOutput`), service deduplication identity (`IntentNonce` / `VoucherNonce` `X33`), and **data-only settlement outcome records** holding output product encodings or observed service settlement facts — **never** stored errors or error codes (settled failures replay via `ReplayedFailure` carrying the outcome record).
- `saga_runs`: key run-level saga idempotency key; value ordered `compensable` stage completion states, active fencing lease, reverse-topological compensation progress, finalizer status, and background `plan-orchestrator/completer` escalation state (`operator-escalation-port`, `XA-04`).

**Daemon transactional tables (`storage-port` / `adapter-storage-redb`).** Keys and values framed via `canonical-codec`; no consumer outside `adapter-storage-redb` names `redb`. Every closed-set field below is stored as its owning typed identifier — never raw text, and never stored error objects or error codes ([types.md](../agents/standards/code/types.md), [errors-and-returns.md](../agents/standards/code/errors-and-returns.md)) — and rendered to canonical spellings only at export and diagnostic boundaries:

- `jobs`: key job id; value kind and lifecycle state as their typed job identifiers, active stage progress, `StageIdempotencyKey` reference, created, updated (holding zero persisted error objects or error strings).
- `resolutions`: key request correlation id; value path chosen and outcome as their typed resolution identifiers, timings.
- `ciphertext_index`: key `bytes64` ciphertext root; value size, transports and locators as `transport-port` member and locator product identifiers, holding reason as `seed-host-port`'s holding-kind identifier (`obligated` or `voluntary`), sidecar roots held.
- `cas_index`: key `bytes64` `CT-MERKLE-512-4K-V1` `asset_root`; value size, upstream integrity, resolving projects, pinned, last used.
- `entitlements`: key entitlement id; value asset, parameter set, interval index, `bytes64` envelope digest, `custody-port` reference to the persistent envelope; never the decrypted credential.
- `requests`: key `bytes64` asset root; value state as its typed request-state identifier (`queued`, `submitted`, `open`, `fulfilled`, `withdrawn`, `refused`), batch transaction reference, typed pending-reason identifier when pending, and timestamps.
- `independence`: key `bytes64` asset root; value plaintext held, ciphertext held with its parameter sets, credential held with its set, `independent` or `pending` as its typed independence-state identifier with its reason identifier, and the projects whose lockfiles name the asset.
- `state_views`: key node id and reference; value tier as `chain-port`'s settlement-tier identifier, timestamp, result cache bounded by `τ_soft`.
- `settings`: key `settings-catalogue` identifier; value schema version, default, user override, scope and apply mode as `settings-catalogue` identifiers, constraint reference, last changed by surface and principal; secrets only as `custody-port` references.
- `health`: key subsystem identifier; value state as its typed health identifier and last active probe.
- `consent_trace`: key event id; value surface, principal, and operation as its typed consent-operation identifier, shown-and-acted flags, timestamp.

**Plaintext CAS layout (`cas-port` / `adapter-cas-filesystem`).** Under the repointable CAS root (default platform app-data `cas`): `{cas_root}/{root_hex[0..2]}/{root_hex[2..4]}/{root_hex}/` keyed universally by the 64-byte `CT-MERKLE-512-4K-V1` `asset_root`, holding the verified `.tgz` tarball and manifest, with `{cas_root}/tmp/` on the same volume for atomic temp-then-rename commit and `reconcile` (`PR-04`, zero symlinks).

**Ciphertext store layout (`seed-host-port` / `adapter-seed-host-owned` & `adapter-seed-host-rqbit`).** Under the repointable swarm root (default platform app-data `swarm`): `{swarm_root}/{root_hex[0..2]}/{root_hex}/` keyed by `bytes64` ciphertext or sidecar root, holding pieces and the verified-streaming Merkle outboard (`3.125%` under `CT-MERKLE-512-4K-V1` or declared `commitment_scheme_id`). Under `adapter-seed-host-rqbit`, delegated external `rqbit` HTTP custody is audited via random streaming Merkle challenges (`SW-04`).

**Custody store (`custody-port` / `adapter-custody-keyring`).** One OS credential-store wrapping key per identity (`keyring`) encrypting version-headed blobs (`adapter_version`, `wrapping_key_id`, derivation params) on disk (`at-rest-cipher-port`): `root` devices hold `holder_seed`, handshake key, and `ML-DSA-87` PQ anchor key; every device holds its own `ML-DSA-87` device key and role delegation; `root`/`reader` devices hold `envelope_secrets` (`dk_pair` and hedged coin `m` erased immediately after `Q17g` pairing `concrete-custody-q17g-pairing`); and issuers/holders store `R_Z`-erased issuance secrets (`[MP12]` `T_0` or `α`), publisher seeds, and per-entitlement `(envelope, interval)` records — never decrypted credentials or piece-group keys (`IW-04`).

**Direct instrumentation metrics schema.** Secret-free spans and `RO-03`–`RO-08` metrics emitted directly through the workspace instrumentation facade (`secret_wrapper` rendering only closed form descriptors) and correlated by request ID: resolution path/reason, CAS hit, cross-project reuse, batched request/grant timing, independent closure fraction, install wall-clock, authorization fraction, state-read count/latency, per-group decapsulation and `KMAC256` timings, proof/verifier gas and CPU, swarm/ingest bytes, relayer gas, saga/lease outcomes, cold-start (`RO-08`), idle footprint (`RO-07`), and port health.

**Sample deployment for the site demonstration.** A small deterministic sample plaintext, ciphertext, `CT-MERKLE-512-4K-V1` outboard, sidecar, parameter set, and sample credential bundled into `apps/wasm-demo` for zero-network browser execution.

# Proposed File Tree

Package, flat node-folder, and element-file anatomy conforms strictly to [workplan-structure.md](../agents/standards/structure/workplan-structure.md), [tdd-ordering.md](../agents/standards/structure/tdd-ordering.md), [boundaries.md](../agents/standards/structure/boundaries.md), [families.md](../agents/standards/families.md), [composition.md](../agents/standards/code/composition.md), [mocks.md](../agents/standards/testing/mocks.md), and [integration.md](../agents/standards/testing/scopes/integration.md):
- **Flat child node folders & zero barrels.** Every package holds flat child node folders directly beneath `src/lib.rs` (Rust: `pub mod` for exported entries, `pub(crate) mod` for package-visible helpers, zero root `pub use`, zero `provides.rs`) or `src/` (TypeScript: explicit subpath `exports` in `package.json`, zero `index.ts` or `*.provides.ts` barrels, zero root re-exports), with **zero nested node folders**. Executable specifications (`Requirements:` tags, module-path cross-references, and function branch contracts) live in module documentation (`//!` in `src/<folder>/mod.rs` in Rust; `/** @module */` in `src/<folder>/<folder>.ts` in TypeScript).
- **Element files per node folder.** In Rust: `interface.rs` → `mock.rs` (behind `#[cfg(any(test, feature = "test-support"))]`) → `test.rs` / `test_*.rs` (`#[cfg(test)]`) and `///` doctests → product receipt decoder & implementation in `mod.rs`, plus optional `bench.rs` registered as an external `harness = false` `[[bench]]` target (`dev-dependencies` only, never `mod bench;`). In TypeScript: `[folder].interface.test.ts` → `[folder].interface.ts` → `[folder].mock.ts` (`/test-support`) → `[folder].guard.test.ts`, `[folder].test.ts`, and `@example` JSDoc doctests → `[folder].guard.ts` and `[folder].ts`, plus optional `[folder].bench.ts` (omitted from `exports`).
- **Three rings & private contract counterparts.** Upstream shared-product, algebraic-capability, and `*-port` packages precede separate thin per-identifier `concrete-*` and `adapter-*` packages (`settings` → `declaration` or `service_declaration` → `error` → `concrete` or `adapter`), which precede `plan-orchestrator`, `settings-catalogue`, `apps/*`, and `shells/*`. `adapter-chain-base` privately encapsulates the EVM Solidity Foundry suite (`[Contract]Mock.sol`, `MockI<Interface>`), verified from its owning adapter test target against `protocol-products` form generators. Near-term source-unit packages list exact flat node folders; downstream cluster packages expand in place into flat `<package>/<folder>` rows per milestone under `refine` ([roles.md](../agents/process/roles.md), [dependency-map.md](dependency-map.md)).

```
ChainTorrent/
  Cargo.toml                          workspace members, lint table (forbid unsafe_code & as_conversions; deny unwrap/expect/panic), librqbit [patch] overlay
  rust-toolchain.toml  clippy.toml  deny.toml   pinned toolchain, lint thresholds, cargo-deny license/advisory gates (LI-01)
  packages/
    # --- Upstream Ring: Shared-Product & Algebraic-Capability Packages (Not Families) ---
    boundary-wrappers/                src/lib.rs -> flat folders:
      secret_wrapper/                 zeroize-on-drop, keyed digest, form-descriptor-only Debug/Display [CR-07, IW-04]
      single_use_wrapper/             !Clone move-only wrapper, borrow decode, single commit [CR-07, CD-08]
      idempotency_primitives/         StageIdempotencyKey, monotonic FencingToken, InputFingerprint, data-only outcomes [XA-03]
    canonical-codec/                  algebraic capability:
      field_frame/                    FieldFrame & ICanonicalWordCodec deterministic field-count/kind codec [XA-01, CR-03, CR-04, CR-09]
      evm_abi/                        32-byte word EVM canonical ABI via alloy-primitives + alloy-sol-types [XA-01, CR-09, LC-13]
    protocol-products/                closed form descriptors, private encodings, encoders, receipt decoders, proptest test-support generators:
      deployment_identity/            bytes64 deployment/suite/parameter-set, PrincipalId, EntitlementId, IntervalIndex, SettlementTierIdentifier, PaymentAssetId, ContentTermsProduct [XA-01, IC-05, IC-09, LC-04, LC-10, LI-01]
      piece_geometry/                 GroupIndex, piece/group size, addressable extent products [XA-01, CR-01, CR-06]
      merkle_commitment/              CT-MERKLE-512-4K-V1 & classical BLAKE3/Bao root/outboard/slice/challenge forms [XA-01, CR-02, EC-02, SW-04]
      key_commitment/                 uint16 SignatureSchemeId, handshake/pq_key_commitment, DidDocumentAnchor, TlsProfileDescriptor forms [XA-01, XA-11, IW-03, S42, X33]
      swarm_locators/                 SwarmLocatorProduct & CandidatePeerProduct data forms [XA-01, SW-01, SW-02]
      credential_forms/               IdentityScope, AlgebraicCapabilityChoice, parameter-set & credential/witness forms [XA-01, CR-07, CR-08, CD-08]
      capsule_and_key_forms/          CapsuleProduct & single-use/wrapped PieceGroupKeyProduct forms [XA-01, CR-06 to CR-08]
      envelope_and_pop_forms/         EnvelopeAlgebraIdentifier, EnvelopePublicKeyProduct, T1/Schnorr/dual PoP, & EnvelopeProduct [XA-01, CR-04, LC-08, IW-05, S32]
      delivery_statements/            VerifierForm, DeliveryStatementVersion, ChainedSchnorr/UnchainedLnp22/AlternativeDConjunctive statements & proofs [XA-01, CR-09, CD-01, CD-02, S32]
      intent_and_voucher_forms/       explicit-nonce SignedIntentProduct & dual-signed CT-CLAIM-VOUCHER-V1 forms [XA-01, LC-13, PC-03, X33]
      compatibility_suite/            immutable compatibility-statement & hash-card product forms [XA-01, IC-05, IC-09, CR-06, LI-01]
    lattice-capability/               pure-Rust structured-lattice algebraic capability (zero pairing-capability dep):
      ntt_ring/ (+ bench.rs)  discrete_gaussian/ (+ bench.rs)  mp12_trapdoor/ (+ bench.rs)  c12_mp_kem/  abdlop_commitment/  mlwe_envelope_pop/  lnp22_ve_prover/  lnp22_ve_verifier/   [CR-04, CR-07 to CR-09, CR-11, CD-01 to CD-03, CD-08, LC-08, X29, X31, E93, E94]
    pairing-capability/               algebraic capability (each curve folder declares external bench.rs):
      pairing_trait/  bn254_arkworks/  bn254_halo2curves/  bls12_381_arkworks/  bls12_381_halo2curves/   [CR-10, E93]
    hash-to-scalar-capability/        algebraic capability (zero pairing-capability dep; keccak256_scalar declares bench.rs):
      scalar_hash_trait/  keccak256_scalar/   [CR-08, CR-10, CR-11, E93]
    pairing-protocol-capability/      generic pairing arithmetic over IPairingCapability & IHashToScalarCapability:
      bb1_kem/  elgamal_envelope/  schnorr_prover/  schnorr_verifier/   [CR-04, CR-08, CR-09, CD-01 to CD-03, CD-08, LC-08]

    # --- Upstream Ring: Family-Port Packages (declaration -> error -> port -> acceptance -> call [-> reconcile] [-> port_substitute]) ---
    entropy-port/                     OS CSPRNG port + port_substitute [CR-05]
    clock-port/                       monotonic/wall clock port + advancing port_substitute [XA-06, XA-10]
    filesystem-port/                  principal-permissioned paths & atomic temp-then-rename port + reconcile + port_substitute [SI-05, PR-04, XA-03]
    idempotency-store-port/           FencingToken leases, single-use custody, data-only outcomes + port_substitute [XA-03]
    at-rest-cipher-port/              custodied secret encryption & claim/expiry erasure port + port_substitute [CR-07, IW-05]
    operator-escalation-port/         unresolvable-lease & compensation-incident alert port + reconcile + port_substitute [XA-03, XA-04, RO-05]
    hashing-port/                     verified-streaming Merkle, raw bytes64 digest, & SHAKE256 XOF port [CR-02, CR-11, EC-02, SW-04, PR-02]
    kdf-port/                         domain-separated KDF & dual-PRF combiner port [CR-05, CR-11]
    signature-port/                   uint16 SignatureSchemeId sign/verify port (0 secp256k1 rotation/migration authority) [CR-03, S40, X33]
    chain-forms-port/                 evm (bytes20, EIP-712, ChainedSchnorr/UnchainedLnp22/AlternativeDConjunctive) transcript/intent port [CR-09, LC-13, S32, X33]
    kem-port/                         setup/issue/reissue/encapsulate/decapsulate & AssetScope/EntitlementScope port [CR-08, CD-08, S32]
    envelope-port/                    generate_keys/verify_pop/wrap/unwrap recipient, dual, & Q17g pairwise port [CR-04, LC-08, IW-05, S32]
    proof-port/                       prove_mint/prove_transfer/verify delivery-proof port [CR-09, CD-01, CD-02, S32]
    chain-port/                       declaration/ error/ port/ acceptance/ call/ quorum_view/ port_substitute/ [LC-01, LC-03, LC-04, LC-06, CD-04, LI-01, XA-06, BS20, X33]
    storage-port/                     transactional embedded table & checkpoint port + port_substitute [XA-03, SW-05]
    transport-port/                   locator & Merkle-verified piece swarm transport port (zero engine handle) + port_substitute [SW-01, SW-06, EC-02]
    discovery-port/                   declaration/ error/ port/ acceptance/ admit_peers/ aggregate/ call/ port_substitute/ [SW-02]
    seed-host-port/                   obligated/voluntary ciphertext seed-host & Merkle-challenge port + reconcile + port_substitute [SW-03 to SW-07, PR-05]
    cipher-port/                      AES-256-CTR 64/64 counter-layout payload cipher port [CR-01]
    sidecar-stage-port/               derivation_context/ declaration/ error/ port/ acceptance/ call/ [CR-05, CR-06, CR-11, EC-01]
    platform-paths-port/  ipc-port/  lifecycle-port/  artifact-verifier-port/  redirect-port/   host/IPC/installer ports [SI-03 to SI-07, IC-02, IC-03, IC-06, XA-01, XA-02, XA-08, XA-09]
    cas-port/  package-host-port/  ingest-port/   CAS, loopback npm registry, & upstream attestation intake ports [XA-01, PR-01, PR-02, PR-04 to PR-06, PR-09, FF-01, LC08]
    custody-port/  wallet-port/  identity-port/   custody, signing-only wallet, & W3C CID/AKP DID ports [IW-01 to IW-07, PC-01, PC-02, S42, X33]
    payment-port/  submission-port/  publisher-proof-port/  claim-verifier-port/   settlement & claim ports [LC-05, LC-10, LC-13, RO-01, RO-02, PC-01 to PC-07, XA-11, X33]
    identity-stage-port/  first-finder-stage-port/  delivery-stage-port/  resolution-stage-port/  install-stage-port/  publish-stage-port/  claim-stage-port/   stage ports (+ reconcile) [SI-01 to SI-20, PR-03 to PR-12, EC-01 to EC-08, FF-01 to FF-09, CD-01 to CD-06, CD-08, IW-01 to IW-07, PC-01 to PC-07, LI-01]

    # --- Implementation Ring: Thin Concrete & Process-Boundary Adapter Packages (Composition Roots Only) ---
    adapter-entropy-os/               settings/ declaration/ error/ adapter/ (rand_core + getrandom) [CR-05]
    adapter-clock-os/                 OS monotonic & wall-clock adapter [XA-06, XA-10]
    adapter-filesystem-os/            OS principal-permissioned & atomic-rename adapter [SI-05, PR-04]
    adapter-idempotency-store-redb/   redb lease-fenced custody & data-only outcome store adapter [XA-03]
    adapter-at-rest-cipher-aes-gcm/   aes-gcm custody encryption adapter [CR-07, IW-05]
    adapter-operator-escalation-ipc/  local IPC/diagnostic unresolvable-lease alert adapter [XA-03, XA-04, RO-05]
    concrete-hashing-ct-merkle/       settings/ declaration/ error/ tree_engine/ concrete/ (+ bench.rs; tiny-keccak CT-MERKLE-512-4K-V1) [CR-02, CR-11, EC-02, SW-04, E93]
    concrete-hashing-blake3-bao/      classical BLAKE3/Bao 1 KiB-leaf concrete (+ bench.rs) [CR-02, CR-11]
    concrete-kdf-kmac256/             settings/ declaration/ error/ concrete/ (+ bench.rs; NIST SP 800-185 KMAC256) [CR-05, CR-11, E93]
    concrete-kdf-blake3-keyed/        classical BLAKE3 keyed KDF concrete (+ bench.rs) [CR-05, CR-11]
    concrete-signature-ml-dsa-87/     settings/ declaration/ error/ concrete/ (+ bench.rs; fips204 Cat 5 ML-DSA-87) [CR-03, E93]
    concrete-signature-ml-dsa-65/  concrete-signature-composite-mldsa87-p384/  concrete-signature-ed25519/  concrete-signature-secp256k1/   [CR-03, IW-07, LC-13, S40, X33]
    concrete-chain-forms-evm/         zero-setting EVM chain transcript & explicit-nonce intent concrete [CR-09, LC-13, S32, X33]
    concrete-cipher-aes-256-ctr/      AES-256-CTR 64/64 payload cipher concrete (+ bench.rs) [CR-01]
    concrete-kem-c12-mp/              settings/ declaration/ error/ concrete/ (+ bench.rs; pure-PQ [MP12] AssetScope over lattice-capability, 0 pairing dep) [CR-08, CD-08, E93, E94]
    concrete-kem-dual-c12-bls12-381/  Alternative D C11a + C12-MP KMAC256 EntitlementScope combiner (+ bench.rs) [CR-08, CD-08, S32]
    concrete-kem-bb1-bls12-381-arkworks/  concrete-kem-bb1-bls12-381-halo2curves/  concrete-kem-bb1-bn254-arkworks/  concrete-kem-bb1-bn254-halo2curves/   (+ bench.rs) [CR-08, CD-08, EC-06]
    concrete-envelope-mlwe/  concrete-envelope-ml-kem-pairwise/   pure-PQ (seed_B,t_B)+T1 PoP & Q17g ML-KEM-1024 concretes (+ bench.rs, 0 pairing dep) [CR-04, LC-08, IW-05, X33, E93]
    concrete-envelope-dual-mlwe-elgamal-bls12-381/  concrete-envelope-elgamal-bls12-381-arkworks/  concrete-envelope-elgamal-bls12-381-halo2curves/  concrete-envelope-elgamal-bn254-arkworks/  concrete-envelope-elgamal-bn254-halo2curves/   [CR-04, LC-08, S32]
    concrete-proof-lnp22-ve/          pure-PQ E77+E84 1-step unchained QROM VE concrete (+ bench.rs, 0 pairing dep) [CR-09, CD-01 to CD-03, X29, X31, E93]
    concrete-proof-dual-lnp22-schnorr-bls12-381/  concrete-proof-schnorr-bls12-381-arkworks/  concrete-proof-schnorr-bls12-381-halo2curves/  concrete-proof-schnorr-bn254-arkworks/  concrete-proof-schnorr-bn254-halo2curves/   (+ bench.rs) [CR-09, CD-01 to CD-03, S32]
    adapter-storage-redb/             settings/ declaration/ error/ adapter/ (redb transactional store) [XA-03, SW-05]
    adapter-transport-rqbit/          settings/ declaration/ error/ piece_verifier/ adapter/ (private librqbit overlay) [SW-01, SW-06, EC-02, XA-10]
    adapter-discovery-local/  adapter-discovery-dht/  adapter-discovery-pex/  adapter-discovery-tracker/  adapter-discovery-seeder-map/   (seeder-map reads Deployment.locators BS20) [SW-02, XA-10, BS20]
    adapter-seed-host-owned/  adapter-seed-host-rqbit/   settings/ declaration/ error/ adapter/ [SW-03 to SW-07, ST-06, PR-05, XA-10]
    adapter-chain-base/               settings/ service_declaration/ error/ rpc_transport/ abi_bindings/ archive_decoder/ adapter/ + private EVM Solidity Foundry counterpart suite (Registry $0.00 LC-03 + contentTerms LI-01, PairingLib, DeliveryVerifier, IdentityAccount, Binding, Erc721Entitlement, EnvelopeKeys, Locks, Escrow PC-02, Claims, VerifierKeys, P256AttestationVerifier, AdapterRegistry, [Contract]Mock.sol) [CR-09, LC-01 to LC-13, CD-03, CD-04, PC-02, PC-03, PC-07, LI-01, XA-10, XA-11, BS20, X33]
    concrete-sidecar-stage/           settings/ declaration/ error/ wrap_unwrap/ (+ bench.rs) stage/ [CR-06, CR-08, CR-11, EC-01]
    adapter-platform-paths-{linux,macos,windows}/  adapter-ipc-{unix-socket,named-pipe}/  adapter-lifecycle-{systemd,launchd,windows-service,scheduled-task}/  adapter-artifact-verifier-{sigstore,authenticode,apple-notarization}/  adapter-redirect-npm/   [SI-03 to SI-07, IC-02, IC-03, IC-06, XA-01, XA-02, XA-08, XA-09, S30]
    adapter-cas-filesystem/  adapter-package-host-npm/  adapter-ingest-npm/   [XA-01, PR-01, PR-02, PR-04 to PR-06, PR-09, FF-01, LC08]
    adapter-custody-keyring/  concrete-custody-q17g-pairing/  adapter-wallet-{eip1193,walletconnect}/  concrete-identity-{publisher-authority,escrow}/   [IW-01 to IW-07, PC-01, PC-02, S42, X33]
    adapter-payment-{native,contract-asset}/  adapter-submission-{self-funded,paymaster,relayer}/  adapter-publisher-proof-{provenance,maintainer-oauth}/  adapter-claim-verifier-attestor/   [LC-05, LC-10, LC-13, RO-01, RO-02, PC-01 to PC-07, XA-11, X33]
    concrete-identity-stage/  concrete-first-finder-stage/  concrete-delivery-{mint-transfer,attempt-decrypt}/  concrete-resolution-stage/  concrete-install-stage/  concrete-publish-stage/  concrete-claim-stage/   stage concretes [SI-01 to SI-20, IC-01 to IC-08, PR-03, PR-06 to PR-12, EC-01 to EC-08, FF-01 to FF-09, CD-01 to CD-06, CD-08, IW-01 to IW-07, PC-01 to PC-07, CR-05, CR-07, LC-03, LI-01]

    # --- Orchestrator & Settings Intake Packages (Port-Only Dependencies) ---
    plan-orchestrator/                error/ plan_intake/ declaration_graph/ fold/ saga_runner/ completer/ [XA-01, IC-05, IC-09, SI-10, XA-03, XA-04, RO-05]
    settings-catalogue/               declaration/ error/ admission/ document_codec/ catalogue/ [ST-01 to ST-08, SI-17, SI-19, IC-04]

  apps/
    installer/                        shared installation coordinator composition root & named plan tests [SI-01 to SI-20, IC-01 to IC-08]
    daemon/                           single-instance daemon composition root, direct instrumentation collector, & named plan tests [IC-03, IC-05, IC-09, PR-01 to PR-12, FF-01 to FF-09, CD-01 to CD-06, CD-08, EC-01 to EC-08, PC-01 to PC-07, RO-03 to RO-08]
    desktop/                          Tauri 2 graphical composition root + plain TypeScript flat-folder webview [ST-05, IC-10]
    cli/                              Rust clap CLI composition root [ST-05]
    relayer/                          XA-11 TLS 1.3 sponsored relayer/paymaster composition root & plan tests [LC-10, RO-01, RO-02, XA-11]
    claim-verifier/                   XA-11 TLS 1.3 CT-CLAIM-VOUCHER-V1 service composition root & plan tests [PC-03 to PC-07, XA-11, X33]
    seed-host/                        persistent first-seeder & credential-holding grantor composition root [SW-08, XA-11]
    wasm-demo/                        wasm-bindgen browser read-path composition root over real concretes & sample deployment
    calibration/                      unshipped (publish = false) downstream empirical multi-plan calibration & JSON release-evidence root [CD-07, AS-21]
    harness-demo/                     unshipped (publish = false) isolated full-stack E2E runner [XA-05, XA-07, AS-01 to AS-30]
  shells/
    vscode-extension/                 TypeScript flat node folders under src/ (explicit subpath exports, zero barrels, unknown guards, /test-support) [SI-01, ST-05, IC-10]
    npm-bootstrap/                    postinstall-free npx chaintorrent TypeScript shell invoking signed apps/installer [SI-02]
  site/                               static education site embedding apps/wasm-demo [LI-01, XA-11]
  docs/                               research, agents, templates, planning
  .github/workflows/                  ephemeral Windows/macOS/Linux CI for Rust, private Foundry suite, TypeScript, doc checks, cargo-fuzz, and isolated E2E
```

# Architecture Overview

Three inward-pointing package dependency rings of flat child node folders (`src/lib.rs` in Rust; `src/` in TypeScript; zero nested folders, zero `provides`/`index` barrels, zero root re-exports): upstream shared-product (`boundary-wrappers`, `protocol-products`), algebraic-capability (`canonical-codec`, `lattice-capability`, `pairing-capability`, `hash-to-scalar-capability`, `pairing-protocol-capability`), and `dyn`-compatible `*-port` packages; separate thin per-identifier `concrete-*` and `adapter-*` packages imported solely by composition roots; and `plan-orchestrator` (`plan_intake`, `fold`, `saga_runner`, `completer`), `settings-catalogue`, `apps/*`, and `shells/*`.
Immutable `protocol-products/compatibility_suite` statements (`IC-05`, `IC-09`) pair with universal 64-byte `CT-MERKLE-512-4K-V1` `Public` `asset_root` decoupling, zero read-path services, a single `tokio` daemon (`apps/daemon`) with npm-registry and `XA-02` IPC ingress and direct workspace instrumentation, and a private ledger counterpart inside `adapter-chain-base` (`$0.00` public-plaintext `Base` + mandatory initial `bytes64` `pq_key_commitment` anchors ready for V2+ post-quantum target-chain integration). Full diagrams live in [system-architecture.md](system-architecture.md).

# Delta Summary

What this document specifies concretely over the upstream research and peer planning documents:
- the complete three-ring subsystem-to-package register across `packages/*` (`boundary-wrappers`, `canonical-codec`, `protocol-products`, algebraic capabilities including `lattice-capability`, `*-port`, separate thin `concrete-*`, and process-boundary `adapter-*` packages), `apps/*`, `shells/*`, and `site`, with composition-root-only implementation imports ([boundaries.md](../agents/standards/structure/boundaries.md), [families.md](../agents/standards/families.md));
- the user-facing and mechanism-only `settings-catalogue` (`ST-01`–`ST-08`), including `SI-20` cache-only mode, `Base` network profiles, `$0.00` public-plaintext policy enforcement on `Base` (`LC-03`), direct instrumentation level/export settings, and forbidden settings (`ST-08`, `X33`, `XA-11`);
- the process and network APIs across `adapter-package-host-npm`, `XA-02` local-presence `ipc-port` (including `identity.rotatePqCommitment` and `Q17g` `device.pair`), private `adapter-chain-base` contract counterpart, `XA-11` `apps/relayer` and `CT-CLAIM-VOUCHER-V1` `apps/claim-verifier` services, and unshipped downstream `apps/calibration` release-evidence JSON (`CD-07`, `AS-21`);
- the `bytes64` (`512`-bit, including `CAIP-19` `Lock.paymentAsset`), `uint16` `schemeId`, and `20 B` (`Base`) `IdentityId` on-chain schemas (decoupled `commitmentSchemeId`, mandatory initial `pqKeyCommitment`, explicit `IntentNonce` and `VoucherNonce` `X33`) alongside `idempotency-store-port` (`FencingToken` leases, encrypted single-use custody, data-only outcome records), `storage-port` (`redb`, zero persisted errors), `CT-MERKLE-512-4K-V1` CAS, ciphertext, and `adapter-custody-keyring` layouts; and
- the workspace package and flat child node-folder tree with requirement identifiers per unit, `//!` and `/** @module */` executable specs, `test-support` form/port contract runners, per-folder external `bench.rs` microbenchmarks, and private `adapter-chain-base` contract suite ([workplan-structure.md](../agents/standards/structure/workplan-structure.md)).

# Iteration Notes

None outstanding.

# Feature Scope

The 17 MVP features, user stories, and requirement-traced acceptance criteria in [feature-spec.md](feature-spec.md); deferred V2 items (including post-quantum target-chain integration, confidential third-party paid catalogs prior to a post-quantum target chain, and the website account/remote-head tier) architecturally protected in [MVP Scope](../research/MVP%20Scope.md).

# Feasibility Insights

Both classical (`C11` + `SchnorrFs`) and post-quantum (`C12-MP` + `MlweEnvelope` + `Lnp22Ve` `E77`+`E84`, `cSHAKE256-512` + `KMAC256` `Keccak-f[1600]`, `CT-MERKLE-512-4K-V1`) suites are proved, Core-SVP BKZ sized (`E93`), and confirmed within `< 5.1%` (`E94`), while launching public-plaintext `Base` (`$0.00` public packages + mandatory initial `bytes64` `pq_key_commitment` anchors) and deferring custom post-quantum target-chain VM work to V2+ eliminates external chain blockers from initial delivery; initial upstream foundation, family-port, and concrete node-folder completions calibrate engineering velocity across the 3-OS packaging surface. Detail in [technical-feasibility.md](technical-feasibility.md).

# Non-Functional Alignment

Security (`NF-S01`–`NF-S21`), performance (`NF-P01`–`NF-P11`), reliability (`NF-R01`–`NF-R12`), scalability (`NF-SC01`–`NF-SC09`), maintainability (`NF-M01`–`NF-M12`), compliance (`NF-C01`–`NF-C10`), and usability (`NF-U01`–`NF-U08`), including `XA-08`–`XA-11`, `IC-09`–`IC-10`, `RO-07`–`RO-08`, `SI-20`, and `LI-01`–`LI-02`, in [non-functional-requirements.md](non-functional-requirements.md).

# Outcome Alignment

Three outcomes — the benefit is felt, the lifecycle and post-quantum readiness are proven, and the economics are measurable — per [success-metrics.md](success-metrics.md).

# North Star Metric

Plaintext CAS reuse: fraction of installs served from the local 64-byte `CT-MERKLE-512-4K-V1` plaintext CAS with zero network, chain, swarm, or authorization work, and projects per machine sharing each artifact.

# Primary KPIs

Interactive install wall-clock and authorization fraction against baseline (`RO-06`); clean-install success across Windows, macOS, and Linux via both entry points; registry-outage install success; `AS-01`–`AS-30` passing; per-install relayer gas and swarm bandwidth; and decapsulation/proof timings plus verifier gas/CPU across classical (`Base` Sepolia) and post-quantum (`C12-MP` + `E77`/`E84`) suites (`CD-07`, `RO-03`).

# Guardrails

Zero secrets in instrumentation, logs, storage, or crash dumps; zero authorizations without a fresh quorum view; zero accepted invalid or replayed deliveries/vouchers and zero signature-byte nullifiers (`X33`); zero confidential paid catalogs on classical `Base` (`LC-03`, `S23`) and zero `Base` bindings without mandatory initial `bytes64` `pq_key_commitment` (`ML-DSA-87` rotation guard); zero side effects from invalid compatibility statements or pre-fold `ConfigurationRefusal`/`ServiceDeclarationRefusal`/`CompositionRefusal`; exact package-manager parity and redirect restoration; enforced `LC-10` sponsorship caps; `XA-11` TLS 1.3 (`0x11ED`/`0x11EC`, pinned `ML-DSA-87`); and external cryptographic plus `LI-01`/`LI-02` legal/export sign-off before priced deployment.

# Measurement Plan

Configured defaults (`16 KiB` classical and `4 MiB` PQ piece-group sizes, `τ_soft`, `τ_wallet`, hedge delays); per-folder `bench.rs` microbenchmarks (`E93`) and unshipped downstream `apps/calibration` sweeps across declared classical (`Base` Sepolia) and post-quantum (`C12-MP` + `E77`/`E84`) suites (`CD-07`, `AS-21`); packaged `AS-01`–`AS-30` acceptance runs (`apps/harness-demo`) with `RO-03`–`RO-08` reconciliation and secret scanning; dogfood baseline; and adopting-population reporting.

# Architecture Summary

One canonical ciphertext plus one sidecar per live parameter set per deployment, universal 64-byte `CT-MERKLE-512-4K-V1` `Public` `asset_root` identity decoupled from per-deployment `commitment_scheme_id`, bearer entitlements on `$0.00` public-plaintext `Base` with Day-1 `bytes64` `pq_key_commitment` anchors, settlement-verified native credential delivery, local 2-of-3 quorum per-attempt authorization, and a hedged local npm package host ending in first-run independence. In [system-architecture.md](system-architecture.md).

# Architecture

Decentralization boundary, three inward-pointing package dependency rings of flat child node folders, `dyn`-compatible family-port packages, `protocol-products` wrappers, five-phase `plan-orchestrator` pre-fold DAG fold and lease-fenced sagas, context view, and classical + post-quantum cryptographic constructions. In [system-architecture.md](system-architecture.md).

# Services

`apps/daemon`, `XA-11` `apps/relayer`, `XA-11` `CT-CLAIM-VOUCHER-V1` `apps/claim-verifier`, `SW-08` `apps/seed-host` + static `site` + `apps/wasm-demo`, and unshipped `apps/calibration` and `apps/harness-demo` (`publish = false`), plus bounded V2 account/rendezvous/remote-head seams. In [system-architecture.md](system-architecture.md).

# Components

Upstream shared-product, algebraic-capability, and `*-port` packages; separate thin `concrete-*` and `adapter-*` packages; `plan-orchestrator`, `settings-catalogue`, Rust `apps/*` and TypeScript `shells/*` composition roots; and `apps/daemon` internal breakout. In [system-architecture.md](system-architecture.md).

# Data Flows

Package-request state machine ([MVP Execution Trace](../research/MVP%20Execution%20Trace.md)), sale settlement sequence (`E_o`-chained `schnorr_fs` on `Base` and 1-step unchained `lnp22_ve` in-process PQ suites), First Finder bootstrap, and `root`/`reader` `Q17g` device-role graph. In [system-architecture.md](system-architecture.md).

# Interfaces

Dynamically dispatchable fixed 3-arity `(&self, params, payload)` `I<Family>Port` traits (synchronous for in-process-only families; heap-allocated `Send` future / `Promise` for adapter-bearing families), direct family/port/acceptance/orchestrator returns without per-function wrappers, concrete-independent `<Family>Error` (`<Family>Disposition` + opaque member source + single-use move recovery), generic `IPairingCapability`, `IHashToScalarCapability`, `ICanonicalWordCodec`, and `lattice-capability` operations below concretes, standalone four-slot functions, and the process/contract APIs in `# APIs` above. In [system-architecture.md](system-architecture.md).

# Integration Points

Six composable verification tiers (zero stage-pair tests, zero `Mock` variants in production identifiers): `protocol-products` form conformance, reusable `test-support` producer/consumer contract runners, private `adapter-chain-base` Solidity counterpart suite, three-mode process-boundary port verification (`port_substitute`, deterministic fixtures, scheduled `orchestrate` live verification), composition-root named plan tests, and TypeScript outer-boundary plus isolated `apps/{calibration,harness-demo}` runs. In [system-architecture.md](system-architecture.md).

# Dependency Resolution

`plan-orchestrator/plan_intake` identifier mapping and declaration-graph cycle check, per-member `settings` admissions (including zero-setting refusals), static declarations plus read-only pre-fold `adapter-chain-base` `service_declaration` reads, `plan-orchestrator/fold` DAG and finality admission (`IC-05`, `IC-09`, `SI-10`) before deepest-inner-first construction or side effects, active health probes (`SI-13`), and constructor-injected `AdapterRegistry` bindings on `Base`. In [system-architecture.md](system-architecture.md).

# Security Measures

Category 5 post-quantum target / `P-384`-only Cat 5 hybrid floor (`P16`, `S40`), `$0.00` public-plaintext-only `Base` (`LC-03`, `S23`), QROM delivery soundness (`S24`, `S37`–`S39`, zero outer `FS[Π^t]` `X31`), explicit-nonce replay (`X33`), `boundary-wrappers/secret_wrapper` (zeroize-on-drop, keyed digest, form-descriptor-only rendering, `R_Z` and `dk_pair`/coin `m` erased) + `single_use_wrapper` + `at-rest-cipher-port` custody, `XA-02` local presence, `XA-08` artifact custody, `XA-11` TLS 1.3, and Day-1 `bytes64` `pq_key_commitment` anchors (`ML-DSA-87` rotation guard). In [system-architecture.md](system-architecture.md).

# Observability Strategy

Direct workspace instrumentation facade (`RO-03`–`RO-08` metrics and `tracing` request correlation emitted directly in every module with zero `telemetry` wrapper family and `secret_wrapper` rendering only closed form descriptors), collector configuration at `apps/*` composition roots, `operator-escalation-port` alerts (`XA-04`), active-probe health parity across surfaces, and automated secret scanning. In [system-architecture.md](system-architecture.md).

# Scalability Plan

Constant credential size across `∞` resales (`R09`), `3.125%` `CT-MERKLE-512-4K-V1` outboard, `~0.8–1.4%` classical (`16 KiB` groups) and `~1.5–1.8%` `C12-MP` (`4 MiB` groups) sidecars (`E93`), constant per-interval storage (`bytes64` as two EVM words), paginated batch views, and `LC-10` sponsorship caps. In [system-architecture.md](system-architecture.md).

# Resilience Strategy

Monotonic `FencingToken` leases, encrypted single-use custody, and data-only outcome records in `idempotency-store-port` + `at-rest-cipher-port` (`XA-03`), reverse-topological `plan-orchestrator/saga_runner` compensations, background `plan-orchestrator/completer` lapsed-lease reconciliation, reboot-persistent `lifecycle-port`, 2-of-3 `chain-port/quorum_view` (`XA-06`) with `XA-10` backoff, `SW-08` holder-assisted grants, First-Finder-independent claims, `HARD`-gated zeroization, archive calldata recovery, and Day-1 `bytes64` `pq_key_commitment` anchors preserving offline holders for future target-chain cutover. In [system-architecture.md](system-architecture.md).

# Frontend Stack

`Tauri 2` stable + plain TypeScript flat-folder webview (`apps/desktop`, `IC-10`), TypeScript `shells/vscode-extension` and `postinstall`-free `shells/npm-bootstrap` (`npx chaintorrent`, `SI-02`, flat child node folders under `src/`, explicit subpath `exports`, zero barrels, `unknown` runtime guards, `/test-support` outer-boundary tests), Rust `clap` `apps/cli`, and static `site` + `wasm-bindgen` `apps/wasm-demo`. In [tech-stack.md](tech-stack.md).

# Backend Stack

Rust on `tokio` across the three-ring flat node-folder workspace (`boundary-wrappers`, `protocol-products`, algebraic capabilities `canonical-codec`/`lattice-capability`/`pairing-capability`/`hash-to-scalar-capability`/`pairing-protocol-capability`, `dyn`-compatible `*-port` packages, separate thin `concrete-*`/`adapter-*` packages, `plan-orchestrator`, and `settings-catalogue`), OS/saga-custody ports, `adapter-ipc-{unix-socket,named-pipe}` (`XA-02`), `rustls` (`aws-lc-rs`) `XA-11` `RFC 10024` `0x11ED`/`0x11EC` TLS 1.3 + pinned `ML-DSA-87`, pure-data `alloy-primitives` + `alloy-sol-types` (`canonical-codec/evm_abi`, `concrete-chain-forms-evm`), `alloy` 2.5.0 + private Foundry Solidity inside `adapter-chain-base`, `adapter-payment-{native,contract-asset}`, and direct `tracing` instrumentation. In [tech-stack.md](tech-stack.md).

# Data Platform

`adapter-idempotency-store-redb` + `adapter-at-rest-cipher-aes-gcm` for fencing-token leases and data-only outcomes, `adapter-storage-redb` (`redb` 4.3.0) for settings/index tables, `adapter-cas-filesystem` keyed universally by 64-byte `CT-MERKLE-512-4K-V1` `asset_root`, `adapter-seed-host-{owned,rqbit}`, `adapter-custody-keyring` (`keyring` 4.2.0) + `concrete-custody-q17g-pairing`, 2-of-3 `chain-port/quorum_view` and archive calldata reads across `adapter-chain-base`, and direct workspace instrumentation collector export. In [tech-stack.md](tech-stack.md).

# DevOps Tooling

`cargo-dist` 0.32.0 + Tauri 2 bundler (excluding `publish = false` `apps/{calibration,harness-demo}`), `adapter-lifecycle-{systemd,launchd,windows-service,scheduled-task}`, Apple/Authenticode/Sigstore signing (`artifact-verifier-port`, `XA-08`), ephemeral 3-OS GitHub Actions CI, `cargo check --all-targets --all-features` / `cargo clippy --all-targets --all-features -- -D warnings` / `cargo fmt --check` / `cargo doc --no-deps --document-private-items --all-features`, `tsc --noEmit` / `eslint` / `typedoc`, `forge build` / `forge fmt --check` (CLI flag allowances only while plan-only folders exist, zero exemptions when complete), `criterion` external `bench.rs` + `proptest` `test-support` form generators, and `anvil` + `Base` Sepolia. In [tech-stack.md](tech-stack.md).

# Security Tooling

`zeroize` (`Drop` on `secret_wrapper` and private secrets including `R_Z` and `dk_pair`/coin `m`), `subtle` + constant-time lattice/curve paths, `cargo-audit` + `cargo-deny`, `cargo-fuzz` + `protocol-products` shrinking malformed-encoding replay, Foundry fuzz/invariants + `Slither` + negative `R-27` (`X31`/`X33`) suites, workspace lints forbidding `unsafe_code` and `clippy::as_conversions` across all files (single module-level `allow` on `mock.rs`/tests/`bench.rs`), instrumentation secret scanning (`RO-03`, `AS-20`), and `XA-08`/`XA-11` checks. In [tech-stack.md](tech-stack.md).

# Shared Libraries

`tiny-keccak` (`SHAKE256`, `cSHAKE256-512`, `KMAC256`, `Keccak-256`), repo-authored `concrete-hashing-ct-merkle` (`CT-MERKLE-512-4K-V1`) plus classical `blake3` 1.8.7 / `bao` 0.13.1, RustCrypto `aes`/`ctr`/`aes-gcm`, `fips204` 0.5.0 (`concrete-signature-ml-dsa-{87,65}`), RustCrypto `p384`/`p256`/`sha2` (`RFC 10073` & `LC08`), `ed25519-dalek`, `k256`/`alloy-signer`, RustCrypto `ml-kem` (`Q17g` `ML-KEM-1024`), repo-authored pure-Rust `lattice-capability` + `concrete-{kem-c12-mp,envelope-mlwe,proof-lnp22-ve}` structured-lattice packages, `ark-bn254`/`ark-bls12-381` 0.6.0 + `halo2curves` 0.10.0 inside `pairing-capability` (`num-bigint` 0.4.8 in tests) + `crypto-bigint` inside `hash-to-scalar-capability/keccak256_scalar`, `rand_core`/`getrandom` (`adapter-entropy-os`), `serde` + `serde_json_canonicalizer` + `base64ct` (`W3C CID v1.0` `RFC 9964` `AKP`), and private `OpenZeppelin` / EntryPoint v0.7 counterpart bindings. In [tech-stack.md](tech-stack.md).

# Third Party Services

3-node `chain-port/quorum_view` RPC + archive endpoints on `Base` (`XA-06`, `XA-11`, `CD-04`), `ERC-4337` bundler providers (`Pimlico`/`Alchemy`/`Coinbase` inside `adapter-submission-paymaster` / `apps/relayer`), `adapter-wallet-{walletconnect,eip1193}` (`Frame`, `eip155` EIP-712 on `Base`), Sigstore + GitHub OAuth + npm metadata, Apple/Microsoft/Sigstore artifact signing (`S30`), `librqbit` 9.0.1 soft-fork (`https://github.com/tsylvester/rqbit`) inside `adapter-transport-rqbit` + `rqbit` HTTP API (`adapter-seed-host-rqbit`), data-only `adapter-discovery-{dht,pex,tracker,local,seeder-map}` (zero shared engine handle), and zero MVP sign-in providers. In [tech-stack.md](tech-stack.md).
