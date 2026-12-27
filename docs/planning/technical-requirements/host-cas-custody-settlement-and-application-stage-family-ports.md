# Technical Requirements Entry: Host, CAS, Custody, Settlement, and Application-Stage Family Ports

Parent document: [../technical-requirements.md](../technical-requirements.md) · Entry registry: [./README.md](./README.md) · Milestone entry: [../milestones/host-cas-custody-settlement-and-application-stage-family-ports.md](../milestones/host-cas-custody-settlement-and-application-stage-family-ports.md)

Refines the Ring 2a host, OS service/keystore/firewall, redirect, CAS, package-host, upstream ingest, custody, separated `Q17g` pairing stage, signing-only wallet, identity, payment, explicit-nonce submission, publisher-proof, claim-verifier, separated read-path consumption stage, and write-path irreversible application plan-stage family-port packages of `# Proposed File Tree` from [../technical-requirements.md](../technical-requirements.md) to flat `<package>/<folder>` source-unit resolution (`26` family-port packages, `161` flat child node folders).

**Sources:**
- Owner concept & concluded research: [../concept.md](../concept.md), [../../research/cryptography.md](../../research/cryptography.md), [../../research/post-quantum-transition.md](../../research/post-quantum-transition.md), [../../research/PQ Rederivation Summary Conclusion.md](<../../research/PQ Rederivation Summary Conclusion.md>), [../../research/blockchain.md](../../research/blockchain.md), [../../research/license_model.md](../../research/license_model.md), [../../research/MVP Scope.md](<../../research/MVP Scope.md>), [../../research/MVP Application Requirements.md](<../../research/MVP Application Requirements.md>), [../../research/MVP Execution Trace.md](<../../research/MVP Execution Trace.md>), and [../../research/root-custody-recovery-ux-conclusion.md](../../research/root-custody-recovery-ux-conclusion.md).
- Upstream planning documents & Entry-milestone module documentation: [../system-architecture.md](../system-architecture.md), [../technical-requirements.md](../technical-requirements.md), [../dependency-map.md](../dependency-map.md), and committed module documentation of `boundary-wrappers`, `protocol-products`, `idempotency-store-port`, `filesystem-port`, `seed-host-port`, `cipher-port`, and `sidecar-stage-port`.

**Common package and folder invariants ([families.md](../../agents/standards/families.md), [boundaries.md](../../agents/standards/structure/boundaries.md), [workplan-structure.md](../../agents/standards/structure/workplan-structure.md), [port-substitutes.md](../../agents/standards/testing/mocks/port-substitutes.md), [family-port-acceptance-signatures.md](../../agents/standards/code/composition/family-port-acceptance-signatures.md)):**
- Every package holds flat child node folders directly beneath `src/lib.rs` (`pub mod`, zero nested node folders, zero `provides.rs` barrel, zero package-root `pub use`), each owning `interface.rs`, `mock.rs` (behind `#[cfg(any(test, feature = "test-support"))]`), `test.rs`, and `mod.rs` (`//!` executable spec with `Requirements:` tags, cross-references, declarative rationale, and function branch contracts on function-holding folders), plus coverage-guided `fuzz/fuzz_targets/<folder>.rs` on every folder parsing untrusted boundary bytes or encodings ([fuzz.md](../../agents/standards/testing/scopes/fuzz.md)).
- Every family-port trait (`<family>-port/port`) is cohesive, `dyn`-compatible (`Send + Sync`, fixed 3-arity `(&self, params, payload)`), with zero per-function return wrapper and zero concrete or vendor types leaked on the port. An operation that can make its caller wait returns a future (a family-named heap-allocated `Send` future `Pin<Box<dyn Future<Output = Result<..., <Family>Error>> + Send + '_>>` directly). An operation that cannot returns directly. For `clock-port`: Reading the time returns directly, with no deadline. Waiting before a retry is a separate method that returns a future and has a deadline.
- Every `<family>-port/error` exports a concrete-independent, uniquely owned `Send + Sync + 'static` `<Family>Error` pairing `<Family>Disposition` with either an opaque member error source or `<Family>RefusalDetail`, carrying unconsumed `single_use_wrapper` inputs by move on `ValueRefusal` / `PreEffectFailure` (`XA-04`).
- Every `<family>-port/call` is the sole family entrypoint over `<Family>CallDeps` (`BTreeMap` keyed by `<Family>Identifier`), exporting reusable producer-contract and consumer-contract test runners behind `test-support`.
- `<family>-port/reconcile` exists **solely** on the `15` irreversible families (`lifecycle`, `credential-store`, `firewall`, `redirect`, `cas`, `custody`, `payment`, `submission`, and write-path `{delivery,identity,first-finder,resolution,install,publish,claim}-stage`), reclaiming lapsed `FencingToken` leases over `idempotency-store-port/call` (`XA-03`), with **zero** `reconcile` on non-irreversible `platform-paths`, `ipc`, `artifact-verifier`, `package-host`, `ingest`, `pairing-stage`, `wallet`, `identity`, `publisher-proof`, `claim-verifier`, and `consumption-stage`.
- `<family>-port/port_substitute` (behind `#[cfg(any(test, feature = "test-support"))]`, stateful in-memory substitute + reusable port-contract runner, zero mock variants in production identifiers) exists **solely** on the `16` OS and outside-service process-boundary ports (`platform-paths`, `ipc`, `lifecycle`, `credential-store`, `firewall`, `artifact-verifier`, `redirect`, `cas`, `package-host`, `ingest`, `custody`, `wallet`, `payment`, `submission`, `publisher-proof`, `claim-verifier`), with **zero** `port_substitute` on `identity-port` and all `9` `*-stage-port` packages.
- **Telemetry reporting and capture ([telemetry-capture.md](../../agents/standards/testing/tests/telemetry-capture.md)):** Only adapter packages report telemetry and assert it through `telemetry-capture/capture`. Family packages, port substitutes, concretes, the orchestrator, and the settings catalogue report nothing. None of the Ring 2a family-port packages in this entry (`*-port/call`, `*-port/reconcile`, `*-port/port_substitute`, or `*-port/acceptance`) emit telemetry or depend on `telemetry-capture`. Adapter packages in later milestones that report telemetry declare `telemetry-capture` strictly in `[dev-dependencies]` and assert spans/events exclusively through `telemetry-capture/capture` — zero local `tracing::Subscriber`, `set_global_default`, `set_default`, `with_default`, `rebuild_interest_cache`, or capture-harness wrappers.
- **`IW-05` non-breaking conformance alignment (`R-PORT-COMPAT`, `E-UX-05`):** [../../research/root-custody-recovery-ux-conclusion.md](../../research/root-custody-recovery-ux-conclusion.md) keeps **zero API churn** on `custody-port`, `at-rest-cipher-port`, and `install-stage-port` (`R-PORT-COMPAT`), while recording non-breaking `E-UX-05` conformance alignment for `ipc-port` (`SecretWrapper`-framed local IPC messages for headless `apps/cli` TTY/`--passphrase-fd <N>` passphrases; `XA-02` presence nonce TTL armed immediately before custody read/write) and `identity-stage-port` (referencing the concluded `IW-05` backup/restore/round-trip verification workflow running in `apps/daemon` + `concrete-identity-stage` above committed `ICustodyPort`).

## Platform-Boundary Host Ports (`host-and-stage-ports`)

Refines `platform-paths-port`, `ipc-port`, and `artifact-verifier-port` (`3` packages, `18` flat node folders; zero `reconcile`, stateful `port_substitute` on each).

```
packages/
  platform-paths-port/                Cargo.toml, src/lib.rs (OS store-root directory discovery across all 6 ST-02 roots)
    src/declaration/                  PlatformPathsIdentifier (linux, macos, windows), 6 ST-02 store-root form descriptors, member declaration [SI-03, SI-05, ST-02]
    src/error/                        PlatformPathsDisposition, PlatformPathsRefusalDetail, PlatformPathsError [SI-03, SI-05, ST-02, XA-04]
    src/port/                         dyn-compatible IPlatformPathsPort (holder-scoped OS directory discovery) [SI-03, SI-05, ST-02]
    src/acceptance/                   platform-paths slot form acceptance function [IC-05, SI-03, SI-05, ST-02]
    src/call/                         sole platform-paths-port call entrypoint + test-support producer/consumer contract runners [SI-03, SI-05, ST-02]
    src/port_substitute/              test-support stateful in-memory IPlatformPathsPort substitute + port-contract runner [SI-03, SI-05, ST-02]
  ipc-port/                           Cargo.toml, src/lib.rs, fuzz/Cargo.toml (authenticated least-authority local IPC + XA-02 local presence)
    src/declaration/                  IpcIdentifier (unix_socket, named_pipe), pre-parse frame size bounds, principal-capability & XA-02 nonce forms, member declaration (+ fuzz/fuzz_targets/declaration.rs) [XA-01, XA-02, XA-09]
    src/error/                        IpcDisposition, IpcRefusalDetail, IpcError [XA-01, XA-02, XA-04, XA-09]
    src/port/                         dyn-compatible IIpcPort (control-principal framing, package-caller isolation, interactive XA-02 presence confirmation) [XA-01, XA-02, XA-09]
    src/acceptance/                   ipc frame-bound, principal-scope, and presence-confirmation form acceptance function [IC-05, XA-01, XA-02, XA-09]
    src/call/                         sole ipc-port call entrypoint + test-support producer/consumer contract runners [XA-01, XA-02, XA-09]
    src/port_substitute/              test-support stateful in-memory IIpcPort substitute simulating unprivileged callers & XA-02 nonce confirmation + port-contract runner [XA-01, XA-02, XA-09]
  artifact-verifier-port/             Cargo.toml, src/lib.rs, fuzz/Cargo.toml (pre-execution signed native artifact verification)
    src/declaration/                  ArtifactVerifierIdentifier (sigstore, authenticode, apple_notarization), signature-bundle & provenance form descriptors, member declaration (+ fuzz/fuzz_targets/declaration.rs) [SI-04, IC-02, XA-08, S30]
    src/error/                        ArtifactVerifierDisposition, ArtifactVerifierRefusalDetail, ArtifactVerifierError [SI-04, IC-02, XA-04, XA-08, S30]
    src/port/                         dyn-compatible IArtifactVerifierPort (fail-closed pre-execution native artifact verification) [SI-04, IC-02, XA-08, S30]
    src/acceptance/                   artifact-verifier signer-policy and bundle form acceptance function [IC-05, SI-04, IC-02, XA-08, S30]
    src/call/                         sole artifact-verifier-port call entrypoint + test-support producer/consumer contract runners [SI-04, IC-02, XA-08, S30]
    src/port_substitute/              test-support stateful in-memory IArtifactVerifierPort substitute simulating valid, revoked, and forged artifacts + port-contract runner [SI-04, IC-02, XA-08, S30]
```

## OS Service, Keystore, Firewall, and Redirect Ports (`host-service-and-redirect-ports`)

Refines `lifecycle-port`, `credential-store-port`, `firewall-port`, and `redirect-port` (`4` packages, `28` flat node folders; all irreversible `+ reconcile` over `idempotency-store-port` and stateful `port_substitute` on each).

```
packages/
  lifecycle-port/                     Cargo.toml, src/lib.rs (single-instance lock & compensable/resumable OS service persistence)
    src/declaration/                  LifecycleIdentifier (systemd, launchd, windows_service, scheduled_task), service/lock forms, compensable/resumable finality declaration [SI-06, IC-03]
    src/error/                        LifecycleDisposition, LifecycleRefusalDetail, LifecycleError with single-use input recovery [SI-06, IC-03, XA-04]
    src/port/                         dyn-compatible ILifecyclePort (single-instance lock, OS service install/start/stop/restart/enable/inspect/remove) [SI-06, IC-03]
    src/acceptance/                   lifecycle platform, lock-scope, and finality form acceptance function [IC-05, SI-06, IC-03]
    src/call/                         sole lifecycle-port call entrypoint (Fresh/ResumeByKey) + test-support producer/consumer contract runners [SI-06, IC-03]
    src/reconcile/                    lapsed-lease OS service reconciliation over idempotency-store-port/call and ILifecyclePort [XA-03, SI-06, IC-03]
    src/port_substitute/              test-support stateful in-memory ILifecyclePort substitute simulating lock contention & service state + port-contract runner [SI-06, IC-03, XA-03]
  credential-store-port/              Cargo.toml, src/lib.rs (holder-scoped OS native keystore wrapping-key boundary)
    src/declaration/                  CredentialStoreIdentifier (macos_keychain, windows_dpapi, linux_secret_service), wrapping-key slot forms, compensable/resumable finality declaration [IW-04, CR-07]
    src/error/                        CredentialStoreDisposition, CredentialStoreRefusalDetail, CredentialStoreError returning unconsumed secret/single-use wrappers [IW-04, CR-07, XA-04]
    src/port/                         dyn-compatible ICredentialStorePort (holder-scoped OS wrapping-key store/load/rotate/retire) [IW-04, CR-07]
    src/acceptance/                   credential-store holder-scope, wrapping-key form, and finality acceptance function [IC-05, IW-04, CR-07]
    src/call/                         sole credential-store-port call entrypoint (Fresh/ResumeByKey) + test-support producer/consumer contract runners [IW-04, CR-07]
    src/reconcile/                    lapsed-lease keystore rotation/retirement reconciliation over idempotency-store-port/call and ICredentialStorePort [XA-03, IW-04, CR-07]
    src/port_substitute/              test-support stateful in-memory ICredentialStorePort substitute simulating locked keychains & rotation + port-contract runner [IW-04, CR-07, XA-03]
  firewall-port/                      Cargo.toml, src/lib.rs (consented compensable/resumable host firewall rules)
    src/declaration/                  FirewallIdentifier (windows, macos, linux), consented listening-port rule forms, compensable/resumable finality declaration [SI-19, ST-06]
    src/error/                        FirewallDisposition, FirewallRefusalDetail, FirewallError with single-use input recovery [SI-19, ST-06, XA-04]
    src/port/                         dyn-compatible IFirewallPort (consented rule apply, query, and compensating removal) [SI-19, ST-06]
    src/acceptance/                   firewall consent-scope, port-range, and finality acceptance function [IC-05, SI-19, ST-06]
    src/call/                         sole firewall-port call entrypoint (Fresh/ResumeByKey) + test-support producer/consumer contract runners [SI-19, ST-06]
    src/reconcile/                    lapsed-lease firewall-rule reconciliation over idempotency-store-port/call and IFirewallPort [XA-03, SI-19, ST-06]
    src/port_substitute/              test-support stateful in-memory IFirewallPort substitute simulating privilege refusals & rule rollback + port-contract runner [SI-19, ST-06, XA-03]
  redirect-port/                      Cargo.toml, src/lib.rs (compensable package-manager registry redirect with backup/finalizer)
    src/declaration/                  RedirectIdentifier (npm), redirect scope (user, project, workspace, proxy, custom-registry) & backup-snapshot forms, compensable finality declaration [SI-07, IC-06]
    src/error/                        RedirectDisposition, RedirectRefusalDetail, RedirectError with single-use input recovery [SI-07, IC-06, XA-04]
    src/port/                         dyn-compatible IRedirectPort (idempotent backup, registry redirect apply, compensating restore, finalizer) [SI-07, IC-06]
    src/acceptance/                   redirect scope, backup-policy, and compensable finality acceptance function [IC-05, SI-07, IC-06]
    src/call/                         sole redirect-port call entrypoint (Fresh/ResumeByKey) + test-support producer/consumer contract runners [SI-07, IC-06]
    src/reconcile/                    lapsed-lease redirect backup/restore reconciliation over idempotency-store-port/call and IRedirectPort [XA-03, SI-07, IC-06]
    src/port_substitute/              test-support stateful in-memory IRedirectPort substitute simulating config drift & rollback + port-contract runner [SI-07, IC-06, XA-03]
```

## Plaintext CAS, Package-Host, and Upstream Ingest Ports (`cas-package-and-ingest-ports`)

Refines `cas-port`, `package-host-port`, and `ingest-port` (`3` packages, `19` flat node folders; `reconcile` on `cas-port` only, stateful `port_substitute` on all three; `ingest-port` consumes `package-host-port/declaration` namespace/package-name identifier forms).

```
packages/
  cas-port/                           Cargo.toml, src/lib.rs (compensable/resumable bytes64 CT-MERKLE-512-4K-V1 plaintext tarball CAS)
    src/declaration/                  CasIdentifier (filesystem), bytes64 CT-MERKLE-512-4K-V1 root/pin/quota/zero-symlink forms, compensable/resumable finality declaration [PR-04, PR-05, PR-06]
    src/error/                        CasDisposition, CasRefusalDetail, CasError with single-use input recovery [PR-04, PR-05, PR-06, XA-04]
    src/port/                         dyn-compatible ICasPort (verified atomic plaintext commit, hit serve, live-project pinning, quota/eviction check, zero-symlink enforcement) [PR-04, PR-05, PR-06]
    src/acceptance/                   cas commitment-scheme, quota, zero-symlink, and finality form acceptance function [IC-05, PR-04, PR-05, PR-06]
    src/call/                         sole cas-port call entrypoint (Fresh/ResumeByKey) + test-support producer/consumer contract runners [PR-04, PR-05, PR-06]
    src/reconcile/                    lapsed-lease atomic CAS commit/pin reconciliation over idempotency-store-port/call and ICasPort [XA-03, PR-04, PR-05]
    src/port_substitute/              test-support stateful in-memory ICasPort substitute simulating hash mismatch, quota pressure, & symlink rejection + port-contract runner [PR-04, PR-05, PR-06, XA-03]
  package-host-port/                  Cargo.toml, src/lib.rs, fuzz/Cargo.toml (loopback npm registry protocol, PR-02 alias resolution, PR-09 packument synthesis)
    src/declaration/                  PackageHostIdentifier (npm), namespace/package-name identifier, pre-parse request ceiling, client-evidence alias & packument forms, member declaration (+ fuzz/fuzz_targets/declaration.rs) [XA-01, XA-02, PR-01, PR-02, PR-09]
    src/error/                        PackageHostDisposition, PackageHostRefusalDetail (competing-root refusal), PackageHostError [XA-01, XA-02, XA-04, PR-01, PR-02, PR-09]
    src/port/                         dyn-compatible IPackageHostPort (loopback registry serve, fail-closed PR-02 alias lookup, portable zero-store PR-09 packument synthesis) [XA-01, XA-02, PR-01, PR-02, PR-09]
    src/acceptance/                   package-host namespace, size-bound, and evidence-policy form acceptance function [IC-05, XA-01, PR-01, PR-02, PR-09]
    src/call/                         sole package-host-port call entrypoint + test-support producer/consumer contract runners [XA-01, PR-01, PR-02, PR-09]
    src/port_substitute/              test-support stateful in-memory IPackageHostPort substitute simulating competing roots & offline packuments + port-contract runner [XA-01, PR-01, PR-02, PR-09]
  ingest-port/                        Cargo.toml, src/lib.rs, fuzz/Cargo.toml (upstream tarball & ECDSA P-256 release-attestation fetch)
    src/declaration/                  IngestIdentifier (npm), upstream tarball & ECDSA P-256 attestation intake forms over package-host-port/declaration, member declaration (+ fuzz/fuzz_targets/declaration.rs) [FF-01, PC-02, LC08, S30]
    src/error/                        IngestDisposition, IngestRefusalDetail, IngestError [FF-01, PC-02, XA-04, LC08, S30]
    src/port/                         dyn-compatible IIngestPort (bounded upstream tarball fetch and signed release-attestation retrieval) [FF-01, PC-02, LC08, S30]
    src/acceptance/                   ingest namespace, attestation-scheme, and deadline-bound form acceptance function [IC-05, FF-01, PC-02, LC08, S30]
    src/call/                         sole ingest-port call entrypoint + test-support producer/consumer contract runners [FF-01, PC-02, LC08, S30]
    src/port_substitute/              test-support stateful in-memory IIngestPort substitute simulating upstream outages, corrupted tarballs, & P-256 attestations + port-contract runner [FF-01, PC-02, LC08, S30]
```

## Custody, Reader-Pairing Stage, External Wallet, and Identity Ports (`custody-and-identity-ports`)

Refines `custody-port`, `pairing-stage-port`, `wallet-port`, and `identity-port` (`4` packages, `23` flat node folders; `reconcile` on `custody-port` only; stateful `port_substitute` on `custody-port` and `wallet-port` only; **zero** `reconcile` on `pairing-stage-port` and **zero** `port_substitute` on `pairing-stage-port` and `identity-port`).

```
packages/
  custody-port/                       Cargo.toml, src/lib.rs, fuzz/Cargo.toml (root-confined holder_seed, R_Z-erased issuance-secret custody, IW-04 upgrade check, IW-05 recovery)
    src/declaration/                  CustodyIdentifier (keyring), DeviceRole (root, reader), additive blob-version & upgrade-verification forms, compensable/resumable finality declaration (+ fuzz/fuzz_targets/declaration.rs) [IW-02, IW-04, IW-05, CR-07]
    src/error/                        CustodyDisposition, CustodyRefusalDetail, CustodyError returning unconsumed secret/single-use wrappers [IW-02, IW-04, IW-05, CR-07, XA-04]
    src/port/                         dyn-compatible ICustodyPort (root-confined holder_seed, single-use issuance-secret custody, held-envelope upgrade verification, fresh-profile recovery) [IW-02, IW-04, IW-05, CR-07]
    src/acceptance/                   custody device-role, blob-version, and finality form acceptance function [IC-05, IW-02, IW-04, IW-05, CR-07]
    src/call/                         sole custody-port call entrypoint (Fresh/ResumeByKey) + test-support producer/consumer contract runners [IW-02, IW-04, IW-05, CR-07]
    src/reconcile/                    lapsed-lease custody upgrade/rotation reconciliation over idempotency-store-port/call and ICustodyPort [XA-03, IW-02, IW-04, IW-05]
    src/port_substitute/              test-support stateful in-memory ICustodyPort substitute simulating locked keyring, failed upgrade check, & fresh recovery + port-contract runner [IW-02, IW-04, IW-05, CR-07, XA-03]
  pairing-stage-port/                 Cargo.toml, src/lib.rs (separated cohesive non-irreversible in-process Q17g 0x0042/0x0051 reader-pairing stage; 0 reconcile, 0 port_substitute)
    src/declaration/                  PairingStageIdentifier (q17g), Q17g commit-then-reveal, SAS confirmation, & hedged ML-KEM 0x0042/0x0051 session form descriptors, member declaration [IW-05, XA-02, X33]
    src/error/                        PairingStageDisposition, PairingStageRefusalDetail, PairingStageError returning unconsumed single-use pairing inputs [IW-05, XA-02, XA-04, X33]
    src/port/                         dyn-compatible IPairingStagePort (Q17g commit-then-reveal pairing, SAS verification, dk_pair/coin m erasure) [IW-05, XA-02, X33]
    src/acceptance/                   pairing-stage cipher-suite, local-presence, and single-use form acceptance function [IC-05, IW-05, XA-02, X33]
    src/call/                         sole pairing-stage-port call entrypoint + test-support producer/consumer contract runners [IW-05, XA-02, X33]
  wallet-port/                        Cargo.toml, src/lib.rs, fuzz/Cargo.toml (signing-only external wallet boundary across Base EIP-712 & Chain_PQ chainpq:<chain_id> ct_signIntent BS32)
    src/declaration/                  WalletIdentifier (eip1193, walletconnect), Base EIP-712 & Chain_PQ CAIP-2 chainpq:<chain_id> ct_signIntent signing-only forms, member declaration (+ fuzz/fuzz_targets/declaration.rs) [IW-07, BS32]
    src/error/                        WalletDisposition, WalletRefusalDetail, WalletError [IW-07, XA-04, BS32]
    src/port/                         dyn-compatible IWalletPort (external intent signing only, never holding envelope or issuance secrets) [IW-07, BS32]
    src/acceptance/                   wallet chain-namespace, signing-scheme, and intent-form acceptance function [IC-05, IW-07, BS32]
    src/call/                         sole wallet-port call entrypoint + test-support producer/consumer contract runners [IW-07, BS32]
    src/port_substitute/              test-support stateful in-memory IWalletPort substitute simulating user rejection, chain mismatch, & signed intents + port-contract runner [IW-07, BS32]
  identity-port/                      Cargo.toml, src/lib.rs, fuzz/Cargo.toml (in-process publisher/escrow identity & W3C CID v1.0 / RFC 9964 AKP JCS bytes64 DID anchor; 0 reconcile, 0 port_substitute)
    src/declaration/                  IdentityIdentifier (publisher_authority, escrow), W3C CID v1.0 / RFC 9964 AKP (priv forbidden) & ChainTorrentModuleLweEnvelopeKey2026 JCS bytes64 DID forms, member declaration (+ fuzz/fuzz_targets/declaration.rs) [IW-01, IW-03, PC-01, PC-02, S42]
    src/error/                        IdentityDisposition, IdentityRefusalDetail, IdentityError [IW-01, IW-03, PC-01, PC-02, XA-04, S42]
    src/port/                         dyn-compatible IIdentityPort (publisher authority binding, escrow zero-maintainer commitment, DID anchor construction & verification) [IW-01, IW-03, PC-01, PC-02, S42]
    src/acceptance/                   identity authority-mode, key-commitment, and DID-anchor form acceptance function [IC-05, IW-01, IW-03, PC-01, PC-02, S42]
    src/call/                         sole identity-port call entrypoint + test-support producer/consumer contract runners [IW-01, IW-03, PC-01, PC-02, S42]
```

## Payment Settlement, Explicit-Nonce Submission, Publisher-Proof, and Claim-Verifier Ports (`settlement-and-claim-ports`)

Refines `payment-port`, `submission-port`, `publisher-proof-port`, and `claim-verifier-port` (`4` packages, `26` flat node folders; `reconcile` on `payment-port` and `submission-port` only; stateful `port_substitute` on all four).

```
packages/
  payment-port/                       Cargo.toml, src/lib.rs (CAIP-19 bytes64 payment_asset_id lock, release, & expiry-refund settlement port)
    src/declaration/                  PaymentIdentifier (native, contract_asset), CAIP-19 bytes64 payment_asset_id (BS28) & lock/release/refund forms, compensable/terminal finality declaration [LC-05, LC-10, RO-02, BS28]
    src/error/                        PaymentDisposition, PaymentRefusalDetail, PaymentError returning unconsumed single-use lock/settlement inputs [LC-05, LC-10, RO-02, XA-04, BS28]
    src/port/                         dyn-compatible IPaymentPort (payment lock creation, delivery-gated release, lapsed/B_freeze expiry auto-refund) [LC-05, LC-10, RO-02, BS28]
    src/acceptance/                   payment asset-id, checked-amount, and compensable/terminal finality acceptance function [IC-05, LC-05, LC-10, RO-02, BS28]
    src/call/                         sole payment-port call entrypoint (Fresh/ResumeByKey) + test-support producer/consumer contract runners [LC-05, LC-10, RO-02, BS28]
    src/reconcile/                    lapsed-lease payment lock/release/refund reconciliation over idempotency-store-port/call and IPaymentPort [XA-03, LC-05, LC-10, BS28]
    src/port_substitute/              test-support stateful in-memory IPaymentPort substitute simulating lock expiry, insufficient balance, & settled release + port-contract runner [LC-05, LC-10, RO-02, XA-03, BS28]
  submission-port/                    Cargo.toml, src/lib.rs, fuzz/Cargo.toml (explicit-IntentNonce signed-intent submission across Base ERC-4337 & Chain_PQ LC07; 0 separate bundler family)
    src/declaration/                  SubmissionIdentifier (self_funded, paymaster, relayer), explicit monotonic IntentNonce (X33), LC07 SponsorshipEnvelope/QuotaAllowance, XA-11 TLS 1.3 & finality (compensable/terminal/resumable) declarations (+ fuzz/fuzz_targets/declaration.rs) [LC-13@v2, LC07, RO-01, RO-02, XA-11, X33]
    src/error/                        SubmissionDisposition, SubmissionRefusalDetail, SubmissionError returning unconsumed single-use signed intents [LC-13@v2, LC07, RO-01, RO-02, XA-04, XA-11, X33]
    src/port/                         dyn-compatible ISubmissionPort (direct self_funded paid routing RO-02, sponsored paymaster/relayer routing RO-01, receipt status query) [LC-13@v2, LC07, RO-01, RO-02, XA-11, X33]
    src/acceptance/                   submission nonce-policy, nonzero-paid self_funded guard (RO-02), TLS profile (XA-11), and finality acceptance function [IC-05, LC-13@v2, LC07, RO-01, RO-02, XA-11, X33]
    src/call/                         sole submission-port call entrypoint (Fresh/ResumeByKey) + test-support producer/consumer contract runners [LC-13@v2, LC07, RO-01, RO-02, XA-11, X33]
    src/reconcile/                    lapsed-lease intent-submission chain-state reconciliation over idempotency-store-port/call and ISubmissionPort [XA-03, LC-13@v2, LC07, X33]
    src/port_substitute/              test-support stateful in-memory ISubmissionPort substitute simulating nonce replay, budget exhaustion, & chain confirmation + port-contract runner [LC-13@v2, LC07, RO-01, RO-02, XA-03, XA-11, X33]
  publisher-proof-port/               Cargo.toml, src/lib.rs, fuzz/Cargo.toml (strength-ordered publisher-authority proofs: provenance, maintainer_oauth)
    src/declaration/                  PublisherProofIdentifier (provenance, maintainer_oauth), strength-order & Sigstore/OAuth evidence form descriptors, member declaration (+ fuzz/fuzz_targets/declaration.rs) [PC-01, PC-02, PC-03]
    src/error/                        PublisherProofDisposition, PublisherProofRefusalDetail, PublisherProofError [PC-01, PC-02, PC-03, XA-04]
    src/port/                         dyn-compatible IPublisherProofPort (strength-ordered publisher authority verification) [PC-01, PC-02, PC-03]
    src/acceptance/                   publisher-proof strength-class and evidence form acceptance function [IC-05, PC-01, PC-02, PC-03]
    src/call/                         sole publisher-proof-port call entrypoint + test-support producer/consumer contract runners [PC-01, PC-02, PC-03]
    src/port_substitute/              test-support stateful in-memory IPublisherProofPort substitute simulating provenance/OAuth proofs & revocations + port-contract runner [PC-01, PC-02, PC-03]
  claim-verifier-port/                Cargo.toml, src/lib.rs, fuzz/Cargo.toml (CT-CLAIM-VOUCHER-V1 request & dual/ML-DSA-87 verification over XA-11 TLS 1.3)
    src/declaration/                  ClaimVerifierIdentifier (attestor), CT-CLAIM-VOUCHER-V1, explicit VoucherNonce (X33), revocable VerifierKeys, & XA-11 TLS 1.3 forms, member declaration (+ fuzz/fuzz_targets/declaration.rs) [PC-03, PC-04, PC-06, PC-07, XA-11, X33]
    src/error/                        ClaimVerifierDisposition, ClaimVerifierRefusalDetail, ClaimVerifierError [PC-03, PC-04, PC-06, PC-07, XA-04, XA-11, X33]
    src/port/                         dyn-compatible IClaimVerifierPort (voucher request, active VerifierKey query, ML-DSA-87 + Base dual-signature verification) [PC-03, PC-04, PC-06, PC-07, XA-11, X33]
    src/acceptance/                   claim-verifier voucher-version, nonce-policy, verifier-key status, and XA-11 TLS acceptance function [IC-05, PC-03, PC-04, PC-06, PC-07, XA-11, X33]
    src/call/                         sole claim-verifier-port call entrypoint + test-support producer/consumer contract runners [PC-03, PC-04, PC-06, PC-07, XA-11, X33]
    src/port_substitute/              test-support stateful in-memory IClaimVerifierPort substitute simulating key rotation, revoked keys, & nonce replay + port-contract runner [PC-03, PC-04, PC-06, PC-07, XA-11, X33]
```

## Read-Path Consumption, Delivery, Identity, and First-Finder Stage Ports (`consumption-and-delivery-stage-ports`)

Refines `consumption-stage-port`, `delivery-stage-port`, `identity-stage-port`, and `first-finder-stage-port` (`4` packages, `23` flat node folders; **zero** `reconcile` on `consumption-stage-port`; `+ reconcile` on `delivery-stage-port`, `identity-stage-port`, and `first-finder-stage-port`; **zero** `port_substitute` on all `*-stage-port` packages).

```
packages/
  consumption-stage-port/             Cargo.toml, src/lib.rs (separated cohesive non-irreversible read-path 2-of-3 quorum authorization, streaming decrypt, & HARD zeroization; 0 reconcile, 0 port_substitute)
    src/declaration/                  ConsumptionStageIdentifier (read_path), pre-decapsulation/piece receipt forms (EC-01, EC-02), AttemptContext, 2-of-3 quorum & HARD zeroization forms, member declaration [EC-01 to EC-08, CR-01, CR-04, CR-07, CR-08, XA-06@v3, XA-10@v3]
    src/error/                        ConsumptionStageDisposition, ConsumptionStageRefusalDetail, ConsumptionStageError returning unconsumed single-use decrypt inputs [EC-03 to EC-08, CR-07, XA-04, XA-06@v3, XA-10@v3]
    src/port/                         dyn-compatible IConsumptionStagePort (per-attempt quorum check, envelope unwrap, streaming decrypt, HARD-tier zeroization) [EC-03 to EC-08, CR-01, CR-04, CR-07, CR-08, XA-06@v3, XA-10@v3]
    src/acceptance/                   consumption-stage sidecar/quorum/tier-freshness and cipher-geometry acceptance function [IC-05, EC-01 to EC-08, CR-01, CR-04, CR-08, XA-06@v3]
    src/call/                         sole consumption-stage-port call entrypoint + test-support producer/consumer contract runners [EC-03 to EC-08, CR-01, CR-04, CR-07, CR-08, XA-06@v3, XA-10@v3]
  delivery-stage-port/                Cargo.toml, src/lib.rs (write-path irreversible mint, resale/grant transfer, archive E_n pickup, & claim-lineage delivery stage; + reconcile, 0 port_substitute)
    src/declaration/                  DeliveryStageIdentifier (settlement_delivery), mint/resale/asset-scope-grant (CD-08 entitlement refusal)/archive/claim-lineage forms, compensable/terminal/resumable finality declaration [CD-01 to CD-06, CD-08, LC-05, LC-11]
    src/error/                        DeliveryStageDisposition, DeliveryStageRefusalDetail, DeliveryStageError returning unconsumed single-use credential/witness wrappers [CD-01 to CD-06, CD-08, XA-04]
    src/port/                         dyn-compatible IDeliveryStagePort (issue mint, reissue resale, asset-scope grant, archive E_n pickup, claim lineage) [CD-01 to CD-06, CD-08, LC-05, LC-11]
    src/acceptance/                   delivery-stage IdentityScope (CD-08), verifier-form, and finality ordering acceptance function [IC-05, CD-01 to CD-06, CD-08, LC-11]
    src/call/                         sole delivery-stage-port call entrypoint (Fresh/ResumeByKey) + test-support producer/consumer contract runners [CD-01 to CD-06, CD-08]
    src/reconcile/                    lapsed-lease delivery settlement reconciliation over idempotency-store-port/call and IDeliveryStagePort [XA-03, CD-01 to CD-06]
  identity-stage-port/                Cargo.toml, src/lib.rs (identity binding, ML-DSA-87 pq_key_commitment rotation, Q17g pairing coordination, device admission/revocation, & local purge; + reconcile, 0 port_substitute)
    src/declaration/                  IdentityStageIdentifier (account_lifecycle), binding/ML-DSA-87 rotation/device-role/revocation-purge forms, compensable/terminal/resumable finality declaration [IW-01 to IW-07, EC-04, LC-13@v2, X33]
    src/error/                        IdentityStageDisposition, IdentityStageRefusalDetail, IdentityStageError returning unconsumed single-use identity/pairing inputs [IW-01 to IW-07, EC-04, XA-04, X33]
    src/port/                         dyn-compatible IIdentityStagePort (binding, pq_key_commitment rotation, pairing coordination, device admit/rescope/revoke, revoked-device local purge) [IW-01 to IW-07, EC-04, LC-13@v2, X33]
    src/acceptance/                   identity-stage scheme, ML-DSA-87 rotation guard (X33), device-role, and finality acceptance function [IC-05, IW-01 to IW-07, EC-04, LC-13@v2, X33]
    src/call/                         sole identity-stage-port call entrypoint (Fresh/ResumeByKey) + test-support producer/consumer contract runners [IW-01 to IW-07, EC-04, LC-13@v2, X33]
    src/reconcile/                    lapsed-lease identity binding/rotation/revocation reconciliation over idempotency-store-port/call and IIdentityStagePort [XA-03, IW-01 to IW-07, LC-13@v2, X33]
  first-finder-stage-port/            Cargo.toml, src/lib.rs (foreground CAS serve + async KEM setup, FF-04 registry-assigned deployment_id, AES-256-CTR encrypt, race-safe escrow, seed, & self-grant; + reconcile, 0 port_substitute)
    src/declaration/                  FirstFinderStageIdentifier (bootstrap), foreground CAS + FF-04 deployment_id + KEM/encrypt/escrow/self-grant forms, compensable/terminal/resumable finality declaration [FF-01 to FF-09, CR-05]
    src/error/                        FirstFinderStageDisposition, FirstFinderStageRefusalDetail, FirstFinderStageError returning unconsumed single-use issuance/key inputs [FF-01 to FF-09, CR-05, XA-04]
    src/port/                         dyn-compatible IFirstFinderStagePort (foreground CAS serve, state-locked deployment_id registration, k_j-zeroized encrypt, race-safe escrow, seed, self-grant) [FF-01 to FF-09, CR-05]
    src/acceptance/                   first-finder-stage compatibility-suite, FF-04 deployment_id, escrow, and finality acceptance function [IC-05, FF-01 to FF-09, CR-05]
    src/call/                         sole first-finder-stage-port call entrypoint (Fresh/ResumeByKey) + test-support producer/consumer contract runners [FF-01 to FF-09, CR-05]
    src/reconcile/                    lapsed-lease First Finder bootstrap/escrow reconciliation over idempotency-store-port/call and IFirstFinderStagePort [XA-03, FF-03 to FF-07]
```

## Resolution, Install, Publish, and Claim Stage Ports (`resolution-install-and-publish-stage-ports`)

Refines `resolution-stage-port`, `install-stage-port`, `publish-stage-port`, and `claim-stage-port` (`4` packages, `24` flat node folders; all irreversible `+ reconcile` over `idempotency-store-port`; **zero** `port_substitute` on all `*-stage-port` packages).

```
packages/
  resolution-stage-port/              Cargo.toml, src/lib.rs (SI-20 PCN-CACHE-ONLY-MODE vs strict 5-stage hedged PR-03, batched LC-12/PR-10 grant requests, SET_MATCH prefetch PR-11, & independence health; + reconcile, 0 port_substitute)
    src/declaration/                  ResolutionStageIdentifier (hedged_resolution), SI-20 cache-only vs 5-stage hedged PR-03, batched request, SET_MATCH prefetch & health forms, compensable/resumable finality declaration [PR-03, PR-06 to PR-12, LC-12, SI-13, SI-20]
    src/error/                        ResolutionStageDisposition, ResolutionStageRefusalDetail, ResolutionStageError [PR-03, PR-06 to PR-12, SI-20, XA-04]
    src/port/                         dyn-compatible IResolutionStagePort (cache-only bypass, 5-stage hedged PR-03 resolve, batched grant-request enqueue, SET_MATCH prefetch, independence health) [PR-03, PR-06 to PR-12, LC-12, SI-13, SI-20]
    src/acceptance/                   resolution-stage mode, hedge-deadline, request-batching, and finality acceptance function [IC-05, PR-03, PR-06 to PR-12, LC-12, SI-13, SI-20]
    src/call/                         sole resolution-stage-port call entrypoint (Fresh/ResumeByKey) + test-support producer/consumer contract runners [PR-03, PR-06 to PR-12, LC-12, SI-13, SI-20]
    src/reconcile/                    lapsed-lease grant-request batch and prefetch reconciliation over idempotency-store-port/call and IResolutionStagePort [XA-03, PR-10, PR-11, LC-12]
  install-stage-port/                 Cargo.toml, src/lib.rs (compensable clean-machine installation, repair, signed update, reversible redirect, & state-preserving uninstall saga; + reconcile, 0 port_substitute)
    src/declaration/                  InstallStageIdentifier (coordinator), onboarding/6-store-root/consent/repair/update/uninstall forms, compensable/resumable finality declaration [SI-01 to SI-20, IC-01 to IC-08]
    src/error/                        InstallStageDisposition, InstallStageRefusalDetail, InstallStageError returning unconsumed single-use onboarding inputs [SI-01 to SI-20, IC-01 to IC-08, XA-04]
    src/port/                         dyn-compatible IInstallStagePort (clean-machine install, store-root migration, repair, signed atomic update, reversible redirect, state-preserving uninstall) [SI-01 to SI-20, IC-01 to IC-08]
    src/acceptance/                   install-stage platform, store-root non-coincidence, consent, and compensable finality acceptance function [IC-05, SI-01 to SI-20, IC-01 to IC-08]
    src/call/                         sole install-stage-port call entrypoint (Fresh/ResumeByKey) + test-support producer/consumer contract runners [SI-01 to SI-20, IC-01 to IC-08]
    src/reconcile/                    lapsed-lease install/update/uninstall saga reconciliation over idempotency-store-port/call and IInstallStagePort [XA-03, SI-06, SI-08, SI-14 to SI-18, IC-03, IC-06, IC-07]
  publish-stage-port/                 Cargo.toml, src/lib.rs (explicit publisher KMAC256 hierarchy, R10 dynamic unbounded supply, LI-01 ContentTermsProduct, $0.00 Base LC-03 guard vs Chain_PQ catalogs, & closure; + reconcile, 0 port_substitute)
    src/declaration/                  PublishStageIdentifier (explicit_publisher), KMAC256 hierarchy, R10 unbounded supply, LI-01 ContentTermsProduct, LC-03 Base guard & closure forms, compensable/terminal/resumable finality declaration [PC-01 to PC-03, CR-05, LC-03, LI-01, FF-09, R10]
    src/error/                        PublishStageDisposition, PublishStageRefusalDetail, PublishStageError returning unconsumed single-use publisher issuance/key inputs [PC-01 to PC-03, CR-05, LC-03, LI-01, XA-04]
    src/port/                         dyn-compatible IPublishStagePort (explicit publisher key derivation, dynamic supply/pricing publication, mandatory ContentTermsProduct, dependency-closure bootstrap) [PC-01 to PC-03, CR-05, LC-03, LI-01, FF-09, R10]
    src/acceptance/                   publish-stage LC-03 Base policy, LI-01 content-terms, R10 supply, and finality acceptance function [IC-05, PC-01 to PC-03, LC-03, LI-01, FF-09, R10]
    src/call/                         sole publish-stage-port call entrypoint (Fresh/ResumeByKey) + test-support producer/consumer contract runners [PC-01 to PC-03, CR-05, LC-03, LI-01, FF-09, R10]
    src/reconcile/                    lapsed-lease publication & closure reconciliation over idempotency-store-port/call and IPublishStagePort [XA-03, PC-01 to PC-03, FF-09]
  claim-stage-port/                   Cargo.toml, src/lib.rs (First-Finder-independent CT-CLAIM-VOUCHER-V1 escrow claim, claimant parameter-set registration, sidecar addition without re-encryption, & voluntary migration; + reconcile, 0 port_substitute)
    src/declaration/                  ClaimStageIdentifier (escrow_claim), CT-CLAIM-VOUCHER-V1 claim, VoucherNonce (X33), claimant sidecar-addition & voluntary migration forms, compensable/terminal/resumable finality declaration [PC-03 to PC-07, CD-06, LC-09, X33]
    src/error/                        ClaimStageDisposition, ClaimStageRefusalDetail, ClaimStageError returning unconsumed single-use voucher/key inputs [PC-03 to PC-07, CD-06, XA-04, X33]
    src/port/                         dyn-compatible IClaimStagePort (escrow claim settlement, claimant parameter-set registration, zero-re-encryption sidecar addition, voluntary credential migration) [PC-03 to PC-07, CD-06, LC-09, X33]
    src/acceptance/                   claim-stage voucher-form, nonce-policy (X33), sidecar-compatibility, and finality acceptance function [IC-05, PC-03 to PC-07, CD-06, LC-09, X33]
    src/call/                         sole claim-stage-port call entrypoint (Fresh/ResumeByKey) + test-support producer/consumer contract runners [PC-03 to PC-07, CD-06, LC-09, X33]
    src/reconcile/                    lapsed-lease escrow claim & sidecar-addition reconciliation over idempotency-store-port/call and IClaimStagePort [XA-03, PC-03 to PC-07, CD-06, LC-09]
```

## Milestone Exit Requirement Traceability

Every requirement identifier named in the milestone Exit criteria of [../milestones/host-cas-custody-settlement-and-application-stage-family-ports.md](../milestones/host-cas-custody-settlement-and-application-stage-family-ports.md) is assigned exclusively to its owning Ring 2a family-port node folders above (zero harness assignments):
- **Cross-cutting & security:** `XA-01` (`ipc-port`, `package-host-port`), `XA-02` (`ipc-port`, `package-host-port`, `pairing-stage-port`), `XA-03` (`reconcile` & irreversible `port_substitute` folders across all `15` irreversible ports), `XA-04` (`error` folders across all `26` ports), `XA-06@v3` (`consumption-stage-port`), `XA-08` (`artifact-verifier-port`), `XA-09` (`ipc-port`), `XA-10@v3` (`consumption-stage-port`), `XA-11` (`submission-port`, `claim-verifier-port`).
- **Installation, settings, & onboarding:** `SI-01`–`SI-20` (`install-stage-port`, plus `platform-paths-port` `SI-03`/`SI-05`, `artifact-verifier-port` `SI-04`, `lifecycle-port` `SI-06`, `redirect-port` `SI-07`, `firewall-port` `SI-19`, `resolution-stage-port` `SI-13`/`SI-20`), `ST-02` (`platform-paths-port`), `ST-06` (`firewall-port`), `IC-01`–`IC-08` (`install-stage-port`, `artifact-verifier-port` `IC-02`, `lifecycle-port` `IC-03`, `acceptance` across all `26` ports `IC-05`, `redirect-port` `IC-06`).
- **Package resolution, CAS, & First Finder:** `PR-01`–`PR-12` (`package-host-port` `PR-01`/`PR-02`/`PR-09`, `cas-port` `PR-04`–`PR-06`, `resolution-stage-port` `PR-03`/`PR-06`–`PR-12`), `FF-01`–`FF-09` (`ingest-port` `FF-01`, `first-finder-stage-port` `FF-01`–`FF-09`, `publish-stage-port` `FF-09`).
- **Consumption, cryptography, & delivery:** `EC-01`–`EC-08` (`consumption-stage-port`, plus `identity-stage-port` `EC-04`), `CR-01`/`CR-04`/`CR-08` (`consumption-stage-port`), `CR-05` (`first-finder-stage-port`, `publish-stage-port`), `CR-07` (`credential-store-port`, `custody-port`, `consumption-stage-port`), `CD-01`–`CD-06`/`CD-08` (`delivery-stage-port`, plus `claim-stage-port` `CD-06`).
- **Identity, custody, settlement, publishing, & claims:** `IW-01`–`IW-07` (`identity-port`, `custody-port`, `pairing-stage-port`, `wallet-port`, `credential-store-port`, `identity-stage-port`), `LC-03`/`LI-01`/`R10` (`publish-stage-port`), `LC-05`/`LC-10`/`BS28`/`RO-02` (`payment-port`, `delivery-stage-port`, `submission-port`), `LC-09` (`claim-stage-port`), `LC-11` (`delivery-stage-port`), `LC-12` (`resolution-stage-port`), `LC-13@v2`/`LC07`/`RO-01` (`submission-port`, `identity-stage-port`), `PC-01`–`PC-07` (`identity-port`, `ingest-port`, `publisher-proof-port`, `claim-verifier-port`, `publish-stage-port`, `claim-stage-port`), `LC08`/`S30` (`ingest-port`, `artifact-verifier-port`), `BS32` (`wallet-port`), `S42` (`identity-port`), `X33` (`pairing-stage-port`, `submission-port`, `claim-verifier-port`, `identity-stage-port`, `claim-stage-port`).
- **Versioned requirement updates:**
  - `XA-06@v3` and `XA-10@v3`: versioned to `@v3` for the split `clock-port` contract — reading the time returns directly with no deadline, waiting before a retry is a separate method that returns a future and has a deadline, `TimerUnavailable` is removed, and `CallDeadlineExceeded` is removed from reads.
  - `SW-02@v2`: versioned to `@v2` for upstream `discovery-port/{admit_peers,aggregate}` dropping unrequired telemetry under the adapter-only telemetry rule (recorded here for cross-entry traceability).
  - `LC-13@v2`: versioned to `@v2` for `submission-port/acceptance` dropping unrequired telemetry under the adapter-only telemetry rule.
