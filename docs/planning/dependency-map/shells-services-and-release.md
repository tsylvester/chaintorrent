# Dependency Subgroup: Onboarding Shells, Off-Read-Path Services & Release Gates

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Terminal consumer surfaces mapped at **subsystem-cluster** resolution (7 clusters: `shells/vscode-extension`, `shells/npm-bootstrap`, `apps/desktop` `Tauri 2`, `apps/cli`, `apps/relayer` + `relayer/bundler`, `apps/claim-verifier`, project seed host + `site` + `apps/wasm-demo`, observability verification, and `apps/harness-demo`) followed by **acceptance and release** conditions mapped at **release-gate** resolution (6 gates). Zero upstream subgroups import any module from this terminal sink (`Rule B`).

---

## Inbound Peer Connections

### Import: hashing/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: hashing/factory](./foundation-and-core-primitives.md#export-hashingfactory)
- **Consumed by:** `Project seed host and site` (`apps/wasm-demo` shared-crate `ct_merkle_512_4k` & `blake3_bao` browser verification)

### Import: signature/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: signature/factory](./foundation-and-core-primitives.md#export-signaturefactory)
- **Consumed by:** `Claim verifier service` (`apps/claim-verifier` `fips204` `ML-DSA-87` + `Base` dual-signing)

### Import: kem/factory
- **Upstream source:** [cryptographic-delivery-families.md — Export: kem/factory](./cryptographic-delivery-families.md#export-kemfactory)
- **Consumed by:** `Project seed host and site` (`apps/wasm-demo` shared-crate `c12_mp` & `bb1_depth_one` sample decapsulation)

### Import: cipher/factory
- **Upstream source:** [cryptographic-delivery-families.md — Export: cipher/factory](./cryptographic-delivery-families.md#export-cipherfactory)
- **Consumed by:** `Project seed host and site` (`apps/wasm-demo` `aes_ctr` browser read-path demonstration)

### Import: chain/factory
- **Upstream source:** [chain-client-family.md — Export: chain/factory](./chain-client-family.md#export-chainfactory)
- **Consumed by:** `Relayer or paymaster service`, `Claim verifier service`, `Demonstration harness`, `Chain_PQ B_freeze migration rehearsal`

### Import: harness-crypto/report
- **Upstream source:** [harness-generators-and-verifiers.md — Export: harness-crypto/report](./harness-generators-and-verifiers.md#export-harness-cryptoreport)
- **Consumed by:** `External cryptographic review closed`, `Dogfood baseline and release`

### Import: contracts/evm/registry-and-entitlements
- **Upstream source:** [contract-suites.md — Export: contracts/evm/registry-and-entitlements](./contract-suites.md#export-contractsevmregistry-and-entitlements)
- **Consumed by:** `Relayer or paymaster service`, `Claim verifier service`, `Demonstration harness`, `Transaction flow proof`, `Chain_PQ B_freeze migration rehearsal`

### Import: contracts/evm/adapter-registry
- **Upstream source:** [contract-suites.md — Export: contracts/evm/adapter-registry](./contract-suites.md#export-contractsevmadapter-registry)
- **Consumed by:** `Relayer or paymaster service`, `Demonstration harness`

### Import: contracts/pq/suite-and-migration
- **Upstream source:** [contract-suites.md — Export: contracts/pq/suite-and-migration](./contract-suites.md#export-contractspqsuite-and-migration)
- **Consumed by:** `Relayer or paymaster service`, `Claim verifier service`, `Demonstration harness`, `Chain_PQ B_freeze migration rehearsal`

### Import: seed-host/factory
- **Upstream source:** [swarm-and-storage-adapters.md — Export: seed-host/factory](./swarm-and-storage-adapters.md#export-seed-hostfactory)
- **Consumed by:** `Project seed host and site`

### Import: host-and-ipc-families
- **Upstream source:** [host-custody-and-submission-adapters.md — Export: host-and-ipc-families](./host-custody-and-submission-adapters.md#export-host-and-ipc-families)
- **Consumed by:** `Desktop application and CLI`, `Observability`

### Import: custody-wallet-and-identity-families
- **Upstream source:** [host-custody-and-submission-adapters.md — Export: custody-wallet-and-identity-families](./host-custody-and-submission-adapters.md#export-custody-wallet-and-identity-families)
- **Consumed by:** `Claim verifier service` (custody-held revocable voucher signing key)

### Import: payment-and-submission-families
- **Upstream source:** [host-custody-and-submission-adapters.md — Export: payment-and-submission-families](./host-custody-and-submission-adapters.md#export-payment-and-submission-families)
- **Consumed by:** `Relayer or paymaster service` (`apps/relayer` consumes `adapters/submission`), `Transaction flow proof`

### Import: workflows/sidecar-and-sample-deployment
- **Upstream source:** [workflows-and-composition.md — Export: workflows/sidecar-and-sample-deployment](./workflows-and-composition.md#export-workflowssidecar-and-sample-deployment)
- **Consumed by:** `Project seed host and site` (`sample_deployment`)

### Import: workflows/install
- **Upstream source:** [workflows-and-composition.md — Export: workflows/install](./workflows-and-composition.md#export-workflowsinstall)
- **Consumed by:** `Visual Studio Code extension and npm bootstrap`, `Desktop application and CLI`

### Import: workflows/publish-and-deliver
- **Upstream source:** [workflows-and-composition.md — Export: workflows/publish-and-deliver](./workflows-and-composition.md#export-workflowspublish-and-deliver)
- **Consumed by:** `Project seed host and site`, `Transaction flow proof`

### Import: daemon-composition
- **Upstream source:** [workflows-and-composition.md — Export: daemon-composition](./workflows-and-composition.md#export-daemon-composition)
- **Consumed by:** `Desktop application and CLI`, `Observability`, `Demonstration harness`, `Transaction flow proof`, `Chain_PQ B_freeze migration rehearsal`, `Acceptance scenarios`

---

## Components

### Deployable shells and services, as subsystem clusters

| Subsystem cluster by role | Contents | Depends on |
| --- | --- | --- |
| `Visual Studio Code extension and npm bootstrap` | Thin TypeScript shells (`shells/vscode-extension` meeting `IC-10` accessibility baselines, `postinstall`-free `shells/npm-bootstrap` `npx chaintorrent`) invoking the shared signed Rust installer | [workflows/install](#import-workflowsinstall) |
| `Desktop application and CLI` | `Tauri 2` desktop (`apps/desktop`, `IC-10` accessibility) and `clap` Rust CLI (`apps/cli`) control surfaces over `XA-02` IPC and the unified `ST-01`–`ST-08` settings catalogue | [workflows/install](#import-workflowsinstall), [daemon-composition](#import-daemon-composition), [host-and-ipc-families](#import-host-and-ipc-families) |
| `Relayer or paymaster service` | `apps/relayer` (`XA-11` `rustls` `RFC 10024` `0x11ED`/`0x11EC` TLS 1.3 + pinned pure `ML-DSA-87`) + `relayer/bundler` family (`Base` ERC-4337) and native `Chain_PQ` `LC07` sponsorship; enforces `LC-10` global per-window budgets, max liability caps, and per-identity limits while refusing paid locks (`RO-02`; `Q15` `Chain_PQ` dollar ceiling held on live fee parameters) | [chain/factory](#import-chainfactory), [contracts/evm/registry-and-entitlements](#import-contractsevmregistry-and-entitlements), [contracts/evm/adapter-registry](#import-contractsevmadapter-registry), [contracts/pq/suite-and-migration](#import-contractspqsuite-and-migration), [payment-and-submission-families](#import-payment-and-submission-families) |
| `Claim verifier service` | `apps/claim-verifier` (`XA-11` `rustls` TLS 1.3 `0x11ED`/`0x11EC`) emitting `CT-CLAIM-VOUCHER-V1` under `fips204` `ML-DSA-87` (`ctx = "chaintorrent.claim-voucher.v1"`, explicit `voucher_nonce` `X33`, dual-signed on `Base`) against revocable `(verifier_key_id, scheme_id, key_commitment: bytes64, status, validity_window)` keys (`PC-03`, `PC-07`) | [signature/factory](#import-signaturefactory), [custody-wallet-and-identity-families](#import-custody-wallet-and-identity-families), [chain/factory](#import-chainfactory), [contracts/evm/registry-and-entitlements](#import-contractsevmregistry-and-entitlements), [contracts/pq/suite-and-migration](#import-contractspqsuite-and-migration) |
| `Project seed host and site` | Persistent first seeder and credential-holding grantor (`SW-08`) of the core closure over `XA-11` TLS 1.3; static education `site`; shared-crate `apps/wasm-demo` (`wasm-bindgen` over `domain`, `hashing` `ct_merkle_512_4k` + `blake3_bao`, `kem` `c12_mp` + `bb1_depth_one`, and `cipher` `aes_ctr`) | [seed-host/factory](#import-seed-hostfactory), [workflows/publish-and-deliver](#import-workflowspublish-and-deliver), [workflows/sidecar-and-sample-deployment](#import-workflowssidecar-and-sample-deployment), [hashing/factory](#import-hashingfactory), [kem/factory](#import-kemfactory), [cipher/factory](#import-cipherfactory) |
| `Observability` | `RO-03`–`RO-08` secret-free metrics, `RO-04` request correlation, `RO-05` health parity, `RO-07`/`RO-08` idle footprint & cold-start timing, `XA-10` backoff, and automated telemetry secret scanning (`AS-20`) | [daemon-composition](#import-daemon-composition), [host-and-ipc-families](#import-host-and-ipc-families) |
| `Demonstration harness` | `apps/harness-demo`: multi-participant `anvil` + `Chain_PQ` devnet environment with fault injection, `<Family>CollaboratorSet` / compatibility-statement `Incompatible` rejection (`IC-05`, `IC-09`, `AS-17`), and negative `R-27` (`X31`/`X33`) replay/rotation proofs (`XA-07`) | [daemon-composition](#import-daemon-composition), [chain/factory](#import-chainfactory), [contracts/evm/registry-and-entitlements](#import-contractsevmregistry-and-entitlements), [contracts/evm/adapter-registry](#import-contractsevmadapter-registry), [contracts/pq/suite-and-migration](#import-contractspqsuite-and-migration) |

### Acceptance and release gates

| Release gate by role | Contents | Depends on |
| --- | --- | --- |
| `External cryptographic review closed` | Independent external cryptographic review dispositioned across classical (`Base`) and post-quantum (`C12-MP` + `MlweEnvelope` + `Lnp22Ve` `E77`+`E84`) suites before priced deployment | [harness-crypto/report](#import-harness-cryptoreport) |
| `Legal prerequisites` | Conformance license text (`LI-01`), regulatory review of transferable entitlements/sponsorship, and `AES-256`/lattice/pairing export confirmation across Windows, macOS, and Linux (`LI-02`) | none technical |
| `Transaction flow proof` | Nominal priced primary issuance and secondary transfer strictly over the already-public open-source project dogfood package (`LC-03`, `S23`, `RO-02`), asserting buyer decryption at declared tier and seller `HARD` zeroization | [workflows/publish-and-deliver](#import-workflowspublish-and-deliver), [daemon-composition](#import-daemon-composition), `Relayer or paymaster service`, `External cryptographic review closed`, `Legal prerequisites` |
| `Chain_PQ B_freeze migration rehearsal` | End-to-end `HARD` `R_Base(B_freeze)` snapshot export from `Base`, `importFrozenSnapshot` onto `Chain_PQ` (`theQRL/go-qrl` `QRVM`), offline-holder `ML-DSA-87` activation (`0` `secp256k1` authority `X33`), 1-step `0x0A` `lnp22_ve` transfer, and confidential paid-catalog readiness (`S43`) | [daemon-composition](#import-daemon-composition), [chain/factory](#import-chainfactory), [contracts/evm/registry-and-entitlements](#import-contractsevmregistry-and-entitlements), [contracts/pq/suite-and-migration](#import-contractspqsuite-and-migration), `External cryptographic review closed` |
| `Acceptance scenarios` | All thirty acceptance scenarios (`AS-01`–`AS-30`, including `SI-20` cache-only `AS-30` and `XA-11` TLS probes) passing on clean Windows, macOS, and Linux machines through packaged applications (`XA-05`) | `Transaction flow proof`, `Chain_PQ B_freeze migration rehearsal`, `Visual Studio Code extension and npm bootstrap`, `Desktop application and CLI`, `Claim verifier service`, `Project seed host and site`, `Observability`, `Demonstration harness` |
| `Dogfood baseline and release` | ChainTorrent published swarm-natively; `RO-03`–`RO-08` dogfood baseline, `AS-21` `harness-crypto` report, `XA-08`/`XA-09` records, and full requirement-to-proof reconciliation complete | `Acceptance scenarios`, `External cryptographic review closed`, `Legal prerequisites`, [harness-crypto/report](#import-harness-cryptoreport) |

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_rep["harness-crypto/report"]
        u_sw["seed-host, hashing, kem & cipher factories"]
        u_sub["chain, contracts/{evm,pq}, custody & submission surfaces"]
        u_inst["workflows/install"]
        u_pub["workflows/publish, deliver & sample_deployment"]
        u_comp["daemon-composition"]
    end

    subgraph shells_svcs["Deployable Shells & Off-Read-Path Services"]
        direction TB
        m_ext["Cluster: VS Code extension & npm bootstrap"]
        m_desk["Cluster: Tauri 2 desktop & CLI"]
        m_rel["Cluster: XA-11 Relayer / paymaster service"]
        m_clm["Cluster: XA-11 Claim verifier service"]
        m_seed["Cluster: XA-11 Seed host, site & wasm-demo"]
        m_obs["Cluster: Observability & secret scan"]
        m_demo["Cluster: Demonstration harness"]
    end

    subgraph release_gates["Acceptance & Release Gates"]
        direction TB
        o_rev["Gate: External cryptographic review closed"]
        o_leg["Gate: Legal & export prerequisites (LI-01/LI-02)"]
        o_tx["Gate: Public dogfood transaction flow proof"]
        o_mig["Gate: Chain_PQ B_freeze migration rehearsal"]
        o_acc["Gate: Clean-machine acceptance (AS-01..AS-30)"]
        o_rel["Gate: Dogfood baseline and release"]

        o_rev --> o_tx --> o_acc --> o_rel
        o_leg --> o_tx
        o_rev --> o_mig --> o_acc
        o_leg --> o_rel
    end

    u_inst --> m_ext --> o_acc
    u_inst --> m_desk
    u_comp --> m_desk --> o_acc
    u_sub --> m_rel --> o_tx
    u_sub --> m_clm --> o_acc
    u_sw --> m_seed
    u_pub --> m_seed --> o_acc
    u_comp --> m_obs --> o_acc
    u_comp --> m_demo --> o_acc
    u_rep --> o_rev
    u_rep --> o_rel
    u_pub --> o_tx
    u_comp --> o_tx
    u_comp --> o_mig
    u_sub --> o_mig
```

---

## Outbound Peer Connections

None (terminal subgroup).
