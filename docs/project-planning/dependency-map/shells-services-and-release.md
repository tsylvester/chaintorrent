# Dependency Subgroup: Onboarding Shells, Off-Read-Path Services & Release Gates

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Terminal consumer surfaces mapped at **milestone** resolution (`shells/vscode-extension`, `shells/npm-bootstrap`, `apps/desktop`, `apps/cli`, `apps/relayer` + `relayer/bundler` family, `apps/claim-verifier`, project seed host + `site` + `apps/wasm-demo`, observability verification, and `apps/harness-demo`) followed by **acceptance and release** conditions mapped at **objective** resolution. Zero upstream subgroup imports any module from this terminal sink (Rule B).

---

## Inbound Peer Connections

### Import: signature/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: signature/factory](./foundation-and-core-primitives.md#export-signaturefactory)
- **Consumed by:** `Claim verifier service` (`apps/claim-verifier`)

### Import: cipher/factory
- **Upstream source:** [cryptographic-delivery-families.md — Export: cipher/factory](./cryptographic-delivery-families.md#export-cipherfactory)
- **Consumed by:** `Project seed host and site` (WASM browser read-path demonstration)

### Import: chain/factory
- **Upstream source:** [chain-client-family.md — Export: chain/factory](./chain-client-family.md#export-chainfactory)
- **Consumed by:** `Relayer or paymaster service`, `Claim verifier service`, `Demonstration harness`

### Import: harness-crypto/report
- **Upstream source:** [harness-generators-and-verifiers.md — Export: harness-crypto/report](./harness-generators-and-verifiers.md#export-harness-cryptoreport)
- **Consumed by:** `External cryptographic review closed`

### Import: contracts/evm/registry-and-entitlements
- **Upstream source:** [contract-suites.md — Export: contracts/evm/registry-and-entitlements](./contract-suites.md#export-contractsevmregistry-and-entitlements)
- **Consumed by:** `Relayer or paymaster service`, `Claim verifier service`, `Demonstration harness`

### Import: contracts/evm/adapter-registry
- **Upstream source:** [contract-suites.md — Export: contracts/evm/adapter-registry](./contract-suites.md#export-contractsevmadapter-registry)
- **Consumed by:** `Relayer or paymaster service`, `Demonstration harness`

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
- **Consumed by:** `Desktop application and CLI`, `Observability`, `Demonstration harness`, `Transaction flow proof`, `Acceptance scenarios`

---

## Components

### Onboarding shells and services, as milestones

| Milestone by role | Contents | Depends on |
| --- | --- | --- |
| `Visual Studio Code extension and npm bootstrap` | Thin TypeScript shells (`shells/vscode-extension`, `shells/npm-bootstrap`) invoking the shared installation coordinator | [workflows/install](#import-workflowsinstall) |
| `Desktop application and CLI` | Tauri desktop (`apps/desktop`) and Rust CLI (`apps/cli`) control surfaces reading the unified settings catalogue | [workflows/install](#import-workflowsinstall), [daemon-composition](#import-daemon-composition), [host-and-ipc-families](#import-host-and-ipc-families) |
| `Relayer or paymaster service` | `apps/relayer` binary + `relayer/bundler` family (settings admission, lookup/selection/composition admissions, `relayer/bundler/factory`); free-path sponsorship under global per-window budget, max liability, and per-identity limits (refusing paid locks by payment-asset id); sponsored binding, device admission/revocation, requests, and free mints | [chain/factory](#import-chainfactory), [contracts/evm/registry-and-entitlements](#import-contractsevmregistry-and-entitlements), [contracts/evm/adapter-registry](#import-contractsevmadapter-registry), [payment-and-submission-families](#import-payment-and-submission-families) |
| `Claim verifier service` | `apps/claim-verifier` binary signing claim-set vouchers under a custody-held revocable key registered on chain by signature-scheme id and key commitment | [signature/factory](#import-signaturefactory), [custody-wallet-and-identity-families](#import-custody-wallet-and-identity-families), [chain/factory](#import-chainfactory), [contracts/evm/registry-and-entitlements](#import-contractsevmregistry-and-entitlements) |
| `Project seed host and site` | Persistent first seeder of the core closure holding an entitlement and credential for every seeded asset; static `site`; shared-crate `apps/wasm-demo` browser read-path demonstration | [seed-host/factory](#import-seed-hostfactory), [workflows/publish-and-deliver](#import-workflowspublish-and-deliver), [workflows/sidecar-and-sample-deployment](#import-workflowssidecar-and-sample-deployment), [cipher/factory](#import-cipherfactory) |
| `Observability` | RO-03 metrics, RO-04 correlation, RO-05 health, and RO-06 attempt latency and install wall-clock reported against configured targets across all emitting components | [daemon-composition](#import-daemon-composition), [host-and-ipc-families](#import-host-and-ipc-families) |
| `Demonstration harness` | `apps/harness-demo`: controlled participants, wallets, chain state, fault injection, and deliberately incompatible adapter declarations rejected as `Incompatible` before construction by family composition admissions and `workflows/compose` | [daemon-composition](#import-daemon-composition), [chain/factory](#import-chainfactory), [contracts/evm/registry-and-entitlements](#import-contractsevmregistry-and-entitlements), [contracts/evm/adapter-registry](#import-contractsevmadapter-registry) |

### Acceptance and release, as objectives

| Objective by role | Contents | Depends on |
| --- | --- | --- |
| `Transaction flow proof` | Priced primary issuance and secondary transfer through packaged applications on the Base mainnet pilot, settling in Base's native asset via the bound payment-asset adapter | [workflows/publish-and-deliver](#import-workflowspublish-and-deliver), [daemon-composition](#import-daemon-composition), `Relayer or paymaster service`, `External cryptographic review closed` |
| `Acceptance scenarios` | Every acceptance scenario executed on clean Windows, macOS, and Linux machines through packaged applications | `Transaction flow proof`, `Visual Studio Code extension and npm bootstrap`, `Desktop application and CLI`, `Claim verifier service`, `Project seed host and site`, `Observability`, `Demonstration harness` |
| `External cryptographic review closed` | External cryptographic review findings dispositioned before any priced deployment | [harness-crypto/report](#import-harness-cryptoreport) |
| `Legal prerequisites` | License text, regulatory review, and export confirmation | none technical |
| `Dogfood baseline and release` | ChainTorrent published swarm-natively; baseline metrics recorded; release evidence complete | `Acceptance scenarios`, `External cryptographic review closed`, `Legal prerequisites` |

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_rep["harness-crypto/report"]
        u_sw["seed-host/factory & cipher/factory"]
        u_sub["chain, contracts, custody & submission surfaces"]
        u_inst["workflows/install"]
        u_pub["workflows/publish, deliver & sample_deployment"]
        u_comp["daemon-composition"]
    end

    subgraph shells_svcs["Onboarding Shells & Off-Read-Path Services"]
        direction TB
        m_ext["Milestone: VS Code extension & npm bootstrap"]
        m_desk["Milestone: Desktop application & CLI"]
        m_rel["Milestone: Relayer or paymaster service"]
        m_clm["Milestone: Claim verifier service"]
        m_seed["Milestone: Project seed host & site"]
        m_obs["Milestone: Observability"]
        m_demo["Milestone: Demonstration harness"]
    end

    subgraph release_gates["Acceptance & Release Gates"]
        direction TB
        o_rev["Objective: External cryptographic review closed"]
        o_leg["Objective: Legal prerequisites"]
        o_tx["Objective: Transaction flow proof"]
        o_acc["Objective: Acceptance scenarios"]
        o_rel["Objective: Dogfood baseline and release"]

        o_rev --> o_tx
        o_tx --> o_acc
        o_acc --> o_rel
        o_rev --> o_rel
        o_leg --> o_rel
    end

    u_inst --> m_ext
    u_inst --> m_desk
    u_comp --> m_desk
    u_sub --> m_rel
    u_sub --> m_clm
    u_sw --> m_seed
    u_pub --> m_seed
    u_comp --> m_obs
    u_comp --> m_demo
    u_rep --> o_rev
    u_pub --> o_tx
    u_comp --> o_tx
    m_rel --> o_tx
    m_ext --> o_acc
    m_desk --> o_acc
    m_clm --> o_acc
    m_seed --> o_acc
    m_obs --> o_acc
    m_demo --> o_acc
```

---

## Outbound Peer Connections

None (terminal subgroup).
