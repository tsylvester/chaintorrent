# Dependency Subgroup: Onboarding Shells, Service Composition Roots, Calibration & Full-Stack E2E Runners

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Terminal composition-root packages mapped as **composition-root clusters**: TypeScript onboarding and control shells (`shells/vscode-extension`, `shells/npm-bootstrap`), desktop and CLI control surfaces (`apps/desktop`, `apps/cli`), off-read-path network services (`apps/relayer`, `apps/claim-verifier`, `apps/seed-host`), browser read-path demonstration (`apps/wasm-demo`), the unshipped developer-only empirical calibration composition root (`apps/calibration`, `publish = false`, strictly downstream of every application family, concrete, adapter, and plan it drives), and the isolated full-stack E2E scenario runner (`apps/harness-demo`, `publish = false`). Contains zero non-code prose gates and zero outbound compile-time dependencies.

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers)
- **Consumed by:** All Rust composition-root packages in this subgroup

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products)
- **Consumed by:** `apps/desktop`, `apps/cli`, `apps/relayer`, `apps/claim-verifier`, `apps/seed-host`, `apps/wasm-demo`, `apps/calibration`, `apps/harness-demo`

### Import: entropy-port
- **Upstream source:** [process-and-custody-ports.md — Export: entropy-port](./process-and-custody-ports.md#export-entropy-port)
- **Consumed by:** `apps/relayer`, `apps/claim-verifier`, `apps/seed-host`, `apps/wasm-demo`, `apps/calibration`, `apps/harness-demo`

### Import: clock-port
- **Upstream source:** [process-and-custody-ports.md — Export: clock-port](./process-and-custody-ports.md#export-clock-port)
- **Consumed by:** `apps/relayer`, `apps/claim-verifier`, `apps/seed-host`, `apps/wasm-demo`, `apps/calibration`, `apps/harness-demo`

### Import: filesystem-port
- **Upstream source:** [process-and-custody-ports.md — Export: filesystem-port](./process-and-custody-ports.md#export-filesystem-port)
- **Consumed by:** `apps/desktop`, `apps/cli`, `apps/seed-host`, `apps/calibration`, `apps/harness-demo`

### Import: idempotency-store-port
- **Upstream source:** [process-and-custody-ports.md — Export: idempotency-store-port](./process-and-custody-ports.md#export-idempotency-store-port)
- **Consumed by:** `apps/relayer`, `apps/claim-verifier`, `apps/seed-host`, `apps/calibration`, `apps/harness-demo`

### Import: at-rest-cipher-port
- **Upstream source:** [process-and-custody-ports.md — Export: at-rest-cipher-port](./process-and-custody-ports.md#export-at-rest-cipher-port)
- **Consumed by:** `apps/relayer`, `apps/claim-verifier`, `apps/seed-host`, `apps/calibration`, `apps/harness-demo`

### Import: operator-escalation-port
- **Upstream source:** [process-and-custody-ports.md — Export: operator-escalation-port](./process-and-custody-ports.md#export-operator-escalation-port)
- **Consumed by:** `apps/relayer`, `apps/claim-verifier`, `apps/seed-host`, `apps/harness-demo`

### Import: hashing-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: hashing-port](./cryptographic-delivery-families.md#export-hashing-port)
- **Consumed by:** `apps/claim-verifier`, `apps/seed-host`, `apps/wasm-demo`, `apps/calibration`, `apps/harness-demo`

### Import: kdf-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: kdf-port](./cryptographic-delivery-families.md#export-kdf-port)
- **Consumed by:** `apps/seed-host`, `apps/wasm-demo`, `apps/calibration`, `apps/harness-demo`

### Import: signature-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: signature-port](./cryptographic-delivery-families.md#export-signature-port)
- **Consumed by:** `apps/relayer`, `apps/claim-verifier`, `apps/calibration`, `apps/harness-demo`

### Import: chain-forms-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: chain-forms-port](./cryptographic-delivery-families.md#export-chain-forms-port)
- **Consumed by:** `apps/relayer`, `apps/claim-verifier`, `apps/calibration`, `apps/harness-demo`

### Import: kem-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: kem-port](./cryptographic-delivery-families.md#export-kem-port)
- **Consumed by:** `apps/seed-host`, `apps/wasm-demo`, `apps/calibration`, `apps/harness-demo`

### Import: envelope-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: envelope-port](./cryptographic-delivery-families.md#export-envelope-port)
- **Consumed by:** `apps/seed-host`, `apps/wasm-demo`, `apps/calibration`, `apps/harness-demo`

### Import: proof-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: proof-port](./cryptographic-delivery-families.md#export-proof-port)
- **Consumed by:** `apps/seed-host`, `apps/calibration`, `apps/harness-demo`

### Import: chain-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: chain-port](./ledger-and-swarm-ports.md#export-chain-port)
- **Consumed by:** `apps/relayer`, `apps/claim-verifier`, `apps/seed-host`, `apps/wasm-demo`, `apps/calibration`, `apps/harness-demo`

### Import: storage-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: storage-port](./ledger-and-swarm-ports.md#export-storage-port)
- **Consumed by:** `apps/desktop`, `apps/cli`, `apps/relayer`, `apps/claim-verifier`, `apps/seed-host`, `apps/harness-demo`

### Import: transport-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: transport-port](./ledger-and-swarm-ports.md#export-transport-port)
- **Consumed by:** `apps/seed-host`, `apps/harness-demo`

### Import: discovery-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: discovery-port](./ledger-and-swarm-ports.md#export-discovery-port)
- **Consumed by:** `apps/seed-host`, `apps/harness-demo`

### Import: seed-host-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: seed-host-port](./ledger-and-swarm-ports.md#export-seed-host-port)
- **Consumed by:** `apps/desktop`, `apps/cli`, `apps/seed-host`, `apps/harness-demo`

### Import: cipher-port
- **Upstream source:** [host-and-stage-ports.md — Export: cipher-port](./host-and-stage-ports.md#export-cipher-port)
- **Consumed by:** `apps/seed-host`, `apps/wasm-demo`, `apps/calibration`, `apps/harness-demo`

### Import: sidecar-stage-port
- **Upstream source:** [host-and-stage-ports.md — Export: sidecar-stage-port](./host-and-stage-ports.md#export-sidecar-stage-port)
- **Consumed by:** `apps/seed-host`, `apps/wasm-demo`, `apps/calibration`, `apps/harness-demo`

### Import: host-and-ipc-ports
- **Upstream source:** [host-and-stage-ports.md — Export: host-and-ipc-ports](./host-and-stage-ports.md#export-host-and-ipc-ports)
- **Consumed by:** `apps/desktop`, `apps/cli`, `apps/harness-demo`

### Import: cas-package-and-ingest-ports
- **Upstream source:** [host-and-stage-ports.md — Export: cas-package-and-ingest-ports](./host-and-stage-ports.md#export-cas-package-and-ingest-ports)
- **Consumed by:** `apps/claim-verifier`, `apps/seed-host`, `apps/harness-demo`

### Import: custody-identity-and-settlement-ports
- **Upstream source:** [host-and-stage-ports.md — Export: custody-identity-and-settlement-ports](./host-and-stage-ports.md#export-custody-identity-and-settlement-ports)
- **Consumed by:** `apps/desktop`, `apps/cli`, `apps/relayer`, `apps/claim-verifier`, `apps/seed-host`, `apps/calibration`, `apps/harness-demo`

### Import: application-stage-ports
- **Upstream source:** [host-and-stage-ports.md — Export: application-stage-ports](./host-and-stage-ports.md#export-application-stage-ports)
- **Consumed by:** `apps/seed-host`, `apps/wasm-demo`, `apps/calibration`, `apps/harness-demo`

### Import: process-and-custody-adapters
- **Upstream source:** [cryptographic-and-process-concretes.md — Export: process-and-custody-adapters](./cryptographic-and-process-concretes.md#export-process-and-custody-adapters)
- **Consumed by:** `apps/desktop`, `apps/cli`, `apps/relayer`, `apps/claim-verifier`, `apps/seed-host`, `apps/calibration`, `apps/harness-demo`

### Import: cryptographic-and-delivery-concretes
- **Upstream source:** [cryptographic-and-process-concretes.md — Export: cryptographic-and-delivery-concretes](./cryptographic-and-process-concretes.md#export-cryptographic-and-delivery-concretes)
- **Consumed by:** `apps/relayer`, `apps/claim-verifier`, `apps/seed-host`, `apps/wasm-demo`, `apps/calibration`, `apps/harness-demo`

### Import: swarm-and-storage-adapters
- **Upstream source:** [swarm-and-storage-adapters.md — Export: swarm-and-storage-adapters](./swarm-and-storage-adapters.md#export-swarm-and-storage-adapters)
- **Consumed by:** `apps/relayer`, `apps/claim-verifier`, `apps/seed-host`, `apps/harness-demo`

### Import: chain-and-settlement-adapters
- **Upstream source:** [host-custody-and-submission-adapters.md — Export: chain-and-settlement-adapters](./host-custody-and-submission-adapters.md#export-chain-and-settlement-adapters)
- **Consumed by:** `apps/relayer`, `apps/claim-verifier`, `apps/seed-host`, `apps/calibration`, `apps/harness-demo`

### Import: host-cas-and-custody-adapters
- **Upstream source:** [host-custody-and-submission-adapters.md — Export: host-cas-and-custody-adapters](./host-custody-and-submission-adapters.md#export-host-cas-and-custody-adapters)
- **Consumed by:** `apps/desktop`, `apps/cli`, `apps/claim-verifier`, `apps/seed-host`, `apps/harness-demo`

### Import: application-stage-concretes
- **Upstream source:** [host-custody-and-submission-adapters.md — Export: application-stage-concretes](./host-custody-and-submission-adapters.md#export-application-stage-concretes)
- **Consumed by:** `apps/seed-host`, `apps/wasm-demo`, `apps/calibration`, `apps/harness-demo`

### Import: plan-orchestrator
- **Upstream source:** [workflows-and-composition.md — Export: plan-orchestrator](./workflows-and-composition.md#export-plan-orchestrator)
- **Consumed by:** `apps/desktop`, `apps/cli`, `apps/relayer`, `apps/claim-verifier`, `apps/seed-host`, `apps/wasm-demo`, `apps/calibration`, `apps/harness-demo`

### Import: settings-catalogue
- **Upstream source:** [workflows-and-composition.md — Export: settings-catalogue](./workflows-and-composition.md#export-settings-catalogue)
- **Consumed by:** `shells/vscode-extension`, `shells/npm-bootstrap`, `apps/desktop`, `apps/cli`

### Import: installer-and-daemon-roots
- **Upstream source:** [workflows-and-composition.md — Export: installer-and-daemon-roots](./workflows-and-composition.md#export-installer-and-daemon-roots)
- **Consumed by:** `shells/vscode-extension`, `shells/npm-bootstrap`, `apps/desktop`, `apps/cli`, `apps/calibration`, `apps/harness-demo`

---

## Components

| Composition-root cluster | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `shells/vscode-extension` | TypeScript composition root: flat child node folders under `src/` (with `.interface.test.ts`, `.interface.ts`, `.mock.ts`, `.guard.test.ts`, `.guard.ts`, `.test.ts`, explicit `exports` subpaths, zero `index.ts`/`provides.ts` barrels), `IC-10` accessible onboarding/consent/health/archive/repair UI invoking `apps/installer` and `ipc-port` | [settings-catalogue](#import-settings-catalogue), [installer-and-daemon-roots](#import-installer-and-daemon-roots) | SI-01, SI-16, SI-19, IC-01, IC-04, IC-08, IC-10, PR-12, SW-07, ST-01 to ST-08, RO-05, XA-04 primary VS Code onboarding and control shell |
| `shells/npm-bootstrap` | TypeScript composition root: `postinstall`-free `npx chaintorrent` CLI package (flat child node folders under `src/` with runtime guards and outer-boundary integration tests) invoking `apps/installer` | [settings-catalogue](#import-settings-catalogue), [installer-and-daemon-roots](#import-installer-and-daemon-roots) | SI-02, SI-19, IC-01 single-command `npx chaintorrent` onboarding shell |
| `apps/desktop` | See [apps/desktop and apps/cli ownership](#appsdesktop-and-appscli-ownership) below | See [apps/desktop and apps/cli ownership](#appsdesktop-and-appscli-ownership) below | SI-16, IC-04, IC-08, IC-10, PR-12, SW-07, ST-01 to ST-08, RO-05, XA-04 desktop control application and plan tests |
| `apps/cli` | See [apps/desktop and apps/cli ownership](#appsdesktop-and-appscli-ownership) below | See [apps/desktop and apps/cli ownership](#appsdesktop-and-appscli-ownership) below | SI-16, IC-04, IC-08, PR-12, SW-07, ST-01 to ST-08, RO-05, XA-04 scriptable CLI control surface and plan tests |
| `apps/relayer` | See [apps/relayer ownership](#appsrelayer-ownership) below | See [apps/relayer ownership](#appsrelayer-ownership) below | LC-10, RO-01, RO-02, XA-11 sponsored relayer composition root and plan tests |
| `apps/claim-verifier` | See [apps/claim-verifier ownership](#appsclaim-verifier-ownership) below | See [apps/claim-verifier ownership](#appsclaim-verifier-ownership) below | PC-03 to PC-07, XA-11, X33 claim-verifier service and plan tests |
| `apps/seed-host` | See [apps/seed-host ownership](#appsseed-host-ownership) below | See [apps/seed-host ownership](#appsseed-host-ownership) below | SW-08, FF-09, LI-01, XA-11 persistent first-seeder, grantor, and static-site composition root |
| `apps/wasm-demo` | Rust `wasm-bindgen` browser read-path composition root: real resolution order, `CT-MERKLE-512-4K-V1` verification, `c12_mp` / `bb1` decapsulation, sidecar unwrap, and `AES-256-CTR` decryption with zero backend read-path service | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [clock-port](#import-clock-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), [chain-port](#import-chain-port), [cipher-port](#import-cipher-port), [sidecar-stage-port](#import-sidecar-stage-port), [application-stage-ports](#import-application-stage-ports), [cryptographic-and-delivery-concretes](#import-cryptographic-and-delivery-concretes), [application-stage-concretes](#import-application-stage-concretes), [plan-orchestrator](#import-plan-orchestrator) | Browser WASM read-path demonstration over real concretes |
| `apps/calibration` | See [apps/calibration ownership](#appscalibration-ownership) below | See [apps/calibration ownership](#appscalibration-ownership) below | CD-07, AS-21 empirical multi-plan calibration and JSON release-evidence emission |
| `apps/harness-demo` | Unshipped isolated full-stack E2E scenario composition root (`publish = false`, executed outside package checks per [e2e.md](../../agents/standards/testing/scopes/e2e.md)): multi-participant `Anvil` / `Base` Sepolia runner, fault injection, Day-1 `bytes64` `pq_key_commitment` & `ML-DSA-87` rotation-guard verification, and clean-machine `AS-01`–`AS-30` scenario execution (owning zero application requirements) | All upstream imports in this subgroup | XA-05, XA-07 reproducible multi-participant full-stack E2E verification |

#### apps/desktop and apps/cli ownership

- Upstream product & port imports: [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [filesystem-port](#import-filesystem-port), [storage-port](#import-storage-port), [seed-host-port](#import-seed-host-port), [host-and-ipc-ports](#import-host-and-ipc-ports), and [custody-identity-and-settlement-ports](#import-custody-identity-and-settlement-ports).
- Upstream implementation & orchestrator imports: [process-and-custody-adapters](#import-process-and-custody-adapters), [host-cas-and-custody-adapters](#import-host-cas-and-custody-adapters), [plan-orchestrator](#import-plan-orchestrator), [settings-catalogue](#import-settings-catalogue), and [installer-and-daemon-roots](#import-installer-and-daemon-roots).
- `apps/desktop` (`Tauri 2` graphical composition root + plain TypeScript flat-folder webview `IC-10`) and `apps/cli` (`clap` scriptable CLI composition root) expose identical consent, `ST-01`–`ST-08` settings, `Q17g` pairing, device admission/revocation, seeding archive (`SW-07`), independence health (`PR-12`), job diagnostics (`RO-05`), repair (`SI-16`), and state-preserving uninstall over `ipc-port`, `plan-orchestrator`, `settings-catalogue`, and `apps/installer`.

#### apps/relayer ownership

- Upstream product & port imports: [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [clock-port](#import-clock-port), [idempotency-store-port](#import-idempotency-store-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [operator-escalation-port](#import-operator-escalation-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [chain-port](#import-chain-port), [storage-port](#import-storage-port), and [custody-identity-and-settlement-ports](#import-custody-identity-and-settlement-ports).
- Upstream implementation & orchestrator imports: [process-and-custody-adapters](#import-process-and-custody-adapters), [cryptographic-and-delivery-concretes](#import-cryptographic-and-delivery-concretes), [swarm-and-storage-adapters](#import-swarm-and-storage-adapters), [chain-and-settlement-adapters](#import-chain-and-settlement-adapters), and [plan-orchestrator](#import-plan-orchestrator).
- Rust service composition root (`XA-11` `rustls` `RFC 10024` `0x11ED`/`0x11EC` TLS 1.3 + pinned `ML-DSA-87`): wires `Base` ERC-4337 bundler/paymaster and relayer sponsorship plans through `plan-orchestrator`, configures the direct instrumentation collector, and proves `LC-10` global per-window budgets, liability caps, per-identity limits, and `RO-02` nonzero-lock refusal via named plan tests.

#### apps/claim-verifier ownership

- Upstream product & port imports: [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [clock-port](#import-clock-port), [idempotency-store-port](#import-idempotency-store-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [operator-escalation-port](#import-operator-escalation-port), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [chain-port](#import-chain-port), [storage-port](#import-storage-port), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports), and [custody-identity-and-settlement-ports](#import-custody-identity-and-settlement-ports).
- Upstream implementation & orchestrator imports: [process-and-custody-adapters](#import-process-and-custody-adapters), [cryptographic-and-delivery-concretes](#import-cryptographic-and-delivery-concretes), [swarm-and-storage-adapters](#import-swarm-and-storage-adapters), [chain-and-settlement-adapters](#import-chain-and-settlement-adapters), [host-cas-and-custody-adapters](#import-host-cas-and-custody-adapters), and [plan-orchestrator](#import-plan-orchestrator).
- Rust service composition root (`XA-11` TLS 1.3): wires publisher-proof verification and `CT-CLAIM-VOUCHER-V1` (`ML-DSA-87` + `Base` dual-signing, explicit `VoucherNonce` `X33`, revocable `VerifierKeys`) attestation plans through `plan-orchestrator` and proves them via named plan tests (`PC-03`–`PC-07`).

#### apps/seed-host ownership

- Upstream product, process & cryptographic port imports: [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [clock-port](#import-clock-port), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [operator-escalation-port](#import-operator-escalation-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), and [proof-port](#import-proof-port).
- Upstream ledger, swarm, host & stage port imports: [chain-port](#import-chain-port), [storage-port](#import-storage-port), [transport-port](#import-transport-port), [discovery-port](#import-discovery-port), [seed-host-port](#import-seed-host-port), [cipher-port](#import-cipher-port), [sidecar-stage-port](#import-sidecar-stage-port), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports), [custody-identity-and-settlement-ports](#import-custody-identity-and-settlement-ports), and [application-stage-ports](#import-application-stage-ports).
- Upstream implementation & orchestrator imports: [process-and-custody-adapters](#import-process-and-custody-adapters), [cryptographic-and-delivery-concretes](#import-cryptographic-and-delivery-concretes), [swarm-and-storage-adapters](#import-swarm-and-storage-adapters), [chain-and-settlement-adapters](#import-chain-and-settlement-adapters), [host-cas-and-custody-adapters](#import-host-cas-and-custody-adapters), [application-stage-concretes](#import-application-stage-concretes), and [plan-orchestrator](#import-plan-orchestrator).
- Rust service composition root + static documentation `site` (`SW-08`, `XA-11` TLS 1.3): persistent first seeder and credential-holding asset-scope grantor of the core package closure.

#### apps/calibration ownership

- Upstream product & port imports: [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [clock-port](#import-clock-port), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), [proof-port](#import-proof-port), [chain-port](#import-chain-port), [cipher-port](#import-cipher-port), [sidecar-stage-port](#import-sidecar-stage-port), [custody-identity-and-settlement-ports](#import-custody-identity-and-settlement-ports), and [application-stage-ports](#import-application-stage-ports).
- Upstream implementation & orchestrator imports: [process-and-custody-adapters](#import-process-and-custody-adapters), [cryptographic-and-delivery-concretes](#import-cryptographic-and-delivery-concretes), [chain-and-settlement-adapters](#import-chain-and-settlement-adapters), [application-stage-concretes](#import-application-stage-concretes), [plan-orchestrator](#import-plan-orchestrator), and [installer-and-daemon-roots](#import-installer-and-daemon-roots).
- Thin, unshipped developer-only driving composition root (`publish = false`, excluded from end-user installer artifacts), placed strictly downstream of every application family port, concrete, adapter, and named plan it drives, owning zero parallel transforms and zero application transform requirements ([boundaries.md](../../agents/standards/structure/boundaries.md), [families.md](../../agents/standards/families.md), [workplan-structure.md](../../agents/standards/structure/workplan-structure.md)).
- Drives async multi-plan sweeps across classical and post-quantum concrete selections (`C12-MP` + `MlweEnvelope` + `Lnp22Ve` and classical pairing suites) and payload geometries through `plan-orchestrator`, captures workspace instrumentation timings/byte sizes alongside live `Base` Sepolia gas, calibrates piece-group size defaults (`16 KiB` classical; `4 MiB` post-quantum), and writes deterministic JSON calibration release evidence (`CD-07`, `AS-21`).

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_ports["Upstream Shared Products & Family Ports (foundation, process/custody, crypto, ledger/swarm, host/stage)"]
        u_impls["Upstream Concrete & Adapter Packages (cryptographic/process, swarm/storage, host/custody/settlement/stage)"]
        u_orch["workflows-and-composition.md (plan-orchestrator, settings-catalogue, installer-and-daemon-roots)"]
    end

    subgraph user_shells["Onboarding Shells & Control Surfaces"]
        direction TB
        sh_vsc["shells/vscode-extension (TypeScript)"]
        sh_npm["shells/npm-bootstrap (TypeScript)"]
        app_desk["apps/desktop (Tauri 2)"]
        app_cli["apps/cli (clap)"]
    end

    subgraph svc_roots["Off-Read-Path Services & Browser Read-Path Demo"]
        direction TB
        app_rel["apps/relayer (XA-11 TLS 1.3 sponsorship)"]
        app_clm["apps/claim-verifier (XA-11 TLS 1.3 vouchers)"]
        app_seed["apps/seed-host (+ static site)"]
        app_wasm["apps/wasm-demo (wasm-bindgen)"]
    end

    subgraph dev_roots["Unshipped Calibration & Full-Stack E2E Composition Roots"]
        direction TB
        app_cal["apps/calibration (publish = false; CD-07, AS-21)"]
        app_e2e["apps/harness-demo (publish = false; isolated E2E)"]
    end

    u_orch --> user_shells
    u_ports --> app_desk
    u_ports --> app_cli
    u_impls --> app_desk
    u_impls --> app_cli
    u_ports --> svc_roots
    u_impls --> svc_roots
    u_orch --> app_rel
    u_orch --> app_clm
    u_orch --> app_seed
    u_ports --> dev_roots
    u_impls --> dev_roots
    u_orch --> dev_roots
```

---

## Outbound Peer Connections

None (terminal subgroup).
