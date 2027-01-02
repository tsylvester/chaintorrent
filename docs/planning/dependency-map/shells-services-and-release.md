# Dependency Subgroup: Onboarding Shells, Service Composition Roots & Calibration

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Terminal composition-root packages across `L3` `chaintorrent-pkg`, `L4` `operated-services`, orthogonal external `L-WEB` `chaintorrent-site`, and `L1-CT` `torrent-core`. Stage-1 `Base` `ERC-4337` `apps/relayer` (`7` flat node folders + thin `src/main.rs`, `2` fuzz targets, named plan tests; rewired onto `#![forbid(unsafe_code)]` generic `L1-CT` `plan-engine` with closed `RelayerBaseCatalog`, `wiring`-marked `L1-CT` concretes/adapters, `L0`+`L1-CT` only with zero `L2`/`L3` edges, and relocating to `L4` `operated-services` as `services/relayer-base` `publish = false` with zero recutting) is mapped at build-view-owned **refined `<package>/<folder>` source-unit resolution**, while Stage-2 PQ sponsorship decouples into `L4` `services/relayer-chain-pq` (gated on external `L1-TC` `TorrentChain` **Handoff 2**).
The remaining unrefined clusters (held under `CRQ-COMPOSITION-ROOT-HOLDS`, with selectable plan/catalog imports marked `wiring`) cover `L3` signed Surface 3 `ext-pkg-host` (+ closed `L3` product settings, wiring `ecosystem-coordinate-port` & PURL adapters), `L3` TypeScript shells (`shells/vscode-extension`, `shells/npm-bootstrap` with npm/VSIX `"files"` allowlists `PC-3`/`PC-5` and zero-advisory `NF-M13`), and `L3` control surfaces (`apps/desktop`, `apps/cli` + per-story E2E test folders per [e2e.md](../../agents/standards/testing/scopes/e2e.md)).
They also cover `L3` `services/package-claim-verifier` (transitional `apps/claim-verifier`, `publish = false`), `L4` generic ciphertext-only `services/seed-host` (transitional `apps/seed-host`, `publish = false`, `SW-08`, `L0`+`L1-CT` only with zero `L2`/`L3` edges; static `site` & npm closure `Retired 2027-01-01`), `apps/wasm-demo` + `site` (`Retired 2027-01-01` from monorepo to external `L-WEB` `chaintorrent-site`, `PC-5`), and `L1-CT` `apps/calibration` (`publish = false`, `US-DEV-COMPAT-CALIBRATION`, `IC-09`, `CD-07`, `Q15`, `AS-21`).

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers)
- **Consumed by:** All Rust composition-root packages in this subgroup

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products)
- **Consumed by:** `ext-pkg-host`, `apps/desktop`, `apps/cli`, `apps/relayer/{settings,error,budget_ledger,http_codec,composition,server}`, `services/package-claim-verifier` (`apps/claim-verifier`), `services/relayer-chain-pq`, `services/seed-host` (`apps/seed-host`), `apps/wasm-demo` (`Retired 2027-01-01` -> `L-WEB`), `apps/calibration`

### Import: entropy-port
- **Upstream source:** [process-and-custody-ports.md — Export: entropy-port](./process-and-custody-ports.md#export-entropy-port)
- **Consumed by:** `apps/desktop`, `apps/cli`, `apps/relayer/composition`, `services/package-claim-verifier`, `services/relayer-chain-pq`, `services/seed-host`, `apps/wasm-demo` (`Retired 2027-01-01` -> `L-WEB`), `apps/calibration`

### Import: clock-port
- **Upstream source:** [process-and-custody-ports.md — Export: clock-port](./process-and-custody-ports.md#export-clock-port)
- **Consumed by:** `ext-pkg-host`, `apps/relayer/{budget_ledger,composition,server}`, `services/package-claim-verifier`, `services/relayer-chain-pq`, `services/seed-host`, `apps/wasm-demo` (`Retired 2027-01-01` -> `L-WEB`), `apps/calibration`

### Import: filesystem-port
- **Upstream source:** [process-and-custody-ports.md — Export: filesystem-port](./process-and-custody-ports.md#export-filesystem-port)
- **Consumed by:** `ext-pkg-host`, `apps/desktop`, `apps/cli`, `apps/relayer/composition`, `services/package-claim-verifier`, `services/relayer-chain-pq`, `services/seed-host`, `apps/calibration`

### Import: idempotency-store-port
- **Upstream source:** [process-and-custody-ports.md — Export: idempotency-store-port](./process-and-custody-ports.md#export-idempotency-store-port)
- **Consumed by:** `ext-pkg-host`, `apps/relayer/{composition,server}`, `services/package-claim-verifier`, `services/relayer-chain-pq`, `services/seed-host`, `apps/calibration`

### Import: at-rest-cipher-port
- **Upstream source:** [process-and-custody-ports.md — Export: at-rest-cipher-port](./process-and-custody-ports.md#export-at-rest-cipher-port)
- **Consumed by:** `ext-pkg-host`, `apps/relayer/composition`, `services/package-claim-verifier`, `services/relayer-chain-pq`, `services/seed-host`, `apps/calibration`

### Import: operator-escalation-port
- **Upstream source:** [process-and-custody-ports.md — Export: operator-escalation-port](./process-and-custody-ports.md#export-operator-escalation-port)
- **Consumed by:** `ext-pkg-host`, `apps/relayer/composition`, `services/package-claim-verifier`, `services/relayer-chain-pq`, `services/seed-host`

### Import: hashing-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: hashing-port](./cryptographic-delivery-families.md#export-hashing-port)
- **Consumed by:** `ext-pkg-host`, `apps/relayer/composition`, `services/package-claim-verifier`, `services/relayer-chain-pq`, `services/seed-host`, `apps/wasm-demo` (`Retired 2027-01-01` -> `L-WEB`), `apps/calibration`

### Import: kdf-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: kdf-port](./cryptographic-delivery-families.md#export-kdf-port)
- **Consumed by:** `apps/relayer/composition`, `services/relayer-chain-pq`, `services/seed-host`, `apps/wasm-demo` (`Retired 2027-01-01` -> `L-WEB`), `apps/calibration`

### Import: signature-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: signature-port](./cryptographic-delivery-families.md#export-signature-port)
- **Consumed by:** `ext-pkg-host`, `apps/relayer/composition`, `services/package-claim-verifier`, `services/relayer-chain-pq`, `services/seed-host`, `apps/calibration`

### Import: chain-forms-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: chain-forms-port](./cryptographic-delivery-families.md#export-chain-forms-port)
- **Consumed by:** `ext-pkg-host`, `apps/relayer/composition`, `services/package-claim-verifier`, `services/relayer-chain-pq`, `services/seed-host`, `apps/calibration`

### Import: kem-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: kem-port](./cryptographic-delivery-families.md#export-kem-port)
- **Consumed by:** `apps/relayer/composition`, `services/relayer-chain-pq`, `services/seed-host`, `apps/wasm-demo` (`Retired 2027-01-01` -> `L-WEB`), `apps/calibration`

### Import: envelope-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: envelope-port](./cryptographic-delivery-families.md#export-envelope-port)
- **Consumed by:** `apps/relayer/composition`, `services/relayer-chain-pq`, `services/seed-host`, `apps/wasm-demo` (`Retired 2027-01-01` -> `L-WEB`), `apps/calibration`

### Import: proof-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: proof-port](./cryptographic-delivery-families.md#export-proof-port)
- **Consumed by:** `apps/relayer/composition`, `services/relayer-chain-pq`, `services/seed-host`, `apps/calibration`

### Import: chain-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: chain-port](./ledger-and-swarm-ports.md#export-chain-port)
- **Consumed by:** `ext-pkg-host`, `apps/relayer/composition`, `services/package-claim-verifier`, `services/relayer-chain-pq`, `services/seed-host`, `apps/wasm-demo` (`Retired 2027-01-01` -> `L-WEB`), `apps/calibration`

### Import: storage-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: storage-port](./ledger-and-swarm-ports.md#export-storage-port)
- **Consumed by:** `ext-pkg-host`, `apps/desktop`, `apps/cli`, `apps/relayer/{budget_ledger,composition}`, `services/package-claim-verifier`, `services/relayer-chain-pq`, `services/seed-host`

### Import: transport-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: transport-port](./ledger-and-swarm-ports.md#export-transport-port)
- **Consumed by:** `ext-pkg-host`, `services/seed-host`

### Import: discovery-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: discovery-port](./ledger-and-swarm-ports.md#export-discovery-port)
- **Consumed by:** `ext-pkg-host`, `services/seed-host`

### Import: seed-host-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: seed-host-port](./ledger-and-swarm-ports.md#export-seed-host-port)
- **Consumed by:** `ext-pkg-host`, `apps/desktop`, `apps/cli`, `services/seed-host`

### Import: cipher-port
- **Upstream source:** [host-and-stage-ports.md — Export: cipher-port](./host-and-stage-ports.md#export-cipher-port)
- **Consumed by:** `services/seed-host`, `apps/wasm-demo` (`Retired 2027-01-01` -> `L-WEB`), `apps/calibration`

### Import: sidecar-stage-port
- **Upstream source:** [host-and-stage-ports.md — Export: sidecar-stage-port](./host-and-stage-ports.md#export-sidecar-stage-port)
- **Consumed by:** `services/seed-host`, `apps/wasm-demo` (`Retired 2027-01-01` -> `L-WEB`), `apps/calibration`

### Import: platform-boundary-ports
- **Upstream source:** [host-and-stage-ports.md — Export: platform-boundary-ports](./host-and-stage-ports.md#export-platform-boundary-ports)
- **Consumed by:** `ext-pkg-host`, `apps/desktop`, `apps/cli`

### Import: host-service-and-redirect-ports
- **Upstream source:** [host-service-and-redirect-ports.md — Export: host-service-and-redirect-ports](./host-service-and-redirect-ports.md#export-host-service-and-redirect-ports)
- **Consumed by:** `ext-pkg-host` (`L3` `redirect-port`), `apps/desktop`, `apps/cli`

### Import: cas-package-and-ingest-ports
- **Upstream source:** [cas-package-and-ingest-ports.md — Export: cas-package-and-ingest-ports](./cas-package-and-ingest-ports.md#export-cas-package-and-ingest-ports)
- **Consumed by:** `ext-pkg-host` (`L1-CT` `cas-port` + `L3` `package-host-port`, `ingest-port`), `services/package-claim-verifier`, `services/seed-host` (`L1-CT` `cas-port` only; zero `L3` package/ingest dep)

### Import: custody-and-identity-ports
- **Upstream source:** [custody-and-identity-ports.md — Export: custody-and-identity-ports](./custody-and-identity-ports.md#export-custody-and-identity-ports)
- **Consumed by:** `ext-pkg-host` (`custody-port` via `L2` Key Custody Oracle `PC-2`), `apps/desktop`, `apps/cli`, `services/seed-host`, `apps/calibration`

### Import: settlement-and-claim-ports
- **Upstream source:** [settlement-and-claim-ports.md — Export: settlement-and-claim-ports](./settlement-and-claim-ports.md#export-settlement-and-claim-ports)
- **Consumed by:** `ext-pkg-host` (`L1-CT` `submission-port`), `apps/desktop`, `apps/cli`, `apps/relayer/{settings,error,budget_ledger,http_codec,composition,server}` (`L4` `services/relayer-base` — `L1-CT` `submission-port` only; zero `L3` `publisher-proof-port`), `services/package-claim-verifier` (`L3` `publisher-proof-port` + `L1-CT` `claim-verifier-port`), `services/relayer-chain-pq` (`L1-CT` `submission-port`), `services/seed-host` (`L1-CT` ports only), `apps/calibration` (`L1-CT` ports only)

### Import: consumption-and-delivery-stage-ports
- **Upstream source:** [consumption-and-delivery-stage-ports.md — Export: consumption-and-delivery-stage-ports](./consumption-and-delivery-stage-ports.md#export-consumption-and-delivery-stage-ports)
- **Consumed by:** `ext-pkg-host`, `services/seed-host`, `apps/wasm-demo` (`Retired 2027-01-01` -> `L-WEB`), `apps/calibration`

### Import: resolution-install-and-publish-stage-ports
- **Upstream source:** [resolution-install-and-publish-stage-ports.md — Export: resolution-install-and-publish-stage-ports](./resolution-install-and-publish-stage-ports.md#export-resolution-install-and-publish-stage-ports)
- **Consumed by:** `ext-pkg-host` (`L3` `resolution-stage-port` + `L1-CT` `publish`/`claim`), `services/seed-host` (`L1-CT` `publish-stage-port` only; zero `L3` `resolution-stage-port`), `apps/calibration` (`L1-CT` `publish`/`claim` only)

### Import: primary-entropy-adapter
- **Upstream source:** [cryptographic-and-process-concretes.md — Export: primary-entropy-adapter](./cryptographic-and-process-concretes.md#export-primary-entropy-adapter)
- **Consumed by:** `apps/desktop` (`wiring`), `apps/cli` (`wiring`), `apps/relayer/composition` (`L4` `services/relayer-base`, `wiring`), `services/package-claim-verifier` (`wiring`), `services/relayer-chain-pq` (`wiring`), `services/seed-host` (`wiring`), `apps/wasm-demo` (`wiring`, `Retired 2027-01-01` -> `L-WEB`), `apps/calibration` (`wiring`)

### Import: primary-and-symmetric-cryptographic-concretes
- **Upstream source:** [cryptographic-and-process-concretes.md — Export: primary-and-symmetric-cryptographic-concretes](./cryptographic-and-process-concretes.md#export-primary-and-symmetric-cryptographic-concretes)
- **Consumed by:** `ext-pkg-host` (`wiring`), `apps/relayer/composition` (`L4` `services/relayer-base`, `wiring`), `services/package-claim-verifier` (`wiring`), `services/relayer-chain-pq` (`wiring`), `services/seed-host` (`wiring`), `apps/wasm-demo` (`wiring`, `Retired 2027-01-01` -> `L-WEB`), `apps/calibration` (`wiring`)

### Import: process-and-custody-adapters
- **Upstream source:** [process-and-custody-adapters.md — Export: process-and-custody-adapters](./process-and-custody-adapters.md#export-process-and-custody-adapters)
- **Consumed by:** `ext-pkg-host` (`wiring` — `L1-CT` adapters), `apps/desktop` (`wiring`), `apps/cli` (`wiring`), `apps/relayer/composition` (`L4` `services/relayer-base`, `wiring` — `L1-CT` adapters only; zero `L2` `adapter-operator-escalation-ipc`), `services/package-claim-verifier` (`wiring`), `services/relayer-chain-pq` (`wiring`), `services/seed-host` (`wiring` — `L1-CT` adapters only; zero `L2` `adapter-operator-escalation-ipc`), `apps/calibration` (`wiring` — `L1-CT` adapters only; zero `L2` `adapter-operator-escalation-ipc`)

### Import: signature-and-chain-forms-concretes
- **Upstream source:** [signature-and-chain-forms-concretes.md — Export: signature-and-chain-forms-concretes](./signature-and-chain-forms-concretes.md#export-signature-and-chain-forms-concretes)
- **Consumed by:** `ext-pkg-host` (`wiring`), `apps/relayer/composition` (`L4` `services/relayer-base`, `wiring` — `L1-CT` `concrete-chain-forms-evm` & `concrete-signature-secp256k1`), `services/package-claim-verifier` (`wiring`), `services/relayer-chain-pq` (`wiring` — `concrete-chain-forms-pq` & `concrete-signature-ml-dsa-87`), `services/seed-host` (`wiring`), `apps/calibration` (`wiring`)

### Import: kem-concretes
- **Upstream source:** [kem-concretes.md — Export: kem-concretes](./kem-concretes.md#export-kem-concretes)
- **Consumed by:** `apps/relayer/composition` (`L4` `services/relayer-base`, `wiring`), `services/relayer-chain-pq` (`wiring`), `services/seed-host` (`wiring`), `apps/wasm-demo` (`wiring`, `Retired 2027-01-01` -> `L-WEB`), `apps/calibration` (`wiring`)

### Import: envelope-concretes
- **Upstream source:** [envelope-concretes.md — Export: envelope-concretes](./envelope-concretes.md#export-envelope-concretes)
- **Consumed by:** `apps/relayer/composition` (`L4` `services/relayer-base`, `wiring`), `services/relayer-chain-pq` (`wiring`), `services/seed-host` (`wiring`), `apps/wasm-demo` (`wiring`, `Retired 2027-01-01` -> `L-WEB`), `apps/calibration` (`wiring`)

### Import: delivery-proof-concretes
- **Upstream source:** [delivery-proof-concretes.md — Export: delivery-proof-concretes](./delivery-proof-concretes.md#export-delivery-proof-concretes)
- **Consumed by:** `apps/relayer/composition` (`L4` `services/relayer-base`, `wiring`), `services/relayer-chain-pq` (`wiring`), `services/seed-host` (`wiring`), `apps/calibration` (`wiring`)

### Import: swarm-and-storage-adapters
- **Upstream source:** [swarm-and-storage-adapters.md — Export: swarm-and-storage-adapters](./swarm-and-storage-adapters.md#export-swarm-and-storage-adapters)
- **Consumed by:** `ext-pkg-host` (`wiring`), `apps/relayer/composition` (`L4` `services/relayer-base`, `wiring` — `L1-CT` `adapter-storage-redb`), `services/package-claim-verifier` (`wiring`), `services/relayer-chain-pq` (`wiring`), `services/seed-host` (`wiring`)

### Import: platform-boundary-adapters
- **Upstream source:** [platform-boundary-adapters.md — Export: platform-boundary-adapters](./platform-boundary-adapters.md#export-platform-boundary-adapters)
- **Consumed by:** `apps/desktop` (`wiring`), `apps/cli` (`wiring`)

### Import: host-lifecycle-keystore-and-firewall-adapters
- **Upstream source:** [host-lifecycle-keystore-and-firewall-adapters.md — Export: host-lifecycle-keystore-and-firewall-adapters](./host-lifecycle-keystore-and-firewall-adapters.md#export-host-lifecycle-keystore-and-firewall-adapters)
- **Consumed by:** `apps/desktop` (`wiring`), `apps/cli` (`wiring`)

### Import: cas-package-ingest-and-redirect-adapters
- **Upstream source:** [cas-package-ingest-and-redirect-adapters.md — Export: cas-package-ingest-and-redirect-adapters](./cas-package-ingest-and-redirect-adapters.md#export-cas-package-ingest-and-redirect-adapters)
- **Consumed by:** `ext-pkg-host` (`wiring` — `L3` `adapter-package-host-npm`/`adapter-wire-*`, `adapter-ingest-*`, `adapter-redirect-*` + `L1-CT` `adapter-cas-filesystem`), `services/package-claim-verifier` (`wiring` — `L1-CT` `adapter-cas-filesystem` + `L3` `adapter-ingest-*`), `services/seed-host` (`wiring` — `L1-CT` `adapter-cas-filesystem` only; zero `L3` package/ingest/redirect edges `Retired 2027-01-01`)

### Import: core-custody-identity-and-sponsored-submission-adapters
- **Upstream source:** [core-custody-identity-and-sponsored-submission-adapters.md — Export: core-custody-identity-and-sponsored-submission-adapters](./core-custody-identity-and-sponsored-submission-adapters.md#export-core-custody-identity-and-sponsored-submission-adapters)
- **Consumed by:** `ext-pkg-host` (`wiring` — `L1-CT` `adapter-submission-{paymaster,relayer}`), `apps/desktop` (`wiring`), `apps/cli` (`wiring`), `apps/relayer/composition` (`L4` `services/relayer-base`, `wiring` — `L1-CT` `adapter-submission-paymaster` only; zero `L2` `adapter-custody-keyring`), `services/relayer-chain-pq` (`wiring` — `adapter-submission-relayer`), `services/seed-host` (`wiring` — `L1-CT` publisher-authority & submission only; zero `L2` `adapter-custody-keyring`), `apps/calibration` (`wiring` — `L1-CT` publisher-authority & submission only; zero `L2` `adapter-custody-keyring`)

### Import: onboarding-identity-and-resolution-stage-concretes
- **Upstream source:** [onboarding-identity-and-resolution-stage-concretes.md — Export: onboarding-identity-and-resolution-stage-concretes](./onboarding-identity-and-resolution-stage-concretes.md#export-onboarding-identity-and-resolution-stage-concretes)
- **Consumed by:** `ext-pkg-host` (`wiring` — `L3` `concrete-resolution-stage`), `services/seed-host` (`wiring` — `L1-CT` `concrete-identity-stage` only; zero `L3` `concrete-resolution-stage`), `apps/calibration` (`wiring` — `L1-CT` `concrete-identity-stage` only)

### Import: chain-and-settlement-adapters
- **Upstream source:** [host-custody-and-submission-adapters.md — Export: chain-and-settlement-adapters](./host-custody-and-submission-adapters.md#export-chain-and-settlement-adapters)
- **Consumed by:** `ext-pkg-host` (`wiring` — `L1-CT`/`L2` chain adapters), `apps/relayer/composition` (`L4` `services/relayer-base`, `wiring` — `L1-CT` `adapter-chain-base` only; zero `L2`/`L3` edges), `services/package-claim-verifier` (`wiring` — `L3` `adapter-publisher-proof-*` + `L1-CT`/`L2` chain & claim-verifier-attestor adapters), `services/relayer-chain-pq` (`wiring` — `L2` `adapter-chain-torrentchain` **Handoff 2**), `services/seed-host` (`wiring` — `L1-CT` chain & settlement only; zero `L2`/`L3` edges), `apps/calibration` (`wiring` — `L1-CT` chain & settlement only; zero `L2`/`L3` edges)

### Import: host-cas-and-custody-adapters
- **Upstream source:** [host-custody-and-submission-adapters.md — Export: host-cas-and-custody-adapters](./host-custody-and-submission-adapters.md#export-host-cas-and-custody-adapters)
- **Consumed by:** `apps/desktop` (`wiring`), `apps/cli` (`wiring`), `services/package-claim-verifier` (`wiring`), `services/seed-host` (`wiring`), `apps/calibration` (`wiring` — `L1-CT` `concrete-identity-escrow` only)

### Import: application-stage-concretes
- **Upstream source:** [host-custody-and-submission-adapters.md — Export: application-stage-concretes](./host-custody-and-submission-adapters.md#export-application-stage-concretes)
- **Consumed by:** `services/seed-host` (`wiring`), `apps/wasm-demo` (`wiring`, `Retired 2027-01-01` -> `L-WEB`), `apps/calibration` (`wiring`)

### Import: plan-orchestrator
- **Upstream source:** [workflows-and-composition.md — Export: plan-orchestrator](./workflows-and-composition.md#export-plan-orchestrator)
- **Consumed by:** `ext-pkg-host`, `apps/desktop`, `apps/cli`, `apps/relayer/{error,composition,server}` (`L4` `services/relayer-base` over `L1-CT` `plan-engine` `RelayerBaseCatalog`), `services/package-claim-verifier`, `services/relayer-chain-pq`, `services/seed-host`, `apps/wasm-demo` (`Retired 2027-01-01` -> `L-WEB`), `apps/calibration` (`L1-CT` `plan-engine`)

### Import: settings-catalogue
- **Upstream source:** [workflows-and-composition.md — Export: settings-catalogue](./workflows-and-composition.md#export-settings-catalogue)
- **Consumed by:** `ext-pkg-host` (`L2` `host-settings` + closed `L3` product settings), `shells/vscode-extension`, `shells/npm-bootstrap`, `apps/desktop`, `apps/cli`

### Import: installer-and-daemon-roots
- **Upstream source:** [workflows-and-composition.md — Export: installer-and-daemon-roots](./workflows-and-composition.md#export-installer-and-daemon-roots)
- **Consumed by:** `ext-pkg-host` (`L2` `host-ipc-sdk` & Surface 3 `wasm-host`), `shells/vscode-extension`, `shells/npm-bootstrap`, `apps/desktop`, `apps/cli` (`L1-CT` `apps/calibration` sheds `L2` `installer-and-daemon-roots` once `L1-CT` `plan-engine` lands in Step 2d)

---

## Components

| Source unit / Composition-root cluster | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `ext-pkg-host` (`L3` `chaintorrent-pkg` cluster; held until Phase 4 `CRQ-COMPOSITION-ROOT-HOLDS`) | Signed Surface 3 capability extension bundle + closed `L3` product settings wiring ECMA-427 PURL 5-axis `ecosystem-coordinate-port` and multi-ecosystem wire/ingest/redirect/resolution concretes; see [ext-pkg-host ownership](#ext-pkg-host-ownership) below | See [ext-pkg-host ownership](#ext-pkg-host-ownership) below | SI-07, SI-13, SI-20, IC-01, IC-05, IC-06, PR-01 to PR-12, FF-01, LC-12, PC-02, ST-01 to ST-08, XA-01 to XA-04, XA-11, LC08, S30, NF-R13 `L3` package extension bundle and closed `L3` settings |
| `shells/vscode-extension` (`L3` `chaintorrent-pkg` TS cluster; held until Phase 4 `CRQ-COMPOSITION-ROOT-HOLDS`) | See [shells/vscode-extension and shells/npm-bootstrap ownership](#shellsvscode-extension-and-shellsnpm-bootstrap-ownership) below | `ext-pkg-host`, [settings-catalogue](#import-settings-catalogue), [installer-and-daemon-roots](#import-installer-and-daemon-roots) | SI-01, SI-16, SI-19, SI-20, IC-01, IC-04, IC-08, IC-10, IW-05, PR-12, SW-07, ST-01 to ST-08, RO-05, XA-04, NF-M13, `PC-3`, `PC-5` primary VS Code onboarding and control shell |
| `shells/npm-bootstrap` (`L3` `chaintorrent-pkg` TS cluster; held until Phase 4 `CRQ-COMPOSITION-ROOT-HOLDS`) | See [shells/vscode-extension and shells/npm-bootstrap ownership](#shellsvscode-extension-and-shellsnpm-bootstrap-ownership) below | `ext-pkg-host`, [settings-catalogue](#import-settings-catalogue), [installer-and-daemon-roots](#import-installer-and-daemon-roots) | SI-02, SI-07, SI-19, SI-20, IC-01, IC-06, NF-M13, `PC-3`, `PC-5` single-command `postinstall`-free `npx chaintorrent` onboarding shell |
| `apps/desktop` (`L3` `chaintorrent-pkg` cluster; held until Phase 4 `CRQ-COMPOSITION-ROOT-HOLDS`) | See [apps/desktop and apps/cli ownership](#appsdesktop-and-appscli-ownership) below | See [apps/desktop and apps/cli ownership](#appsdesktop-and-appscli-ownership) below | SI-16, SI-18 to SI-20, IC-04, IC-08, IC-10, IW-05, PR-12, SW-07, ST-01 to ST-08, RO-05, XA-04, NF-R13 `L3` desktop control application and plan tests |
| `apps/cli` (`L3` `chaintorrent-pkg` cluster; held until Phase 4 `CRQ-COMPOSITION-ROOT-HOLDS`) | See [apps/desktop and apps/cli ownership](#appsdesktop-and-appscli-ownership) below | See [apps/desktop and apps/cli ownership](#appsdesktop-and-appscli-ownership) below | SI-16, SI-18 to SI-20, IC-04, IC-08, IC-10, IW-05, E-UX-05, PR-12, SW-07, ST-01 to ST-08, RO-05, XA-04, NF-R13, AS-01 to AS-30 `L3` CLI control surface, plan tests, and per-story E2E |
| `apps/relayer/settings` (`L4` `services/relayer-base/settings`, `publish = false`) | Composition root (`L4`, zero recutting, `L0`+`L1-CT` only): Phase (1) pre-parse JSON byte-ceiling & additive `v1` admission narrowing `serde_json::Value` on entry for listen address, `0-RTT`-rejecting `XA-11@v2` TLS 1.3 (`0x11ED`/`0x11EC`, `FIPS 203` §7.2 `ek`, pinned `ML-DSA-87`), checked `LC-10` caps, `RO-01`/`RO-02`/`X33` guards, `NF-R13` drain deadline, Stage-1 `Base` member envelopes, & `fuzz/fuzz_targets/settings.rs` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [settlement-and-claim-ports](#import-settlement-and-claim-ports) (`L1-CT` `submission-port` only) | LC-10, LC-13@v3, RO-01@v3, RO-02@v2, XA-01, XA-11@v2, NF-R13, X33@v3 Stage-1 `Base` relayer configuration admission |
| `apps/relayer/error` (`L4` `services/relayer-base/error`, `publish = false`) | Composition root (`L4`, zero recutting, `L0`+`L1-CT` only): uniquely owned secret-free `Send + Sync + 'static` `RelayerError` (zero vendor HTTP/TLS/alloy/redb types, zero `L2`/`L3` edges) preserving `L1-CT` `plan-engine` `ConfigurationRefusal`, `ServiceDeclarationRefusal`, `CompositionRefusal`, & opaque `OrchestratorError` (`RelayerBaseCatalog`), `LC-10`/`RO-02` refusals, & HTTP/TLS intake refusals | `apps/relayer/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [settlement-and-claim-ports](#import-settlement-and-claim-ports) (`L1-CT` `submission-port` only), [plan-orchestrator](#import-plan-orchestrator) (`L1-CT` `plan-engine/error`) | LC-10, RO-01@v3, RO-02@v2, XA-04@v4, XA-11@v2 intact typed relayer error fidelity over `L1-CT` `plan-engine` |
| `apps/relayer/budget_ledger` (`L4` `services/relayer-base/budget_ledger`, `publish = false`) | Composition root (`L4`, zero recutting, `L0`+`L1-CT` only): checked-arithmetic `LC-10` global window budgets, liability caps, & per-identity limits persisted via `storage-port/call` (Surface 4 `store_format_version`/`@vN`) and stamped via no-deadline `clock-port/call` (`XA-10@v3`), refusing nonzero purchases & `IntentActionKind::Lock`, checking `X33@v3` `IntentNonce`, & serving `GET /{cost,budget}` (zero locks across `.await`) | `apps/relayer/{settings,error}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [storage-port](#import-storage-port), [settlement-and-claim-ports](#import-settlement-and-claim-ports) (`L1-CT` `submission-port` only) | LC-10, LC-13@v3, RO-01@v3, RO-02@v2, XA-03@v2, XA-10@v3, X33@v3 checked-arithmetic sponsorship budget accounting |
| `apps/relayer/http_codec` (`L4` `services/relayer-base/http_codec`, `publish = false`) | Composition root (`L4`, zero recutting, `L0`+`L1-CT` only): pre-parse HTTP body byte-ceiling check (`XA-01`), closed 6-endpoint router (`POST /sponsor/{binding,device,requests,mint}`, `GET /{cost,budget}`) narrowing untrusted JSON into `SignedIntentProduct` & `StageIdempotencyKey`, refusing `IntentActionKind::Lock` & nonzero purchases (`RO-02@v2`), secret-free `XA-04@v4` error encoding, & `fuzz/fuzz_targets/http_codec.rs` | `apps/relayer/{settings,error,budget_ledger}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [settlement-and-claim-ports](#import-settlement-and-claim-ports) (`L1-CT` `submission-port` only) | LC-10, LC-13@v3, RO-01@v3, RO-02@v2, XA-01, XA-04@v4, X33@v3 bounded relayer HTTP request/response framing |
| `apps/relayer/telemetry_collector` (`L4` `services/relayer-base/telemetry_collector`, `publish = false`) | Composition root (`L4`, zero recutting, `L0`+`L1-CT` only): private-library instrumentation collector (`tracing-core >= 0.1.38`) using its own time (never `clock-port`), timestamping adapter spans and outcome events with zero durations, rendering `SecretWrapper`/`SingleUseWrapper` solely via closed form descriptors (`CR-07`, `RO-03`), & exposing idempotent `flush()` invoked strictly last on `NF-R13` teardown | `apps/relayer/{settings,error}`, [boundary-wrappers](#import-boundary-wrappers) (`L0` `ct-boundary-wrappers`) | CR-07, RO-03, RO-04, RO-05@v2, NF-R13 private-library collector and last-flush teardown |
| `apps/relayer/composition` (`L4` `services/relayer-base/composition`, `publish = false`) | See [apps/relayer/composition ownership](#appsrelayercomposition-ownership) below | See [apps/relayer/composition ownership](#appsrelayercomposition-ownership) below | IC-05, IC-09, SI-10, LC-10, LC-13@v3, RO-01@v3, RO-02@v2, XA-03@v2, XA-04@v4, XA-10@v3, XA-11@v2, NF-R13, X33@v3, AS-27, `PC-4` Stage-1 `Base` `RelayerBaseCatalog` 5-phase startup, teardown, & named plan tests |
| `apps/relayer/server` (`L4` `services/relayer-base/server`, `publish = false`) | See [apps/relayer/server ownership](#appsrelayerserver-ownership) below | See [apps/relayer/server ownership](#appsrelayerserver-ownership) below | LC-10, LC-13@v3, RO-01@v3, RO-02@v2, XA-03@v2, XA-04@v4, XA-11@v2, NF-R13, X33@v3, AS-27 Stage-1 `Base` `XA-11` TLS 1.3 driving relayer server over `L1-CT` `plan-engine` |
| `services/relayer-chain-pq` (`L4` `operated-services` cluster; `publish = false`, held until Phase 4.2 & `L1-TC` **Handoff 2**) | See [services/relayer-chain-pq ownership](#servicesrelayer-chain-pq-ownership) below | See [services/relayer-chain-pq ownership](#servicesrelayer-chain-pq-ownership) below | IC-05, LC-10, LC-13, LC07, RO-01, RO-02, XA-01, XA-03, XA-04, XA-10, XA-11, BS32, BS33, NF-R13, X33 Stage-2 `TorrentChain` (`Chain_PQ`) `LC07` sponsorship relayer |
| `services/package-claim-verifier` (transitional `apps/claim-verifier`; `L3` `chaintorrent-pkg` cluster, `publish = false`, held until Phase 2e/4) | See [services/package-claim-verifier ownership](#servicespackage-claim-verifier-ownership) below | See [services/package-claim-verifier ownership](#servicespackage-claim-verifier-ownership) below | PC-01 to PC-07, XA-01, XA-04, XA-11, BS33, NF-R13, X33 `L3` object-hash-bound package-claim verifier service and plan tests |
| `services/seed-host` (transitional `apps/seed-host`; `L4` `operated-services` cluster, `publish = false`, held until Phase 3c/4; static `site` & npm closure `Retired 2027-01-01`) | See [services/seed-host ownership](#servicesseed-host-ownership) below | See [services/seed-host ownership](#servicesseed-host-ownership) below | SW-04, SW-08, FF-09, LI-01, XA-03, XA-11, NF-R13, `PC-4`, `PC-5` `L4` generic ciphertext-only first-seeder and grantor service |
| `apps/wasm-demo` (`Retired 2027-01-01` from monorepo -> external `L-WEB` `chaintorrent-site` + static `site`, `publish = false`, `"private": true`, Phase 4.3 / `PC-5`) | See [apps/wasm-demo ownership](#appswasm-demo-ownership) below | See [apps/wasm-demo ownership](#appswasm-demo-ownership) below | `PC-5` zero-read-network browser WASM read-path showcase and static `site` over published `crates.io` `L0` + `L1-CT` crates (`US-DEV-BROWSER-DEMO` `Retired 2027-01-01` from monorepo) |
| `apps/calibration` (`L1-CT` `torrent-core` cluster; `publish = false`, held until Phase 2d/3 `CRQ-COMPOSITION-ROOT-HOLDS`) | See [apps/calibration ownership](#appscalibration-ownership) below | See [apps/calibration ownership](#appscalibration-ownership) below | IC-05, IC-09, CD-07, IW-05, BS33, Q15, AS-17, AS-21, `PC-1`, `PC-4` `L1-CT` end-to-end compatibility-matrix, `BS33`/`Argon2id`/`Q15` calibration, and JSON release-evidence runner (`US-DEV-COMPAT-CALIBRATION`) |

#### ext-pkg-host ownership

- Required (`need`) framework, Surface 2/3, product, process & cryptographic port imports: [plan-orchestrator](#import-plan-orchestrator) (`L1-CT` `plan-engine` `PkgExtensionCatalog`), [settings-catalogue](#import-settings-catalogue) (`L2` `host-settings` + closed `L3` product settings), [installer-and-daemon-roots](#import-installer-and-daemon-roots) (`L2` `host-ipc-sdk` & Surface 3 `wasm-host`), [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [operator-escalation-port](#import-operator-escalation-port), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), and [chain-forms-port](#import-chain-forms-port).
- Required (`need`) ledger, swarm & `L2` host port imports: [chain-port](#import-chain-port), [storage-port](#import-storage-port), [transport-port](#import-transport-port), [discovery-port](#import-discovery-port), [seed-host-port](#import-seed-host-port), [platform-boundary-ports](#import-platform-boundary-ports), and [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) (`L3` `redirect-port`).
- Required (`need`) `L1-CT`/`L3` CAS, PURL, custody, submission & stage port imports: [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports) (`L1-CT` `cas-port` + `L3` `ecosystem-coordinate-port` / `package-host-port`, `ingest-port`), [custody-and-identity-ports](#import-custody-and-identity-ports) (`custody-port` via `L2` Key Custody Oracle `PC-2`), [settlement-and-claim-ports](#import-settlement-and-claim-ports) (`L1-CT` `submission-port`), [consumption-and-delivery-stage-ports](#import-consumption-and-delivery-stage-ports) (`consumption-stage-port`), and [resolution-install-and-publish-stage-ports](#import-resolution-install-and-publish-stage-ports) (`L3` `resolution-stage-port` + `L1-CT` `publish`/`claim`).
- Selectable (`wiring`) cryptographic, process & swarm imports (`PkgExtensionCatalog`): [primary-and-symmetric-cryptographic-concretes](#import-primary-and-symmetric-cryptographic-concretes) (`wiring`), [process-and-custody-adapters](#import-process-and-custody-adapters) (`wiring`), [signature-and-chain-forms-concretes](#import-signature-and-chain-forms-concretes) (`wiring`), and [swarm-and-storage-adapters](#import-swarm-and-storage-adapters) (`wiring`).
- Selectable (`wiring`) `L1-CT`/`L2`/`L3` CAS, PURL, submission, resolution & chain imports (`PkgExtensionCatalog`): [cas-package-ingest-and-redirect-adapters](#import-cas-package-ingest-and-redirect-adapters) (`wiring` — `L1-CT` `adapter-cas-filesystem` + `L3` `adapter-package-host-npm`/`adapter-wire-{npm,cargo,pypi,git}`, `adapter-ingest-{npm,cargo,pypi,git-mirror}`, `adapter-redirect-{npm-cli,pnpm,yarn-berry,bun,cargo,pip,git}`), [core-custody-identity-and-sponsored-submission-adapters](#import-core-custody-identity-and-sponsored-submission-adapters) (`wiring`), [onboarding-identity-and-resolution-stage-concretes](#import-onboarding-identity-and-resolution-stage-concretes) (`wiring` — `L3` `concrete-resolution-stage`), and [chain-and-settlement-adapters](#import-chain-and-settlement-adapters) (`wiring`).
- Held until Phase 4.1 (`CRQ-COMPOSITION-ROOT-HOLDS`) inside `L3` `chaintorrent-pkg`: ships as a signed Surface 3 capability extension bundle (`h1:` lockfile hash, `host_transport_proto | ext_api_proto` `N`/`N-1` majors, Tier 1 WASI 0.2+ `Component::from_file` + `StoreLimits` or Tier 2 Landlock/AppContainer AutoMTLS, zero `dylib`/`cdylib`/`libloading`) paired with closed `L3` product settings (`#![deny(clippy::wildcard_enum_match_arm)]`, `ExtensionPrivateStore`, `ConsentedExternalPathGrant` + `ProvisionalBackupSwap`) and `ext.pkg/v1.x` `[min, max]` IPC over `L2` `host-ipc-sdk`.
- Wires ECMA-427 PURL 5-axis `ecosystem-coordinate-port` (`ExternalDigest`, fail-closed `AliasResolutionRecord`, `ProjectSubjectBinding` preserving `PCN-LATER-PRIVATE-GIT-PROJECTS`, and closed-set `MetaRefV1` intake narrowing `io.chaintorrent.pkg.purlRelease` & `io.chaintorrent.component.lineage` while keeping `D-HC-*` deferred seams clean), local `dist.tarball` rewrite (`adapter-wire-npm`), Cargo sparse index, opaque PyPI `(normalized_name, version, file_name)` keys, Git Smart HTTP, buffered digest-verified upstream ingest, per-client reversible redirects, and 5-stage hedged `PR-03` resolution (`SI-20` `PCN-CACHE-ONLY-MODE` bypass, `NF-R13` teardown).

#### shells/vscode-extension and shells/npm-bootstrap ownership

- Upstream & peer imports: `ext-pkg-host`, [settings-catalogue](#import-settings-catalogue) (`L2` `host-settings` + closed `L3` product settings schemas), and [installer-and-daemon-roots](#import-installer-and-daemon-roots) (`L2` `host-ipc-sdk`, signed base `apps/installer`, and `apps/daemon` `chaintorrentd`).
- Held until Phase 3c/4 (`CRQ-COMPOSITION-ROOT-HOLDS`) inside `L3` `chaintorrent-pkg`: both TypeScript composition roots hold flat child node folders under `src/` (`[folder].ts` carrying `/** @module */` executable spec & implementation, `[folder].interface.test.ts`, `[folder].interface.ts`, `[folder].mock.ts` `/test-support`, `[folder].guard.test.ts`, `[folder].guard.ts`, `[folder].test.ts`, and `[folder].fuzz.ts` omitted from `exports`), explicit subpath `exports`, zero `index.ts`/`provides.ts` barrels, explicit npm/VSIX `"files"` allowlists (`PC-3`, `PC-5`), and zero-advisory lockfiles (`npm audit`/`pnpm audit` `NF-M13`).
- Both compose signed `L2` product-neutral base `apps/installer` (`chaintorrentd` only) with `L3`-owned installation of signed `ext-pkg-host` and consented per-client redirects (`ConsentedExternalPathGrant` + `ProvisionalBackupSwap`, `SI-01`, `SI-02`, `SI-07`, `IC-01`, `IC-06`), communicating with `chaintorrentd` over `[min, max]` `L2` `host-ipc-sdk` (`host/v1.x`, `content/v1.x`, `chain/v1.x`, `ext.pkg/v1.x`); `shells/npm-bootstrap` stays strictly `postinstall`-free (`npx chaintorrent`).
- `shells/vscode-extension` exposes `IC-08` 5-state health and W3C WCAG 2.2 AA & WCAG2ICT (`IC-10`, `SC 3.3.8`, high-contrast/CSP/`F6`, `1.1.1` monospace QR text alt, `role="alert"`/`role="status"`) UI while enforcing strictly zero-secret webviews (`X-UX-01`: never receives `holder_seed`, `publisher_derivation_seed`, or recovery passphrases, delegating `IW-05` custody/presence/native passphrase flows to `chaintorrentd`; [root-custody-recovery-ux-conclusion.md](../../research/root-custody-recovery-ux-conclusion.md)).

#### apps/desktop and apps/cli ownership

- Required (`need`) framework, Surface 2 & port imports: `ext-pkg-host`, [plan-orchestrator](#import-plan-orchestrator) (`L1-CT` `plan-engine`), [settings-catalogue](#import-settings-catalogue) (`L2` `host-settings` + closed `L3` product settings), [installer-and-daemon-roots](#import-installer-and-daemon-roots) (`L2` `host-ipc-sdk`, `apps/installer`, `apps/daemon`), [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [filesystem-port](#import-filesystem-port), [storage-port](#import-storage-port), [seed-host-port](#import-seed-host-port), [platform-boundary-ports](#import-platform-boundary-ports), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports), [custody-and-identity-ports](#import-custody-and-identity-ports), and [settlement-and-claim-ports](#import-settlement-and-claim-ports).
- Selectable (`wiring`) adapter & concrete imports: [primary-entropy-adapter](#import-primary-entropy-adapter) (`wiring`), [process-and-custody-adapters](#import-process-and-custody-adapters) (`wiring`), [platform-boundary-adapters](#import-platform-boundary-adapters) (`wiring`), [host-lifecycle-keystore-and-firewall-adapters](#import-host-lifecycle-keystore-and-firewall-adapters) (`wiring`), [core-custody-identity-and-sponsored-submission-adapters](#import-core-custody-identity-and-sponsored-submission-adapters) (`wiring`), and [host-cas-and-custody-adapters](#import-host-cas-and-custody-adapters) (`wiring`).
- Held until Phase 3c/4 (`CRQ-COMPOSITION-ROOT-HOLDS`) inside `L3` `chaintorrent-pkg`: `apps/desktop` (`Tauri 2` graphical composition root + zero-secret `X-UX-01` plain TypeScript flat-folder webview `[folder].ts` / `[folder].fuzz.ts`, W3C WCAG 2.2 AA & WCAG2ICT `IC-10`/`SC 3.3.8` audited across Windows UIA/WebView2, macOS NSAccessibility/WKWebView, and Linux AT-SPI2/WebKitGTK).
- `apps/cli` (`clap` scriptable CLI) supports `--identity=new|restore`, hidden-echo `/dev/tty`/`CONIN$` or non-bypassing `--passphrase-fd <N>` transmitted exclusively in `SecretWrapper`-framed local `ipc-port` messages (`E-UX-05`) with zero CLI/env secrets (`X-UX-03`), UTF-8 `C-KIT-COMPANION-SHEET` + `NO_COLOR` parity, and per-story flat child end-to-end story test folders kept outside package checks per [e2e.md](../../agents/standards/testing/scopes/e2e.md).
- Both surfaces negotiate `[min, max]` `L2` `host-ipc-sdk` (`host/v1.x`, `content/v1.x`, `chain/v1.x`, `ext.pkg/v1.x`) and expose identical `SI-19`/`SI-20` consent & `PCN-CACHE-ONLY-MODE` (zero recovery UX), `ST-01`–`ST-08` settings (`L2` `host-settings` across all 6 `ST-02` store roots + closed `L3` product settings), `concrete-q17g-pairing-stage` pairing, device admission/revocation, `IW-04`/`IW-05` custody upgrade and `.ctrecovery.json` `v1` backup/restore/4-phase verification ([root-custody-recovery-ux-conclusion.md](../../research/root-custody-recovery-ux-conclusion.md)), Tier 3 `SI-18` explicit-removal confirmation, seeding archive (`SW-07`), 5-state independence health (`IC-08`, `PR-12`), `RO-05`/`XA-04` intact two-arm diagnostics, repair (`SI-16`), and state-preserving uninstall (`NF-R13`).

#### apps/relayer/composition ownership

- Local imports (`apps/relayer`, relocating to `L4` `operated-services` as `services/relayer-base`, `publish = false`, zero recutting): `apps/relayer/settings`, `apps/relayer/error`, `apps/relayer/budget_ledger`, and `apps/relayer/telemetry_collector`.
- Required (`need`) `L0` & `L1-CT` engine, product, and family-port imports (strictly `L0` + `L1-CT` only, zero `L1-TC`, `L2`, or `L3` edges, zero `telemetry-capture` dependency): [plan-orchestrator](#import-plan-orchestrator) (`#![forbid(unsafe_code)]` generic `L1-CT` `plan-engine/{error,plan_intake,declaration_graph,fold}` parameterized over closed `RelayerBaseCatalog: FamilyCatalog` under `#![deny(clippy::wildcard_enum_match_arm)]`), [boundary-wrappers](#import-boundary-wrappers) (`L0` `ct-boundary-wrappers`), [protocol-products](#import-protocol-products) (`L0` `ct-core-types` + `L1-CT` `chaintorrent-products`),
  plus the `16` `L1-CT` Stage-1 `Base` family ports [entropy-port](#import-entropy-port), [clock-port](#import-clock-port), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [operator-escalation-port](#import-operator-escalation-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), [proof-port](#import-proof-port), [chain-port](#import-chain-port), [storage-port](#import-storage-port), and [settlement-and-claim-ports](#import-settlement-and-claim-ports) (`L1-CT` `submission-port` only).
- Selectable (`wiring`) `L1-CT` Stage-1 `Base` concrete & adapter imports (`RelayerBaseCatalog`, zero `L2` `adapter-operator-escalation-ipc` or `adapter-custody-keyring` and zero `L3` edges): [primary-entropy-adapter](#import-primary-entropy-adapter) (`wiring` — `adapter-entropy-os`), [primary-and-symmetric-cryptographic-concretes](#import-primary-and-symmetric-cryptographic-concretes) (`wiring` — `concrete-hashing-ct-merkle`, `concrete-kdf-kmac256`, `concrete-signature-ml-dsa-87`), [process-and-custody-adapters](#import-process-and-custody-adapters) (`wiring` — `L1-CT` `adapter-clock-os`, `adapter-filesystem-os`, `adapter-idempotency-store-redb`, `adapter-at-rest-cipher-aes-gcm` only),
  and [signature-and-chain-forms-concretes](#import-signature-and-chain-forms-concretes) (`wiring` — `concrete-signature-secp256k1`, `concrete-chain-forms-evm`), [kem-concretes](#import-kem-concretes) (`wiring` — `concrete-kem-bb1-bls12-381-arkworks`), [envelope-concretes](#import-envelope-concretes) (`wiring` — `concrete-envelope-elgamal-bls12-381-arkworks`), [delivery-proof-concretes](#import-delivery-proof-concretes) (`wiring` — `concrete-proof-schnorr-bls12-381-arkworks`), [swarm-and-storage-adapters](#import-swarm-and-storage-adapters) (`wiring` — `adapter-storage-redb`), [core-custody-identity-and-sponsored-submission-adapters](#import-core-custody-identity-and-sponsored-submission-adapters) (`wiring` — `L1-CT` `adapter-submission-paymaster` only), and [chain-and-settlement-adapters](#import-chain-and-settlement-adapters) (`wiring` — `L1-CT` `adapter-chain-base` only).
- Held until Step 2d lands `L1-CT` `plan-engine` (`CRQ-COMPOSITION-ROOT-HOLDS`) and relocated in Phase 4.2 to `L4` `operated-services` as `services/relayer-base` (`publish = false`, zero folder recutting): executes Phases (1)–(4) startup (`plan-engine/plan_intake`, `declaration_graph` cycle check, member `settings` admissions, pre-fold read-only `adapter-chain-base/service_declaration` probes, `plan-engine/fold` across `sponsor_binding`/`sponsor_device`/`sponsor_requests`/`sponsor_mint` under `RelayerBaseCatalog`, deepest-inner-first least-authority construction, and `telemetry_collector` initialization).
- Executes reverse-order drain-to-deadline teardown flushing `telemetry_collector` last (`NF-R13`) and hosts Stage-1 `Base` `ERC-4337` named plan tests over `L1-CT` `plan-engine`, real in-process concretes, and external-service `port_substitute`s (`AS-27`; Stage-2 `TorrentChain` / `Chain_PQ` `LC07` sponsorship decouples into `L4` `services/relayer-chain-pq` `RelayerPqCatalog` over `L2` `adapter-chain-torrentchain` / `L1-TC` **Handoff 2**, zero `L3` edges, with `adapter-chain-pq` `Retired 2027-01-01`).

#### apps/relayer/server ownership

- Local imports (`apps/relayer`, relocating to `L4` `operated-services` as `services/relayer-base/server`, `publish = false`, zero recutting): `apps/relayer/settings`, `apps/relayer/error`, `apps/relayer/budget_ledger`, `apps/relayer/http_codec`, `apps/relayer/telemetry_collector`, and `apps/relayer/composition`.
- Required (`need`) `L0` & `L1-CT` upstream imports (zero `L2`/`L3` edges): [boundary-wrappers](#import-boundary-wrappers) (`L0` `ct-boundary-wrappers`), [protocol-products](#import-protocol-products) (`L0` `ct-core-types` + `L1-CT` `chaintorrent-products`), [clock-port](#import-clock-port), [idempotency-store-port](#import-idempotency-store-port), [settlement-and-claim-ports](#import-settlement-and-claim-ports) (`L1-CT` `submission-port` only), and [plan-orchestrator](#import-plan-orchestrator) (`L1-CT` `plan-engine/{saga_runner,completer}` over `RelayerBaseCatalog`).
- Phase (5) driving `0-RTT`-rejecting `XA-11@v2` `rustls` (`aws-lc-rs`, `tokio-rustls`, `hyper`) TLS 1.3 HTTP listener (`RFC 10024` `0x11ED`/`0x11EC`, `FIPS 203` §7.2 `ek`, pinned pure `ML-DSA-87`) serving the 6 closed endpoints via `http_codec`, `budget_ledger`, and `composition`'s folded Stage-1 `Base` `RelayerBaseCatalog` plans over `plan-engine/saga_runner`, driving background `plan-engine/completer`, and stopping intake on shutdown ahead of `composition` teardown (invoked by thin `src/main.rs`).

#### services/relayer-chain-pq ownership

- Required (`need`) framework, product, process & cryptographic port imports (zero `L3` product edges `L4 ↛ L3`): [plan-orchestrator](#import-plan-orchestrator) (`L1-CT` `plan-engine` `RelayerPqCatalog`), [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [clock-port](#import-clock-port), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [operator-escalation-port](#import-operator-escalation-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), and [proof-port](#import-proof-port).
- Required (`need`) ledger, storage & submission port imports: [chain-port](#import-chain-port), [storage-port](#import-storage-port), and [settlement-and-claim-ports](#import-settlement-and-claim-ports) (`L1-CT` `submission-port` only).
- Selectable (`wiring`) cryptographic, process & storage imports (`RelayerPqCatalog`): [primary-entropy-adapter](#import-primary-entropy-adapter) (`wiring`), [primary-and-symmetric-cryptographic-concretes](#import-primary-and-symmetric-cryptographic-concretes) (`wiring`), [process-and-custody-adapters](#import-process-and-custody-adapters) (`wiring`), [signature-and-chain-forms-concretes](#import-signature-and-chain-forms-concretes) (`wiring` — `concrete-chain-forms-pq` & `concrete-signature-ml-dsa-87`), [kem-concretes](#import-kem-concretes) (`wiring`), [envelope-concretes](#import-envelope-concretes) (`wiring`), [delivery-proof-concretes](#import-delivery-proof-concretes) (`wiring`), and [swarm-and-storage-adapters](#import-swarm-and-storage-adapters) (`wiring` — `adapter-storage-redb`).
- Selectable (`wiring`) Stage-2 `TorrentChain` (`Chain_PQ`) submission & chain bridge imports (`RelayerPqCatalog`): [core-custody-identity-and-sponsored-submission-adapters](#import-core-custody-identity-and-sponsored-submission-adapters) (`wiring` — `adapter-submission-relayer`) and [chain-and-settlement-adapters](#import-chain-and-settlement-adapters) (`wiring` — `L2` `adapter-chain-torrentchain` consuming external `L1-TC` `TorrentChain` **Handoff 2**).
- Decoupled Stage-2 `L4` `operated-services` (`publish = false`, zero `alloy-*`, zero `L3` product edges, held until Phase 4.2 and gated on inbound external `L1-TC` `TorrentChain` **Handoff 2** alongside `L4` `services/relayer-base` extracted from `apps/relayer`): sponsors Stage-2 `Chain_PQ` / `TorrentChain` `LC07` `Sponsorship Envelope` & `QuotaAllowance` explicit-`IntentNonce` `SignedIntentProduct` intents (`CAIP-2` `chainpq:<chain_id>` 512-bit `ML-DSA-87` `BS32`, `BS33`) over `0-RTT`-rejecting `XA-11` TLS 1.3 + pinned pure `ML-DSA-87`, enforcing checked-arithmetic `LC-10` global/per-identity budgets, `RO-01`/`RO-02` nonzero/lock refusals, `X33` replay protection, two-release `@vN` / `store_format_version` persistence, named plan tests, and reverse-order last-flush teardown (`NF-R13`).

#### services/package-claim-verifier ownership

- Required (`need`) framework, product, process & cryptographic port imports (transitional monorepo alias `apps/claim-verifier`): [plan-orchestrator](#import-plan-orchestrator) (`L1-CT` `plan-engine` `PackageClaimVerifierCatalog`), [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) (`L0` `ct-core-types` 11-slot `ClaimVoucherProduct` + `L1-CT` `chaintorrent-products`), [entropy-port](#import-entropy-port), [clock-port](#import-clock-port), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [operator-escalation-port](#import-operator-escalation-port), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), and [chain-forms-port](#import-chain-forms-port).
- Required (`need`) ledger, storage, CAS/PURL & claim port imports: [chain-port](#import-chain-port), [storage-port](#import-storage-port), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports) (`L1-CT` `cas-port` + `L3` `ecosystem-coordinate-port` / `package-host-port`, `ingest-port`), and [settlement-and-claim-ports](#import-settlement-and-claim-ports) (`L3` `publisher-proof-port` + `L1-CT` `claim-verifier-port`).
- Selectable (`wiring`) cryptographic, process & storage imports (`PackageClaimVerifierCatalog`): [primary-entropy-adapter](#import-primary-entropy-adapter) (`wiring`), [primary-and-symmetric-cryptographic-concretes](#import-primary-and-symmetric-cryptographic-concretes) (`wiring`), [process-and-custody-adapters](#import-process-and-custody-adapters) (`wiring`), [signature-and-chain-forms-concretes](#import-signature-and-chain-forms-concretes) (`wiring`), and [swarm-and-storage-adapters](#import-swarm-and-storage-adapters) (`wiring` — `adapter-storage-redb`).
- Selectable (`wiring`) `L1-CT`/`L2`/`L3` CAS, ingest, publisher-proof & chain imports (`PackageClaimVerifierCatalog`): [cas-package-ingest-and-redirect-adapters](#import-cas-package-ingest-and-redirect-adapters) (`wiring` — `L1-CT` `adapter-cas-filesystem` + `L3` `adapter-ingest-*`), [chain-and-settlement-adapters](#import-chain-and-settlement-adapters) (`wiring` — `L3` `adapter-publisher-proof-{provenance,maintainer-oauth}` + `L1-CT` `adapter-claim-verifier-attestor`, `L1-CT` `adapter-chain-base`, `L2` `adapter-chain-torrentchain`), and [host-cas-and-custody-adapters](#import-host-cas-and-custody-adapters) (`wiring`).
- Relocated into `L3` `chaintorrent-pkg` (`publish = false`, held until Phase 2e lands object-hash-bound `ClaimVoucher` and built in Phase 4.1 `CRQ-COMPOSITION-ROOT-HOLDS`, `0-RTT`-rejecting `XA-11` TLS 1.3, reverse-order drain-to-deadline teardown `NF-R13`): verifies `L3` `publisher-proof-port` PURL package evidence and signs 11-slot object-hash-bound `L0` `CT-CLAIM-VOUCHER-V1` `ClaimVoucher`s (`b"CTCV"`/`b"CTCS"` `@v1`, `<= 16 KiB` signed, `ClaimSubjectKind { ContentObjectRoot64, HashCardId64 }`, `1..=64` sorted `subject_hashes_64B`, `claimant_key_commitment_64B`, explicit `voucher_nonce` `X33`, `concrete-signature-ml-dsa-87` `ctx = "chaintorrent.claim-voucher.v1"` + Stage-1 `Base` transitional dual-signing, verified against plain revocable `VerifierKeys` with zero `ClaimDomainId` registry; `ClaimProofClassIdentifier` & `upstream_package_identifier` `Retired 2027-01-01`, `PC-01`–`PC-07`).

#### services/seed-host ownership

- Required (`need`) framework, product, process & cryptographic port imports (transitional monorepo alias `apps/seed-host`; strictly `L0`+`L1-CT` with zero `L1-TC`, `L2`, or `L3` edges): [plan-orchestrator](#import-plan-orchestrator) (`L1-CT` `plan-engine` `SeedHostCatalog`), [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [clock-port](#import-clock-port), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [operator-escalation-port](#import-operator-escalation-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), and [proof-port](#import-proof-port).
- Required (`need`) `L1-CT` ledger, swarm, CAS, custody, settlement & stage port imports: [chain-port](#import-chain-port), [storage-port](#import-storage-port), [transport-port](#import-transport-port), [discovery-port](#import-discovery-port), [seed-host-port](#import-seed-host-port), [cipher-port](#import-cipher-port), [sidecar-stage-port](#import-sidecar-stage-port), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports) (`L1-CT` neutral `u64` `cas-port` only), [custody-and-identity-ports](#import-custody-and-identity-ports), [settlement-and-claim-ports](#import-settlement-and-claim-ports) (`L1-CT` ports only), [consumption-and-delivery-stage-ports](#import-consumption-and-delivery-stage-ports), and [resolution-install-and-publish-stage-ports](#import-resolution-install-and-publish-stage-ports) (`L1-CT` `publish-stage-port` only).
- Selectable (`wiring`) `L1-CT` cryptographic, process & swarm imports (`SeedHostCatalog`): [primary-entropy-adapter](#import-primary-entropy-adapter) (`wiring`), [primary-and-symmetric-cryptographic-concretes](#import-primary-and-symmetric-cryptographic-concretes) (`wiring`), [process-and-custody-adapters](#import-process-and-custody-adapters) (`wiring` — `L1-CT` adapters only), [signature-and-chain-forms-concretes](#import-signature-and-chain-forms-concretes) (`wiring`), [kem-concretes](#import-kem-concretes) (`wiring`), [envelope-concretes](#import-envelope-concretes) (`wiring`), [delivery-proof-concretes](#import-delivery-proof-concretes) (`wiring`), and [swarm-and-storage-adapters](#import-swarm-and-storage-adapters) (`wiring`).
- Selectable (`wiring`) `L1-CT` CAS, identity, chain & stage imports (`SeedHostCatalog`): [cas-package-ingest-and-redirect-adapters](#import-cas-package-ingest-and-redirect-adapters) (`wiring` — `L1-CT` `adapter-cas-filesystem` only; zero `L3` package/ingest/redirect edges `Retired 2027-01-01`), [core-custody-identity-and-sponsored-submission-adapters](#import-core-custody-identity-and-sponsored-submission-adapters) (`wiring` — `L1-CT` publisher-authority & submission only), [onboarding-identity-and-resolution-stage-concretes](#import-onboarding-identity-and-resolution-stage-concretes) (`wiring` — `L1-CT` `concrete-identity-stage` only), [chain-and-settlement-adapters](#import-chain-and-settlement-adapters) (`wiring` — `L1-CT` chain & settlement only), [host-cas-and-custody-adapters](#import-host-cas-and-custody-adapters) (`wiring`), and [application-stage-concretes](#import-application-stage-concretes) (`wiring`).
- Decoupled into `L4` `operated-services` (`publish = false`, held until Phase 3c/4 `CRQ-COMPOSITION-ROOT-HOLDS`, consuming strictly published `crates.io` `L0` + `L1-CT` crates with zero `L1-TC`, `L2`, or `L3` edges `PC-4`): bundling static education `site` assets (`*.html`, `*.css`, `*/site/*`) and npm package-closure ingestion inside `seed-host` is **`Retired 2027-01-01`** (`PC-5`), leaving `services/seed-host` (`0-RTT`-rejecting `XA-11` TLS 1.3, two-release `@vN` / `store_format_version` state persistence, reverse-order last-flush teardown `NF-R13`) as a domain-neutral non-authoritative `bytes64` encrypted `u64` Content Object ciphertext/sidecar seeder, Option C1 Merkle custody responder (`SW-04`), and optional asset-scope grantor (`FF-09`, `LI-01`) with **zero client read-path dependency (`SW-08`)**.

#### apps/wasm-demo ownership

- Published `crates.io` `L0` `chain-foundation` & `L1-CT` `torrent-core` need imports (`WasmDemoCatalog` over `plan-engine`; zero workspace `path`, `git`, or `[patch]` edges `PC-5`): [plan-orchestrator](#import-plan-orchestrator) (`L1-CT` `plan-engine`), [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [clock-port](#import-clock-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), [chain-port](#import-chain-port), [cipher-port](#import-cipher-port), [sidecar-stage-port](#import-sidecar-stage-port), and [consumption-and-delivery-stage-ports](#import-consumption-and-delivery-stage-ports).
- Published `crates.io` `L1-CT` selectable (`wiring`) imports (`WasmDemoCatalog`): [primary-entropy-adapter](#import-primary-entropy-adapter) (`wiring`), [primary-and-symmetric-cryptographic-concretes](#import-primary-and-symmetric-cryptographic-concretes) (`wiring`), [kem-concretes](#import-kem-concretes) (`wiring`), [envelope-concretes](#import-envelope-concretes) (`wiring`), and [application-stage-concretes](#import-application-stage-concretes) (`wiring` — `concrete-sidecar-stage`, `concrete-consumption-stage`).
- **`Retired 2027-01-01` from the transitional monorepo** (`US-DEV-BROWSER-DEMO` `Retired 2027-01-01`, held until Phase 3c publishes `L0` `chain-foundation` and `L1-CT` `torrent-core` to `crates.io` and extracted with the static education `site` out of `apps/seed-host` into external orthogonal `L-WEB` repository `chaintorrent-site` in Phase 4.3, `publish = false`, `"private": true`, `PC-5`): compiles `wasm32-unknown-unknown` (`wasm-bindgen`) purely from versioned Cargo registry crates (pulling API docs from published `cargo doc --no-deps --document-private-items` with zero copied cross-repo `docs/research/` trees and zero `L2`–`L4` imports) to demonstrate real `CT-MERKLE-512-4K-V1` / `BLAKE3` slice verification, `KMAC256` sidecar unwrap, `c12_mp_{cat5,cat3}` / `bb1` decapsulation, and `AES-256-CTR` decryption over a bundled sample deployment with **zero read-path network, chain, or swarm access**.

#### apps/calibration ownership

- Required (`need`) `L0` & `L1-CT` product, engine & process port imports (strictly inside `L1-CT` `torrent-core`, shedding transitional `L2` [installer-and-daemon-roots](#import-installer-and-daemon-roots) once `L1-CT` `plan-engine` lands in Step 2d so `rank(dep) <= 1` with zero `L1-TC`, `L2`, `L3`, or `L4` edges `PC-1`/`PC-4`): [plan-orchestrator](#import-plan-orchestrator) (`L1-CT` `plan-engine`), [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) (`L0` `ct-core-types` & `ct-chain-boundary` + `L1-CT` 20-slot `BS33` `chaintorrent-products`), [entropy-port](#import-entropy-port), [clock-port](#import-clock-port), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), and [at-rest-cipher-port](#import-at-rest-cipher-port).
- Required (`need`) `L1-CT` cryptographic & delivery port imports: [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), and [proof-port](#import-proof-port).
- Required (`need`) `L1-CT` ledger, cipher, custody, settlement & stage port imports: [chain-port](#import-chain-port), [cipher-port](#import-cipher-port), [sidecar-stage-port](#import-sidecar-stage-port), [custody-and-identity-ports](#import-custody-and-identity-ports), [settlement-and-claim-ports](#import-settlement-and-claim-ports) (`L1-CT` ports only), [consumption-and-delivery-stage-ports](#import-consumption-and-delivery-stage-ports), and [resolution-install-and-publish-stage-ports](#import-resolution-install-and-publish-stage-ports) (`L1-CT` `publish`/`claim` only).
- Selectable (`wiring`) `L1-CT` cryptographic & process imports: [primary-entropy-adapter](#import-primary-entropy-adapter) (`wiring`), [primary-and-symmetric-cryptographic-concretes](#import-primary-and-symmetric-cryptographic-concretes) (`wiring`), [process-and-custody-adapters](#import-process-and-custody-adapters) (`wiring` — `L1-CT` adapters only), [signature-and-chain-forms-concretes](#import-signature-and-chain-forms-concretes) (`wiring`), [kem-concretes](#import-kem-concretes) (`wiring`), [envelope-concretes](#import-envelope-concretes) (`wiring`), and [delivery-proof-concretes](#import-delivery-proof-concretes) (`wiring`).
- Selectable (`wiring`) `L1-CT` identity, submission, chain & stage imports: [core-custody-identity-and-sponsored-submission-adapters](#import-core-custody-identity-and-sponsored-submission-adapters) (`wiring` — `L1-CT` publisher-authority & submission only), [onboarding-identity-and-resolution-stage-concretes](#import-onboarding-identity-and-resolution-stage-concretes) (`wiring` — `L1-CT` `concrete-identity-stage` only), [chain-and-settlement-adapters](#import-chain-and-settlement-adapters) (`wiring` — `L1-CT` `adapter-chain-base`, `adapter-payment-*`, `adapter-submission-self-funded`, `adapter-claim-verifier-attestor`), [host-cas-and-custody-adapters](#import-host-cas-and-custody-adapters) (`wiring` — `L1-CT` `concrete-identity-escrow` only), and [application-stage-concretes](#import-application-stage-concretes) (`wiring`).
- Thin, unshipped developer-only driving composition root inside `L1-CT` `torrent-core` (`apps/calibration`, `publish = false`, held until Phase 2d/3 under `CRQ-COMPOSITION-ROOT-HOLDS`, excluded from end-user `cargo-dist` and Tauri installers, closing `US-DEV-COMPAT-CALIBRATION`), placed strictly downstream of every `L0`/`L1-CT` family port, concrete, adapter, and named plan it drives, owning zero parallel transforms and zero `CR-*` application transform requirements ([placement.md](../../agents/standards/structure/boundaries/placement.md), [refine.md](../../agents/process/roles/planning/refine.md)).
- Sweeps selectable `(chain, chain-forms, contracts, kem, envelope, proof, signature, hashing, kdf, cipher)` combinations end-to-end across classical (`Base` Sepolia via `adapter-chain-base`) and post-quantum (`C12-MP` + `MlweEnvelope` + `Lnp22Ve`, `L0` `ct-lattice-verify` `0x09`/`0x0A`, `concrete-chain-forms-pq`, and `L0` `ct-chain-boundary` `320 B`/`192 B` `CT-JMT-512` + Dim 2 `archive_bytes` 3D vector-fee profiles `Q15`) selections over `plan-engine`, predetermines the adapter compatibility matrix (`IC-09`, failing closed on incompatible combinations `IC-05`/`AS-17`), benchmarks native/`wasm32` `BS33` codecs (`L0` `ct-core-types` + `L1-CT` 20-slot `chaintorrent-products::DeploymentHashCardProduct`) and cross-host `Argon2id` recovery KDF latency (`IW-05`, `64 MiB`/`19 MiB`/`256 MiB` presets), confirms piece-group defaults (`16 KiB` classical; `4 MiB` post-quantum), and emits deterministic JSON calibration release evidence (`CD-07`, `Q15`, `AS-21`).

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_ports["Upstream Shared Products & Family Ports (foundation, process/custody, crypto, ledger/swarm, host/CAS/custody/settlement/stage)"]
        u_impls["Upstream Concrete & Adapter Packages (cryptographic/process, swarm/storage, host/custody/settlement/stage)"]
        u_orch["workflows-and-composition.md (L1-CT plan-engine [plan-orchestrator], L2 host-settings [settings-catalogue], host-ipc-sdk, wasm-host, installer & daemon)"]
    end

    subgraph user_shells["L3 chaintorrent-pkg Extension Bundle, Onboarding Shells & Control Surfaces"]
        direction TB
        ext_pkg["ext-pkg-host (L3 signed Surface 3 bundle + closed L3 settings + PURL adapters)"]
        sh_vsc["shells/vscode-extension (L3 TypeScript; files allowlist PC-3/PC-5)"]
        sh_npm["shells/npm-bootstrap (L3 TypeScript npx chaintorrent; files allowlist PC-3/PC-5)"]
        app_desk["apps/desktop (L3 Tauri 2 + zero-secret webview)"]
        app_cli["apps/cli (L3 clap + per-story E2E folders)"]
        ext_pkg --> sh_vsc
        ext_pkg --> sh_npm
        ext_pkg --> app_desk
        ext_pkg --> app_cli
    end

    subgraph relayer_root["apps/relayer -> L4 services/relayer-base (Refined Stage-1 Base ERC-4337 Root; publish = false; L0+L1-CT Only)"]
        direction TB
        rel_set["apps/relayer/settings (+ fuzz)"]
        rel_err["apps/relayer/error (over plan-engine)"]
        rel_bud["apps/relayer/budget_ledger"]
        rel_http["apps/relayer/http_codec (+ fuzz)"]
        rel_tel["apps/relayer/telemetry_collector"]
        rel_comp["apps/relayer/composition (RelayerBaseCatalog + plan tests)"]
        rel_srv["apps/relayer/server (XA-11 TLS 1.3 + plan-engine)"]
        rel_set --> rel_err
        rel_err --> rel_bud
        rel_bud --> rel_http
        rel_err --> rel_tel
        rel_bud --> rel_comp
        rel_tel --> rel_comp
        rel_http --> rel_srv
        rel_comp --> rel_srv
    end

    subgraph svc_roots["L3/L4 Operated Services & Retired-to-L-WEB Browser Showcase"]
        direction TB
        svc_relpq["services/relayer-chain-pq (L4; publish = false; gated on L1-TC Handoff 2)"]
        app_clm["services/package-claim-verifier (L3; transitional apps/claim-verifier; publish = false)"]
        app_seed["services/seed-host (L4 generic ciphertext-only; L0+L1-CT only; site & npm closure Retired 2027-01-01)"]
        app_wasm["apps/wasm-demo (Retired 2027-01-01 -> external L-WEB chaintorrent-site + static site; PC-5)"]
    end

    subgraph dev_roots["L1-CT torrent-core Unshipped Compatibility & Calibration Composition Root"]
        direction TB
        app_cal["apps/calibration (L1-CT; publish = false; US-DEV-COMPAT-CALIBRATION; IC-09, CD-07, BS33, Argon2id, Q15, AS-21)"]
    end

    u_orch --> user_shells
    u_ports --> ext_pkg
    u_ports --> app_desk
    u_ports --> app_cli
    u_impls -->|"wiring"| ext_pkg
    u_impls -->|"wiring"| app_desk
    u_impls -->|"wiring"| app_cli
    u_ports -->|"L0 + L1-CT only"| relayer_root
    u_impls -->|"wiring (L1-CT RelayerBaseCatalog only; zero L2/L3 edges)"| rel_comp
    u_orch -->|"L1-CT plan-engine only"| relayer_root
    u_ports --> svc_roots
    u_impls -->|"wiring"| svc_roots
    u_orch --> svc_roots
    u_ports --> dev_roots
    u_impls -->|"wiring (L1-CT only)"| dev_roots
    u_orch --> dev_roots
```

---

## Outbound Peer Connections

None (terminal subgroup).

---

## Threshold Splits

- **Cluster split threshold:** Under `refine` (after Phase 2d–4 composition-root holds lift under `CRQ-COMPOSITION-ROOT-HOLDS`), each unrefined composition-root cluster expands in place into flat `<package>/<folder>` source-unit rows (one primary function per node folder and `< 600` lines per file per [standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md) and [file-length.md](../../agents/process/proof/file-length.md); any folder serving multiple concerns splits into two leaf-to-entry folders).
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Whenever `refine` or `planning-correction` pushes this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges, split along ranked-layer and zero-back-edge atomic composition-root seams into:
  - `l3-package-extension-shells-and-claim-verifier.md` (`L3` `chaintorrent-pkg`: `ext-pkg-host` + closed `L3` settings, `shells/{vscode-extension,npm-bootstrap}`, `apps/{desktop,cli}`, and `services/package-claim-verifier` [transitional `apps/claim-verifier`]);
  - `l4-operated-services-and-lweb-showcase.md` (`L4` `operated-services`: `services/relayer-base` [from refined `apps/relayer`], `services/relayer-chain-pq` gated on `L1-TC` **Handoff 2**, and generic ciphertext-only `services/seed-host` [transitional `apps/seed-host`, static `site`/npm closure `Retired 2027-01-01`]; plus `Retired 2027-01-01` external `L-WEB` `chaintorrent-site` `apps/wasm-demo` + `site` `PC-5`); and
  - `calibration-runner.md` (`L1-CT` `torrent-core` `apps/calibration`, `publish = false`).
