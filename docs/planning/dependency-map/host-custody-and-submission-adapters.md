# Dependency Subgroup: Chain, Host, Custody, Settlement & Application-Stage Adapters and Concretes

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Adapter and concrete packages across `L1-CT` `torrent-core`, `L2` `host-platform`, and `L3` `chaintorrent-pkg` implementing `L1-CT` `chain-port` across Stage-1 `L1-CT` `adapter-chain-base` (privately owning EVM Solidity `contracts/evm` on `p == 0` / `$0.00` public-plaintext `Base` + public dogfood `LC-03`/`S23` with Day-1 `bytes64` `pq_key_commitment` `X33`, re-pointed to `L0` `ct-boundary-wrappers` + `ct-core-types`, `L1-CT` `ct-canonical-codec-evm`, and 20-slot `BS33` `chaintorrent-products::DeploymentHashCardProduct` zero `alloy-*`).
Stage-2 `IChainPort` moves to planned `L2` `host-platform` `adapter-chain-torrentchain` (consuming `L0` `ct-chain-boundary` **Handoff 1** + external sibling `L1-TC` `TorrentChain` **Handoff 2** `torrentchain-client`/optional `torrentchaind` over authenticated `chain/v1.x` RPC + `HARD` `B_freeze` snapshot importer `LC09`/`S43`/`R11`/`R13`, replacing `Retired 2027-01-01` in-repo `adapter-chain-pq` and private `contracts/pq`).
Also covers separated non-irreversible `L1-CT` `concrete-sidecar-stage` (`bench.rs`, enforcing `(card_id_64B, target_member_index)` coherence and BEP-52 `p == 0`/`p > 0` `Entitlement` isolation) and the remaining unrefined `L1-CT` pairing, wallet/escrow-identity, payment/self-funded/claim-verifier-attestor, and `concrete-{consumption,delivery,first-finder,publish,claim}-stage` clusters plus `L3`-relocated `adapter-publisher-proof-{provenance,maintainer-oauth}` across [host-and-stage-ports.md](./host-and-stage-ports.md) through [resolution-install-and-publish-stage-ports.md](./resolution-install-and-publish-stage-ports.md).
The `22` refined host, IPC, keystore, firewall, lifecycle, artifact-verifier, redirect, CAS, package-host, and upstream ingest adapters live in [platform-boundary-adapters.md](./platform-boundary-adapters.md), [host-lifecycle-keystore-and-firewall-adapters.md](./host-lifecycle-keystore-and-firewall-adapters.md), and [cas-package-ingest-and-redirect-adapters.md](./cas-package-ingest-and-redirect-adapters.md).
The `4` refined Story-1 core custody, publisher-authority identity, and sponsored submission packages live in [core-custody-identity-and-sponsored-submission-adapters.md](./core-custody-identity-and-sponsored-submission-adapters.md), and the `3` refined Story-1 onboarding, identity, and package-resolution stage concretes (`concrete-install-stage`, `concrete-identity-stage`, `concrete-resolution-stage`) live in [onboarding-identity-and-resolution-stage-concretes.md](./onboarding-identity-and-resolution-stage-concretes.md).
`adapter-chain-base`, `concrete-sidecar-stage`, and preserved `Retired 2027-01-01` `adapter-chain-pq` rows (replaced by `L2` `host-platform` `adapter-chain-torrentchain`) are mapped at build-view-owned flat `<package>/<folder>` **source-unit** resolution, while unrefined clusters expand under `refine` with zero production sibling-concrete edges (`[dev-dependencies]` test targets wiring declared inner concretes) and composition-root-only production imports.

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers)
- **Consumed by:** All active adapter and concrete packages in this subgroup (`L0` `ct-boundary-wrappers`; `adapter-chain-pq/*` `Retired 2027-01-01`)

### Import: canonical-codec
- **Upstream source:** [foundation-and-core-primitives.md — Export: canonical-codec](./foundation-and-core-primitives.md#export-canonical-codec)
- **Consumed by:** `adapter-chain-base/{abi_bindings,archive_decoder}` (`L0` `ct-canonical-frame` `BS33` + Stage-1 `Base`-only `L1-CT` `ct-canonical-codec-evm`), `adapter-chain-torrentchain` (`L0` `ct-canonical-frame` `BS33` only, zero `alloy-*`), `adapter-submission-self-funded`, `adapter-claim-verifier-attestor` (`L0` `ct-canonical-frame` `BS33`); `adapter-chain-pq/abi_bindings` (`Retired 2027-01-01`)

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products)
- **Consumed by:** All active adapter and concrete packages in this subgroup (`L0` `ct-core-types` 15-slot `HashCardProduct`, 9-slot `MetaRefProduct`, & 11-slot `ClaimVoucherProduct` w/ `claimant_key_commitment_64B` & plain `VerifierKeys`; `L0` `ct-chain-boundary` **Handoff 1** in `adapter-chain-torrentchain`; and `L1-CT` `chaintorrent-products` w/ outside-in 20-slot `BS33` `DeploymentHashCardProduct` zero `alloy-*` binding `(card_id_64B, target_member_index)`; `adapter-chain-pq/*` `Retired 2027-01-01`)

### Import: telemetry-capture
- **Upstream source:** [foundation-and-core-primitives.md — Export: telemetry-capture](./foundation-and-core-primitives.md#export-telemetry-capture)
- **Consumed by (`dev-dependencies` / `test-support` only):** Native-host-only `L0` `ct-test-support` (`telemetry-capture/capture`, `--exclude ct-test-support` on `wasm32`) on `adapter-chain-base/adapter`, `adapter-chain-torrentchain`, and all unrefined adapter clusters in this subgroup whose tests capture required instrumentation (zero dependency on `concrete-sidecar-stage` or `concrete-*-stage`; `adapter-chain-pq/adapter` `Retired 2027-01-01`)

### Import: lattice-capability
- **Upstream source:** [foundation-and-core-primitives.md — Export: lattice-capability](./foundation-and-core-primitives.md#export-lattice-capability)
- **Consumed by:** None active in this subgroup (`adapter-chain-pq/{abi_bindings,adapter}` `Retired 2027-01-01` to external `L1-TC` `TorrentChain` / `chain-core`; anchor retained for upstream peer link stability)

### Import: pairing-capability
- **Upstream source:** [foundation-and-core-primitives.md — Export: pairing-capability](./foundation-and-core-primitives.md#export-pairing-capability)
- **Consumed by:** `adapter-chain-base/{abi_bindings,adapter}` (`Base` EVM `EIP-2537` `BLS12-381` & `EIP-196`/`197` `BN254` pairing precompile encodings; `adapter-chain-pq/{abi_bindings,adapter}` `Retired 2027-01-01`)

### Import: hash-to-scalar-capability
- **Upstream source:** [foundation-and-core-primitives.md — Export: hash-to-scalar-capability](./foundation-and-core-primitives.md#export-hash-to-scalar-capability)
- **Consumed by:** None active in this subgroup (`adapter-chain-pq/{abi_bindings,adapter}` `Retired 2027-01-01` to external `L1-TC` `TorrentChain` / `chain-core`; anchor retained for upstream peer link stability)

### Import: entropy-port
- **Upstream source:** [process-and-custody-ports.md — Export: entropy-port](./process-and-custody-ports.md#export-entropy-port)
- **Consumed by:** `concrete-q17g-pairing-stage`, `concrete-first-finder-stage`, `concrete-delivery-stage`, `concrete-claim-stage`

### Import: clock-port
- **Upstream source:** [process-and-custody-ports.md — Export: clock-port](./process-and-custody-ports.md#export-clock-port)
- **Consumed by:** `adapter-chain-base`, `adapter-chain-torrentchain`, `adapter-submission-self-funded`, `adapter-claim-verifier-attestor`, `concrete-consumption-stage` (`adapter-chain-pq` `Retired 2027-01-01`)

### Import: idempotency-store-port
- **Upstream source:** [process-and-custody-ports.md — Export: idempotency-store-port](./process-and-custody-ports.md#export-idempotency-store-port)
- **Consumed by:** `adapter-payment-*`, `adapter-submission-self-funded`, and write-path irreversible `concrete-{delivery,first-finder,publish,claim}-stage` (zero `idempotency-store-port` dep on `concrete-q17g-pairing-stage`, `concrete-sidecar-stage`, or `concrete-consumption-stage`)

### Import: at-rest-cipher-port
- **Upstream source:** [process-and-custody-ports.md — Export: at-rest-cipher-port](./process-and-custody-ports.md#export-at-rest-cipher-port)
- **Consumed by:** `concrete-q17g-pairing-stage`, `concrete-first-finder-stage`, `concrete-delivery-stage`, `concrete-publish-stage`, `concrete-claim-stage`

### Import: hashing-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: hashing-port](./cryptographic-delivery-families.md#export-hashing-port)
- **Consumed by:** `adapter-chain-base`, `adapter-chain-torrentchain`, `concrete-sidecar-stage`, `concrete-identity-escrow`, `adapter-claim-verifier-attestor`, `concrete-consumption-stage`, `concrete-first-finder-stage`, `concrete-publish-stage`, `concrete-claim-stage` (`adapter-chain-pq` `Retired 2027-01-01`)

### Import: kdf-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: kdf-port](./cryptographic-delivery-families.md#export-kdf-port)
- **Consumed by:** `concrete-sidecar-stage`, `concrete-publish-stage`, `concrete-claim-stage`

### Import: signature-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: signature-port](./cryptographic-delivery-families.md#export-signature-port)
- **Consumed by:** `adapter-chain-base`, `adapter-chain-torrentchain`, `adapter-wallet-*`, `concrete-identity-escrow`, `adapter-submission-self-funded`, `adapter-claim-verifier-attestor`, `concrete-consumption-stage`, `concrete-delivery-stage`, `concrete-first-finder-stage`, `concrete-publish-stage`, `concrete-claim-stage` (`adapter-chain-pq` `Retired 2027-01-01`)

### Import: chain-forms-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: chain-forms-port](./cryptographic-delivery-families.md#export-chain-forms-port)
- **Consumed by:** `adapter-chain-base`, `adapter-chain-torrentchain`, `concrete-identity-escrow`, `adapter-submission-self-funded`, `concrete-delivery-stage`, `concrete-first-finder-stage`, `concrete-publish-stage`, `concrete-claim-stage` (`adapter-chain-pq` `Retired 2027-01-01`)

### Import: kem-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: kem-port](./cryptographic-delivery-families.md#export-kem-port)
- **Consumed by:** `concrete-sidecar-stage`, `concrete-consumption-stage`, `concrete-delivery-stage`, `concrete-first-finder-stage`, `concrete-publish-stage`, `concrete-claim-stage`

### Import: envelope-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: envelope-port](./cryptographic-delivery-families.md#export-envelope-port)
- **Consumed by:** `adapter-chain-base`, `adapter-chain-torrentchain`, `concrete-q17g-pairing-stage`, `concrete-consumption-stage`, `concrete-delivery-stage`, `concrete-first-finder-stage`, `concrete-publish-stage`, `concrete-claim-stage` (`adapter-chain-pq` `Retired 2027-01-01`)

### Import: proof-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: proof-port](./cryptographic-delivery-families.md#export-proof-port)
- **Consumed by:** `adapter-chain-base`, `adapter-chain-torrentchain`, `concrete-delivery-stage`, `concrete-first-finder-stage`, `concrete-publish-stage`, `concrete-claim-stage` (`adapter-chain-pq` `Retired 2027-01-01`)

### Import: chain-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: chain-port](./ledger-and-swarm-ports.md#export-chain-port)
- **Consumed by:** `adapter-chain-base`, `adapter-chain-torrentchain`, `concrete-identity-escrow`, `adapter-payment-*`, `adapter-submission-self-funded`, `concrete-consumption-stage`, `concrete-delivery-stage`, `concrete-first-finder-stage`, `concrete-publish-stage`, `concrete-claim-stage` (`adapter-chain-pq` `Retired 2027-01-01`)

### Import: transport-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: transport-port](./ledger-and-swarm-ports.md#export-transport-port)
- **Consumed by:** `concrete-consumption-stage`, `concrete-first-finder-stage`, `concrete-publish-stage`, `concrete-claim-stage`

### Import: discovery-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: discovery-port](./ledger-and-swarm-ports.md#export-discovery-port)
- **Consumed by:** `concrete-consumption-stage`, `concrete-first-finder-stage`

### Import: seed-host-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: seed-host-port](./ledger-and-swarm-ports.md#export-seed-host-port)
- **Consumed by:** `concrete-consumption-stage`, `concrete-first-finder-stage`, `concrete-publish-stage`, `concrete-claim-stage`

### Import: cipher-port
- **Upstream source:** [host-and-stage-ports.md — Export: cipher-port](./host-and-stage-ports.md#export-cipher-port)
- **Consumed by:** `concrete-sidecar-stage`, `concrete-consumption-stage`, `concrete-first-finder-stage`, `concrete-publish-stage`

### Import: sidecar-stage-port
- **Upstream source:** [host-and-stage-ports.md — Export: sidecar-stage-port](./host-and-stage-ports.md#export-sidecar-stage-port)
- **Consumed by:** `concrete-sidecar-stage`, `concrete-consumption-stage` (`concrete-sidecar-stage` wired behind `sidecar-stage-port` at composition roots — zero concrete-to-concrete edge), `concrete-first-finder-stage`, `concrete-publish-stage`, `concrete-claim-stage`

### Import: cas-package-and-ingest-ports
- **Upstream source:** [cas-package-and-ingest-ports.md — Export: cas-package-and-ingest-ports](./cas-package-and-ingest-ports.md#export-cas-package-and-ingest-ports)
- **Consumed by:** `adapter-publisher-proof-*` (`L3`), `concrete-consumption-stage`, `concrete-first-finder-stage`, `concrete-publish-stage` (`L1-CT` neutral `cas-port` only; zero `L3` `package-host-port` / `ingest-port` dependency)

### Import: custody-and-identity-ports
- **Upstream source:** [custody-and-identity-ports.md — Export: custody-and-identity-ports](./custody-and-identity-ports.md#export-custody-and-identity-ports)
- **Consumed by:** `concrete-q17g-pairing-stage`, `adapter-wallet-*`, `concrete-identity-escrow`, `concrete-consumption-stage`, `concrete-delivery-stage`, `concrete-first-finder-stage`, `concrete-publish-stage`, `concrete-claim-stage`

### Import: settlement-and-claim-ports
- **Upstream source:** [settlement-and-claim-ports.md — Export: settlement-and-claim-ports](./settlement-and-claim-ports.md#export-settlement-and-claim-ports)
- **Consumed by:** `adapter-payment-*`, `adapter-submission-self-funded`, `adapter-publisher-proof-*`, `adapter-claim-verifier-attestor`, `concrete-delivery-stage`, `concrete-first-finder-stage`, `concrete-publish-stage`, `concrete-claim-stage`

### Import: consumption-and-delivery-stage-ports
- **Upstream source:** [consumption-and-delivery-stage-ports.md — Export: consumption-and-delivery-stage-ports](./consumption-and-delivery-stage-ports.md#export-consumption-and-delivery-stage-ports)
- **Consumed by:** `concrete-consumption-stage`, `concrete-delivery-stage`, `concrete-first-finder-stage`

### Import: resolution-install-and-publish-stage-ports
- **Upstream source:** [resolution-install-and-publish-stage-ports.md — Export: resolution-install-and-publish-stage-ports](./resolution-install-and-publish-stage-ports.md#export-resolution-install-and-publish-stage-ports)
- **Consumed by:** `concrete-publish-stage`, `concrete-claim-stage`

---

## Components

| Source unit / Package cluster | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `adapter-chain-base/settings` | Adapter (`L1-CT`): Stage-1 `Base` RPC/archive `0-RTT`-rejecting `XA-11@v2` TLS 1.3 endpoint list, `20 B` `Registry`/`AdapterRegistry` addresses, `p == 0` (`$0.00`)/dogfood policy (`LC-03`), gas-oracle, call-deadline, and `XA-10@v3` backoff settings admission (`+ fuzz/fuzz_targets/settings.rs`) | [protocol-products](#import-protocol-products) (`L0` `ct-core-types` + `L1-CT` `chaintorrent-products`), [chain-forms-port](#import-chain-forms-port), [chain-port](#import-chain-port) | XA-01@v2, LC-03, XA-10@v3, XA-11@v2, R-14 bounded `Base` settings admission |
| `adapter-chain-base/service_declaration` | Adapter (`L1-CT`): pre-fold read-only capability-session reader probing chain ID, `Registry`, `AdapterRegistry` (`R-14`), `p == 0` (`$0.00`)/dogfood (`LC-03`/`S23`), `FF-04`, `R10`, `LC-11`, `RIP-7212` `LC08`, & Day-1 `ML-DSA-87` `pq_key_commitment` (`X33@v2`), raising `ServiceDeclarationRefusal` on failure | `adapter-chain-base/settings`, [boundary-wrappers](#import-boundary-wrappers) (`L0` `ct-boundary-wrappers`), [protocol-products](#import-protocol-products) (`L0` `ct-core-types` + `L1-CT` 20-slot `BS33` `chaintorrent-products`), [chain-forms-port](#import-chain-forms-port), [chain-port](#import-chain-port) | IC-05, LC-01, LC-03, FF-04, LI-01, R10, LC-11, LC08, S23, R-14, X33@v2, XA-04, XA-11@v2 pre-fold `Base` service-declaration read without side effects |
| `adapter-chain-base/error` | Adapter (`L1-CT`): thread-safe uniquely owned `BaseChainError` confining `alloy` and `rustls` transport handles locally, preserving inner port errors unchanged with unconsumed single-use recovery | `adapter-chain-base/settings`, `adapter-chain-base/service_declaration`, [clock-port](#import-clock-port), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), [envelope-port](#import-envelope-port), [proof-port](#import-proof-port), [chain-port](#import-chain-port) | XA-04, XA-10@v3, XA-11@v2 owned thread-safe `Base` adapter error |
| `adapter-chain-base/rpc_transport` | Adapter (`pub(crate)`, `L1-CT`): private `alloy` `2.5.0` JSON-RPC client over `0-RTT`-rejecting `XA-11@v2` `rustls` `RFC 10024` `0x11ED`/`0x11EC` TLS 1.3 and `XA-10@v3` bounded exponential backoff via split `clock-port/call` (`+ fuzz/fuzz_targets/rpc_transport.rs`) | `adapter-chain-base/settings`, `adapter-chain-base/error`, [protocol-products](#import-protocol-products) (`L1-CT` `chaintorrent-products`), [clock-port](#import-clock-port) | XA-01@v2, XA-06@v3, XA-10@v3, XA-11@v2 PQ/hybrid TLS 1.3 and bounded-backoff `Base` RPC client |
| `adapter-chain-base/abi_bindings` | Adapter (`pub(crate)`, `L1-CT`): private `alloy` bindings over `L1-CT` `ct-canonical-codec-evm` + `L0` `ct-canonical-frame` (`BS33`), `L0` `ct-core-types` (`HashCardProduct`, `MetaRefProduct`, `ClaimVoucherProduct`), 20-slot `BS33` `chaintorrent-products::DeploymentHashCardProduct` (zero `alloy-*`), & pairing precompiles over private `contracts/evm` (`+ fuzz/fuzz_targets/abi_bindings.rs`) | `adapter-chain-base/error`, [canonical-codec](#import-canonical-codec), [protocol-products](#import-protocol-products), [pairing-capability](#import-pairing-capability), [chain-forms-port](#import-chain-forms-port) | XA-01@v2, CR-09@v4, LC-01, LC-03, FF-04, R10, LC-11, CD-03, LI-01, LC08, R-14, S23, BS20, BS33, BS36 private EVM ABI and counterpart encapsulation |
| `adapter-chain-base/archive_decoder` | Adapter (`pub(crate)`, `L1-CT`): archive calldata and event-log `E_n` envelope recovery (`CD-04`), `ML-DSA-87` `pq_key_commitment` rotation calldata self-signature check (`0` `secp256k1` authority `X33@v2`), and `HARD` `B_freeze`-ready export check (`+ fuzz/fuzz_targets/archive_decoder.rs`) | `adapter-chain-base/{error,rpc_transport,abi_bindings}`, [boundary-wrappers](#import-boundary-wrappers), [canonical-codec](#import-canonical-codec), [protocol-products](#import-protocol-products), [signature-port](#import-signature-port), [envelope-port](#import-envelope-port) | XA-01@v2, LC-01, CD-04, CR-03@v4, CR-04@v3, X33@v2 archive envelope recovery and `ML-DSA-87` rotation calldata check |
| `adapter-chain-base/adapter` | See [adapter-chain-base/adapter ownership](#adapter-chain-baseadapter-ownership) below | `adapter-chain-base/{settings,service_declaration,error,rpc_transport,abi_bindings,archive_decoder}` and upstream imports in [adapter-chain-base/adapter ownership](#adapter-chain-baseadapter-ownership) | IC-05, CR-02@v4, CR-03@v4, CR-04@v3, CR-08, CR-09@v4, CR-11@v3, LC-01 to LC-13, LC-13@v4, FF-04, R10, CD-03, CD-04, PC-02, PC-03, PC-07, LI-01, XA-04, XA-06@v3, XA-10@v3, XA-11@v2, LC08, S23, BS20, BS33, BS36, R-14, X33@v2, E93, RO-04, RO-05, AS-13, `D-CHAIN-PORT-UNBOUND-ACCOUNT-VIEW` `Base` chain port and private `contracts/evm` conformance |
| `adapter-chain-pq/settings` (`Retired 2027-01-01`) | **`Retired 2027-01-01`** in-repo (`Chain_PQ` RPC/archive `0-RTT`-rejecting `XA-11` TLS 1.3 endpoint list, `64 B` contract addresses `LC04`, 3D vector-fee/quota bounds, & backoff admission; replaced by `L2` `host-platform` `adapter-chain-torrentchain` over external `L1-TC` **Handoff 2**) | `Retired 2027-01-01` (formerly [protocol-products](#import-protocol-products), [chain-forms-port](#import-chain-forms-port), [chain-port](#import-chain-port)) | `Retired 2027-01-01` (superseded by `L2` `adapter-chain-torrentchain` LC04, XA-10, XA-11, BS22) |
| `adapter-chain-pq/service_declaration` (`Retired 2027-01-01`) | **`Retired 2027-01-01`** in-repo (pre-fold read-only `Chain_PQ` chain-id/registry/`0x03`–`0x19` capability reader w/ `0x01`/`0x07` disabled `BS29`; replaced by `L2` `host-platform` `adapter-chain-torrentchain` over `L1-TC` **Handoff 2** `chain/v1.x` RPC) | `Retired 2027-01-01` (formerly `adapter-chain-pq/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [chain-forms-port](#import-chain-forms-port), [chain-port](#import-chain-port)) | `Retired 2027-01-01` (superseded by `L2` `adapter-chain-torrentchain` IC-05, BS29) |
| `adapter-chain-pq/error` (`Retired 2027-01-01`) | **`Retired 2027-01-01`** in-repo (thread-safe `PqChainError` confining `Chain_PQ` RPC and `rustls` handles; replaced by `L2` `host-platform` `adapter-chain-torrentchain`) | `Retired 2027-01-01` (formerly `adapter-chain-pq/{settings,service_declaration}`, [clock-port](#import-clock-port), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), [envelope-port](#import-envelope-port), [proof-port](#import-proof-port), [chain-port](#import-chain-port)) | `Retired 2027-01-01` (superseded by `L2` `adapter-chain-torrentchain` XA-04, XA-10, XA-11) |
| `adapter-chain-pq/ct_proof_transport` (`Retired 2027-01-01`) | **`Retired 2027-01-01`** in-repo (`< 4 KiB` `CT-JMT-512` `ct_getProof`, `receipts_root_64B`, & `tx_envelope_root_64B` `E_n` archive client; replaced by `L0` `ct-chain-boundary` **Handoff 1** + `L2` `adapter-chain-torrentchain` wrapping `L1-TC` **Handoff 2** `torrentchain-client`) | `Retired 2027-01-01` (formerly `adapter-chain-pq/{settings,error}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [hashing-port](#import-hashing-port)) | `Retired 2027-01-01` (superseded by `L0` `ct-chain-boundary` + `L2` `adapter-chain-torrentchain` LC-06, CD-04, BS08, BS23, BS30) |
| `adapter-chain-pq/abi_bindings` (`Retired 2027-01-01`) | **`Retired 2027-01-01`** in-repo (private 512-bit `QRVM` bindings and private `Hyperion` PQ Solidity `contracts/pq` externalized to sibling `L1-TC` `TorrentChain` / `chain-core`; replaced by `L0` `ct-chain-boundary` **Handoff 1** + `L2` `adapter-chain-torrentchain` native `BS33` pass-through) | `Retired 2027-01-01` (formerly `adapter-chain-pq/error`, [canonical-codec](#import-canonical-codec), [protocol-products](#import-protocol-products), [lattice-capability](#import-lattice-capability), [pairing-capability](#import-pairing-capability), [hash-to-scalar-capability](#import-hash-to-scalar-capability), [chain-forms-port](#import-chain-forms-port)) | `Retired 2027-01-01` (`contracts/pq` externalized to `L1-TC` `TorrentChain`; superseded by `L0` `ct-chain-boundary` + `L2` `adapter-chain-torrentchain` BS33) |
| `adapter-chain-pq/b_freeze_importer` (`Retired 2027-01-01`) | **`Retired 2027-01-01`** on `adapter-chain-pq` (relocated into `L2` `host-platform` `adapter-chain-torrentchain` `b_freeze_importer` verifying `HARD`-finalized `Base` `B_freeze` snapshots w/ `ML-DSA-87` commitments, `0` `secp256k1` authority `X33`, offline-holder preservation, & `T2` lock auto-refund) | `Retired 2027-01-01` (formerly `adapter-chain-pq/{error,ct_proof_transport,abi_bindings}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), [envelope-port](#import-envelope-port)) | `Retired 2027-01-01` (relocated to `L2` `adapter-chain-torrentchain` `b_freeze_importer` LC09, S43, BS26, R11, R13, X33) |
| `adapter-chain-pq/adapter` (`Retired 2027-01-01`) | **`Retired 2027-01-01`** in-repo; see [adapter-chain-pq/adapter ownership](#adapter-chain-pqadapter-ownership) below | `Retired 2027-01-01` (superseded by `L2` `host-platform` `adapter-chain-torrentchain`) | `Retired 2027-01-01` (superseded by `L2` `adapter-chain-torrentchain` + external `L1-TC` `TorrentChain`) |
| `concrete-sidecar-stage/settings` | Concrete (`L1-CT`): zero-setting admission refusing extra configuration keys | [sidecar-stage-port](#import-sidecar-stage-port) | CR-06 strict zero-setting configuration refusal on extra settings |
| `concrete-sidecar-stage/declaration` | Concrete (`L1-CT`): static `SidecarStageDeclaration` fixing inner `kdf-port`, `kem-port`, `hashing-port`, and `cipher-port` calls over `L0` `ct-core-types::HashCardProduct` and outside-in 20-slot `BS33` `chaintorrent-products::DeploymentHashCardProduct` (`(card_id_64B, target_member_index)`, zero `alloy-*`) | `concrete-sidecar-stage/settings`, [boundary-wrappers](#import-boundary-wrappers) (`L0` `ct-boundary-wrappers`), [protocol-products](#import-protocol-products) (`L0` `ct-core-types` + `L1-CT` `chaintorrent-products`), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port), [cipher-port](#import-cipher-port), [sidecar-stage-port](#import-sidecar-stage-port) | CR-06, CR-11, BS33 sidecar stage declaration and `(card_id_64B, target_member_index)` slot schema |
| `concrete-sidecar-stage/error` | Concrete (`L1-CT`): `SidecarConcreteError` carrying inner `KdfError`, `KemError`, `HashingError`, and `CipherError` unchanged with single-use key recovery, `(card_id_64B, target_member_index)` slot-coherence refusals, and BEP-52 `p == 0` / `p > 0` `Entitlement` isolation refusals | `concrete-sidecar-stage/declaration`, [boundary-wrappers](#import-boundary-wrappers) (`L0` `ct-boundary-wrappers`), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port), [cipher-port](#import-cipher-port), [sidecar-stage-port](#import-sidecar-stage-port) | CR-06, EC-01, LC-03, BS33 pre-decapsulation, coherence, and `p == 0`/`p > 0` isolation refusals with single-use recovery |
| `concrete-sidecar-stage/wrap_unwrap` | Concrete (`pub(crate)`, `L1-CT`): `KMAC256` / classical `BLAKE3` wrapping-key derivation and XOR piece-group key wrap/unwrap domain-separated per deployment `(card_id_64B, target_member_index)` so `p == 0` outer preview keys never derive or unwrap `p > 0` inner `PricedPayload` keys; declares `criterion` `bench.rs` | `concrete-sidecar-stage/declaration`, `concrete-sidecar-stage/error`, [boundary-wrappers](#import-boundary-wrappers) (`L0` `ct-boundary-wrappers`), [protocol-products](#import-protocol-products) (`L0` `ct-core-types` + `L1-CT` `chaintorrent-products`), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port), [sidecar-stage-port](#import-sidecar-stage-port) | CR-08, CR-11, LC-03 per-deployment piece-group key wrap/unwrap isolation and microbenchmark |
| `concrete-sidecar-stage/stage` | See [concrete-sidecar-stage/stage ownership](#concrete-sidecar-stagestage-ownership) below | `concrete-sidecar-stage/{settings,declaration,error,wrap_unwrap}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port), [cipher-port](#import-cipher-port), [sidecar-stage-port](#import-sidecar-stage-port) | CR-06, EC-01, LC-03, BS33 `(card_id_64B, target_member_index)` coherence, BEP-52 `p == 0`/`p > 0` `Entitlement` isolation, & pre-decapsulation validation |
| `adapter-chain-torrentchain` (`L2` adapter package; held until Phase 3c.3 & **Handoff 2**) | Planned `L2` `host-platform` Stage-2 `IChainPort` bridge replacing `Retired 2027-01-01` in-repo `adapter-chain-pq` and private `contracts/pq`; see [adapter-chain-torrentchain ownership](#adapter-chain-torrentchain-ownership) below | [boundary-wrappers](#import-boundary-wrappers), [canonical-codec](#import-canonical-codec), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [envelope-port](#import-envelope-port), [proof-port](#import-proof-port), [chain-port](#import-chain-port) | IC-05, CR-09, LC-01 to LC-13, FF-04, R10, R11, R13, LC04, LC07, LC09, S23, S43, BS08, BS22, BS23, BS26, BS33, X33 `TorrentChain` **Handoff 2** port bridge |
| `concrete-q17g-pairing-stage` (`L1-CT` concrete package) | Separated non-irreversible `L1-CT` stage concrete implementing `pairing-stage-port` (`Stories: none`; zero `idempotency-store-port` dep; `IW-05` Tier 2 `BackupStatus::Verified` gate before `Reader` pairing; invokes `envelope-port` with `0x0042`/`0x0051` wired at composition roots — zero concrete-to-concrete edge — erasing `dk_pair` & coin `m`) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [envelope-port](#import-envelope-port), [custody-and-identity-ports](#import-custody-and-identity-ports) | IW-05, XA-02, X33 cohesive `Q17g` reader-pairing stage concrete |
| `adapter-wallet-{eip1193,walletconnect}` (`L1-CT` adapter packages) | Two external signing-only `L1-CT` wallet adapter packages (`Stories: none`; `eip155` EIP-712 on `Base` and `CAIP-2` `chainpq:<chain_id>` `ct_signIntent` 512-bit `ML-DSA-87` on Stage-2 external `L1-TC` `TorrentChain` `BS32`) implementing `wallet-port` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [signature-port](#import-signature-port), [custody-and-identity-ports](#import-custody-and-identity-ports) | IW-07, BS32 signing-only external wallet adapters |
| `concrete-identity-escrow` (`L1-CT` concrete package) | Thin `L1-CT` escrow identity concrete package (zero-maintainer First Finder escrow authority over `hashing-port`, `PC-02`) implementing `identity-port` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [chain-port](#import-chain-port), [custody-and-identity-ports](#import-custody-and-identity-ports) | PC-02, S42 escrow identity concrete |
| `adapter-payment-{native,contract-asset}` (`L1-CT` adapter packages) | Two `L1-CT` payment-asset settlement adapter packages (`native` and publisher-named `CAIP-19` `bytes64` `payment_asset_id` `contract_asset` `BS28`, keeping denomination-agnostic `-p -> 0 -> +p` Cross-Zero forex deferred at `D-HC-CROSS-ZERO-FOREX-AND-SPONSORED-CAMPAIGNS`) implementing `payment-port` with lease-fenced `reconcile` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port), [chain-port](#import-chain-port), [settlement-and-claim-ports](#import-settlement-and-claim-ports) | LC-05, LC-10, RO-02, BS28 payment settlement adapters |
| `adapter-submission-self-funded` (`L1-CT` adapter package) | Explicit-`IntentNonce` direct self-funded signed-intent `L1-CT` submission adapter package (routing nonzero `p > 0` paid intents directly `RO-02`, `0-RTT`-rejecting `XA-11` TLS 1.3) implementing `submission-port` | [boundary-wrappers](#import-boundary-wrappers), [canonical-codec](#import-canonical-codec), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [idempotency-store-port](#import-idempotency-store-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [chain-port](#import-chain-port), [settlement-and-claim-ports](#import-settlement-and-claim-ports) | LC-13, RO-02, XA-11, X33 self-funded explicit-nonce intent submission adapter |
| `adapter-publisher-proof-{provenance,maintainer-oauth}` (`L3` adapter packages) | Two `L3` `chaintorrent-pkg` publisher-authority proof adapter packages (relocated from `L1-CT` alongside `L3` `publisher-proof-port` in Phase 2e/4: Sigstore provenance + GitHub OAuth and maintainer OAuth / PEP 740) implementing `publisher-proof-port` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports), [settlement-and-claim-ports](#import-settlement-and-claim-ports) | PC-01 to PC-03 `L3` publisher proof adapters |
| `adapter-claim-verifier-attestor` (`L1-CT` adapter package) | `L1-CT` `0-RTT`-rejecting `XA-11` TLS 1.3 client and voucher-verification adapter over 11-slot object-hash-bound `L0` `CT-CLAIM-VOUCHER-V1` `ClaimVoucher` (`b"CTCV"`/`b"CTCS"`, `<= 16 KiB`, `ClaimSubjectKind`, `1..=64` sorted `subject_hashes_64B`, `claimant_key_commitment_64B`, `voucher_nonce` `X33`, plain `VerifierKeys`; `ClaimProofClassIdentifier` `Retired 2027-01-01`) implementing `claim-verifier-port` | [boundary-wrappers](#import-boundary-wrappers), [canonical-codec](#import-canonical-codec), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), [settlement-and-claim-ports](#import-settlement-and-claim-ports) | PC-03 to PC-07, XA-11, X33 object-hash-bound claim-voucher adapter |
| `concrete-consumption-stage` (`L1-CT` concrete package) | See [concrete-consumption-stage and concrete-delivery-stage ownership](#concrete-consumption-stage-and-concrete-delivery-stage-ownership) below | See [concrete-consumption-stage and concrete-delivery-stage ownership](#concrete-consumption-stage-and-concrete-delivery-stage-ownership) below | EC-03 to EC-08, CR-01, CR-04, CR-07, CR-08, XA-06, XA-10 separated `L1-CT` read-path consumption stage concrete |
| `concrete-delivery-stage` (`L1-CT` concrete package) | See [concrete-consumption-stage and concrete-delivery-stage ownership](#concrete-consumption-stage-and-concrete-delivery-stage-ownership) below | See [concrete-consumption-stage and concrete-delivery-stage ownership](#concrete-consumption-stage-and-concrete-delivery-stage-ownership) below | CD-01 to CD-06, CD-08, XA-03 `L1-CT` write-path irreversible delivery stage concrete |
| `concrete-first-finder-stage` (`L1-CT` concrete package) | See [concrete-first-finder-stage ownership](#concrete-first-finder-stage-ownership) below | See [concrete-first-finder-stage ownership](#concrete-first-finder-stage-ownership) below | FF-01 to FF-09, CR-05 `L1-CT` First Finder stage concrete |
| `concrete-publish-stage` (`L1-CT` concrete package) | See [concrete-publish-stage ownership](#concrete-publish-stage-ownership) below | See [concrete-publish-stage ownership](#concrete-publish-stage-ownership) below | PC-01 to PC-03, CR-05, LC-03, LI-01, FF-09, R10 `L1-CT` explicit publisher stage concrete |
| `concrete-claim-stage` (`L1-CT` concrete package) | See [concrete-claim-stage ownership](#concrete-claim-stage-ownership) below | See [concrete-claim-stage ownership](#concrete-claim-stage-ownership) below | PC-03 to PC-07, CD-06, LC-09, X33 `L1-CT` escrow claim stage concrete |

#### adapter-chain-base/adapter ownership

- Upstream foundation, codec & product imports (`L0` + `L1-CT` only; zero `L1-TC`, `L2`, or `L3` deps): [boundary-wrappers](#import-boundary-wrappers) (`L0` `ct-boundary-wrappers`), [canonical-codec](#import-canonical-codec) (`L0` `ct-canonical-frame` `BS33` + Stage-1 `Base`-only `L1-CT` `ct-canonical-codec-evm` via `abi_bindings`/`archive_decoder`),
  and [protocol-products](#import-protocol-products) (`L0` `ct-core-types` 15-slot `HashCardProduct` `b"CTHC"`/`b"CTHS"`, 9-slot `MetaRefProduct` `b"CTMR"`/`b"CTMS"`, & 11-slot object-hash-bound `ClaimVoucherProduct` `b"CTCV"`/`b"CTCS"` w/ `ClaimSubjectKind`, `1..=64` sorted `subject_hashes_64B`, `claimant_key_commitment_64B`, `voucher_nonce` `X33`, & plain `VerifierKeys`; plus `L1-CT` `chaintorrent-products` outside-in 20-slot `BS33` `DeploymentHashCardProduct` `b"CTED"`/`b"CTES"` `@v1` zero `alloy-*` binding `(card_id_64B, target_member_index)`, replacing the `Retired 2027-01-01` 24-slot `EvmAbiCodec`-coupled layout in place).
- Upstream capability, inner-port & test-support imports: [pairing-capability](#import-pairing-capability), [clock-port](#import-clock-port), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [envelope-port](#import-envelope-port), [proof-port](#import-proof-port), [chain-port](#import-chain-port), and [telemetry-capture](#import-telemetry-capture) (native-host-only `L0` `ct-test-support`, `--exclude ct-test-support` on `wasm32`, `[dev-dependencies]` / `test-support` only).
- Implements `IChainPort` across all `13` cohesive operations for Stage-1 public-plaintext `Base` over `adapter-chain-base/rpc_transport` (`alloy` `2.5.0` + `0-RTT`-rejecting `XA-11@v2` `rustls` TLS 1.3 + `XA-10@v3` backoff over split `clock-port/call`: `INCLUDED`/`SOFT`/`HARD`/`SETTLED` tier mapping, `BS36` zero-gas paginated `evaluate_authorization_batch`, `FF-04` registry-assigned `deployment_id`, `R10` dynamic unbounded supply, `LI-01` `ContentTermsProduct` & `BS20` `Deployment.locators` reads separating `L0` `HashCardProduct` (`card_id_64B`) from `1..N` 20-slot `BS33` `DeploymentHashCardProduct`s (`deployment_id_64B`), archive `E_n` recovery via `archive_decoder`, mandatory Day-1 `bytes64` `pq_key_commitment` with `ML-DSA-87` rotation calldata check `X33@v2`, and L2+L1 fee estimation).
- Reports secret-free direct `tracing` spans and outcome events with zero durations/timers (verified in `#[cfg(test)]` exclusively via `L0` `ct-test-support` `telemetry-capture/capture` declared in `[dev-dependencies]` / optional `test-support` only, zero production dependency; [telemetry-capture.md](../../agents/standards/testing/tests/telemetry-capture.md)); `[dev-dependencies]` contract-test targets wire real inner concretes (`concrete-hashing-{ct-merkle,blake3-bao}`, `concrete-signature-{ml-dsa-87,secp256k1,p256}`, `concrete-chain-forms-evm`, `concrete-envelope-elgamal-bls12-381-arkworks`, `concrete-proof-schnorr-bls12-381-arkworks`) alongside `clock-port`/`chain-port` `port_substitute`s and `4` coverage-guided fuzz targets (`fuzz/fuzz_targets/{settings,rpc_transport,abi_bindings,archive_decoder}.rs`).
- Privately owns and verifies the complete EVM Solidity `contracts/evm` Foundry counterpart suite: `ParameterSets`, `PairingLib` (`BLS12-381` `EIP-2537`, `BN254` `EIP-196`/`197`), `DeliveryVerifier`, `IdentityAccount` (`ERC-1271` + explicit `IntentNonce` `X33`), `Binding` (mandatory Day-1 `bytes64` `pq_key_commitment` + `ML-DSA-87` rotation calldata guard `X33`), `Registry` (`p == 0` / `$0.00` public-plaintext + public dogfood `LC-03`/`S23`, `FF-04` state-locked `deployment_id`, `LI-01` `contentTerms`, `BS20` `Deployment.locators`), and `Erc721Entitlement` (`R10`/`X19`/`BS36` dynamic unbounded supply, `LC-11` disabled direct transfer/approval + reentrancy guard + zero transition without recorded envelope).
- Counterpart suite also includes `EnvelopeKeys` (`LC-08`), `Locks` (`CAIP-19`), `Escrow` (zero maintainer commitment `PC-02`), `Claims` (dual-signed 11-slot object-hash-bound `CT-CLAIM-VOUCHER-V1` w/ `claimant_key_commitment_64B` + explicit `VoucherNonce` `X33`; `ClaimProofClassIdentifier` `Retired 2027-01-01`), plain `VerifierKeys` (`PC-07`), `P256AttestationVerifier` (`RIP-7212` `LC08`), `AdapterRegistry` (`R-14`), and `[Contract]Mock.sol`, verified via `forge build`, `forge fmt --check`, `forge test`, `Slither`, negative `R-27` suites, `L0` `ct-test-support` & `L1-CT` `chaintorrent-products` generators, deterministic fixtures, and scheduled `orchestrate`-dispatched `run-checks` live port verification ([families.md](../../agents/standards/families.md), [mocks.md](../../agents/standards/testing/mocks.md)).
- Deferred additive seam `D-CHAIN-PORT-UNBOUND-ACCOUNT-VIEW` ([../../research/root-custody-recovery-ux-deferred-requirements.md](../../research/root-custody-recovery-ux-deferred-requirements.md), outside `custody-port` and Milestone `#16a`): until `chain-port` + `adapter-chain-base` implement `AccountBindingLookupOutcome::{Bound(Box<ChainAccountStateView>), Unbound { account_principal: PrincipalId }}` on `ReadAccountAndEnvelopeKeysOutput`, Stage-1 `Base` pre-binding `S4B` fresh-profile `Root` restore stays fail-closed rather than guessing on `InsufficientReachableAgreement` (Stage-2 `TorrentChain` / `Chain_PQ` proves non-existence natively via `L0` `ct-chain-boundary` `CtJmtStateProofPacket { is_inclusion: false }`).

#### adapter-chain-pq/adapter ownership

- **`Retired 2027-01-01` from `ChainTorrent` ownership** (`Row 3 Superseded 2027-01-01`): in-repo `adapter-chain-pq/{settings,service_declaration,error,ct_proof_transport,abi_bindings,b_freeze_importer,adapter}` and private `Hyperion`/Yul-IR PQ Solidity `contracts/pq` (`Chain_PQ` `CometBFT` consensus, 512-bit `QRVM` execution, `0x03`–`0x19` precompiles with `0x01`/`0x07` disabled `LC01`/`BS27`/`BS29`, and `ContentRegistry`/`Entitlement`/`Locks`/`VoucherChannelEscrow` system contracts) are owned externally by sibling `L1-TC` `TorrentChain` (`chain-core`) with zero `L1-CT <-> L1-TC` edge.
- Replaced inside `ChainTorrent` by `L2` `host-platform` `adapter-chain-torrentchain` (see [adapter-chain-torrentchain ownership](#adapter-chain-torrentchain-ownership) below), which consumes `L0` `ct-chain-boundary` (**Handoff 1**: `5 × 64 B = 320 B` `HashCard` / `3 × 64 B = 192 B` `MetaRefV1` `CT-JMT-512` state + Dim 2 `archive_bytes` + `< 4 KiB` `CtJmtStateProofPacket`) and external `L1-TC` **Handoff 2** (`torrentchain-client`, optional co-resident `torrentchaind`, authenticated `chain/v1.x` RPC, and relocated `b_freeze_importer` `LC09`/`S43`/`BS26`/`R11`/`R13`).

#### concrete-sidecar-stage/stage ownership

- Local & upstream imports (`L0` + `L1-CT` only; zero `tracing`/`telemetry-capture`, `idempotency-store-port`, `alloy-*`, `L2`, or `L3` deps): `concrete-sidecar-stage/{settings,declaration,error,wrap_unwrap}`, [boundary-wrappers](#import-boundary-wrappers) (`L0` `ct-boundary-wrappers`), [protocol-products](#import-protocol-products) (`L0` `ct-core-types` 15-slot `HashCardProduct` + `L1-CT` `chaintorrent-products` outside-in 20-slot `BS33` `DeploymentHashCardProduct`), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port), [cipher-port](#import-cipher-port), and [sidecar-stage-port](#import-sidecar-stage-port).
- Implements `ISidecarStagePort` building per-live-set header sidecar objects and validating manifest and sidecar roots strictly before any KEM decapsulation (`CR-06`, `EC-01`).
- Enforces cross-record `L0` `ct-core-types::HashCardProduct` <-> `L1-CT` 20-slot `BS33` `chaintorrent-products::DeploymentHashCardProduct` `(card_id_64B, target_member_index)` slot coherence (`root_64B`, `byte_len`, Slot 7 `PayloadDisclosure`, BEP-52 5-role Slot 9 `ContainerMemberRefV1` `MemberViewerRole`, and Slot 13 `0..=16` `member_overrides` fail-closed `primary_profile` sensitivity inheritance; `BS33`).
- Enforces BEP-52 outer-free (`p == 0`) vs. inner-priced (`p > 0`) `Entitlement` isolation (`R-OUTER-FREE-INNER-PRICED-CONTAINERS`, `LC-03`): free outer preview roles `0x00..=0x03` (`ThumbnailOrCover`, `SampleOrTrailer`, `DegradedOrSubsetPreview`, `Demo`, plus Slot 8 `p == 0` `manifest_object`, committing `PublicPlaintext(plaintext_root_64B)` in `L0`) swarm encrypted inside independent `p == 0` free-grant `DeploymentHashCardProduct`s strictly isolated from separately encrypted, independently entitled `p > 0` `PricedPayload` (`0x04`, `CiphertextOnly`) deployments, refusing cross-deployment key reuse, sidecar sharing, or `Entitlement` bleed.

#### adapter-chain-torrentchain ownership

- Upstream imports: [boundary-wrappers](#import-boundary-wrappers) (`L0` `ct-boundary-wrappers`), [canonical-codec](#import-canonical-codec) (`L0` `ct-canonical-frame` `BS33` only, zero `alloy-*`), [protocol-products](#import-protocol-products) (`L0` `ct-core-types` + `L0` `ct-chain-boundary` **Handoff 1** + `L1-CT` 20-slot `BS33` `chaintorrent-products`), [clock-port](#import-clock-port), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [envelope-port](#import-envelope-port), [proof-port](#import-proof-port), [chain-port](#import-chain-port), and [telemetry-capture](#import-telemetry-capture) (native-host-only `L0` `ct-test-support`, `--exclude ct-test-support` on `wasm32`, `[dev-dependencies]` / `test-support` only).
- Planned `L2` `host-platform` Stage-2 `IChainPort` bridge (held until Phase 3c.3 and external sibling `L1-TC` `TorrentChain` **Handoff 2**, replacing `Retired 2027-01-01` in-repo `adapter-chain-pq` and private `contracts/pq`; `Row 3 Superseded 2027-01-01` externalizes consensus, `QRVM` execution, and PQ system contracts to `TorrentChain`): wraps **Handoff 2** `torrentchain-client` + optional co-resident `torrentchaind` over authenticated local `chain/v1.x` RPC (`HS256` JWT `iat ±60s` rejecting `alg: none` or `0600`/DACL ACL IPC, single-writer nonce coordination, `SYNCING` fail-closed write refusal, and 2-of-3 remote RPC quorum fallback).
- Consumes `L0` `ct-chain-boundary` (**Handoff 1**: `5 × 64 B = 320 B` `HashCard` / `3 × 64 B = 192 B` `MetaRefV1` `CT-JMT-512` state + Dim 2 `archive_bytes` `tx_envelope_root_64B` `E_n` + `< 4 KiB` `CtJmtStateProofPacket` including native `{ is_inclusion: false }` pre-binding `S4B` non-existence proofs, 3D vector fees `[exec_gas, transient_witness_bytes, archive_bytes]`, and `StateSlotQuota` `Q15`), passes `L0` `ct-core-types` and outside-in 20-slot `BS33` `chaintorrent-products::DeploymentHashCardProduct` (`(card_id_64B, target_member_index)`, zero `alloy-*`) natively, and owns the `HARD`-finalized `Base` `B_freeze` snapshot importer (`b_freeze_importer`, `LC09`, `S43`, `BS26`, `R11`, `R13`).

#### concrete-first-finder-stage ownership

- Upstream product & cryptographic/process ports (`L0` + `L1-CT` only; zero `L2`/`L3` deps): [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [idempotency-store-port](#import-idempotency-store-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), and [proof-port](#import-proof-port).
- Upstream ledger, swarm, host & stage ports: [chain-port](#import-chain-port), [transport-port](#import-transport-port), [discovery-port](#import-discovery-port), [seed-host-port](#import-seed-host-port), [cipher-port](#import-cipher-port), [sidecar-stage-port](#import-sidecar-stage-port), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports) (`L1-CT` neutral `cas-port` only), [custody-and-identity-ports](#import-custody-and-identity-ports), [settlement-and-claim-ports](#import-settlement-and-claim-ports), and [consumption-and-delivery-stage-ports](#import-consumption-and-delivery-stage-ports).
- `L1-CT` stage concrete package implementing `first-finder-stage-port` over neutral `u64` streaming Content Objects (`<= 1 MiB` slice / `<= 2 MiB` frame under `ContentByteLimitPolicy`; `"tarball"` & `512 KiB`/`~64 MiB`/`1 GiB` caps `Retired 2027-01-01`), 15-slot `L0` `HashCard` + outside-in 20-slot `BS33` `chaintorrent-products::DeploymentHashCardProduct` (`(card_id_64B, target_member_index)`, zero `alloy-*`, replacing `Retired 2027-01-01` 24-slot `EvmAbiCodec`), and non-blocking `IW-05` Tier 1 pre-backup First Finder admissibility: immediate foreground `CT-MERKLE-512-4K-V1` CAS commit/serve (`FF-02`), durable background KEM setup (`CR-05`), `FF-04` state-locked `deployment_id`, single-use `R_Z`-erased issuance-secret custody, `AES-256-CTR` piece-group encryption with immediate `k_j` zeroization, race-safe escrow registration, persistent seeding, and initial self-grant (`FF-01`–`FF-09`).

#### concrete-consumption-stage and concrete-delivery-stage ownership

- `concrete-consumption-stage` (`L1-CT` non-irreversible read-path concrete implementing `consumption-stage-port`, zero `idempotency-store-port` or `L2`/`L3` deps) product, process & cryptographic imports: [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), [kem-port](#import-kem-port), and [envelope-port](#import-envelope-port).
- `concrete-consumption-stage` ledger, swarm, CAS, custody & stage imports: [chain-port](#import-chain-port), [transport-port](#import-transport-port), [discovery-port](#import-discovery-port), [seed-host-port](#import-seed-host-port), [cipher-port](#import-cipher-port), [sidecar-stage-port](#import-sidecar-stage-port), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports) (`L1-CT` `cas-port` only), [custody-and-identity-ports](#import-custody-and-identity-ports), and [consumption-and-delivery-stage-ports](#import-consumption-and-delivery-stage-ports).
- `concrete-consumption-stage` enforces BEP-52 `p == 0` / `p > 0` `Entitlement` isolation (`p == 0` direct keyless verify-then-stream over `CT-MERKLE-512-4K-V1` with zero chain/custody call vs. `p > 0` 2-of-3 `chain-port/quorum_view` per-attempt authorization within `τ_soft`/`τ_wallet` `XA-06`), invokes `sidecar-stage-port` (`concrete-sidecar-stage` wired at composition roots — zero concrete-to-concrete edge), streams `u64` Content Object decryption (`<= 1 MiB` slice / `<= 2 MiB` frame under `ContentByteLimitPolicy`) into atomic `cas-port` commit, and zeroizes decrypt-capable material at `HARD` (`EC-03`–`EC-08`, `CR-07`).
- `concrete-delivery-stage` (`L1-CT` write-path irreversible concrete implementing `delivery-stage-port` `+ reconcile`, zero `L2`/`L3` deps) product, process & cryptographic imports: [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [idempotency-store-port](#import-idempotency-store-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), and [proof-port](#import-proof-port).
- `concrete-delivery-stage` ledger, custody, settlement & stage imports: [chain-port](#import-chain-port), [custody-and-identity-ports](#import-custody-and-identity-ports), [settlement-and-claim-ports](#import-settlement-and-claim-ports), and [consumption-and-delivery-stage-ports](#import-consumption-and-delivery-stage-ports).
- `concrete-delivery-stage` enforces `IW-05` Tier 2 `BackupStatus::Verified` gating before irreversible paid `p > 0` fulfillment and executes `CD-01` mint delivery, `CD-02` chainable resale delivery, `CD-04` archive `E_n` pickup, `CD-05`/`CD-08` asset-scope holder-assisted grant authorship (refusing entitlement-scope authorship while preserving `L1-CT` `Project` capability seam `PCN-LATER-PRIVATE-GIT-PROJECTS` for deferred [private-projects.md](../features/private-projects.md)), and `CD-06` claim-lineage delivery.

#### concrete-publish-stage ownership

- Upstream product, process & cryptographic ports (`L0` + `L1-CT` only; zero `L2`/`L3` deps): [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), and [proof-port](#import-proof-port).
- Upstream ledger, swarm, host & stage ports: [chain-port](#import-chain-port), [transport-port](#import-transport-port), [seed-host-port](#import-seed-host-port), [cipher-port](#import-cipher-port), [sidecar-stage-port](#import-sidecar-stage-port), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports) (`L1-CT` `cas-port` only), [custody-and-identity-ports](#import-custody-and-identity-ports), [settlement-and-claim-ports](#import-settlement-and-claim-ports), and [resolution-install-and-publish-stage-ports](#import-resolution-install-and-publish-stage-ports) (`L1-CT` `publish-stage-port` only; `L3` `publisher-proof-port` pre-verified upstream before calling `L1-CT` publish).
- `L1-CT` stage concrete package implementing `publish-stage-port`: `IW-05` Tier 2 `BackupStatus::Verified` gate for nonzero/`p > 0` or paid publishing, `KMAC256` explicit-publisher key hierarchy (`CR-05`), 15-slot `L0` `HashCard` (`1..=4,096` members, opaque 9-slot `MetaRefV1` validated at `L3` intake) + outside-in 20-slot `BS33` `chaintorrent-products::DeploymentHashCardProduct` (`(card_id_64B, target_member_index)`, zero `alloy-*`), dynamic post-registration unbounded entitlement supply (`R10`), mandatory `LI-01` `ContentTermsProduct`, `p == 0` / `$0.00` public-plaintext `Base` guard (`LC-03`) vs. Stage-2 external `L1-TC` `TorrentChain` paid `p > 0` catalogs, Day-1 `bytes64` `pq_key_commitment`, and swarm-native closure bootstrap (`FF-09`, `PC-01`–`PC-03`).

#### concrete-claim-stage ownership

- Upstream product, process & cryptographic ports (`L0` + `L1-CT` only; zero `L2`/`L3` deps): [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [idempotency-store-port](#import-idempotency-store-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), and [proof-port](#import-proof-port).
- Upstream ledger, swarm, host & stage ports: [chain-port](#import-chain-port), [transport-port](#import-transport-port), [seed-host-port](#import-seed-host-port), [sidecar-stage-port](#import-sidecar-stage-port), [custody-and-identity-ports](#import-custody-and-identity-ports), [settlement-and-claim-ports](#import-settlement-and-claim-ports), and [resolution-install-and-publish-stage-ports](#import-resolution-install-and-publish-stage-ports) (`L1-CT` `claim-stage-port` only).
- `L1-CT` stage concrete package implementing `claim-stage-port`: `IW-05` Tier 2 `BackupStatus::Verified` gate before escrow claim submission, First-Finder-independent 11-slot object-hash-bound `L0` `CT-CLAIM-VOUCHER-V1` `ClaimVoucher` escrow claim (`ClaimSubjectKind { ContentObjectRoot64, HashCardId64 }`, `1..=64` sorted `subject_hashes_64B`, `claimant_key_commitment_64B`, explicit `voucher_nonce` `X33`, verified against plain `VerifierKeys`; `ClaimProofClassIdentifier` `Retired 2027-01-01`), claimant parameter-set registration, sidecar addition without re-encryption, optional encrypted issuance-secret handover, and voluntary credential replacement (`PC-03`–`PC-07`, `CD-06`, `LC-09`).

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_found["foundation-and-core-primitives.md (wrappers, codecs, products, test-support telemetry-capture, lattice, pairing & hash-to-scalar capabilities)"]
        u_proc["process-and-custody-ports.md (entropy, clock, idempotency-store, at-rest-cipher ports)"]
        u_cryp["cryptographic-delivery-families.md (hashing, kdf, signature, chain-forms, kem, envelope, proof ports)"]
        u_ledg["ledger-and-swarm-ports.md (chain, transport, discovery, seed-host ports)"]
        u_hostp["host-and-stage-ports.md + 5 split CAS/custody/settlement/stage port peers"]
    end

    subgraph chain_sidecar["L1-CT Base, Planned L2 TorrentChain & Retired 2027-01-01 Chain_PQ Adapters + L1-CT Sidecar Concrete"]
        direction TB
        cb_s["adapter-chain-base/settings"] --> cb_sd["adapter-chain-base/service_declaration"] --> cb_e["adapter-chain-base/error"] --> cb_rpc["adapter-chain-base/rpc_transport"] --> cb_arc["adapter-chain-base/archive_decoder"] --> cb_a["adapter-chain-base/adapter (+ private contracts/evm)"]
        cb_e --> cb_abi["adapter-chain-base/abi_bindings (ct-canonical-codec-evm + 20-slot BS33)"] --> cb_arc
        cpq_s["adapter-chain-pq/settings (Retired 2027-01-01)"] --> cpq_sd["adapter-chain-pq/service_declaration (Retired 2027-01-01)"] --> cpq_e["adapter-chain-pq/error (Retired 2027-01-01)"] --> cpq_ct["adapter-chain-pq/ct_proof_transport (Retired 2027-01-01)"] --> cpq_bf["adapter-chain-pq/b_freeze_importer (Retired 2027-01-01)"] --> cpq_a["adapter-chain-pq/adapter (+ contracts/pq; Retired 2027-01-01)"]
        cpq_e --> cpq_abi["adapter-chain-pq/abi_bindings (Retired 2027-01-01)"] --> cpq_bf
        ctc_pkg["adapter-chain-torrentchain (L2 Handoff 1 + L1-TC Handoff 2 + b_freeze_importer; replaces Retired 2027-01-01 adapter-chain-pq)"]
        sc_s["concrete-sidecar-stage/settings"] --> sc_d["concrete-sidecar-stage/declaration"] --> sc_e["concrete-sidecar-stage/error"] --> sc_w["concrete-sidecar-stage/wrap_unwrap (+ bench.rs)"] --> sc_st["concrete-sidecar-stage/stage (card_id_64B/target_member_index + BEP-52 p==0/p>0 isolation)"]
    end

    subgraph host_cust_pkgs["L1-CT Pairing, Wallet/Escrow-Identity, Settlement & L3 Publisher-Proof Clusters"]
        direction TB
        ha_pair["concrete-q17g-pairing-stage (L1-CT; 0 concrete-to-concrete edge)"]
        ha_wal_id["adapter-wallet-* & concrete-identity-escrow (L1-CT)"]
        ha_pay_sub["adapter-payment-* & adapter-submission-self-funded (L1-CT)"]
        ha_clm["adapter-claim-verifier-attestor (L1-CT) & adapter-publisher-proof-* (L3)"]
    end

    subgraph stage_concs["L1-CT Consumption & Write-Path Application Plan-Stage Concrete Clusters"]
        direction TB
        stc_cons["concrete-consumption-stage (L1-CT; 0 concrete-to-concrete edge)"]
        stc_del["concrete-delivery-stage (L1-CT)"]
        stc_ff["concrete-first-finder-stage (L1-CT)"]
        stc_pub["concrete-publish-stage (L1-CT)"]
        stc_clm["concrete-claim-stage (L1-CT)"]
    end

    u_found --> chain_sidecar
    u_proc --> chain_sidecar
    u_cryp --> chain_sidecar
    u_ledg --> chain_sidecar
    u_hostp --> sc_s
    u_found --> host_cust_pkgs
    u_proc --> host_cust_pkgs
    u_cryp --> host_cust_pkgs
    u_ledg --> host_cust_pkgs
    u_hostp --> host_cust_pkgs
    u_found --> stage_concs
    u_proc --> stage_concs
    u_cryp --> stage_concs
    u_ledg --> stage_concs
    u_hostp --> stage_concs

    subgraph downstream["Downstream Peer Consumers (Composition Roots Only)"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    cb_a --> d_wf
    ctc_pkg --> d_wf
    sc_st --> d_wf
    host_cust_pkgs --> d_wf
    stage_concs --> d_wf
    cb_a --> d_shells
    ctc_pkg --> d_shells
    sc_st --> d_shells
    host_cust_pkgs --> d_shells
    stage_concs --> d_shells
```

---

## Outbound Peer Connections

### Export: chain-and-settlement-adapters
- **Producers:** `adapter-chain-base` (`L1-CT`, with private EVM Solidity `contracts/evm` suite), `adapter-chain-torrentchain` (`L2` `host-platform` Stage-2 `TorrentChain` bridge over `L0` `ct-chain-boundary` **Handoff 1** + external `L1-TC` **Handoff 2** `torrentchain-client`/optional `torrentchaind`/`chain/v1.x` RPC + `b_freeze_importer`, replacing `Retired 2027-01-01` in-repo `adapter-chain-pq` and private `contracts/pq`; consumed by `L2` roots and `L4` `services/relayer-chain-pq`), `adapter-payment-{native,contract-asset}` (`L1-CT`), `adapter-submission-self-funded` (`L1-CT`), `adapter-publisher-proof-{provenance,maintainer-oauth}` (`L3` only, consumed by `L3` `services/package-claim-verifier`), `adapter-claim-verifier-attestor` (`L1-CT`)
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: chain-and-settlement-adapters](./workflows-and-composition.md#import-chain-and-settlement-adapters)
  - [shells-services-and-release.md — Import: chain-and-settlement-adapters](./shells-services-and-release.md#import-chain-and-settlement-adapters)

### Export: host-cas-and-custody-adapters
- **Producers:** `concrete-q17g-pairing-stage`, `adapter-wallet-{eip1193,walletconnect}`, `concrete-identity-escrow`
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: host-cas-and-custody-adapters](./workflows-and-composition.md#import-host-cas-and-custody-adapters)
  - [shells-services-and-release.md — Import: host-cas-and-custody-adapters](./shells-services-and-release.md#import-host-cas-and-custody-adapters)

### Export: application-stage-concretes
- **Producers:** `concrete-sidecar-stage`, `concrete-consumption-stage`, `concrete-delivery-stage`, `concrete-first-finder-stage`, `concrete-publish-stage`, `concrete-claim-stage`
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: application-stage-concretes](./workflows-and-composition.md#import-application-stage-concretes)
  - [shells-services-and-release.md — Import: application-stage-concretes](./shells-services-and-release.md#import-application-stage-concretes)

---

## Threshold Splits

- **Cluster split threshold:** Multi-package adapter/concrete clusters split into one atomic package per member (`settings` → `declaration` or `service_declaration` → `error` → `adapter` or `concrete`, one primary function per flat node folder and `< 600` lines per file per [standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md) and [file-length.md](../../agents/process/proof/file-length.md)) when `refine` expands them.
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Story-1 `concrete-install-stage`, `concrete-identity-stage`, and `concrete-resolution-stage` split out to [onboarding-identity-and-resolution-stage-concretes.md](./onboarding-identity-and-resolution-stage-concretes.md) on refinement to keep this file below the `~450`-line / `~40`-node triggers. Whenever further `refine` or `planning-correction` passes push this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges, split along ranked-layer and zero-edge parallel implementation seams into:
  - `chain-and-settlement-adapters.md` (`L1-CT` `adapter-chain-base`, `L2` `adapter-chain-torrentchain` replacing `Retired 2027-01-01` `adapter-chain-pq`, `L1-CT` `adapter-payment-*`, `adapter-submission-self-funded`, `adapter-claim-verifier-attestor`, and `L3` `adapter-publisher-proof-*`);
  - `custody-and-identity-adapters.md` (`L1-CT` `concrete-q17g-pairing-stage`, `adapter-wallet-*`, `concrete-identity-escrow`); and
  - `application-stage-concretes.md` (`L1-CT` `concrete-{sidecar,consumption,delivery,first-finder,publish,claim}-stage`).
