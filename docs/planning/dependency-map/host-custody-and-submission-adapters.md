# Dependency Subgroup: Chain, Host, Custody, Settlement & Application-Stage Adapters and Concretes

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Adapter and concrete packages implementing `chain-port` across Stage-1 `adapter-chain-base` (privately owning EVM Solidity `contracts/evm` on `$0.00` public-plaintext `Base` + public dogfood `LC-03`/`S23` with Day-1 `bytes64` `pq_key_commitment` `X33`) and Stage-2 `adapter-chain-pq` (privately owning `Hyperion` PQ Solidity `contracts/pq`, `< 4 KiB` `CT-JMT-512` `ct_proof_transport`, and `HARD` `B_freeze` snapshot importer `LC09`/`S43`/`R11`/`R13` targeting first-party `Chain_PQ`).
Also covers separated non-irreversible `concrete-sidecar-stage` (`bench.rs`) and the remaining unrefined adapters and concretes implementing the pairing, wallet/escrow-identity, settlement/claim, and application-stage ports across [host-and-stage-ports.md](./host-and-stage-ports.md) through [resolution-install-and-publish-stage-ports.md](./resolution-install-and-publish-stage-ports.md).
The `22` refined host, IPC, keystore, firewall, lifecycle, artifact-verifier, redirect, CAS, package-host, and upstream ingest adapters live in [platform-boundary-adapters.md](./platform-boundary-adapters.md), [host-lifecycle-keystore-and-firewall-adapters.md](./host-lifecycle-keystore-and-firewall-adapters.md), and [cas-package-ingest-and-redirect-adapters.md](./cas-package-ingest-and-redirect-adapters.md), and the `4` refined Story-1 core custody, publisher-authority identity, and sponsored submission packages live in [core-custody-identity-and-sponsored-submission-adapters.md](./core-custody-identity-and-sponsored-submission-adapters.md).
`adapter-chain-base`, `adapter-chain-pq`, and `concrete-sidecar-stage` are mapped at flat `<package>/<folder>` **source-unit** resolution, while remaining clusters expand under `refine` with zero production sibling-concrete edges (`[dev-dependencies]` test targets wiring declared inner concretes) and composition-root-only production imports.

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers)
- **Consumed by:** All adapter and concrete packages in this subgroup

### Import: canonical-codec
- **Upstream source:** [foundation-and-core-primitives.md — Export: canonical-codec](./foundation-and-core-primitives.md#export-canonical-codec)
- **Consumed by:** `adapter-chain-base`, `adapter-chain-pq`, `adapter-submission-self-funded`, `adapter-claim-verifier-attestor`

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products)
- **Consumed by:** All adapter and concrete packages in this subgroup

### Import: telemetry-capture
- **Upstream source:** [foundation-and-core-primitives.md — Export: telemetry-capture](./foundation-and-core-primitives.md#export-telemetry-capture)
- **Consumed by (`dev-dependencies` / `test-support` only):** `adapter-chain-base/adapter`, `adapter-chain-pq/adapter`, and all unrefined adapter clusters in this subgroup whose tests capture required instrumentation

### Import: lattice-capability
- **Upstream source:** [foundation-and-core-primitives.md — Export: lattice-capability](./foundation-and-core-primitives.md#export-lattice-capability)
- **Consumed by:** `adapter-chain-pq` (`Chain_PQ` `0x09`/`0x0A` and conjunctive `0x10`–`0x19` precompile verifier codecs and parity checks)

### Import: pairing-capability
- **Upstream source:** [foundation-and-core-primitives.md — Export: pairing-capability](./foundation-and-core-primitives.md#export-pairing-capability)
- **Consumed by:** `adapter-chain-base` (`Base` EVM pairing precompile encodings) and `adapter-chain-pq` (conjunctive-only `0x10`–`0x19` `Alternative D` pairing precompile encodings `BS29`, `S32`)

### Import: hash-to-scalar-capability
- **Upstream source:** [foundation-and-core-primitives.md — Export: hash-to-scalar-capability](./foundation-and-core-primitives.md#export-hash-to-scalar-capability)
- **Consumed by:** `adapter-chain-pq` (`cshake256_scalar` wide reduction for `Chain_PQ` `Alternative D` `S32`)

### Import: entropy-port
- **Upstream source:** [process-and-custody-ports.md — Export: entropy-port](./process-and-custody-ports.md#export-entropy-port)
- **Consumed by:** `concrete-q17g-pairing-stage`, `concrete-identity-stage`, `concrete-first-finder-stage`, `concrete-delivery-stage`, `concrete-install-stage`, `concrete-claim-stage`

### Import: clock-port
- **Upstream source:** [process-and-custody-ports.md — Export: clock-port](./process-and-custody-ports.md#export-clock-port)
- **Consumed by:** `adapter-chain-base`, `adapter-chain-pq`, `adapter-submission-self-funded`, `adapter-claim-verifier-attestor`, `concrete-consumption-stage`, `concrete-resolution-stage`

### Import: filesystem-port
- **Upstream source:** [process-and-custody-ports.md — Export: filesystem-port](./process-and-custody-ports.md#export-filesystem-port)
- **Consumed by:** `concrete-install-stage`

### Import: idempotency-store-port
- **Upstream source:** [process-and-custody-ports.md — Export: idempotency-store-port](./process-and-custody-ports.md#export-idempotency-store-port)
- **Consumed by:** `adapter-payment-*`, `adapter-submission-self-funded`, and write-path irreversible `concrete-{delivery,identity,first-finder,resolution,install,publish,claim}-stage` (zero `idempotency-store-port` dep on `concrete-q17g-pairing-stage`, `concrete-sidecar-stage`, or `concrete-consumption-stage`)

### Import: at-rest-cipher-port
- **Upstream source:** [process-and-custody-ports.md — Export: at-rest-cipher-port](./process-and-custody-ports.md#export-at-rest-cipher-port)
- **Consumed by:** `concrete-q17g-pairing-stage`, `concrete-identity-stage`, `concrete-first-finder-stage`, `concrete-delivery-stage`, `concrete-install-stage`, `concrete-publish-stage`, `concrete-claim-stage`

### Import: hashing-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: hashing-port](./cryptographic-delivery-families.md#export-hashing-port)
- **Consumed by:** `adapter-chain-base`, `adapter-chain-pq`, `concrete-sidecar-stage`, `concrete-identity-escrow`, `adapter-claim-verifier-attestor`, `concrete-consumption-stage`, `concrete-identity-stage`, `concrete-first-finder-stage`, `concrete-resolution-stage`, `concrete-install-stage`, `concrete-publish-stage`, `concrete-claim-stage`

### Import: kdf-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: kdf-port](./cryptographic-delivery-families.md#export-kdf-port)
- **Consumed by:** `concrete-sidecar-stage`, `concrete-identity-stage`, `concrete-install-stage`, `concrete-publish-stage`, `concrete-claim-stage`

### Import: signature-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: signature-port](./cryptographic-delivery-families.md#export-signature-port)
- **Consumed by:** `adapter-chain-base`, `adapter-chain-pq`, `adapter-wallet-*`, `concrete-identity-escrow`, `adapter-submission-self-funded`, `adapter-claim-verifier-attestor`, `concrete-consumption-stage`, `concrete-delivery-stage`, `concrete-identity-stage`, `concrete-first-finder-stage`, `concrete-install-stage`, `concrete-publish-stage`, `concrete-claim-stage`

### Import: chain-forms-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: chain-forms-port](./cryptographic-delivery-families.md#export-chain-forms-port)
- **Consumed by:** `adapter-chain-base`, `adapter-chain-pq`, `concrete-identity-escrow`, `adapter-submission-self-funded`, `concrete-delivery-stage`, `concrete-identity-stage`, `concrete-first-finder-stage`, `concrete-resolution-stage`, `concrete-install-stage`, `concrete-publish-stage`, `concrete-claim-stage`

### Import: kem-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: kem-port](./cryptographic-delivery-families.md#export-kem-port)
- **Consumed by:** `concrete-sidecar-stage`, `concrete-consumption-stage`, `concrete-delivery-stage`, `concrete-first-finder-stage`, `concrete-publish-stage`, `concrete-claim-stage`

### Import: envelope-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: envelope-port](./cryptographic-delivery-families.md#export-envelope-port)
- **Consumed by:** `adapter-chain-base`, `adapter-chain-pq`, `concrete-q17g-pairing-stage`, `concrete-consumption-stage`, `concrete-delivery-stage`, `concrete-identity-stage`, `concrete-first-finder-stage`, `concrete-install-stage`, `concrete-publish-stage`, `concrete-claim-stage`

### Import: proof-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: proof-port](./cryptographic-delivery-families.md#export-proof-port)
- **Consumed by:** `adapter-chain-base`, `adapter-chain-pq`, `concrete-delivery-stage`, `concrete-first-finder-stage`, `concrete-publish-stage`, `concrete-claim-stage`

### Import: chain-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: chain-port](./ledger-and-swarm-ports.md#export-chain-port)
- **Consumed by:** `adapter-chain-base`, `adapter-chain-pq`, `concrete-identity-escrow`, `adapter-payment-*`, `adapter-submission-self-funded`, `concrete-consumption-stage`, `concrete-delivery-stage`, `concrete-identity-stage`, `concrete-first-finder-stage`, `concrete-resolution-stage`, `concrete-install-stage`, `concrete-publish-stage`, `concrete-claim-stage`

### Import: storage-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: storage-port](./ledger-and-swarm-ports.md#export-storage-port)
- **Consumed by:** `concrete-resolution-stage`, `concrete-install-stage`

### Import: transport-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: transport-port](./ledger-and-swarm-ports.md#export-transport-port)
- **Consumed by:** `concrete-consumption-stage`, `concrete-first-finder-stage`, `concrete-resolution-stage`, `concrete-install-stage`, `concrete-publish-stage`, `concrete-claim-stage`

### Import: discovery-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: discovery-port](./ledger-and-swarm-ports.md#export-discovery-port)
- **Consumed by:** `concrete-consumption-stage`, `concrete-first-finder-stage`, `concrete-resolution-stage`, `concrete-install-stage`

### Import: seed-host-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: seed-host-port](./ledger-and-swarm-ports.md#export-seed-host-port)
- **Consumed by:** `concrete-consumption-stage`, `concrete-first-finder-stage`, `concrete-resolution-stage`, `concrete-install-stage`, `concrete-publish-stage`, `concrete-claim-stage`

### Import: cipher-port
- **Upstream source:** [host-and-stage-ports.md — Export: cipher-port](./host-and-stage-ports.md#export-cipher-port)
- **Consumed by:** `concrete-sidecar-stage`, `concrete-consumption-stage`, `concrete-first-finder-stage`, `concrete-publish-stage`

### Import: sidecar-stage-port
- **Upstream source:** [host-and-stage-ports.md — Export: sidecar-stage-port](./host-and-stage-ports.md#export-sidecar-stage-port)
- **Consumed by:** `concrete-sidecar-stage`, `concrete-consumption-stage` (`concrete-sidecar-stage` wired behind `sidecar-stage-port` at composition roots — zero concrete-to-concrete edge), `concrete-first-finder-stage`, `concrete-publish-stage`, `concrete-claim-stage`

### Import: platform-boundary-ports
- **Upstream source:** [host-and-stage-ports.md — Export: platform-boundary-ports](./host-and-stage-ports.md#export-platform-boundary-ports)
- **Consumed by:** `concrete-install-stage`

### Import: host-service-and-redirect-ports
- **Upstream source:** [host-service-and-redirect-ports.md — Export: host-service-and-redirect-ports](./host-service-and-redirect-ports.md#export-host-service-and-redirect-ports)
- **Consumed by:** `concrete-install-stage`

### Import: cas-package-and-ingest-ports
- **Upstream source:** [cas-package-and-ingest-ports.md — Export: cas-package-and-ingest-ports](./cas-package-and-ingest-ports.md#export-cas-package-and-ingest-ports)
- **Consumed by:** `adapter-publisher-proof-*`, `concrete-consumption-stage`, `concrete-first-finder-stage`, `concrete-resolution-stage`, `concrete-install-stage`, `concrete-publish-stage`

### Import: custody-and-identity-ports
- **Upstream source:** [custody-and-identity-ports.md — Export: custody-and-identity-ports](./custody-and-identity-ports.md#export-custody-and-identity-ports)
- **Consumed by:** `concrete-q17g-pairing-stage`, `adapter-wallet-*`, `concrete-identity-escrow`, `concrete-consumption-stage`, `concrete-delivery-stage`, `concrete-identity-stage`, `concrete-first-finder-stage`, `concrete-resolution-stage`, `concrete-install-stage`, `concrete-publish-stage`, `concrete-claim-stage`

### Import: settlement-and-claim-ports
- **Upstream source:** [settlement-and-claim-ports.md — Export: settlement-and-claim-ports](./settlement-and-claim-ports.md#export-settlement-and-claim-ports)
- **Consumed by:** `adapter-payment-*`, `adapter-submission-self-funded`, `adapter-publisher-proof-*`, `adapter-claim-verifier-attestor`, `concrete-delivery-stage`, `concrete-identity-stage`, `concrete-first-finder-stage`, `concrete-resolution-stage`, `concrete-install-stage`, `concrete-publish-stage`, `concrete-claim-stage`

### Import: consumption-and-delivery-stage-ports
- **Upstream source:** [consumption-and-delivery-stage-ports.md — Export: consumption-and-delivery-stage-ports](./consumption-and-delivery-stage-ports.md#export-consumption-and-delivery-stage-ports)
- **Consumed by:** `concrete-consumption-stage`, `concrete-delivery-stage`, `concrete-identity-stage`, `concrete-first-finder-stage`

### Import: resolution-install-and-publish-stage-ports
- **Upstream source:** [resolution-install-and-publish-stage-ports.md — Export: resolution-install-and-publish-stage-ports](./resolution-install-and-publish-stage-ports.md#export-resolution-install-and-publish-stage-ports)
- **Consumed by:** `concrete-resolution-stage`, `concrete-install-stage`, `concrete-publish-stage`, `concrete-claim-stage`

---

## Components

| Source unit / Package cluster | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `adapter-chain-base/settings` | Adapter: `Base` RPC/archive `0-RTT`-rejecting `XA-11@v2` TLS 1.3 endpoint list, `20 B` `Registry`/`AdapterRegistry` addresses, gas-oracle, call-deadline, and `XA-10@v3` backoff settings admission (`+ fuzz/fuzz_targets/settings.rs`) | [protocol-products](#import-protocol-products), [chain-forms-port](#import-chain-forms-port), [chain-port](#import-chain-port) | XA-01@v2, LC-03, XA-10@v3, XA-11@v2, R-14 bounded `Base` settings admission |
| `adapter-chain-base/service_declaration` | Adapter: pre-fold read-only capability-session reader probing chain ID, `Registry`, `AdapterRegistry` (`R-14`), `$0.00`/dogfood (`LC-03`/`S23`), `FF-04`, `R10`, `LC-11`, `RIP-7212` `LC08`, & Day-1 `ML-DSA-87` `pq_key_commitment` (`X33@v2`), raising `ServiceDeclarationRefusal` on failure | `adapter-chain-base/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [chain-forms-port](#import-chain-forms-port), [chain-port](#import-chain-port) | IC-05, LC-01, LC-03, FF-04, LI-01, R10, LC-11, LC08, S23, R-14, X33@v2, XA-04, XA-11@v2 pre-fold `Base` service-declaration read without side effects |
| `adapter-chain-base/error` | Adapter: thread-safe uniquely owned `BaseChainError` confining `alloy` and `rustls` transport handles locally, preserving inner port errors unchanged with unconsumed single-use recovery | `adapter-chain-base/settings`, `adapter-chain-base/service_declaration`, [clock-port](#import-clock-port), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), [envelope-port](#import-envelope-port), [proof-port](#import-proof-port), [chain-port](#import-chain-port) | XA-04, XA-10@v3, XA-11@v2 owned thread-safe `Base` adapter error |
| `adapter-chain-base/rpc_transport` | Adapter (`pub(crate)`): private `alloy` `2.5.0` JSON-RPC client over `0-RTT`-rejecting `XA-11@v2` `rustls` `RFC 10024` `0x11ED`/`0x11EC` TLS 1.3 and `XA-10@v3` bounded exponential backoff via split `clock-port/call` (`+ fuzz/fuzz_targets/rpc_transport.rs`) | `adapter-chain-base/settings`, `adapter-chain-base/error`, [protocol-products](#import-protocol-products), [clock-port](#import-clock-port) | XA-01@v2, XA-06@v3, XA-10@v3, XA-11@v2 PQ/hybrid TLS 1.3 and bounded-backoff `Base` RPC client |
| `adapter-chain-base/abi_bindings` | Adapter (`pub(crate)`): private `alloy` bindings over `canonical-codec/evm_abi` and pairing-precompile codecs over `adapter-chain-base`'s privately owned EVM Solidity `contracts/evm` counterpart suite (`+ fuzz/fuzz_targets/abi_bindings.rs`) | `adapter-chain-base/error`, [canonical-codec](#import-canonical-codec), [protocol-products](#import-protocol-products), [pairing-capability](#import-pairing-capability), [chain-forms-port](#import-chain-forms-port) | XA-01@v2, CR-09@v4, LC-01, LC-03, FF-04, R10, LC-11, CD-03, LI-01, LC08, R-14, S23, BS20, BS36 private EVM ABI and counterpart encapsulation |
| `adapter-chain-base/archive_decoder` | Adapter (`pub(crate)`): archive transaction calldata and event-log `E_n` envelope recovery (`CD-04`), `ML-DSA-87` `pq_key_commitment` rotation calldata self-signature check (`0` `secp256k1` authority `X33@v2`), and `HARD` `B_freeze`-ready export check (`+ fuzz/fuzz_targets/archive_decoder.rs`) | `adapter-chain-base/error`, `adapter-chain-base/rpc_transport`, `adapter-chain-base/abi_bindings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [signature-port](#import-signature-port), [envelope-port](#import-envelope-port) | XA-01@v2, LC-01, CD-04, CR-03@v4, CR-04@v3, X33@v2 archive envelope recovery and `ML-DSA-87` rotation calldata check |
| `adapter-chain-base/adapter` | See [adapter-chain-base/adapter ownership](#adapter-chain-baseadapter-ownership) below | `adapter-chain-base/{settings,service_declaration,error,rpc_transport,abi_bindings,archive_decoder}` and upstream imports in [adapter-chain-base/adapter ownership](#adapter-chain-baseadapter-ownership) | IC-05, CR-02@v4, CR-03@v4, CR-04@v3, CR-08, CR-09@v4, CR-11@v3, LC-01 to LC-13, LC-13@v4, FF-04, R10, CD-03, CD-04, PC-02, PC-03, PC-07, LI-01, XA-04, XA-06@v3, XA-10@v3, XA-11@v2, LC08, S23, BS20, BS36, R-14, X33@v2, E93, RO-04, RO-05, AS-13 `Base` chain port and private `contracts/evm` conformance |
| `adapter-chain-pq/settings` | Adapter: `Chain_PQ` RPC/archive `0-RTT`-rejecting `XA-11` TLS 1.3 endpoint list, `64 B` contract addresses (`LC04`), 3D vector-fee/quota bounds, and backoff settings admission | [protocol-products](#import-protocol-products), [chain-forms-port](#import-chain-forms-port), [chain-port](#import-chain-port) | LC04, XA-10, XA-11, BS22 bounded `Chain_PQ` settings admission |
| `adapter-chain-pq/service_declaration` | Adapter: pre-fold read-only service-declaration reader opening only a `Chain_PQ` chain-id/registry/`0x03`–`0x19` capability read session (`0x01`/`0x07` disabled `BS29`) and raising `ServiceDeclarationRefusal` on failure | `adapter-chain-pq/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [chain-forms-port](#import-chain-forms-port), [chain-port](#import-chain-port) | IC-05, BS29 pre-fold `Chain_PQ` service-declaration read without side effects |
| `adapter-chain-pq/error` | Adapter: thread-safe `PqChainError` confining `Chain_PQ` RPC and `rustls` transport handles locally | `adapter-chain-pq/settings`, `adapter-chain-pq/service_declaration`, [clock-port](#import-clock-port), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), [envelope-port](#import-envelope-port), [proof-port](#import-proof-port), [chain-port](#import-chain-port) | XA-04, XA-10, XA-11 owned thread-safe `Chain_PQ` adapter error |
| `adapter-chain-pq/ct_proof_transport` | Adapter (`pub(crate)`): `< 4 KiB` `CT-JMT-512` `ct_getProof`, `receipts_root_64B`, and permanent `tx_envelope_root_64B` `E_n` archive client over `0-RTT`-rejecting `XA-11` TLS 1.3 + `XA-10` backoff | `adapter-chain-pq/settings`, `adapter-chain-pq/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [hashing-port](#import-hashing-port) | LC-06, CD-04, XA-10, XA-11, BS08, BS23, BS30 `< 4 KiB` `CT-JMT-512` proof transport |
| `adapter-chain-pq/abi_bindings` | Adapter (`pub(crate)`): private 512-bit `QRVM` bindings and `0x09`/`0x0A` + conjunctive `0x10`–`0x19` precompile codecs over `adapter-chain-pq`'s privately owned `Hyperion` PQ Solidity `contracts/pq` suite | `adapter-chain-pq/error`, [canonical-codec](#import-canonical-codec), [protocol-products](#import-protocol-products), [lattice-capability](#import-lattice-capability), [pairing-capability](#import-pairing-capability), [hash-to-scalar-capability](#import-hash-to-scalar-capability), [chain-forms-port](#import-chain-forms-port) | CR-09, LC-01 to LC-13, FF-04, R10, LC04, LC07, BS29, BS33, S32 private `contracts/pq` ABI encapsulation |
| `adapter-chain-pq/b_freeze_importer` | Adapter (`pub(crate)`): canonical `HARD`-finalized `Base` `B_freeze` snapshot importer (`LC09`, `S43`, `R11`, `R13`) verifying embedded `ML-DSA-87` commitments (`0` `secp256k1` authority `X33`), preserving offline holders, auto-refunding active undelivered `Base` `T2` locks, and requiring zero swarm ciphertext re-encryption | `adapter-chain-pq/error`, `adapter-chain-pq/ct_proof_transport`, `adapter-chain-pq/abi_bindings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), [envelope-port](#import-envelope-port) | LC09, S43, BS26, R11, R13, X33 `HARD` `B_freeze` snapshot genesis import |
| `adapter-chain-pq/adapter` | See [adapter-chain-pq/adapter ownership](#adapter-chain-pqadapter-ownership) below | `adapter-chain-pq/{settings,service_declaration,error,ct_proof_transport,abi_bindings,b_freeze_importer}` and upstream imports in [adapter-chain-pq/adapter ownership](#adapter-chain-pqadapter-ownership) | CR-09, LC-01 to LC-13, FF-04, R10, R11, R13, LC01, LC04, LC07 to LC09, S23, S32, S40, S43, S45, BS08, BS19 to BS39, X33 `Chain_PQ` port and private `contracts/pq` conformance |
| `concrete-sidecar-stage/settings` | Concrete: zero-setting admission refusing extra configuration keys | [sidecar-stage-port](#import-sidecar-stage-port) | CR-06 strict zero-setting configuration refusal on extra settings |
| `concrete-sidecar-stage/declaration` | Concrete: static `SidecarStageDeclaration` fixing inner `kdf-port`, `kem-port`, `hashing-port`, and `cipher-port` calls | `concrete-sidecar-stage/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port), [cipher-port](#import-cipher-port), [sidecar-stage-port](#import-sidecar-stage-port) | CR-06, CR-11 sidecar stage declaration |
| `concrete-sidecar-stage/error` | Concrete: `SidecarConcreteError` carrying inner `KdfError`, `KemError`, `HashingError`, and `CipherError` unchanged with single-use key recovery | `concrete-sidecar-stage/declaration`, [boundary-wrappers](#import-boundary-wrappers), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port), [cipher-port](#import-cipher-port), [sidecar-stage-port](#import-sidecar-stage-port) | CR-06, EC-01 pre-decapsulation refusal and single-use key recovery |
| `concrete-sidecar-stage/wrap_unwrap` | Concrete (`pub(crate)`): `KMAC256` / classical `BLAKE3` wrapping-key derivation and XOR piece-group key wrap/unwrap; declares `criterion` `bench.rs` | `concrete-sidecar-stage/declaration`, `concrete-sidecar-stage/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port), [sidecar-stage-port](#import-sidecar-stage-port) | CR-08, CR-11 cross-set piece-group key wrap/unwrap and microbenchmark |
| `concrete-sidecar-stage/stage` | Concrete: `ISidecarStagePort` implementation building per-live-set sidecar objects and validating manifest/sidecar roots before any decapsulation | `concrete-sidecar-stage/settings`, `concrete-sidecar-stage/declaration`, `concrete-sidecar-stage/error`, `concrete-sidecar-stage/wrap_unwrap`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port), [cipher-port](#import-cipher-port), [sidecar-stage-port](#import-sidecar-stage-port) | CR-06, EC-01 per-set header sidecar build and validation ordering |
| `concrete-q17g-pairing-stage` (concrete package) | Separated non-irreversible stage concrete implementing `pairing-stage-port` (zero `idempotency-store-port` dep; invokes `envelope-port` with `concrete-envelope-ml-kem-{1024,1024-p384}` `0x0042`/`0x0051` wired at composition roots — zero concrete-to-concrete edge — `entropy-port`, and `at-rest-cipher-port`, erasing `dk_pair` & coin `m` immediately) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [envelope-port](#import-envelope-port), [custody-and-identity-ports](#import-custody-and-identity-ports) | IW-05, XA-02, X33 cohesive `Q17g` reader-pairing stage concrete |
| `adapter-wallet-{eip1193,walletconnect}` (adapter packages) | Two external signing-only wallet adapter packages (`eip155` EIP-712 on `Base` and `CAIP-2` `chainpq:<chain_id>` `ct_signIntent` 512-bit `ML-DSA-87` on `Chain_PQ` `BS32`) implementing `wallet-port` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [signature-port](#import-signature-port), [custody-and-identity-ports](#import-custody-and-identity-ports) | IW-07, BS32 signing-only external wallet adapters |
| `concrete-identity-escrow` (concrete package) | Thin escrow identity concrete package (zero-maintainer First Finder escrow authority over `hashing-port`, `PC-02`) implementing `identity-port` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [chain-port](#import-chain-port), [custody-and-identity-ports](#import-custody-and-identity-ports) | PC-02, S42 escrow identity concrete |
| `adapter-payment-{native,contract-asset}` (adapter packages) | Two payment-asset settlement adapter packages (`native` and publisher-named `CAIP-19` `bytes64` `contract_asset` `BS28`) implementing `payment-port` with lease-fenced `reconcile` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port), [chain-port](#import-chain-port), [settlement-and-claim-ports](#import-settlement-and-claim-ports) | LC-05, LC-10, RO-02, BS28 payment settlement adapters |
| `adapter-submission-self-funded` (adapter package) | Explicit-`IntentNonce` direct self-funded signed-intent submission adapter package (routing nonzero paid intents directly `RO-02`, `0-RTT`-rejecting `XA-11` TLS 1.3) implementing `submission-port` | [boundary-wrappers](#import-boundary-wrappers), [canonical-codec](#import-canonical-codec), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [idempotency-store-port](#import-idempotency-store-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [chain-port](#import-chain-port), [settlement-and-claim-ports](#import-settlement-and-claim-ports) | LC-13, RO-02, XA-11, X33 self-funded explicit-nonce intent submission adapter |
| `adapter-publisher-proof-{provenance,maintainer-oauth}` (adapter packages) | Two publisher-authority proof adapter packages (Sigstore + GitHub OAuth and maintainer OAuth) implementing `publisher-proof-port` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports), [settlement-and-claim-ports](#import-settlement-and-claim-ports) | PC-01 to PC-03 publisher proof adapters |
| `adapter-claim-verifier-attestor` (adapter package) | `0-RTT`-rejecting `XA-11` TLS 1.3 `CT-CLAIM-VOUCHER-V1` client and voucher-verification adapter package implementing `claim-verifier-port` | [boundary-wrappers](#import-boundary-wrappers), [canonical-codec](#import-canonical-codec), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), [settlement-and-claim-ports](#import-settlement-and-claim-ports) | PC-03 to PC-07, XA-11, X33 claim-voucher adapter |
| `concrete-consumption-stage` (concrete package) | See [concrete-consumption-stage and concrete-delivery-stage ownership](#concrete-consumption-stage-and-concrete-delivery-stage-ownership) below | See [concrete-consumption-stage and concrete-delivery-stage ownership](#concrete-consumption-stage-and-concrete-delivery-stage-ownership) below | EC-03 to EC-08, CR-01, CR-04, CR-07, CR-08, XA-06, XA-10 separated read-path consumption stage concrete |
| `concrete-delivery-stage` (concrete package) | See [concrete-consumption-stage and concrete-delivery-stage ownership](#concrete-consumption-stage-and-concrete-delivery-stage-ownership) below | See [concrete-consumption-stage and concrete-delivery-stage ownership](#concrete-consumption-stage-and-concrete-delivery-stage-ownership) below | CD-01 to CD-06, CD-08, XA-03 write-path irreversible delivery stage concrete |
| `concrete-identity-stage` (concrete package) | See [concrete-identity-stage ownership](#concrete-identity-stage-ownership) below | See [concrete-identity-stage ownership](#concrete-identity-stage-ownership) below | IW-01 to IW-07, EC-04, LC-13, CR-07, SI-11, SI-14, SI-15, SI-18 to SI-20, ST-04, XA-01 to XA-03, XA-06, NF-M13, X33 identity stage concrete |
| `concrete-first-finder-stage` (concrete package) | See [concrete-first-finder-stage ownership](#concrete-first-finder-stage-ownership) below | See [concrete-first-finder-stage ownership](#concrete-first-finder-stage-ownership) below | FF-01 to FF-09, CR-05 First Finder stage concrete |
| `concrete-resolution-stage` (concrete package) | See [concrete-resolution-stage ownership](#concrete-resolution-stage-ownership) below | See [concrete-resolution-stage ownership](#concrete-resolution-stage-ownership) below | PR-03, PR-06 to PR-12, LC-12, SI-13, SI-20, XA-03 resolution and health stage concrete |
| `concrete-install-stage` (concrete package) | See [concrete-install-stage ownership](#concrete-install-stage-ownership) below | See [concrete-install-stage ownership](#concrete-install-stage-ownership) below | SI-01 to SI-20, IC-01 to IC-08 installation stage concrete |
| `concrete-publish-stage` (concrete package) | See [concrete-publish-stage ownership](#concrete-publish-stage-ownership) below | See [concrete-publish-stage ownership](#concrete-publish-stage-ownership) below | PC-01 to PC-03, CR-05, LC-03, LI-01, FF-09, R10 explicit publisher stage concrete |
| `concrete-claim-stage` (concrete package) | See [concrete-claim-stage ownership](#concrete-claim-stage-ownership) below | See [concrete-claim-stage ownership](#concrete-claim-stage-ownership) below | PC-03 to PC-07, CD-06, LC-09, X33 escrow claim stage concrete |

#### adapter-chain-base/adapter ownership

- Upstream imports: [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [pairing-capability](#import-pairing-capability), [clock-port](#import-clock-port), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [envelope-port](#import-envelope-port), [proof-port](#import-proof-port), [chain-port](#import-chain-port), and [telemetry-capture](#import-telemetry-capture) (`dev-dependencies` / `test-support` only).
- Implements `IChainPort` across all `13` cohesive operations for Stage-1 public-plaintext `Base` over `adapter-chain-base/rpc_transport` (`alloy` `2.5.0` + `0-RTT`-rejecting `XA-11@v2` `rustls` TLS 1.3 + `XA-10@v3` backoff over split `clock-port/call`: `INCLUDED`/`SOFT`/`HARD`/`SETTLED` tier mapping, `BS36` zero-gas paginated `evaluate_authorization_batch`, `FF-04` registry-assigned `deployment_id`, `R10` dynamic unbounded supply, `LI-01` `ContentTermsProduct` & `BS20` `Deployment.locators` reads, archive `E_n` recovery via `archive_decoder`, mandatory Day-1 `bytes64` `pq_key_commitment` with `ML-DSA-87` rotation calldata check `X33@v2`, and L2+L1 fee estimation).
- Reports secret-free direct `tracing` spans and outcome events with zero durations/timers (verified in `#[cfg(test)]` exclusively via `telemetry-capture/capture` declared in `[dev-dependencies]` / optional `test-support` only, zero production dependency; [telemetry-capture.md](../../agents/standards/testing/tests/telemetry-capture.md)); `[dev-dependencies]` contract-test targets wire real inner concretes (`concrete-hashing-{ct-merkle,blake3-bao}`, `concrete-signature-{ml-dsa-87,secp256k1,p256}`, `concrete-chain-forms-evm`, `concrete-envelope-elgamal-bls12-381-arkworks`, `concrete-proof-schnorr-bls12-381-arkworks`) alongside `clock-port`/`chain-port` `port_substitute`s and `4` coverage-guided fuzz targets (`fuzz/fuzz_targets/{settings,rpc_transport,abi_bindings,archive_decoder}.rs`).
- Privately owns and verifies the complete EVM Solidity `contracts/evm` Foundry counterpart suite: `ParameterSets`, `PairingLib` (`BLS12-381` `EIP-2537`, `BN254` `EIP-196`/`197`), `DeliveryVerifier`, `IdentityAccount` (`ERC-1271` + explicit `IntentNonce` `X33`), `Binding` (mandatory Day-1 `bytes64` `pq_key_commitment` + `ML-DSA-87` rotation calldata guard `X33`), `Registry` (`$0.00` public-plaintext + public dogfood `LC-03`/`S23`, `FF-04` state-locked `deployment_id`, `LI-01` `contentTerms`, `BS20` `Deployment.locators`), and `Erc721Entitlement` (`R10`/`X19`/`BS36` dynamic unbounded supply, `LC-11` disabled direct transfer/approval + reentrancy guard + zero transition without recorded envelope).
- Counterpart suite also includes `EnvelopeKeys` (`LC-08`), `Locks` (`CAIP-19`), `Escrow` (zero maintainer commitment `PC-02`), `Claims` (dual-signed `CT-CLAIM-VOUCHER-V1` + explicit `VoucherNonce` `X33`), `VerifierKeys` (`PC-07`), `P256AttestationVerifier` (`RIP-7212` `LC08`), `AdapterRegistry` (`R-14`), and `[Contract]Mock.sol`, verified via `forge build`, `forge fmt --check`, `forge test`, `Slither`, negative `R-27` suites, `protocol-products` generators, deterministic fixtures, and scheduled `orchestrate`-dispatched `run-checks` live port verification ([families.md](../../agents/standards/families.md), [mocks.md](../../agents/standards/testing/mocks.md)).
- Deferred additive seam `D-CHAIN-PORT-UNBOUND-ACCOUNT-VIEW` ([../../research/root-custody-recovery-ux-deferred-requirements.md](../../research/root-custody-recovery-ux-deferred-requirements.md), outside `custody-port` and Milestone `#16a`): until `chain-port` + `adapter-chain-base` implement `AccountBindingLookupOutcome::{Bound(Box<ChainAccountStateView>), Unbound { account_principal: PrincipalId }}` on `ReadAccountAndEnvelopeKeysOutput`, Stage-1 `Base` pre-binding `S4B` fresh-profile `Root` restore stays fail-closed rather than guessing on `InsufficientReachableAgreement` (`Chain_PQ` proves non-existence natively via `CtJmtStateProofPacket { is_inclusion: false }`).

#### adapter-chain-pq/adapter ownership

- Upstream imports: [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [lattice-capability](#import-lattice-capability), [pairing-capability](#import-pairing-capability), [hash-to-scalar-capability](#import-hash-to-scalar-capability), [clock-port](#import-clock-port), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [envelope-port](#import-envelope-port), [proof-port](#import-proof-port), [chain-port](#import-chain-port), and [telemetry-capture](#import-telemetry-capture) (`test-support`).
- Implements `IChainPort` for Stage-2 first-party `Chain_PQ` over `adapter-chain-pq/ct_proof_transport` and `adapter-chain-pq/b_freeze_importer`, targeting the open reproducible `Hash-Card`-anchored `Chain_PQ` runtime (`LC09`, `BS35`) on `theQRL/go-qrl` 512-bit `QRVM` + single-slot `CometBFT` `ABCI 2.0` (`~1.5–2.0 s` `HARD` Era-1 PoA `N >= 21` `< 1/3` `IValidatorPowerAdapter`, two-stage `< 150 µs` mempool `BS22`, 3D vector metering `[exec_gas, transient_witness_bytes, archive_bytes]` + `StateSlotQuota` `Q15`, permanent `tx_envelope_root_64B` `E_n` vs. prunable `witness_root_64B` `π` `BS08`/`BS23`), gating confidential third-party paid catalogs (`LC-03`, `S23`) while keeping [private-projects.md](../features/private-projects.md) deferred.
- Privately owns and verifies `Hyperion`/Yul-IR PQ Solidity `contracts/pq` (`64 B` `bytes64` native accounts `LC04`, `FF-04` state-locked `deployment_id`, `R10` dynamic unbounded supply, `LC-11` delivery-only/reentrancy-guarded transitions, `LC07` `Sponsorship Envelope`s / `QuotaAllowance`s / `VoucherChannelEscrow` `BS32`) and enforces `Chain_PQ` `QRVM` precompile boundaries: `0x03` `ML-DSA-87`, `CSHAKE256_512` (`S45`), `0x06`, `0x08`–`0x0A`, `0x0B` contract-only `p256`/`p384` attestation verification (`LC08`, `S40`) strictly forbidden at sender authentication, `0x0C`–`0x0E`, and conjunctive-only `0x10`–`0x19` for `Alternative D` (`S32`), with **`0x01` (`ecrecover`) and `0x07` disabled from genesis across all paths** (`LC01`, `BS27`, `BS29`), inherited `0x02`/`0x04`/`0x05` `QRVM` utility precompiles held at their pre-work disposition gate, and `HARD` `B_freeze` snapshot migration governed by `LC09`, `S43`, `R11`, `R13`.

#### concrete-identity-stage ownership

- Upstream product, process & cryptographic ports: [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [idempotency-store-port](#import-idempotency-store-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), and [envelope-port](#import-envelope-port).
- Upstream ledger, custody, settlement & stage ports: [chain-port](#import-chain-port), [custody-and-identity-ports](#import-custody-and-identity-ports), [settlement-and-claim-ports](#import-settlement-and-claim-ports), and [consumption-and-delivery-stage-ports](#import-consumption-and-delivery-stage-ports).
- Stage concrete package implementing `identity-stage-port`: `LC-13` device-registry accounts, `ML-DSA-87` `pq_key_commitment` rotation (`X33`), `Q17g` pairing coordination, device admission/revocation, and revoked-device local purge (`EC-04`, `IW-01`–`IW-07`).
- Concluded `IW-05` pure symmetric + PQ-native `DeviceRole::Root` backup and recovery workflow ([root-custody-recovery-ux-conclusion.md](../../research/root-custody-recovery-ux-conclusion.md)) above committed `ICustodyPort::invoke` with **zero `custody-port` or Milestone `#16a` churn** (`R-PORT-COMPAT`): local `.ctrecovery.json` (`v1`, `<= 32_768` B, depth `<= 4`, canonical binary AAD `b"CT-RECOVERY-BUNDLE-AAD-V1"`, `KMAC256` `CMT-4` `key_commitment`, single-use `AES-256-GCM`, optional pre-KDF `ML-DSA-87` provenance, zero ECC/AEC), one new crate RustCrypto `argon2` (`Argon2id` `64 MiB`/`19 MiB`/`256 MiB`, `m in 19_456..=262_144`, `m*t <= 1_048_576`, plus `recovery_key_kmac256`; `NF-M13`), and two `XA-01` coverage-guided fuzz targets (`fuzz_recovery_bundle_parse_and_admit`, `fuzz_recovery_bundle_decrypt_framing`).
- Split-factor offline recovery kits (`C-KIT-COMPANION-SHEET` zero-secret HTML/PDF + UTF-8 CLI sheet + blank analog passphrase box; optional `C-KIT-ENCRYPTED-PAPER-QR` ciphertext QR + `<= 65`-char chunked BIP-350 Bech32m; zero plaintext `holder_seed` PDFs), 4-tier progressive gates (Tier 0 `PCN-CACHE-ONLY-MODE` silence, Tier 1 non-blocking installs & async First Finder bootstrap, Tier 2 blocking `PC-01`+publisher seed / `PC-03` / `RO-02` / `LC-05` paid resale / `IW-05` `Reader` pairing / `IW-06`/`LC-01` rotation, Tier 3 `SI-18` explicit removal), and mandatory 4-phase zero-plaintext setup round-trip verification (`BackupVerificationReceipt` + `RecoveryConfirmation`).
- Fail-closed `S0`–`S9` fresh-profile restore FSM: `SI-20` isolation, `SI-14` healthy-profile preservation, `reconcile_custody` (`SI-15`/`XA-03`) crash resume, 3-layer `Reader` refusal, explicit two-branch gate (zero error fallback to Create), local `CT-KEY-COMMIT-V1` + AAD match, 2-of-3 `XA-06` `chain-port/quorum_view` pre-flight (hard-halting on unreachable/stale/divergent quorum), quorum-confirmed `S4B` pre-binding gate (`Base` fail-closed pending `D-CHAIN-PORT-UNBOUND-ACCOUNT-VIEW`), opt-in on-chain-first `ML-DSA-87` `ExplicitRotation`, single-call `RecoverRootFromHolderSeed` (`<= 256`) + checkpointed `PersistEntitlementEnvelope` (`4_u8`) `> 256` overflow backfill (`E-UX-05`) + `CD-04` lazy fallback, and `LC-13` active-signer revocation audit with last-`ControlBranch` guard.

#### concrete-first-finder-stage ownership

- Upstream product & cryptographic/process ports: [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [idempotency-store-port](#import-idempotency-store-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), and [proof-port](#import-proof-port).
- Upstream ledger, swarm, host & stage ports: [chain-port](#import-chain-port), [transport-port](#import-transport-port), [discovery-port](#import-discovery-port), [seed-host-port](#import-seed-host-port), [cipher-port](#import-cipher-port), [sidecar-stage-port](#import-sidecar-stage-port), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports), [custody-and-identity-ports](#import-custody-and-identity-ports), [settlement-and-claim-ports](#import-settlement-and-claim-ports), and [consumption-and-delivery-stage-ports](#import-consumption-and-delivery-stage-ports).
- Stage concrete package implementing `first-finder-stage-port`: immediate foreground `CT-MERKLE-512-4K-V1` CAS commit and serve (`FF-02`), durable background KEM setup (`CR-05`), `FF-04` registry-assigned `deployment_id` under state lock, single-use `R_Z`-erased issuance-secret custody, `AES-256-CTR` piece-group encryption with immediate encryptor `k_j` zeroization, race-safe escrow registration (destroying secret/ciphertext state on race loss), persistent seeding, and initial self-grant (`FF-01`–`FF-09`).

#### concrete-consumption-stage and concrete-delivery-stage ownership

- `concrete-consumption-stage` (non-irreversible read-path concrete implementing `consumption-stage-port`, zero `idempotency-store-port` dep) imports: [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), [chain-port](#import-chain-port), [transport-port](#import-transport-port), [discovery-port](#import-discovery-port), [seed-host-port](#import-seed-host-port), [cipher-port](#import-cipher-port), [sidecar-stage-port](#import-sidecar-stage-port), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports), [custody-and-identity-ports](#import-custody-and-identity-ports), and [consumption-and-delivery-stage-ports](#import-consumption-and-delivery-stage-ports).
- `concrete-consumption-stage` invokes `sidecar-stage-port` (with `concrete-sidecar-stage` wired at composition roots — zero concrete-to-concrete edge), enforces 2-of-3 `chain-port/quorum_view` per-attempt authorization within `τ_soft`/`τ_wallet` (`XA-06`), streams decryption into atomic `cas-port` commit, and zeroizes decrypt-capable material at `HARD` (`EC-03`–`EC-08`, `CR-07`).
- `concrete-delivery-stage` (write-path irreversible concrete implementing `delivery-stage-port` `+ reconcile`) imports: [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [idempotency-store-port](#import-idempotency-store-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), [proof-port](#import-proof-port), [chain-port](#import-chain-port), [custody-and-identity-ports](#import-custody-and-identity-ports), [settlement-and-claim-ports](#import-settlement-and-claim-ports), and [consumption-and-delivery-stage-ports](#import-consumption-and-delivery-stage-ports).
- `concrete-delivery-stage` executes `CD-01` mint delivery, `CD-02` chainable resale delivery, `CD-04` archive `E_n` pickup, `CD-05`/`CD-08` asset-scope holder-assisted grant authorship (refusing entitlement-scope authorship), and `CD-06` claim-lineage delivery.

#### concrete-resolution-stage ownership

- Upstream product, process & cryptographic ports: [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [idempotency-store-port](#import-idempotency-store-port), [hashing-port](#import-hashing-port), and [chain-forms-port](#import-chain-forms-port).
- Upstream ledger, swarm, host & stage ports: [chain-port](#import-chain-port), [storage-port](#import-storage-port), [transport-port](#import-transport-port), [discovery-port](#import-discovery-port), [seed-host-port](#import-seed-host-port), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports), [custody-and-identity-ports](#import-custody-and-identity-ports), [settlement-and-claim-ports](#import-settlement-and-claim-ports), and [resolution-install-and-publish-stage-ports](#import-resolution-install-and-publish-stage-ports).
- Stage concrete package implementing `resolution-stage-port`: `SI-20` zero-traffic `PCN-CACHE-ONLY-MODE` bypass vs strict 5-stage hedged CAS → local ciphertext → swarm → upstream ingest → bounded grant-wait resolution (`PR-03`), durable batched grant requests (`LC-12`, `PR-10`), `SET_MATCH` background prefetch (`PR-11`), and independence health (`PR-12`, `SI-13`, `XA-03`).

#### concrete-install-stage ownership

- Upstream product, process & cryptographic ports: [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), and [envelope-port](#import-envelope-port).
- Upstream ledger, swarm, host & stage ports: [chain-port](#import-chain-port), [storage-port](#import-storage-port), [transport-port](#import-transport-port), [discovery-port](#import-discovery-port), [seed-host-port](#import-seed-host-port), [platform-boundary-ports](#import-platform-boundary-ports), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports), [custody-and-identity-ports](#import-custody-and-identity-ports), [settlement-and-claim-ports](#import-settlement-and-claim-ports), and [resolution-install-and-publish-stage-ports](#import-resolution-install-and-publish-stage-ports).
- Stage concrete package implementing `install-stage-port`: compensable clean-machine onboarding, all 6 `ST-02` store-root creation/permissioning, OS service persistence & consented `firewall-port` rules, reversible npm redirect, first-run identity/relayer setup (`SI-11`), active 5-state readiness probes (`SI-13`, `IC-08`), repair, signed atomic update, and state-preserving uninstall (`SI-01`–`SI-20`, `IC-01`–`IC-08`).

#### concrete-publish-stage ownership

- Upstream product, process & cryptographic ports: [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), and [proof-port](#import-proof-port).
- Upstream ledger, swarm, host & stage ports: [chain-port](#import-chain-port), [transport-port](#import-transport-port), [seed-host-port](#import-seed-host-port), [cipher-port](#import-cipher-port), [sidecar-stage-port](#import-sidecar-stage-port), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports), [custody-and-identity-ports](#import-custody-and-identity-ports), [settlement-and-claim-ports](#import-settlement-and-claim-ports), and [resolution-install-and-publish-stage-ports](#import-resolution-install-and-publish-stage-ports).
- Stage concrete package implementing `publish-stage-port`: `KMAC256` explicit-publisher key hierarchy (`CR-05`), dynamic post-registration unbounded entitlement supply (`R10`), mandatory `LI-01` `ContentTermsProduct` enforcement, `$0.00` public-plaintext `Base` guard (`LC-03`) vs `Chain_PQ` catalogs, Day-1 `bytes64` `pq_key_commitment` registration, and swarm-native dependency-closure bootstrap (`FF-09`, `PC-01`–`PC-03`).

#### concrete-claim-stage ownership

- Upstream product, process & cryptographic ports: [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [idempotency-store-port](#import-idempotency-store-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), and [proof-port](#import-proof-port).
- Upstream ledger, swarm, host & stage ports: [chain-port](#import-chain-port), [transport-port](#import-transport-port), [seed-host-port](#import-seed-host-port), [sidecar-stage-port](#import-sidecar-stage-port), [custody-and-identity-ports](#import-custody-and-identity-ports), [settlement-and-claim-ports](#import-settlement-and-claim-ports), and [resolution-install-and-publish-stage-ports](#import-resolution-install-and-publish-stage-ports).
- Stage concrete package implementing `claim-stage-port`: First-Finder-independent `CT-CLAIM-VOUCHER-V1` escrow claim (`X33`), claimant parameter-set registration, sidecar addition without re-encryption, optional encrypted issuance-secret handover, and voluntary credential replacement (`PC-03`–`PC-07`, `CD-06`, `LC-09`).

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_found["foundation-and-core-primitives.md (wrappers, codecs, products, test-support telemetry-capture, lattice, pairing & hash-to-scalar capabilities)"]
        u_proc["process-and-custody-ports.md (entropy, clock, filesystem, idempotency-store, at-rest-cipher ports)"]
        u_cryp["cryptographic-delivery-families.md (hashing, kdf, signature, chain-forms, kem, envelope, proof ports)"]
        u_ledg["ledger-and-swarm-ports.md (chain, storage, transport, discovery, seed-host ports)"]
        u_hostp["host-and-stage-ports.md + 6 split host/CAS/custody/settlement/stage port peers"]
    end

    subgraph chain_sidecar["Base & Chain_PQ Chain Adapters (Private Solidity Suites) & Sidecar Concrete"]
        direction TB
        cb_s["adapter-chain-base/settings"] --> cb_sd["adapter-chain-base/service_declaration"] --> cb_e["adapter-chain-base/error"] --> cb_rpc["adapter-chain-base/rpc_transport"] --> cb_arc["adapter-chain-base/archive_decoder"] --> cb_a["adapter-chain-base/adapter (+ private contracts/evm)"]
        cb_e --> cb_abi["adapter-chain-base/abi_bindings"] --> cb_arc
        cpq_s["adapter-chain-pq/settings"] --> cpq_sd["adapter-chain-pq/service_declaration"] --> cpq_e["adapter-chain-pq/error"] --> cpq_ct["adapter-chain-pq/ct_proof_transport"] --> cpq_bf["adapter-chain-pq/b_freeze_importer"] --> cpq_a["adapter-chain-pq/adapter (+ private contracts/pq)"]
        cpq_e --> cpq_abi["adapter-chain-pq/abi_bindings"] --> cpq_bf
        sc_s["concrete-sidecar-stage/settings"] --> sc_d["concrete-sidecar-stage/declaration"] --> sc_e["concrete-sidecar-stage/error"] --> sc_w["concrete-sidecar-stage/wrap_unwrap"] --> sc_st["concrete-sidecar-stage/stage"]
    end

    subgraph host_cust_pkgs["Pairing, Wallet/Escrow-Identity & Settlement Clusters"]
        direction TB
        ha_pair["concrete-q17g-pairing-stage (0 concrete-to-concrete edge)"]
        ha_wal_id["adapter-wallet-* & concrete-identity-escrow"]
        ha_pay_sub["adapter-payment-* & adapter-submission-self-funded"]
        ha_clm["adapter-publisher-proof-* & adapter-claim-verifier-attestor"]
    end

    subgraph stage_concs["Consumption & Write-Path Application Plan-Stage Concrete Clusters"]
        direction TB
        stc_cons["concrete-consumption-stage (0 concrete-to-concrete edge)"]
        stc_del["concrete-delivery-stage"]
        stc_id["concrete-identity-stage"]
        stc_ff["concrete-first-finder-stage"]
        stc_res["concrete-resolution-stage"]
        stc_inst["concrete-install-stage"]
        stc_pub["concrete-publish-stage"]
        stc_clm["concrete-claim-stage"]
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
    cpq_a --> d_wf
    sc_st --> d_wf
    host_cust_pkgs --> d_wf
    stage_concs --> d_wf
    cb_a --> d_shells
    cpq_a --> d_shells
    sc_st --> d_shells
    host_cust_pkgs --> d_shells
    stage_concs --> d_shells
```

---

## Outbound Peer Connections

### Export: chain-and-settlement-adapters
- **Producers:** `adapter-chain-base` (with private EVM Solidity `contracts/evm` suite), `adapter-chain-pq` (with private `Hyperion` PQ Solidity `contracts/pq` suite and `b_freeze_importer`), `adapter-payment-{native,contract-asset}`, `adapter-submission-self-funded`, `adapter-publisher-proof-{provenance,maintainer-oauth}`, `adapter-claim-verifier-attestor`
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: chain-and-settlement-adapters](./workflows-and-composition.md#import-chain-and-settlement-adapters)
  - [shells-services-and-release.md — Import: chain-and-settlement-adapters](./shells-services-and-release.md#import-chain-and-settlement-adapters)

### Export: host-cas-and-custody-adapters
- **Producers:** `concrete-q17g-pairing-stage`, `adapter-wallet-{eip1193,walletconnect}`, `concrete-identity-escrow`
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: host-cas-and-custody-adapters](./workflows-and-composition.md#import-host-cas-and-custody-adapters)
  - [shells-services-and-release.md — Import: host-cas-and-custody-adapters](./shells-services-and-release.md#import-host-cas-and-custody-adapters)

### Export: application-stage-concretes
- **Producers:** `concrete-sidecar-stage`, `concrete-consumption-stage`, `concrete-delivery-stage`, `concrete-identity-stage`, `concrete-first-finder-stage`, `concrete-resolution-stage`, `concrete-install-stage`, `concrete-publish-stage`, `concrete-claim-stage`
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: application-stage-concretes](./workflows-and-composition.md#import-application-stage-concretes)
  - [shells-services-and-release.md — Import: application-stage-concretes](./shells-services-and-release.md#import-application-stage-concretes)

---

## Threshold Splits

- **Cluster split threshold:** Multi-package adapter/concrete clusters split into one atomic package per member (`settings` → `declaration` or `service_declaration` → `error` → `adapter` or `concrete`, one primary function per flat node folder and `< 600` lines per file per [standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md) and [file-length.md](../../agents/process/proof/file-length.md)) when `refine` expands them.
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Whenever `refine` pushes this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges, split along zero-edge parallel implementation seams into `chain-and-settlement-adapters.md` (`adapter-chain-{base,pq}`, `adapter-payment-*`, `adapter-submission-self-funded`, `adapter-publisher-proof-*`, `adapter-claim-verifier-attestor`), `custody-and-identity-adapters.md` (`concrete-q17g-pairing-stage`, `adapter-wallet-*`, `concrete-identity-escrow`), and `application-stage-concretes.md` (`concrete-{sidecar,consumption,delivery,identity,first-finder,resolution,install,publish,claim}-stage`).
