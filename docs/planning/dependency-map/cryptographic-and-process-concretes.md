# Dependency Subgroup: Primary OS Entropy, Symmetric/Sponge & Category 5 Cryptographic Concretes

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** `L1-CT` `torrent-core` (`Rank 1`) primary OS CSPRNG process-boundary adapter (`adapter-entropy-os`), all selectable hashing (`concrete-hashing-{ct-merkle,blake3-bao}`), KDF (`concrete-kdf-{kmac256,blake3-keyed}`), and payload-cipher (`concrete-cipher-aes-256-ctr`) concretes, and the primary Category 5 post-quantum signature (`concrete-signature-ml-dsa-87`) and `[MP12]` `Module-LWE` credential-KEM (`concrete-kem-c12-mp-cat5`) concretes implementing upstream `L1-CT` family ports from [process-and-custody-ports.md](./process-and-custody-ports.md), [cryptographic-delivery-families.md](./cryptographic-delivery-families.md), and [host-and-stage-ports.md](./host-and-stage-ports.md).
The primary post-quantum and sponge concretes wrap `L0` `chain-foundation` (`Rank 0`, `#![forbid(unsafe_code)]`, passing `cargo check --workspace --exclude ct-test-support --target wasm32-unknown-unknown --no-default-features --locked`) verification/sponge kernels and `L1-CT` prover capabilities: `concrete-hashing-ct-merkle` and `concrete-kdf-kmac256` wrap `L0` `ct-crypto-merkle` (`O(log N)` streaming `CT-MERKLE-512-4K-V1` + `SHAKE256` / `KMAC256`; `~64 MiB` monolithic outboard cap `Retired 2027-01-01`), `concrete-signature-ml-dsa-87` wraps `L0` `ct-crypto-mldsa` (`FIPS 204` `ML-DSA-87` + `CT-KEY-COMMIT-V1`), and `concrete-kem-c12-mp-cat5` wraps `L0` `ct-lattice-verify` + `L1-CT` `ct-lattice-prover` (importing `L0` `ct-lattice-verify` directly).
All eight packages (`33` flat `<package>/<folder>` source-unit rows) are mapped at **source-unit** resolution (`settings` → `declaration` → `error` → `adapter` / `concrete`), carrying zero `pairing-capability` dependency, zero production edges to sibling concretes or adapters, per-folder `bench.rs` microbenchmarks on all seven concrete packages, and zero production consumers outside composition roots.

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers) (`L0` `ct-boundary-wrappers`, evolved from `boundary-wrappers`)
- **Consumed by:** `adapter-entropy-os`, `concrete-hashing-{ct-merkle,blake3-bao}`, `concrete-kdf-{kmac256,blake3-keyed}`, `concrete-cipher-aes-256-ctr`, `concrete-signature-ml-dsa-87`, `concrete-kem-c12-mp-cat5`

### Import: canonical-codec
- **Upstream source:** [foundation-and-core-primitives.md — Export: canonical-codec](./foundation-and-core-primitives.md#export-canonical-codec) (`L0` `ct-canonical-frame` positional `BS33` zero `alloy-*` + Stage-1 `L1-CT` `ct-canonical-codec-evm`, split from `canonical-codec`)
- **Consumed by:** `concrete-kdf-{kmac256,blake3-keyed}` (`L0` `ct-canonical-frame` + Stage-1 `Base` `L1-CT` `ct-canonical-codec-evm` structured-context framing)

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products) (`L0` `ct-core-types`, `ct-crypto-merkle`, `ct-crypto-mldsa` & `L1-CT` `chaintorrent-products` with outside-in 20-slot `BS33` `DeploymentHashCardProduct` `b"CTED"`/`b"CTES"` `@v1`, zero `alloy-*`, binding `(card_id_64B, target_member_index)` per Owner Ruling A1 and replacing the `Retired 2027-01-01` 24-slot `EvmAbiCodec`-coupled layout in place; split from `protocol-products`)
- **Consumed by:** `concrete-hashing-ct-merkle` (`L0` `ct-crypto-merkle` + `L1-CT` `chaintorrent-products`), `concrete-hashing-blake3-bao` (`L1-CT` `chaintorrent-products`), `concrete-kdf-kmac256` (`L0` `ct-crypto-merkle` + `L1-CT` `chaintorrent-products`), `concrete-kdf-blake3-keyed` (`L1-CT` `chaintorrent-products`), `concrete-cipher-aes-256-ctr` (`L1-CT` `chaintorrent-products`), `concrete-signature-ml-dsa-87` (`L0` `ct-crypto-mldsa`, `L0` `ct-core-types` 11-slot `ClaimVoucherProduct` `claimant_key_commitment_64B`, + `L1-CT` `chaintorrent-products`), `concrete-kem-c12-mp-cat5` (`L1-CT` `chaintorrent-products`)

### Import: telemetry-capture
- **Upstream source:** [foundation-and-core-primitives.md — Export: telemetry-capture](./foundation-and-core-primitives.md#export-telemetry-capture) (`L0` `ct-test-support` housing evolved `telemetry-capture/capture` on `tracing` `0.1.45` + `tracing-core >= 0.1.38`, native-host-only `[dev-dependencies]` / optional `test-support`, `--exclude ct-test-support` on `wasm32`)
- **Consumed by (`dev-dependencies` / `test-support` only):** `adapter-entropy-os/adapter` (all seven non-adapter cryptographic concrete packages report nothing and carry zero `ct-test-support` / `telemetry-capture` dependency)

### Import: lattice-capability
- **Upstream source:** [foundation-and-core-primitives.md — Export: lattice-capability](./foundation-and-core-primitives.md#export-lattice-capability) (`L0` `ct-lattice-verify` + `L1-CT` `ct-lattice-prover` importing `L0` `ct-lattice-verify` directly; split from `lattice-capability`)
- **Consumed by:** `concrete-kem-c12-mp-cat5/concrete` (pure-PQ lattice algebra wrapping `L0` `ct-lattice-verify` + `L1-CT` `ct-lattice-prover`; zero `pairing-capability` dependency across all packages in this subgroup)

### Import: entropy-port
- **Upstream source:** [process-and-custody-ports.md — Export: entropy-port](./process-and-custody-ports.md#export-entropy-port)
- **Consumed by:** `adapter-entropy-os`, `concrete-signature-ml-dsa-87`, `concrete-kem-c12-mp-cat5`

### Import: hashing-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: hashing-port](./cryptographic-delivery-families.md#export-hashing-port)
- **Consumed by:** `concrete-hashing-{ct-merkle,blake3-bao}`, `concrete-kem-c12-mp-cat5`

### Import: kdf-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: kdf-port](./cryptographic-delivery-families.md#export-kdf-port)
- **Consumed by:** `concrete-kdf-{kmac256,blake3-keyed}`, `concrete-kem-c12-mp-cat5`

### Import: signature-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: signature-port](./cryptographic-delivery-families.md#export-signature-port)
- **Consumed by:** `concrete-signature-ml-dsa-87`

### Import: kem-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: kem-port](./cryptographic-delivery-families.md#export-kem-port)
- **Consumed by:** `concrete-kem-c12-mp-cat5`

### Import: cipher-port
- **Upstream source:** [host-and-stage-ports.md — Export: cipher-port](./host-and-stage-ports.md#export-cipher-port)
- **Consumed by:** `concrete-cipher-aes-256-ctr`

---

## Components

| Source unit | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `adapter-entropy-os/settings` | Adapter (`L1-CT`): zero-setting admission refusing extra configuration keys for OS CSPRNG (`fuzz/fuzz_targets/settings.rs`) | [entropy-port](#import-entropy-port) | CR-05 strict zero-setting configuration refusal |
| `adapter-entropy-os/declaration` | Adapter (`L1-CT`): static `EntropyDeclaration` for OS CSPRNG over `L0` `ct-boundary-wrappers` | `adapter-entropy-os/settings`, [boundary-wrappers](#import-boundary-wrappers), [entropy-port](#import-entropy-port) | CR-05 OS entropy declaration |
| `adapter-entropy-os/error` | Adapter (`L1-CT`): thread-safe `OsEntropyError` confining `getrandom` failures | `adapter-entropy-os/declaration`, [entropy-port](#import-entropy-port) | CR-05 owned thread-safe OS entropy error |
| `adapter-entropy-os/adapter` | Adapter (`L1-CT`): `IEntropyPort` implementation over `getrandom`/`rand_core` and `L0` `ct-boundary-wrappers`, reporting secret-free `tracing` spans and outcome/bound events with zero timers or durations (captured via `L0` `ct-test-support` `telemetry-capture/capture`), and running producer/consumer/port contract runners | `adapter-entropy-os/settings`, `adapter-entropy-os/declaration`, `adapter-entropy-os/error`, [boundary-wrappers](#import-boundary-wrappers), [entropy-port](#import-entropy-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | CR-05@v2 OS CSPRNG port conformance and zero-duration adapter instrumentation |
| `concrete-hashing-ct-merkle/settings` | Concrete (`L1-CT`): zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [hashing-port](#import-hashing-port) | CR-02@v2 strict zero-setting configuration refusal on extra settings |
| `concrete-hashing-ct-merkle/declaration` | Concrete (`L1-CT`): static declaration for `CT-MERKLE-512-4K-V1` (`4 KiB` leaves, `3.125%` `O(log N)` streaming outboard, `Public`/`Keyed`/`Absent` disclosure, `SHAKE256` XOF; `~64 MiB` monolithic outboard cap `Retired 2027-01-01`) over `L0` `ct-boundary-wrappers` and `L1-CT` `chaintorrent-products` | `concrete-hashing-ct-merkle/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port) | CR-02@v2, CR-11 `CT-MERKLE-512-4K-V1` form declaration |
| `concrete-hashing-ct-merkle/error` | Concrete (`L1-CT`): `CtMerkleError` over slice, outboard, and challenge refusals | `concrete-hashing-ct-merkle/declaration`, [boundary-wrappers](#import-boundary-wrappers), [hashing-port](#import-hashing-port) | CR-02@v3, EC-02@v2 typed Merkle refusal fidelity |
| `concrete-hashing-ct-merkle/tree_engine` | Concrete (`L1-CT`, `pub(crate)`): `4 KiB`-leaf `3.125%` `O(log N)` streaming outboard, slice extractor/verifier (`0`-byte root check), and random `5,256 B` audit-packet proof engine wrapping `L0` `ct-crypto-merkle` (`cshake`, `kmac`, `shake`) and `L1-CT` `chaintorrent-products/merkle_commitment` | `concrete-hashing-ct-merkle/declaration`, `concrete-hashing-ct-merkle/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-02@v2, CR-11, EC-02, SW-04 `CT-MERKLE-512-4K-V1` tree, slice, and audit-packet engine |
| `concrete-hashing-ct-merkle/concrete` | Concrete (`L1-CT`): `IHashingPort` implementation dispatching over `concrete-hashing-ct-merkle/tree_engine` (wrapping `L0` `ct-crypto-merkle`) and `L1-CT` `chaintorrent-products/merkle_commitment`; declares `criterion` `bench.rs` | `concrete-hashing-ct-merkle/settings`, `concrete-hashing-ct-merkle/declaration`, `concrete-hashing-ct-merkle/error`, `concrete-hashing-ct-merkle/tree_engine`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port) | CR-02@v2, CR-11, EC-02, SW-04, E93 `CT-MERKLE-512-4K-V1` conformance and throughput microbenchmark |
| `concrete-hashing-blake3-bao/settings` | Concrete (`L1-CT`): zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [hashing-port](#import-hashing-port) | CR-02@v2 strict zero-setting configuration refusal on extra settings |
| `concrete-hashing-blake3-bao/declaration` | Concrete (`L1-CT`): static declaration for classical `BLAKE3`/`Bao` `1 KiB`-leaf `HashingIdentifier::Blake3Bao` (`Classical128`; Option C1 refuses `PlaintextPublic` and `ClaimSet`) over `L0` `ct-boundary-wrappers` and `L1-CT` `chaintorrent-products` | `concrete-hashing-blake3-bao/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port) | CR-02@v2, CR-11 classical `BLAKE3`/`Bao` Option C1 form declaration |
| `concrete-hashing-blake3-bao/error` | Concrete (`L1-CT`): thread-safe `Blake3BaoError` confining `blake3`/`bao` failures and recovering unconsumed `SingleUseWrapper` inputs | `concrete-hashing-blake3-bao/declaration`, [boundary-wrappers](#import-boundary-wrappers), [hashing-port](#import-hashing-port) | CR-02@v2 typed `BLAKE3`/`Bao` refusal and single-use move recovery |
| `concrete-hashing-blake3-bao/concrete` | Concrete (`L1-CT`): synchronous `IHashingPort` implementation over private `blake3` 1.8.7, `bao` 0.13.1, `L0` `ct-boundary-wrappers`, and `L1-CT` `chaintorrent-products` for classical `Base` ciphertext/sidecar suites; declares `criterion` `bench.rs` | `concrete-hashing-blake3-bao/settings`, `concrete-hashing-blake3-bao/declaration`, `concrete-hashing-blake3-bao/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port) | CR-02@v2, CR-11, E93 classical `BLAKE3`/`Bao` conformance and throughput microbenchmark |
| `concrete-kdf-kmac256/settings` | Concrete (`L1-CT`): zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [kdf-port](#import-kdf-port) | CR-05@v2 strict zero-setting configuration refusal on extra settings |
| `concrete-kdf-kmac256/declaration` | Concrete (`L1-CT`): static declaration for `NIST SP 800-185` `KMAC256` over `L0` `ct-boundary-wrappers` and `L1-CT` `chaintorrent-products` | `concrete-kdf-kmac256/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [kdf-port](#import-kdf-port) | CR-05@v2, CR-11 `KMAC256` form declaration |
| `concrete-kdf-kmac256/error` | Concrete (`L1-CT`): `Kmac256Error` over customization and width refusals | `concrete-kdf-kmac256/declaration`, [kdf-port](#import-kdf-port) | CR-05@v2 typed KDF error fidelity |
| `concrete-kdf-kmac256/concrete` | Concrete (`L1-CT`): `KMAC256` `IKdfPort` implementation wrapping `L0` `ct-crypto-merkle` (`Keccak-f[1600]` `kmac`), `L0` `ct-canonical-frame` (`BS33`, + Stage-1 `L1-CT` `ct-canonical-codec-evm`), and `L1-CT` `chaintorrent-products`, proven against NIST CAVP vectors; declares `criterion` `bench.rs` | `concrete-kdf-kmac256/settings`, `concrete-kdf-kmac256/declaration`, `concrete-kdf-kmac256/error`, [boundary-wrappers](#import-boundary-wrappers), [canonical-codec](#import-canonical-codec), [protocol-products](#import-protocol-products), [kdf-port](#import-kdf-port) | CR-05@v2, CR-11, E93 `KMAC256` CAVP conformance and latency microbenchmark |
| `concrete-kdf-blake3-keyed/settings` | Concrete (`L1-CT`): zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [kdf-port](#import-kdf-port) | CR-05@v2 strict zero-setting configuration refusal on extra settings |
| `concrete-kdf-blake3-keyed/declaration` | Concrete (`L1-CT`): static declaration for `KdfIdentifier::Blake3Keyed` (`DomainSeparatedDerivation` only, refusing `DualPrfCombine` and post-quantum profiles) over `L0` `ct-boundary-wrappers` and `L1-CT` `chaintorrent-products` | `concrete-kdf-blake3-keyed/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [kdf-port](#import-kdf-port) | CR-05@v2, CR-11 classical `BLAKE3` KDF confinement declaration |
| `concrete-kdf-blake3-keyed/error` | Concrete (`L1-CT`): thread-safe `Blake3KeyedKdfError` confining derivation/framing refusals and recovering `KdfUnconsumedInputs` | `concrete-kdf-blake3-keyed/declaration`, [boundary-wrappers](#import-boundary-wrappers), [kdf-port](#import-kdf-port) | CR-05@v2 typed classical KDF error and single-use recovery |
| `concrete-kdf-blake3-keyed/concrete` | Concrete (`L1-CT`): synchronous `IKdfPort` implementation over private `blake3` keyed/context derivation, `L0` `ct-canonical-frame` + Stage-1 `L1-CT` `ct-canonical-codec-evm` framing, and `L1-CT` `chaintorrent-products`; declares `criterion` `bench.rs` | `concrete-kdf-blake3-keyed/settings`, `concrete-kdf-blake3-keyed/declaration`, `concrete-kdf-blake3-keyed/error`, [boundary-wrappers](#import-boundary-wrappers), [canonical-codec](#import-canonical-codec), [protocol-products](#import-protocol-products), [kdf-port](#import-kdf-port) | CR-05@v2, CR-11, E93 classical `BLAKE3` KDF conformance and microbenchmark |
| `concrete-cipher-aes-256-ctr/settings` | Concrete (`L1-CT`): zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [cipher-port](#import-cipher-port) | CR-01 strict zero-setting configuration refusal on extra settings |
| `concrete-cipher-aes-256-ctr/declaration` | Concrete (`L1-CT`): static `CipherMemberDeclaration` for `CipherIdentifier::Aes256Ctr` (`64/64` disjoint counter blocks refusing `96/32`, `2^68` addressable-byte extent) over `L0` `ct-boundary-wrappers` and `L1-CT` `chaintorrent-products` | `concrete-cipher-aes-256-ctr/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [cipher-port](#import-cipher-port) | CR-01 checked-overflow `AES-256-CTR` counter-layout declaration |
| `concrete-cipher-aes-256-ctr/error` | Concrete (`L1-CT`): thread-safe `Aes256CtrError` over counter-window overflow/alignment refusals and single-use key/IV move recovery | `concrete-cipher-aes-256-ctr/declaration`, [boundary-wrappers](#import-boundary-wrappers), [cipher-port](#import-cipher-port) | CR-01, CR-07@v3 checked counter overflow and single-use key/IV recovery |
| `concrete-cipher-aes-256-ctr/concrete` | Concrete (`L1-CT`): synchronous `ICipherPort` implementation over private RustCrypto `aes`/`ctr`, `L0` `ct-boundary-wrappers`, and `L1-CT` `chaintorrent-products` with zeroized keystream buffers; declares `criterion` `bench.rs` | `concrete-cipher-aes-256-ctr/settings`, `concrete-cipher-aes-256-ctr/declaration`, `concrete-cipher-aes-256-ctr/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [cipher-port](#import-cipher-port) | CR-01, CR-07@v3, E93 checked-overflow `AES-256-CTR` conformance and throughput microbenchmark |
| `concrete-signature-ml-dsa-87/settings` | Concrete (`L1-CT`): zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [signature-port](#import-signature-port) | CR-03@v2 strict zero-setting configuration refusal on extra settings |
| `concrete-signature-ml-dsa-87/declaration` | Concrete (`L1-CT`): static declaration for `FIPS 204` `ML-DSA-87` (`uint16` `scheme_id`, `ctx ≤ 255 B`, fixed inner `entropy-port` selection) over `L0` `ct-boundary-wrappers`, `L0` `ct-core-types`, and `L1-CT` `chaintorrent-products` | `concrete-signature-ml-dsa-87/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [signature-port](#import-signature-port) | CR-03@v2 Category 5 `ML-DSA-87` declaration |
| `concrete-signature-ml-dsa-87/error` | Concrete (`L1-CT`): `MlDsa87Error` carrying inner `EntropyError` unchanged and confining `L0` `ct-crypto-mldsa` / `CT-KEY-COMMIT-V1` refusals | `concrete-signature-ml-dsa-87/declaration`, [boundary-wrappers](#import-boundary-wrappers), [entropy-port](#import-entropy-port), [signature-port](#import-signature-port) | CR-03@v2 inner entropy error preservation |
| `concrete-signature-ml-dsa-87/concrete` | Concrete (`L1-CT`): `ISignaturePort` implementation wrapping `L0` `ct-crypto-mldsa` (`FIPS 204` `ML-DSA-87`, deterministic weak-key rejection), private `tiny-keccak` (`cshake`) `CT-KEY-COMMIT-V1` verification, `L0` `ct-core-types` + `L1-CT` `chaintorrent-products`, and injected `entropy-port/call` (ACVP & Wycheproof vectors); declares `criterion` `bench.rs` | `concrete-signature-ml-dsa-87/settings`, `concrete-signature-ml-dsa-87/declaration`, `concrete-signature-ml-dsa-87/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [signature-port](#import-signature-port) | CR-03@v2, E93 `ML-DSA-87` conformance, `CT-KEY-COMMIT-V1` binding, and signing/verification microbenchmark |
| `concrete-kem-c12-mp-cat5/settings` | Concrete (`L1-CT`): zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [kem-port](#import-kem-port) | CR-08 strict zero-setting configuration refusal on extra settings |
| `concrete-kem-c12-mp-cat5/declaration` | Concrete (`L1-CT`): static declaration for Category 5 `[MP12]` `Module-LWE` `C12-MP` (`IdentityScope::Asset`, fixed inner `entropy-port`, `hashing-port`, `kdf-port` selections, zero `pairing` dependency) over `L0` `ct-boundary-wrappers` and `L1-CT` `chaintorrent-products` | `concrete-kem-c12-mp-cat5/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port) | CR-08, CD-08 Category 5 `C12-MP` asset-scope declaration |
| `concrete-kem-c12-mp-cat5/error` | Concrete (`L1-CT`): `C12MpCat5Error` carrying inner `EntropyError`, `HashingError`, and `KdfError` unchanged | `concrete-kem-c12-mp-cat5/declaration`, [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port) | CR-08 inner family error fidelity |
| `concrete-kem-c12-mp-cat5/concrete` | See [concrete-kem-c12-mp-cat5/concrete ownership](#concrete-kem-c12-mp-cat5concrete-ownership) below | `concrete-kem-c12-mp-cat5/settings`, `concrete-kem-c12-mp-cat5/declaration`, `concrete-kem-c12-mp-cat5/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [lattice-capability](#import-lattice-capability), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port) | CR-08@v3, CD-08, R01, R09, E93, E94 Category 5 `C12-MP` KEM conformance and microbenchmark |

#### concrete-kem-c12-mp-cat5/concrete ownership

- Thin pure-Rust `L1-CT` Category 5 `[MP12]` `Module-LWE` `IKemPort` concrete wrapping `L0` `ct-lattice-verify` (`ntt_ring`) and `L1-CT` `ct-lattice-prover` (`discrete_gaussian`, `mp12_trapdoor`, `c12_mp_kem`, which imports `L0` `ct-lattice-verify` directly so ring/NTT constants never diverge; `R_p = Z_p[X]/(X^{256}+1)`, `p ≡ 5 mod 8`: trapdoor `T_0` setup zeroizing `R_Z`, compact `e_{rest}` credentials reconstructing `a_head` mod `p`, `O(1)` supply-independent sidecars `R01`, constant-invariant 1D integer Gaussian `reissue` across unbounded resales `R09`, `SHAKE256` Fujisaki–Okamoto capsules, and 0-byte `checkCapsule`) over `L0` `ct-boundary-wrappers`, `L1-CT` `chaintorrent-products`, and injected `entropy-port`, `hashing-port`, and `kdf-port` calls; declares `criterion` `bench.rs`.

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_bw["boundary-wrappers (L0 ct-boundary-wrappers)"]
        u_cc["canonical-codec (L0 ct-canonical-frame + L1-CT ct-canonical-codec-evm)"]
        u_pp["protocol-products (L0 ct-core-types / ct-crypto-* + L1-CT chaintorrent-products)"]
        u_tc["telemetry-capture (L0 ct-test-support, test-support)"]
        u_lat["lattice-capability (L0 ct-lattice-verify + L1-CT ct-lattice-prover)"]
        u_ent["entropy-port"]
        u_hash["hashing-port"]
        u_kdf["kdf-port"]
        u_sig["signature-port"]
        u_kem["kem-port"]
        u_ciph["cipher-port"]
    end

    subgraph os_entropy["Primary OS CSPRNG Adapter (source-unit)"]
        direction TB
        ae_s["adapter-entropy-os/settings"] --> ae_d["adapter-entropy-os/declaration"] --> ae_e["adapter-entropy-os/error"] --> ae_a["adapter-entropy-os/adapter"]
    end

    subgraph sym_concs["Hashing, KDF & Payload-Cipher Concretes (source-unit)"]
        direction TB
        ch_s["concrete-hashing-ct-merkle/settings"] --> ch_d["concrete-hashing-ct-merkle/declaration"] --> ch_e["concrete-hashing-ct-merkle/error"] --> ch_te["concrete-hashing-ct-merkle/tree_engine"] --> ch_c["concrete-hashing-ct-merkle/concrete"]
        chb_s["concrete-hashing-blake3-bao/settings"] --> chb_d["concrete-hashing-blake3-bao/declaration"] --> chb_e["concrete-hashing-blake3-bao/error"] --> chb_c["concrete-hashing-blake3-bao/concrete"]
        ck_s["concrete-kdf-kmac256/settings"] --> ck_d["concrete-kdf-kmac256/declaration"] --> ck_e["concrete-kdf-kmac256/error"] --> ck_c["concrete-kdf-kmac256/concrete"]
        ckb_s["concrete-kdf-blake3-keyed/settings"] --> ckb_d["concrete-kdf-blake3-keyed/declaration"] --> ckb_e["concrete-kdf-blake3-keyed/error"] --> ckb_c["concrete-kdf-blake3-keyed/concrete"]
        ccip_s["concrete-cipher-aes-256-ctr/settings"] --> ccip_d["concrete-cipher-aes-256-ctr/declaration"] --> ccip_e["concrete-cipher-aes-256-ctr/error"] --> ccip_c["concrete-cipher-aes-256-ctr/concrete"]
    end

    subgraph pq_cat5["Primary Category 5 Signature & C12-MP KEM Concretes (source-unit)"]
        direction TB
        cs_s["concrete-signature-ml-dsa-87/settings"] --> cs_d["concrete-signature-ml-dsa-87/declaration"] --> cs_e["concrete-signature-ml-dsa-87/error"] --> cs_c["concrete-signature-ml-dsa-87/concrete"]
        ckem_s["concrete-kem-c12-mp-cat5/settings"] --> ckem_d["concrete-kem-c12-mp-cat5/declaration"] --> ckem_e["concrete-kem-c12-mp-cat5/error"] --> ckem_c["concrete-kem-c12-mp-cat5/concrete"]
    end

    u_bw --> os_entropy
    u_ent --> os_entropy
    u_bw --> sym_concs
    u_pp --> sym_concs
    u_cc --> ck_c
    u_cc --> ckb_c
    u_hash --> ch_s
    u_hash --> chb_s
    u_kdf --> ck_s
    u_kdf --> ckb_s
    u_ciph --> ccip_s
    u_bw --> pq_cat5
    u_pp --> pq_cat5
    u_ent --> pq_cat5
    u_sig --> cs_s
    u_hash --> ckem_d
    u_kdf --> ckem_d
    u_kem --> ckem_s
    u_lat --> ckem_c
    u_tc -.->|test-support| ae_a

    subgraph downstream["Downstream Peer Consumers (Composition Roots Only)"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    os_entropy --> d_wf
    sym_concs --> d_wf
    pq_cat5 --> d_wf
    os_entropy --> d_shells
    sym_concs --> d_shells
    pq_cat5 --> d_shells
```

---

## Outbound Peer Connections

### Export: primary-entropy-adapter
- **Producers:** `adapter-entropy-os/{settings,declaration,error,adapter}`
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: primary-entropy-adapter](./workflows-and-composition.md#import-primary-entropy-adapter)
  - [shells-services-and-release.md — Import: primary-entropy-adapter](./shells-services-and-release.md#import-primary-entropy-adapter)

### Export: primary-and-symmetric-cryptographic-concretes
- **Producers:** `concrete-hashing-ct-merkle/{settings,declaration,error,tree_engine,concrete}`, `concrete-hashing-blake3-bao/{settings,declaration,error,concrete}`, `concrete-kdf-kmac256/{settings,declaration,error,concrete}`, `concrete-kdf-blake3-keyed/{settings,declaration,error,concrete}`, `concrete-cipher-aes-256-ctr/{settings,declaration,error,concrete}`, `concrete-signature-ml-dsa-87/{settings,declaration,error,concrete}`, `concrete-kem-c12-mp-cat5/{settings,declaration,error,concrete}`
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: primary-and-symmetric-cryptographic-concretes](./workflows-and-composition.md#import-primary-and-symmetric-cryptographic-concretes)
  - [shells-services-and-release.md — Import: primary-and-symmetric-cryptographic-concretes](./shells-services-and-release.md#import-primary-and-symmetric-cryptographic-concretes)

---

## Threshold Splits

- **Folder split threshold:** All units in this subgroup (`33` internal nodes across `8` packages) are mapped at `<package>/<folder>` source-unit resolution; any folder whose responsibility grows beyond one primary function or `< 600` lines per file splits into two flat child node folders ([standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md), [file-length.md](../../agents/process/proof/file-length.md)).
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Whenever additions push this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges, split along the zero-edge parallel implementation seam into `symmetric-hashing-and-cipher-concretes.md` (`concrete-hashing-*`, `concrete-kdf-*`, `concrete-cipher-aes-256-ctr`) and `primary-entropy-and-cat5-concretes.md` (`adapter-entropy-os`, `concrete-signature-ml-dsa-87`, `concrete-kem-c12-mp-cat5`).
