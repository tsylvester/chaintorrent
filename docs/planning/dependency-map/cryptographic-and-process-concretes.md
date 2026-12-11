# Dependency Subgroup: Process-Boundary Infrastructure Adapters & Cryptographic Concretes

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Thin concrete packages (one package per selectable concrete identifier) and OS/saga-custody process-boundary adapter packages implementing the upstream family ports of [process-and-custody-ports.md](./process-and-custody-ports.md), [cryptographic-delivery-families.md](./cryptographic-delivery-families.md), and `cipher-port` from [host-and-stage-ports.md](./host-and-stage-ports.md).
Primary post-quantum cryptographic concretes and `adapter-entropy-os` are mapped at flat `<package>/<folder>` **source-unit** resolution (`settings` → `declaration` → `error` → `adapter` / `concrete`), while remaining OS/custody adapters and classical/hybrid selectable concrete packages are mapped as **thin-package clusters** with per-folder `bench.rs` microbenchmarks declared directly on benchmarked rows and zero consumers outside composition roots.

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers)
- **Consumed by:** All adapter and concrete packages in this subgroup

### Import: canonical-codec
- **Upstream source:** [foundation-and-core-primitives.md — Export: canonical-codec](./foundation-and-core-primitives.md#export-canonical-codec)
- **Consumed by:** `concrete-chain-forms-evm`, `concrete-kdf-{kmac256,blake3-keyed}`

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products)
- **Consumed by:** All adapter and concrete packages in this subgroup

### Import: lattice-capability
- **Upstream source:** [foundation-and-core-primitives.md — Export: lattice-capability](./foundation-and-core-primitives.md#export-lattice-capability)
- **Consumed by:** `concrete-kem-c12-mp`, `concrete-kem-dual-c12-bls12-381`, `concrete-envelope-mlwe`, `concrete-envelope-dual-mlwe-elgamal-bls12-381`, `concrete-proof-lnp22-ve`, `concrete-proof-dual-lnp22-schnorr-bls12-381` (pure-PQ lattice algebra; zero `pairing-capability` dependency on pure-PQ concretes)

### Import: pairing-capability
- **Upstream source:** [foundation-and-core-primitives.md — Export: pairing-capability](./foundation-and-core-primitives.md#export-pairing-capability)
- **Consumed by:** `concrete-kem-dual-c12-bls12-381`, `concrete-kem-bb1-*`, `concrete-envelope-dual-mlwe-elgamal-bls12-381`, `concrete-envelope-elgamal-*`, `concrete-proof-dual-lnp22-schnorr-bls12-381`, `concrete-proof-schnorr-*` (zero pure-PQ concrete depends on `pairing-capability`)

### Import: hash-to-scalar-capability
- **Upstream source:** [foundation-and-core-primitives.md — Export: hash-to-scalar-capability](./foundation-and-core-primitives.md#export-hash-to-scalar-capability)
- **Consumed by:** `concrete-kem-dual-c12-bls12-381`, `concrete-kem-bb1-*`, `concrete-envelope-dual-mlwe-elgamal-bls12-381`, `concrete-envelope-elgamal-*`, `concrete-proof-dual-lnp22-schnorr-bls12-381`, `concrete-proof-schnorr-*`

### Import: pairing-protocol-capability
- **Upstream source:** [foundation-and-core-primitives.md — Export: pairing-protocol-capability](./foundation-and-core-primitives.md#export-pairing-protocol-capability)
- **Consumed by:** `concrete-kem-dual-c12-bls12-381`, `concrete-kem-bb1-*`, `concrete-envelope-dual-mlwe-elgamal-bls12-381`, `concrete-envelope-elgamal-*`, `concrete-proof-dual-lnp22-schnorr-bls12-381`, `concrete-proof-schnorr-*`

### Import: entropy-port
- **Upstream source:** [process-and-custody-ports.md — Export: entropy-port](./process-and-custody-ports.md#export-entropy-port)
- **Consumed by:** `adapter-entropy-os`, `concrete-signature-{ml-dsa-87,ml-dsa-65,composite-mldsa87-p384}`, `concrete-kem-*`, `concrete-envelope-*`, `concrete-proof-*`

### Import: clock-port
- **Upstream source:** [process-and-custody-ports.md — Export: clock-port](./process-and-custody-ports.md#export-clock-port)
- **Consumed by:** `adapter-clock-os`, `adapter-idempotency-store-redb`

### Import: filesystem-port
- **Upstream source:** [process-and-custody-ports.md — Export: filesystem-port](./process-and-custody-ports.md#export-filesystem-port)
- **Consumed by:** `adapter-filesystem-os`, `adapter-idempotency-store-redb`

### Import: idempotency-store-port
- **Upstream source:** [process-and-custody-ports.md — Export: idempotency-store-port](./process-and-custody-ports.md#export-idempotency-store-port)
- **Consumed by:** `adapter-idempotency-store-redb`, `adapter-operator-escalation-ipc`

### Import: at-rest-cipher-port
- **Upstream source:** [process-and-custody-ports.md — Export: at-rest-cipher-port](./process-and-custody-ports.md#export-at-rest-cipher-port)
- **Consumed by:** `adapter-at-rest-cipher-aes-gcm`, `adapter-idempotency-store-redb`

### Import: operator-escalation-port
- **Upstream source:** [process-and-custody-ports.md — Export: operator-escalation-port](./process-and-custody-ports.md#export-operator-escalation-port)
- **Consumed by:** `adapter-operator-escalation-ipc`

### Import: hashing-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: hashing-port](./cryptographic-delivery-families.md#export-hashing-port)
- **Consumed by:** `concrete-hashing-{ct-merkle,blake3-bao}`, `concrete-kem-*`, `concrete-envelope-mlwe`, `concrete-proof-lnp22-ve`

### Import: kdf-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: kdf-port](./cryptographic-delivery-families.md#export-kdf-port)
- **Consumed by:** `concrete-kdf-{kmac256,blake3-keyed}`, `concrete-kem-*`, `concrete-envelope-{mlwe,ml-kem-pairwise}`

### Import: signature-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: signature-port](./cryptographic-delivery-families.md#export-signature-port)
- **Consumed by:** `concrete-signature-{ml-dsa-87,ml-dsa-65,composite-mldsa87-p384,ed25519,secp256k1}`

### Import: chain-forms-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: chain-forms-port](./cryptographic-delivery-families.md#export-chain-forms-port)
- **Consumed by:** `concrete-chain-forms-evm`, `concrete-proof-*`

### Import: kem-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: kem-port](./cryptographic-delivery-families.md#export-kem-port)
- **Consumed by:** `concrete-kem-*`, `concrete-proof-*`

### Import: envelope-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: envelope-port](./cryptographic-delivery-families.md#export-envelope-port)
- **Consumed by:** `concrete-envelope-*`, `concrete-proof-*`

### Import: proof-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: proof-port](./cryptographic-delivery-families.md#export-proof-port)
- **Consumed by:** `concrete-proof-*`

### Import: cipher-port
- **Upstream source:** [host-and-stage-ports.md — Export: cipher-port](./host-and-stage-ports.md#export-cipher-port)
- **Consumed by:** `concrete-cipher-aes-256-ctr`

---

## Components

| Source unit / Thin-package cluster | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `adapter-entropy-os/settings` | Adapter: zero-setting admission refusing extra configuration keys for OS CSPRNG | [entropy-port](#import-entropy-port) | CR-05 strict zero-setting configuration refusal |
| `adapter-entropy-os/declaration` | Adapter: static `EntropyDeclaration` for OS CSPRNG | `adapter-entropy-os/settings`, [boundary-wrappers](#import-boundary-wrappers), [entropy-port](#import-entropy-port) | CR-05 OS entropy declaration |
| `adapter-entropy-os/error` | Adapter: thread-safe `OsEntropyError` confining `getrandom` failures | `adapter-entropy-os/declaration`, [entropy-port](#import-entropy-port) | CR-05 owned thread-safe OS entropy error |
| `adapter-entropy-os/adapter` | Adapter: `IEntropyPort` implementation over `getrandom`/`rand_core`, running producer/consumer/port contract runners | `adapter-entropy-os/settings`, `adapter-entropy-os/declaration`, `adapter-entropy-os/error`, [boundary-wrappers](#import-boundary-wrappers), [entropy-port](#import-entropy-port) | CR-05 OS CSPRNG port conformance |
| `adapter-clock-os` (adapter package) | Adapter package (`settings`, `declaration`, `error`, `adapter`): OS monotonic and wall-clock `IClockPort` implementation | [boundary-wrappers](#import-boundary-wrappers), [clock-port](#import-clock-port) | XA-06, XA-10 OS clock port conformance |
| `adapter-filesystem-os` (adapter package) | Adapter package (`settings`, `declaration`, `error`, `adapter`): OS principal-permissioned directories and atomic temp-then-rename `IFilesystemPort` implementation (zero `idempotency-store-port` inner selection) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [filesystem-port](#import-filesystem-port) | SI-05, PR-04 OS filesystem and atomic-rename port conformance |
| `adapter-idempotency-store-redb` (adapter package) | Adapter package (`settings`, `declaration`, `error`, `adapter`): `redb`-backed `IIdempotencyStorePort` enforcing monotonic fencing-token leases, at-rest encrypted single-use custody (`at-rest-cipher-port/call`), and data-only outcome records | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [filesystem-port](#import-filesystem-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [idempotency-store-port](#import-idempotency-store-port) | XA-03 durable lease-fenced idempotency store conformance |
| `adapter-at-rest-cipher-aes-gcm` (adapter package) | Adapter package (`settings`, `declaration`, `error`, `adapter`): `aes-gcm` authenticated `IAtRestCipherPort` implementation with key-zeroizing custody erasure | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [at-rest-cipher-port](#import-at-rest-cipher-port) | CR-07, IW-05 at-rest custody encryption conformance |
| `adapter-operator-escalation-ipc` (adapter package) | Adapter package (`settings`, `declaration`, `error`, `adapter`): local IPC/diagnostic alert `IOperatorEscalationPort` implementation with key-deduplicated `resumable` incident records | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port), [operator-escalation-port](#import-operator-escalation-port) | XA-03, XA-04, RO-05 unresolvable-lease operator escalation conformance |
| `concrete-hashing-ct-merkle/settings` | Concrete: zero-setting admission refusing extra configuration keys | [hashing-port](#import-hashing-port) | Configuration refusal on extra settings |
| `concrete-hashing-ct-merkle/declaration` | Concrete: static declaration for `CT-MERKLE-512-4K-V1` (`4 KiB` leaves, `3.125%` outboard, `Public`/`Keyed`/`Absent` disclosure, `SHAKE256` XOF) | `concrete-hashing-ct-merkle/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port) | CR-02, CR-11 `CT-MERKLE-512-4K-V1` form declaration |
| `concrete-hashing-ct-merkle/error` | Concrete: `CtMerkleError` over slice, outboard, and challenge refusals | `concrete-hashing-ct-merkle/declaration`, [hashing-port](#import-hashing-port) | CR-02, EC-02 typed Merkle refusal fidelity |
| `concrete-hashing-ct-merkle/tree_engine` | Concrete (`pub(crate)`): pure-Rust `tiny-keccak` (`cshake`, `kmac`, `shake`) `4 KiB`-leaf `3.125%` outboard builder, streaming slice extractor/verifier, and random `5,256 B` audit-packet proof engine | `concrete-hashing-ct-merkle/declaration`, `concrete-hashing-ct-merkle/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-02, CR-11, EC-02, SW-04 `CT-MERKLE-512-4K-V1` tree, slice, and audit-packet engine |
| `concrete-hashing-ct-merkle/concrete` | Concrete: `IHashingPort` implementation dispatching over `concrete-hashing-ct-merkle/tree_engine` and `protocol-products/merkle_commitment`; declares `criterion` `bench.rs` | `concrete-hashing-ct-merkle/settings`, `concrete-hashing-ct-merkle/declaration`, `concrete-hashing-ct-merkle/error`, `concrete-hashing-ct-merkle/tree_engine`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port) | CR-02, CR-11, EC-02, SW-04, E93 `CT-MERKLE-512-4K-V1` conformance and throughput microbenchmark |
| `concrete-hashing-blake3-bao` (concrete package) | Thin concrete package (`settings`, `declaration`, `error`, `concrete` declaring `criterion` `bench.rs`): `BLAKE3`/`Bao` `1 KiB`-leaf `IHashingPort` implementation for classical `Base` ciphertext and sidecar objects | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port) | CR-02, CR-11 classical `BLAKE3`/`Bao` commitment conformance and microbenchmark |
| `concrete-kdf-kmac256/settings` | Concrete: zero-setting admission refusing extra configuration keys | [kdf-port](#import-kdf-port) | Configuration refusal on extra settings |
| `concrete-kdf-kmac256/declaration` | Concrete: static declaration for `NIST SP 800-185` `KMAC256` | `concrete-kdf-kmac256/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [kdf-port](#import-kdf-port) | CR-05, CR-11 `KMAC256` form declaration |
| `concrete-kdf-kmac256/error` | Concrete: `Kmac256Error` over customization and width refusals | `concrete-kdf-kmac256/declaration`, [kdf-port](#import-kdf-port) | CR-05 typed KDF error fidelity |
| `concrete-kdf-kmac256/concrete` | Concrete: pure-Rust `tiny-keccak` (`kmac`) `KMAC256` `IKdfPort` implementation proven against NIST CAVP vectors; declares `criterion` `bench.rs` | `concrete-kdf-kmac256/settings`, `concrete-kdf-kmac256/declaration`, `concrete-kdf-kmac256/error`, [boundary-wrappers](#import-boundary-wrappers), [canonical-codec](#import-canonical-codec), [protocol-products](#import-protocol-products), [kdf-port](#import-kdf-port) | CR-05, CR-11, E93 `KMAC256` CAVP conformance and latency microbenchmark |
| `concrete-kdf-blake3-keyed` (concrete package) | Thin concrete package (`settings`, `declaration`, `error`, `concrete` declaring `criterion` `bench.rs`): `BLAKE3` keyed-derivation `IKdfPort` implementation for classical `Base` suites | [boundary-wrappers](#import-boundary-wrappers), [canonical-codec](#import-canonical-codec), [protocol-products](#import-protocol-products), [kdf-port](#import-kdf-port) | CR-05, CR-11 classical `BLAKE3` KDF conformance and microbenchmark |
| `concrete-signature-ml-dsa-87/settings` | Concrete: zero-setting admission refusing extra configuration keys | [signature-port](#import-signature-port) | Configuration refusal on extra settings |
| `concrete-signature-ml-dsa-87/declaration` | Concrete: static declaration for `FIPS 204` `ML-DSA-87` (`uint16` `scheme_id`, `ctx ≤ 255 B`, fixed inner `entropy-port` selection) | `concrete-signature-ml-dsa-87/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [signature-port](#import-signature-port) | CR-03 Category 5 `ML-DSA-87` declaration |
| `concrete-signature-ml-dsa-87/error` | Concrete: `MlDsa87Error` carrying inner `EntropyError` unchanged | `concrete-signature-ml-dsa-87/declaration`, [entropy-port](#import-entropy-port), [signature-port](#import-signature-port) | CR-03 inner entropy error preservation |
| `concrete-signature-ml-dsa-87/concrete` | Concrete: pure-Rust `fips204` `ML-DSA-87` `ISignaturePort` implementation over injected `entropy-port/call` (ACVP & Wycheproof vectors); declares `criterion` `bench.rs` | `concrete-signature-ml-dsa-87/settings`, `concrete-signature-ml-dsa-87/declaration`, `concrete-signature-ml-dsa-87/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [signature-port](#import-signature-port) | CR-03, E93 `ML-DSA-87` conformance and signing/verification microbenchmark |
| `concrete-signature-{ml-dsa-65,composite-mldsa87-p384,ed25519,secp256k1}` (concrete packages) | Four thin concrete packages (one package per identifier: `FIPS 204` `ML-DSA-65`, `RFC 10073` `MLDSA87-ECDSA-P384-SHA512` `S40`, `Ed25519`, and classical-`Base`-only `secp256k1` `X33`), each owning `settings`, `declaration`, `error`, `concrete` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [signature-port](#import-signature-port) | CR-03, IW-07, LC-13, S40, X33 per-scheme signature contract conformance |
| `concrete-chain-forms-evm` (concrete package) | Thin concrete package (`settings` zero-setting admission refusing extra keys, `declaration`, `error`, `concrete`): `bytes20` EVM identity derivation, EIP-712 explicit-nonce signed intents, and `ChainedSchnorr`/`UnchainedLnp22`/`AlternativeDConjunctive` delivery-statement transcripts | [boundary-wrappers](#import-boundary-wrappers), [canonical-codec](#import-canonical-codec), [protocol-products](#import-protocol-products), [chain-forms-port](#import-chain-forms-port) | CR-09, LC-13, S32, X33 EVM chain transcript and signed-intent form conformance |
| `concrete-cipher-aes-256-ctr` (concrete package) | Thin concrete package (`settings`, `declaration`, `error`, `concrete` declaring `criterion` `bench.rs`): `AES-256-CTR` `64/64` counter-layout `ICipherPort` implementation via RustCrypto `aes`/`ctr` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [cipher-port](#import-cipher-port) | CR-01 `AES-256-CTR` block-counter conformance and throughput microbenchmark |
| `concrete-kem-c12-mp/settings` | Concrete: zero-setting admission refusing extra configuration keys | [kem-port](#import-kem-port) | Configuration refusal on extra settings |
| `concrete-kem-c12-mp/declaration` | Concrete: static declaration for `[MP12]` `Module-LWE` `C12-MP` (`AssetScope`, fixed inner `entropy-port`, `hashing-port`, `kdf-port` selections, zero `pairing` dependency) | `concrete-kem-c12-mp/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port) | CR-08, CD-08 `C12-MP` asset-scope declaration |
| `concrete-kem-c12-mp/error` | Concrete: `C12MpError` carrying inner `EntropyError`, `HashingError`, and `KdfError` unchanged | `concrete-kem-c12-mp/declaration`, [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port) | CR-08 inner family error fidelity |
| `concrete-kem-c12-mp/concrete` | See [concrete-kem-c12-mp/concrete ownership](#concrete-kem-c12-mpconcrete-ownership) below | `concrete-kem-c12-mp/settings`, `concrete-kem-c12-mp/declaration`, `concrete-kem-c12-mp/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [lattice-capability](#import-lattice-capability), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port) | CR-08, CD-08, E93, E94 `C12-MP` KEM conformance and microbenchmark |
| `concrete-kem-dual-c12-bls12-381` (concrete package) | Thin concrete package (`settings`, `declaration`, `error`, `concrete` declaring `criterion` `bench.rs`): `Alternative D` `C11a` + `C12-MP` `KMAC256` dual-PRF combiner (`EntitlementScope`, `S32`) over `lattice-capability/c12_mp_kem` and `pairing-protocol-capability/bb1_kem` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [lattice-capability](#import-lattice-capability), [pairing-capability](#import-pairing-capability), [hash-to-scalar-capability](#import-hash-to-scalar-capability), [pairing-protocol-capability](#import-pairing-protocol-capability), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port) | CR-08, CD-08, S32 dual-KEM combiner conformance and microbenchmark |
| `concrete-kem-bb1-{bls12-381-arkworks,bls12-381-halo2curves,bn254-arkworks,bn254-halo2curves}` (concrete packages) | Four thin concrete packages (one per selectable classical pairing instantiation over `pairing-protocol-capability/bb1_kem`, each `concrete` folder declaring `criterion` `bench.rs`) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [pairing-capability](#import-pairing-capability), [hash-to-scalar-capability](#import-hash-to-scalar-capability), [pairing-protocol-capability](#import-pairing-protocol-capability), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port) | CR-08, CD-08, EC-06 per-curve Boneh–Boyen KEM conformance and microbenchmarks |
| `concrete-envelope-mlwe` & `concrete-envelope-ml-kem-pairwise` (concrete packages) | Two thin pure-PQ concrete packages (`concrete-envelope-mlwe` over `lattice-capability/mlwe_envelope_pop` for `(seed_B, t_B)` + `T1` short-key PoP + stream mask; `concrete-envelope-ml-kem-pairwise` over `ml-kem`/`p384` for `Q17g` hedged `ML-KEM-1024` + `P-384` floor with immediate `dk_pair` zeroization `IW-05`, `X33`; zero `pairing-capability` dep), each `concrete` declaring `criterion` `bench.rs` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [lattice-capability](#import-lattice-capability), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [envelope-port](#import-envelope-port) | CR-04, LC-08, IW-05, X33, E93 PQ recipient and pairwise envelope conformance and microbenchmarks |
| `concrete-envelope-dual-mlwe-elgamal-bls12-381` & `concrete-envelope-elgamal-{bls12-381-arkworks,bls12-381-halo2curves,bn254-arkworks,bn254-halo2curves}` (concrete packages) | Five thin envelope concrete packages (`Alternative D` `DualModuleLweBls12_381` `S32` dual-envelope concrete declaring `criterion` `bench.rs` over `lattice-capability/mlwe_envelope_pop` + `pairing-protocol-capability/elgamal_envelope`, and four classical ElGamal concretes) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [lattice-capability](#import-lattice-capability), [pairing-capability](#import-pairing-capability), [hash-to-scalar-capability](#import-hash-to-scalar-capability), [pairing-protocol-capability](#import-pairing-protocol-capability), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [envelope-port](#import-envelope-port) | CR-04, LC-08, S32 dual and classical pairing ElGamal and PoP conformance |
| `concrete-proof-lnp22-ve`, `concrete-proof-dual-lnp22-schnorr-bls12-381`, & `concrete-proof-schnorr-{bls12-381-arkworks,bls12-381-halo2curves,bn254-arkworks,bn254-halo2curves}` (concrete packages) | See [concrete-proof packages ownership](#concrete-proof-packages-ownership) below | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [lattice-capability](#import-lattice-capability), [pairing-capability](#import-pairing-capability), [hash-to-scalar-capability](#import-hash-to-scalar-capability), [pairing-protocol-capability](#import-pairing-protocol-capability), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), [proof-port](#import-proof-port) | CR-09, CD-01 to CD-03, S32, X29, X31, E93 delivery-proof conformance and microbenchmarks |

#### concrete-kem-c12-mp/concrete ownership

- Thin pure-Rust `[MP12]` `Module-LWE` `IKemPort` concrete delegating ring/NTT, Gaussian/trapdoor, and `C12-MP` operations to `lattice-capability/c12_mp_kem` (`R_p = Z_p[X]/(X^{256}+1)`, `p ≡ 5 mod 8`: trapdoor `T_0` setup zeroizing `R_Z`, compact `e_{rest}` credentials reconstructing `a_head` mod `p`, constant-invariant 1D integer Gaussian `reissue` across unbounded resales `R09`, `SHAKE256` Fujisaki–Okamoto capsules, and 0-byte `checkCapsule`) over injected `entropy-port`, `hashing-port`, and `kdf-port` calls; declares `criterion` `bench.rs`.

#### concrete-proof packages ownership

- `concrete-proof-lnp22-ve` (zero `pairing-capability` dependency, `concrete` declaring `criterion` `bench.rs`): thin `IDeliveryProofPort` concrete over `lattice-capability/{lnp22_ve_prover,lnp22_ve_verifier}` proving `E77` (`LNP22`) exact (`c_bar = 1, α_slack = 1`) `ABDLOP` norm bounds + `E84` 512-bit round-chained QROM Fiat–Shamir 1-step unchained validity of `E_n` across mint, resale, grant, and replacement with zero outer parallel repetition (`X31`).
- `concrete-proof-dual-lnp22-schnorr-bls12-381` (`concrete` declaring `criterion` `bench.rs`): thin `Alternative D` (`DualModuleLweBls12_381`, `S32`) conjunctive delivery-proof concrete over `lattice-capability/{lnp22_ve_prover,lnp22_ve_verifier}` and `pairing-protocol-capability/{schnorr_prover,schnorr_verifier}` binding `(E_C11a, π_C11a, E_C12, π_C12)` under one shared `bytes64` `T3` context digest.
- Four thin classical `concrete-proof-schnorr-*` packages (each `concrete` declaring `criterion` `bench.rs`): instantiate `pairing-protocol-capability/{schnorr_prover,schnorr_verifier}` per selectable pairing curve/backend (`E_o`-chained mint/transfer provers and dual-form reference verifiers).

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_found["foundation-and-core-primitives.md (wrappers, codecs, products, lattice & pairing/scalar capabilities)"]
        u_proc["process-and-custody-ports.md (entropy, clock, filesystem, idempotency-store, at-rest-cipher, escalation ports)"]
        u_cryp["cryptographic-delivery-families.md (hashing, kdf, signature, chain-forms, kem, envelope, proof ports)"]
        u_ciph["host-and-stage-ports.md (cipher-port)"]
    end

    subgraph os_adapters["OS & Saga-Custody Process-Boundary Adapter Packages"]
        direction TB
        ae_s["adapter-entropy-os/settings"] --> ae_d["adapter-entropy-os/declaration"] --> ae_e["adapter-entropy-os/error"] --> ae_a["adapter-entropy-os/adapter"]
        ac_clk["adapter-clock-os"]
        ac_fs["adapter-filesystem-os"]
        ac_ids["adapter-idempotency-store-redb"]
        ac_arc["adapter-at-rest-cipher-aes-gcm"]
        ac_esc["adapter-operator-escalation-ipc"]
    end

    subgraph prim_concs["Foundational Hashing, KDF, Signature, Forms & Cipher Concretes"]
        direction TB
        ch_s["concrete-hashing-ct-merkle/settings"] --> ch_d["concrete-hashing-ct-merkle/declaration"] --> ch_e["concrete-hashing-ct-merkle/error"] --> ch_te["concrete-hashing-ct-merkle/tree_engine"] --> ch_c["concrete-hashing-ct-merkle/concrete"]
        ch_b3["concrete-hashing-blake3-bao"]
        ck_s["concrete-kdf-kmac256/settings"] --> ck_d["concrete-kdf-kmac256/declaration"] --> ck_e["concrete-kdf-kmac256/error"] --> ck_c["concrete-kdf-kmac256/concrete"]
        ck_b3["concrete-kdf-blake3-keyed"]
        cs_s["concrete-signature-ml-dsa-87/settings"] --> cs_d["concrete-signature-ml-dsa-87/declaration"] --> cs_e["concrete-signature-ml-dsa-87/error"] --> cs_c["concrete-signature-ml-dsa-87/concrete"]
        cs_oth["concrete-signature-{ml-dsa-65,composite,ed25519,secp256k1}"]
        ccf["concrete-chain-forms-evm"]
        ccip["concrete-cipher-aes-256-ctr"]
    end

    subgraph deliv_concs["KEM, Envelope & Delivery-Proof Thin Concrete Packages"]
        direction TB
        ckem_s["concrete-kem-c12-mp/settings"] --> ckem_d["concrete-kem-c12-mp/declaration"] --> ckem_e["concrete-kem-c12-mp/error"] --> ckem_c["concrete-kem-c12-mp/concrete"]
        ckem_dual["concrete-kem-dual-c12-bls12-381"]
        ckem_bb1["concrete-kem-bb1-{bls12-381,bn254}-{arkworks,halo2curves}"]
        cenv_pq["concrete-envelope-{mlwe,ml-kem-pairwise}"]
        cenv_elg["concrete-envelope-{dual-mlwe-elgamal-bls12-381,elgamal-*}"]
        cprf["concrete-proof-{lnp22-ve,dual-lnp22-schnorr-bls12-381,schnorr-*}"]
    end

    u_found --> os_adapters
    u_proc --> os_adapters
    u_found --> prim_concs
    u_proc --> prim_concs
    u_cryp --> prim_concs
    u_ciph --> ccip
    u_found --> deliv_concs
    u_proc --> deliv_concs
    u_cryp --> deliv_concs

    subgraph downstream["Downstream Peer Consumers (Composition Roots Only)"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    os_adapters --> d_wf
    prim_concs --> d_wf
    deliv_concs --> d_wf
    os_adapters --> d_shells
    prim_concs --> d_shells
    deliv_concs --> d_shells
```

---

## Outbound Peer Connections

### Export: process-and-custody-adapters
- **Producers:** `adapter-entropy-os`, `adapter-clock-os`, `adapter-filesystem-os`, `adapter-idempotency-store-redb`, `adapter-at-rest-cipher-aes-gcm`, `adapter-operator-escalation-ipc`
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: process-and-custody-adapters](./workflows-and-composition.md#import-process-and-custody-adapters)
  - [shells-services-and-release.md — Import: process-and-custody-adapters](./shells-services-and-release.md#import-process-and-custody-adapters)

### Export: cryptographic-and-delivery-concretes
- **Producers:** `concrete-hashing-{ct-merkle,blake3-bao}`, `concrete-kdf-{kmac256,blake3-keyed}`, `concrete-signature-{ml-dsa-87,ml-dsa-65,composite-mldsa87-p384,ed25519,secp256k1}`, `concrete-chain-forms-evm`, `concrete-cipher-aes-256-ctr`, `concrete-kem-{c12-mp,dual-c12-bls12-381,bb1-*}`, `concrete-envelope-{mlwe,ml-kem-pairwise,dual-mlwe-elgamal-bls12-381,elgamal-*}`, `concrete-proof-{lnp22-ve,dual-lnp22-schnorr-bls12-381,schnorr-*}`
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: cryptographic-and-delivery-concretes](./workflows-and-composition.md#import-cryptographic-and-delivery-concretes)
  - [shells-services-and-release.md — Import: cryptographic-and-delivery-concretes](./shells-services-and-release.md#import-cryptographic-and-delivery-concretes)
