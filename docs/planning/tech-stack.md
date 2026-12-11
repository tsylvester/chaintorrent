<!-- Template: synthesis_tech_stack.md -->
# Tech Stack Recommendations

The technologies the ChainTorrent MVP and its reconciled post-quantum transition (`Log 57`) are built with. The marked kinds are members of a statement-class identifier with one canonical spelling per member — **fixed**, **recommended**, **external-context** — used as record keys and comparisons rather than text.

**Fixed** means an upstream or peer document decides it: [MVP Application Requirements](../research/MVP%20Application%20Requirements.md) fix languages and runtimes, [post-quantum-transition.md](../research/post-quantum-transition.md), [cryptography.md](../research/cryptography.md), and [MVP Scope](../research/MVP%20Scope.md) fix primitives, standards, and the two-stage chain boundary (`Base → Chain_PQ`), and [product-requirements.md](product-requirements.md) plus [system-architecture.md](system-architecture.md) consolidate the family inventory and platform matrix. **Recommended** means this document proposes an initial concrete library or tool that an owning concrete module may confirm or replace behind its factory surface without changing any requirement. Crate versions are external context verified when pinned by their owning concrete.

## Frontend Stack

**Fixed.** Deployable applications with a graphical interface use Tauri; headless services and the CLI are Rust without Tauri. The Visual Studio Code extension is TypeScript because the extension host requires it. The npm bootstrap package contains the minimum JavaScript or TypeScript that npm lifecycle conventions require. TypeScript surfaces are thin shells that own no protocol rule, cryptographic decision, entitlement logic, package resolution, or workflow state, and any additional TypeScript module must name the host constraint that prevents Rust. Supported platforms are the platform identifier's declared members: Windows, macOS, and Linux.

**Recommended.**

| Surface | Choice | Note |
| --- | --- | --- |
| Desktop application | Tauri 2 stable | The MVP targets the stable line. Tauri's Rust core hosts the same workflow crates the daemon uses; the webview shows state, it does not compute it |
| Desktop webview UI | Plain TypeScript with a small component library, no framework mandated | The desktop surface is configuration, status, diagnostics, and consent; it does not need a large framework. Whichever is chosen, the UI calls Tauri commands that call shared Rust, and its status, diagnostics, and consent states are typed identifiers, never label text |
| Visual Studio Code extension | TypeScript against the VS Code extension API, spawning or connecting to the daemon over the authenticated local IPC | The extension bundles or downloads the signed Rust installer and never reimplements it |
| npm bootstrap package | A minimal `postinstall`-free package exposing a `bin` that invokes the signed Rust installer | Avoiding `postinstall` keeps the package from executing on transitive install; the developer runs the binary deliberately through `npx chaintorrent`, one command with no install-time script, which is the consent posture MVP Scope requires and the command SI-02 names |
| CLI | Rust, `clap` for argument parsing | Scriptable consent, configuration, diagnostics, jobs, and the recovery actions repair and uninstall, each carried as a typed action identifier; not a resolver |
| Project site, education tier | Static site (`XA-11` TLS 1.3) plus a WebAssembly build (`wasm-bindgen`) of the shared Rust domain, hashing (`CT-MERKLE-512-4K-V1` over `Keccak-f[1600]` plus legacy `blake3`/`bao`), KEM (`c12_mp` and `bb1_depth_one`), and payload-cipher (`aes_ctr`) crates against a bundled sample deployment | Fixed in scope by [MVP Scope](../research/MVP%20Scope.md): real resolution order, streaming Merkle verification, and sample capsule decapsulation in the browser with zero read-path services and no account; pure-Rust lattice, sponge, pairing, and `blake3` concretes compile cleanly to WebAssembly, and the UI states explicitly that seeding and the CAS do not run in a browser |
| Website account, rendezvous, remote head, hosted instance | Deferred to V2 | [MVP Scope](../research/MVP%20Scope.md), Website, Account, and Remote Head. When scoped: OpenID Connect for website sign-in (never a key source), signed identity-possession challenges, an outbound-only `XA-11` `RFC 10024` TLS 1.3 (`0x11ED`/`0x11EC`) rendezvous pinned under pure `ML-DSA-87` keys, and a browser view over `XA-02` IPC; all excluded from MVP declared sets until implemented |

## Backend Stack

**Fixed.** All deployable applications are Rust. Shared protocol rules, workflows, cryptography, storage, networking, credential delivery, and adapter contracts are Rust libraries so CLI, Tauri 2 desktop, daemon, and validation harness execute one behavior across three inward-pointing dependency rings.

Every external touchpoint is a capability-only adapter family crate owning its generic interface, member/value identifiers, `<Family>CollaboratorSet` and `I<Family>Collaborators` visitor bundles where only a subset of concretes require a collaborator ([composition.md](../agents/composition.md)), declaration lookup, selection admission, and composition admission (`declaration.collaborators == B::SET`) ahead of its factory, failing closed before construction or side effects.

Stage 1 launches on classical `Base` (`Base` Sepolia for harness validation), compiling Solidity to EVM bytecode strictly for `$0.00` already-public plaintext (plus the public dogfood package, `LC-03`, `S23`) with Day-1 `bytes64` `pq_key_commitment` (`ML-DSA-87`) anchors; Stage 2 stands up first-party **`Chain_PQ`** on open-source **`theQRL/go-qrl` `QRVM`** (`64 B` native addresses, `512`-bit words, `Hyperion` + PQ Solidity stdlib in v1 with V2+ `WASM`/multi-VM seams `BS27`, `0x03` `ML-DSA-87`/`65` at `125k` gas, `CSHAKE256_512`, `0x08`–`0x0E` & conjunctive `0x10`–`0x19`, `receipts_root_64B` event proofs, `1.5 MiB` `txMaxSize`, `65,536 B` `MaxCodeSize`, ~2 s BFT, native sponsorship) and imports live state via a `HARD`-finalized `B_freeze` snapshot (`S43`).

**Recommended.**

| Concern | Choice | Basis | Note |
| --- | --- | --- | --- |
| Async runtime | `tokio` | Recommended | Powers the daemon, seed host, relayer, claim verifier, and validation harness |
| Workspace layout | One Cargo workspace: a `domain` crate, a `workflows` crate, one factory crate per adapter family (exposing generic interfaces, identifiers, collaborator-bundle traits, and admissions while keeping concretes private), and one crate per deployable | [product-requirements.md](product-requirements.md), Resolved Positions | Crate boundaries enforce ring directionality and concrete privacy at compile time (`families.md`) |
| Local IPC | `ipc` family: `unix_socket` on macOS/Linux and `named_pipe` on Windows, with shared Rust authenticated framing, principal capability identifiers, and `XA-02` daemon-owned local-presence confirmation | Recommended | Enforces `XA-02` least privilege while keeping workflow request routing in the daemon composition root |
| Endpoint TLS 1.3 (`XA-11`, `Q17h`) | `rustls` with `aws-lc-rs` crypto provider negotiating `RFC 10024` `SecP384r1MLKEM1024` (`0x11ED`) primary and `X25519MLKEM768` (`0x11EC`) Category 3 floor, `TLS_AES_256_GCM_SHA384`, classical-only ECDHE and `KyberDraft` disabled, `FIPS 203` §7.2 `ek` validation, and pinned pure `ML-DSA-87` daemon/relayer keys | Fixed profile (`XA-11`); library recommended | Protects all project-operated RPC, relayer, seed-host, and claim-verifier channels against HNDL and ~256-bit ECDLP exposure (`S40`) |
| EVM client (`Base` launch stage) | `alloy` 2.5.0, isolated inside the `evm` chain-forms concrete (`bytes20` address derivation + EIP-712 signed intents), `base` chain concrete, `abi` encoding concrete, `secp256k1` signature concrete, and harness `evm` verifier concrete | Recommended | Maintained successor to `ethers-rs`; zero consumer modules outside those concretes name `alloy` |
| `Chain_PQ` node/VM & client (`Stage 2`) | Open-source Go substrate `theQRL/go-qrl` (`QRVM` / `Hyperion`) extended with `CSHAKE256_512` opcode, precompiles `0x08` (`KMAC256`), `0x09` (`ctMlwePopVerify`), `0x0A` (`ctMlweDeliverVerify`), `0x0B` (`p256`/`p384`), V2+ `0x0C` (`pqStarkVerify`), `0x0D` (`sha512hash`), `0x0E` (`ctRandaoBeacon` + system `EndBlock` hooks), and conjunctive-only `0x10`–`0x19` (`Alternative D`), `receipts_root_64B` event proofs, `1.5 MiB` `txMaxSize`, `65,536 B` `MaxCodeSize`, ~2 s BFT, native sponsorship (`LC07`), and `R_Base(B_freeze)` importer; bound in Rust by `chain-forms/pq`, `chain/pq`, and `verifier/qrvm` | Fixed substrate (`S43`, `E89`) | Reuses `go-qrl`'s `64 B` addresses, `512`-bit words, `0x03` `ML-DSA-87` (`125k` gas), and `0x06` `SHAKE256` while closing `LC01`–`LC09` (`X27`, `BS27`–`BS31`) |
| Contract toolchains & languages | Stage 1 (`Base` EVM): Solidity with Foundry (`forge`, `anvil`, `cast`) over `EIP-2537` (`BLS12-381`), `EIP-196`/`197` (`BN254`), and `RIP-7212` (`P-256`). Stage 2 (`Chain_PQ` `QRVM`): `Hyperion` / Yul-IR + PQ Solidity stdlib (`64 B` `address`, `CSHAKE256_512`, `0x03`, `0x08`–`0x0E`, conjunctive `0x10`–`0x19`; V2+ user-space `WASM`/multi-VM/`0x0C` zkVM seams, rejecting static `solc` binary rewriting `BX13`). Constants and ABI-encoded vector files are emitted from Rust by `generate` (`solidity` and `qrvm`) | Fixed languages; toolchains external context | Keeps both on-chain verifiers bit-for-bit aligned with the Rust reference (`CR-09`, `CD-03`, `BS27`) |
| Payment assets | `payment` family (`IPaymentAssetAdapter` over `CAIP-19`-mapped `bytes64` `payment_asset_id`: `native` on `Base`/Era-2 and `contract_asset` fungible tokens on tokenless Era-1 `Chain_PQ`, `BS28`) paired on chain with registry-bound `IPaymentAsset` (`IExternalEscrowVerifier` reserved; cross-currency conversion deferred to Forex Translator) | Recommended | Locks, releases, and refunds settle strictly in the publisher's named payment-asset identifier (`LC-10`) |
| Canonical encoding | `encoding` family (`IEncoderAdapter`, `IDecoderAdapter`, format-free encoding and canonical-field contracts, 64-byte root description) with `abi` concrete over `alloy` EVM ABI and 64-byte-word `QRVM` ABI | [product-requirements.md](product-requirements.md), Resolved Positions | Carries credential, key, and envelope field sequences across decoupled cryptographic families; versioned TOML is used only for human-readable settings/harness config import and export |
| Structured logging and tracing | `tracing` inside the `telemetry` family (`local_metrics` and `opentelemetry` members) | Recommended | Correlates each package request across all subsystems without redaction heuristics (`RO-04`) |
| Configuration | Workflow configuration registry over `storage` (`redb`) and `encoding` (`abi`), with secret-free versioned TOML import/export | Recommended | Stores custody references and typed capability/endpoint identifiers only (`IC-04`) |

## Data Platform

**Fixed.** Two content-addressed stores with separate owners and lifecycles: the plaintext CAS, owned by the client and keyed universally by the 64-byte `CT-MERKLE-512-4K-V1` `asset_root` (Option C1), and the ciphertext store, owned by `ISeedHostAdapter` and keyed by `bytes64` ciphertext root. A custody store holding `holder_seed` (on `root` devices only), `ML-DSA-87` device/PQ keys, `envelope_secrets`, issuance secrets, publisher seeds, and persistent envelopes — never decrypted credentials or piece-group keys (`IW-04`). A durable checkpointed job store, a versioned configuration registry, and on-chain state with calldata/event envelope recovery from any honest archive node (`CD-04`, `LC06`).

**Recommended.**

| Store | Choice | Basis | Note |
| --- | --- | --- | --- |
| Durable job store and local indexes | `storage` family (`redb` 4.3.0 member) | Recommended | Embedded ACID pure-Rust B-tree store backing job checkpoints, configuration, CAS, ciphertext, and local-metrics indexes (`XA-03`, `FF-03`) with zero external DB process |
| Plaintext CAS | `cas` family (`filesystem` member) keyed universally by 64-byte `CT-MERKLE-512-4K-V1` `asset_root`, atomic temp-then-rename commit, `redb`-indexed | Recommended | Reuse is at the verified `.tgz` tarball (`PR-04`); package managers extract per project with zero symlinks into the CAS |
| Ciphertext store | `seed-host` family: `owned` filesystem store keyed by `bytes64` ciphertext root (`redb`-indexed holding kinds `obligated` vs. `voluntary`), plus `rqbit` HTTP API delegated store verified by random streaming Merkle challenges | Recommended | Enforces `SW-04` and `SW-05` across multi-homed transports independently of plaintext CAS quotas |
| Custody store | `custody` family (`local_keystore` member) over OS credential stores via `keyring` 4.2.0 (Windows Credential Manager, macOS Keychain, Linux Secret Service) wrapping version-headed encrypted blobs on disk | Recommended | Protects `holder_seed` (`root` only), `ML-DSA-87` keys, `envelope_secrets` (`Q17g` paired readers with `dk_pair` erased), issuance secrets, and persistent envelopes, with checkpointed in-place upgrades (`IW-02`) |
| Chain state reads | `chain` family's 2-of-3 quorum view (`XA-06`) over `base` (`alloy` EVM RPC) and `pq` (`Chain_PQ` `QRVM` RPC with `ct_getProof` state proofs and `receipts_root_64B` `ct_getEvents` proofs, `BS23`, `BS30`) | Recommended | Tolerates one stale/offline RPC node while failing closed on state/proof divergence or `τ_soft` staleness |
| Envelope recovery | Archive calldata/event reads over `base` and `pq` chain members | Recommended | Recovers lost persistent envelopes from settlement history (`CD-04`, `LC06`) |
| Metrics store | `telemetry` family (`local_metrics` member) over `storage` (`redb`), exported via diagnostics IPC/API | Recommended | Captures `RO-03`–`RO-08` metrics locally with zero external telemetry dependency |

## DevOps Tooling

**Fixed.** Signed, atomic, schema-aware, reversible updates (`SI-17`); single Rust installation coordinator across Windows, macOS, and Linux (`SI-01`–`SI-20`); full selection and composition admission (including `<Family>CollaboratorSet` checks) completed before any installation, service, or chain side effect (`IC-05`, `SI-10`); zero developer toolchain required on user machines (`XA-05`); unit, integration, and end-to-end test facilities mapping every requirement's proof class (`XA-07`); and deployed verifiers on `Base` Sepolia and `Chain_PQ` devnet/testnet reached as runtime inputs by the harness `verifier` family (`evm` and `qrvm`).

**Recommended.**

| Concern | Choice | Basis | Note |
| --- | --- | --- | --- |
| Release packaging | `cargo-dist` 0.32.0 for headless Rust binaries; Tauri 2 bundler for desktop | Recommended | Produces signed per-platform archives and installers |
| Platform service lifecycle | `lifecycle` family: machine single-instance lock plus `systemd` (Linux), `launchd` (macOS), `windows_service`, and `scheduled_task` user-service fallback (Windows) | Recommended | Satisfies `SI-06` reboot persistence without requiring elevation where unavailable |
| Code signing (`XA-08`, `S30`) | Apple Developer ID + notarization, Microsoft Authenticode, and cross-platform Sigstore `cosign` bundles, verified on-host via `artifact-verifier` (`sigstore`, `authenticode`, `apple_notarization`) | External context | Enforces `SI-04` pre-execution authentication with keys held under `XA-08` issuance-grade custody |
| Continuous integration | GitHub Actions matrix across ephemeral Windows, macOS, and Linux runners executing Rust, Solidity/Foundry, `Chain_PQ` `QRVM`, TypeScript, fuzz, and packaged end-to-end workflows | Recommended | Ephemeral runners provide the clean-machine environment required by `XA-07` and `AS-01`–`AS-30` |
| TypeScript lint | `eslint` (`typescript-eslint`) and `tsc --noEmit` over the VS Code extension, npm bootstrap, and Tauri webview | Recommended | Read-only static proof alongside `cargo clippy` and `forge build` (`terminal-policy.md`) |
| Local & test chains | Stage 1: Foundry `anvil` local node and `Base` Sepolia test network. Stage 2: local/devnet `Chain_PQ` (`go-qrl` `QRVM` with `0x08`–`0x0E` & conjunctive `0x10`–`0x19`, `receipts_root_64B`, `1.5 MiB` `txMaxSize`, ~2 s BFT) plus `R_Base(B_freeze)` snapshot rehearsal | Fixed / External context | Exercises verifier parity, sponsorship, and `Base → Chain_PQ` migration end to end |
| Contract deployment | Suite deployment scripts emitting deployed addresses keyed by typed chain-network and suite identifiers as runtime configuration overlays | Recommended | Keeps per-network contract addresses strictly in configuration rather than source code |

## Security Tooling

**Fixed.** Every external input, hash-card compatibility statement, IPC request, and proof payload is untrusted until narrowed at its boundary (`XA-01`, `IC-05`, `CR-06`); every adapter contract is fuzzed; decrypt-capable material is memory-only and zeroized at every transition (`CR-07`, `EC-08`), including `R_Z` erasure at `C12-MP` setup and immediate `dk_pair`/hedged-coin `m` erasure after `Q17g` pairing (`IW-05`); replay/uniqueness keys strictly on explicit nonces and interval counters (`X33`); telemetry is scanned for secrets (`RO-03`, `AS-20`); Rust reference verifiers and deployed/native verifiers (`Base` and `Chain_PQ` `0x09`/`0x0A`) cross-verify bit for bit; and external cryptographic review gates priced deployments.

**Recommended.**

| Concern | Choice | Note |
| --- | --- | --- |
| Zeroization | `zeroize` with `Drop` on every secret-holding type (issuance secrets, `R_Z`, credentials, piece-group keys, cipher state, `dk_pair`, hedged coin `m`, scalars, and lattice witnesses) | Enforces `CR-07`, `IW-04`, and `IW-05` |
| Constant-time operations | `subtle` for secret comparisons, masked/constant-time Gaussian and polynomial rejection paths in `c12_mp` / `mlwe_envelope` / `lnp22_ve`, and documented constant-time scalar multiplication in pairing/curve crates | Mitigates timing side channels across lattice and elliptic-curve concretes |
| Dependency auditing | `cargo-audit` and `cargo-deny` in CI with an explicit license allowlist | Enforces supply-chain hygiene and compatibility with the conformance license (`LI-01`) |
| Fuzzing | `cargo-fuzz` targets across descriptor/hash-card parsers, canonical-field decoders, IPC requests, and both `lnp22_ve` and `schnorr_fs` verifier inputs | Proves `XA-01` and `CR-06` bounded fail-closed behavior |
| Contract & precompile analysis | Foundry fuzz/invariant suites + `Slither` static analysis on Solidity (`Base`), plus differential fuzzing between Rust and Go/native `Chain_PQ` `0x08`–`0x0E`/`0x10`–`0x19` precompiles and negative `R-27` (`X31`/`X33`) replay/rotation suites | Proves bit-for-bit verifier parity and blocks signature-byte nullifiers (`X33`) |
| Telemetry scanning | Automated acceptance-run scanner grepping logs, traces, metrics, and crash dumps for known secret byte/base64/hex patterns, failing closed on any hit | Proves `RO-03` and `AS-20` |
| Secret-free diagnostics | Compile-time non-formattable, non-serializable `domain` secret wrapper with explicit accessor only | Prevents accidental `Debug` or `Display` secret leakage |
| Workspace lints | Workspace lint table forbidding `unsafe_code` and denying `unwrap_used`, `expect_used`, `panic`, and `as_conversions` in production code (exempting test and `mocks` targets) | Verified via `cargo clippy` on every edit (`linting-proof.md`) |
| Signing-key & TLS custody | Release signing keys held off CI runners under `XA-08` custody with rotation/revocation, and `XA-11` `RFC 10024` `0x11ED`/`0x11EC` TLS 1.3 + pinned `ML-DSA-87` probes in CI | Proves `NF-S11`, `XA-08`, and `XA-11` |

## Shared Libraries

**Fixed primitives.** NIST Category 5 primary target / Category 3 minimum floor, pure post-quantum primary target / `P-384`-paired Category 5 hybrid floor (`P16`, `Q17a`, `S40`); `AES-256-CTR` (`64`-bit IV ‖ `64`-bit counter); raw `64`-byte (`512`-bit) non-scalar digests, `SHAKE256` XOF (`FIPS 202`), Option H1 (`cSHAKE256-512` + `KMAC256`, `NIST SP 800-185`) in one `Keccak-f[1600]` sponge TCB, and `CT-MERKLE-512-4K-V1` (`4 KiB`-leaf 512-bit tree, Option C1 universal `Public` `asset_root` & CAS key) alongside legacy `BLAKE3`/`Bao` and `keccak256` concretes for classical `Base`.

Asymmetric and identity primitives: capability-only `C12-MP` (`[MP12]` `Module-LWE` asset scope `Alternative B`), `MlweEnvelope` (`(seed_B, t_B)` + `0x09` `T1` PoP + stream mask), and `Lnp22Ve` (`E77` exact `c_bar = 1` + `E84` 512-bit round-chained QROM FS) primary PQ suite alongside classical `Bb1DepthOne`, `PairingElGamal`, and `SchnorrFs` (`BLS12-381` primary / `BN254` retained, plus optional `Alternative D` `KMAC256` combiner); `ML-DSA-87` (Category 5 primary target), `ML-DSA-65` (Category 3 floor), `RFC 10073` `P-384` composite floor, `Ed25519`, `secp256k1` (`Base`), and `P-256`/`P-384` (`LC08`); `FIPS 203` `ML-KEM-1024` (`0x0042` / `MLKEM1024-P384` `0x0051`) + `AES-256-GCM` for `Q17g` reader pairing; and `W3C CID v1.0` `RFC 9964` `AKP` + `ChainTorrentModuleLweEnvelopeKey2026` over RFC 8785 JCS JSON.

**Recommended Rust libraries.**

| Primitive | Crate / Implementation | Basis | Note |
| --- | --- | --- | --- |
| `Keccak-f[1600]` sponge (`SHAKE256`, `cSHAKE256-512`, `KMAC256`) | RustCrypto `sha3` (or `tiny-keccak` with `cshake`/`kmac`/`shake` features), isolated inside `ct_merkle_512_4k`, `kmac256`, and lattice concretes | Fixed standard (`FIPS 202`, `SP 800-185` Option H1); crate recommended | Single sponge TCB (`419.5 MiB/s` 1-core leaf hash, `2.96 µs` KDF, `E93`) backing raw `64 B` digests, Option H1 KDF, `E84` QROM FS chains, and `CT-MERKLE-512-4K-V1`, frozen with NIST CAVP vectors (`CR-11`) |
| `CT-MERKLE-512-4K-V1` verified streaming | Repo-authored pure-Rust 512-bit binary tree over `cSHAKE256-512` inside the `ct_merkle_512_4k` hashing concrete | Fixed (`CR-02`, Option C1) | `4 KiB` leaves, `3.125%` outboard, `u64le(i)` leaf index, `u64le(total_len)` in `is_root`, `0`-byte root check, and `Public`/`Keyed`/`Absent` modes; universal for `Public` `asset_root` and local CAS |
| Legacy `BLAKE3` & `Bao` | `blake3` 1.8.7 and `bao` 0.13.1, isolated inside legacy `blake3_bao` and `blake3_keyed` concretes | Recommended (legacy classical suites) | Retained strictly for classical `Base` compatibility statements (`CR-11`) |
| `AES-256-CTR` & `AES-256-GCM` | RustCrypto `aes`, `ctr` (inside `aes_ctr` payload cipher), and `aes-gcm` (wrapping `envelope_secrets` in `Q17g` reader pairing) | Recommended | `aes_ctr` constructs `(IV << 64) \| block_index` fields directly (`CR-01`); `aes-gcm` wraps `envelope_secrets` under the hedged `ML-KEM-1024` transcript (`IW-05`) |
| `ML-DSA-87` & `ML-DSA-65` (`FIPS 204`) | `fips204` 0.5.0, isolated inside `ml_dsa_87` (Category 5 primary target) and `ml_dsa_65` (Category 3 floor) under `SignatureCollaboratorSet::RandomSource` | Recommended | Pure Rust with zero `unsafe`, tested against NIST ACVP and Wycheproof vectors with domain `ctx ≤ 255 B` (`ctx = ""` inside `RFC 9964` JOSE); isolated behind `ISignatureAdapter` |
| `RFC 10073` `P-384` composite & `LC08` ECDSA | RustCrypto `p384` + `sha2` (`SHA-512`) + `fips204` inside `composite_mldsa_p384` (`.49`/`.46`), and RustCrypto `p256`/`p384` for client-side upstream attestation checks (`FF-01`) | Recommended | Satisfies `S40` (`P-384`-only Category 5 hybrid floor, zero component-key reuse) and `LC08` upstream provenance |
| `Ed25519` & `secp256k1` | `ed25519-dalek` (`ed25519`) and RustCrypto `k256` / `alloy` signer (`secp256k1` on `Base` chain layer) under `SignatureCollaboratorSet::None` | Recommended | `secp256k1` carries zero `Chain_PQ` migration or `pq_key_commitment` rotation authority (`X33`) |
| `ML-KEM-1024` pairwise pairing (`Q17g`) | RustCrypto `ml-kem` (`FIPS 203` `ML-KEM-1024` `0x0042`, plus `p384` for `MLKEM1024-P384` `0x0051` `draft-ietf-hpke-pq-05` hybrid floor) inside `ml_kem_pairwise` | Recommended | Enforces `FIPS 203` §7.2 `ek` validation, mandatory hedged coin `m` (`RFC 10024` §6 `X33`), and immediate `dk_pair` zeroization (`IW-05`) |
| Post-quantum `C12-MP`, `MlweEnvelope`, & `Lnp22Ve` | Repo-authored pure-Rust structured-lattice modules over `R_p = Z_p[X]/(X^{256}+1)` (`p ≡ 5 mod 8`), 7-layer NTT / `d_{zkp}=128` radix-`2^{18}` `uint64` arithmetic, discrete Gaussian samplers, and `Keccak-f[1600]` inside `c12_mp`, `mlwe_envelope`, and `lnp22_ve` | Fixed constructions (`S35`–`S39`, `E93`, `E94`) | Implements `[MP12]` trapdoor `T_0` (`R_Z` erased), `I_ν` `a_head` reconstruction, 1D coset `reissue` (`R09`), 0-byte `FO` check, `0x09` `T1` short-key PoP, and exact `c_bar = 1` 1-step unchained `E77`+`E84` QROM VE (zero outer `FS[Π^t]` `X31`) |
| Pairing curves (`arkworks` & `halo2curves`) | `ark-bn254` 0.6.0 + `ark-bls12-381` 0.6.0 (`ark-ec`, `ark-ff`) and `halo2curves` 0.10.0, isolated inside `pairing` concretes (`blstrs` and `py_ecc` excluded) | Recommended (classical `Base` & `Alternative D` collaborator) | Each concrete adapts its library's reduced-pairing multiple (`2x(6x^2+3x+1)` or `3`) to the exact exponent `(p^12 - 1)/r` (`num-bigint` 0.4.8 in tests) and proves CFRG base-point equality (`CR-10`) |
| Classical `hash-to-scalar` | `keccak256` (`sha3` / `alloy` primitive) reduced mod the `params`-named group order inside the `keccak256` `hash-to-scalar` concrete | Fixed (pairing collaborator only) | Maps domain-tagged bytes into the scalar field declared by `bb1_depth_one` / `schnorr_fs`, never computing protocol-wide `bytes64` digests |
| Randomness | `rand_core` + `getrandom` inside the `os` `random` concrete | Recommended | Sole production randomness source (`CR-05`) |
| `W3C CID v1.0` / `RFC 9964` `DID Document` & JCS | `serde`, `serde_json_canonicalizer` (RFC 8785 JCS), and `base64ct` inside `identity` | Fixed standard (`Q17f`, `S42`); crates recommended | Formats `JsonWebKey` `AKP` (`SHA-512` thumbprint, `priv` forbidden), `Multikey`, and `ChainTorrentModuleLweEnvelopeKey2026`, anchored on chain as `bytes64` `cSHAKE256-512` |

**Recommended on-chain libraries.** Stage 1 (`Base` Solidity): project-owned pairing library over `EIP-196`/`197` and `EIP-2537` with Rust-generated constants/vectors, `RIP-7212` `P-256` attestation adapter, `OpenZeppelin` (`ERC-721` behind `IEntitlement`, `ERC-1271`, reentrancy/access guards), and `ERC-4337` EntryPoint v0.7. Stage 2 (`Chain_PQ` `QRVM`): `QRVM`/Hyperion contracts calling native `CSHAKE256_512`, `0x03` `ML-DSA-87`, and `0x08`–`0x0B` precompiles with Rust-generated vectors.

## Third-Party Services

**Fixed posture.** Any service the project runs is scaffolding no client depends on: the relayer covers the free path only, the claim verifier is one member behind its family's admission surfaces with a revocable key, and the seed host is the first seeder, not a privileged one. Rights-holder outreach is not a service.

**Recommended.**

| Need | Choice | Note |
| --- | --- | --- |
| Quorum RPC & archive access (`Base` & `Chain_PQ`) | At least three independent RPC endpoints per active chain member (2-of-3 agreement at a common reference `XA-06`) plus at least one full-history archive node (`CD-04`, `LC06`), negotiating `XA-11` `RFC 10024` TLS 1.3 (`0x11ED`/`0x11EC`) | Prevents single-provider censorship while supporting calldata envelope recovery |
| Sponsorship & bundlers | Stage 1 (`Base`): `ERC-4337` bundler/paymaster provider (`Pimlico`, `Alchemy`, or `Coinbase` evaluated behind the relayer's `bundler` family). Stage 2 (`Chain_PQ`): native transaction sponsorship (`LC07`) under `LC-10` global and per-identity caps | Provider APIs remain strictly inside their `bundler` concretes |
| Wallet connection | `wallet` family: `walletconnect` (mobile/cross-device) and `eip1193` (browser/desktop, with `Frame` evaluated first on desktop), signing intents only | Envelope secrets and issuance secrets never live in external wallets (`IW-07`) |
| Claim verification inputs | Sigstore provenance bundles + GitHub OAuth (`provenance` member) and npm maintainer metadata (`maintainer_oauth` member), emitting `CT-CLAIM-VOUCHER-V1` under `ML-DSA-87` (`voucher_nonce` `X33`, dual-signed on `Base`) | Verifier keys register as `(verifier_key_id, scheme_id, key_commitment: bytes64, status, validity_window)` (`PC-03`, `PC-07`) |
| Artifact signing (`XA-08`, `S30`) | Apple Developer ID + notarization, Microsoft Authenticode, and Sigstore `cosign`, verified via `artifact-verifier` (`sigstore`, `authenticode`, `apple_notarization`) | Satisfies `SI-04` across all three desktop operating systems |
| BitTorrent library and external clients | `librqbit` 9.0.1 compiled into the `rqbit` `transport` concrete as an Apache-2.0 soft-fork overlay (`https://github.com/tsylvester/rqbit`) onto tagged upstream releases with upstream hook PRs and calendar-bounded hard-fork triggers; `rqbit` HTTP API driven by the delegated `seed-host` concrete | Further external clients (`qBittorrent`, `Transmission`) or a native streaming-Merkle transport are future concretes behind the same factories (`SW-01`, `SW-04`) |
| Tracker and DHT | Public DHT, PEX, and optional project-run tracker (`dht`, `pex`, `tracker` `discovery` concretes) reaching `librqbit` via generic `transport` engine capability, alongside `local` and `seeder_map` | Concurrent and non-authoritative (`SW-02`) |
| Sign-in providers | None in the MVP; OpenID Connect reserved for V2 website authentication only (never a key source, optionally a relayer Sybil-cost signal) | [MVP Scope](../research/MVP%20Scope.md), Website, Account, and Remote Head |

## Component Recommendations

Per deployable application, the stack it is built from.

| Application | Stack |
| --- | --- |
| Local daemon and package host | Rust, `tokio`, `package-host` (`npm` HTTP registry server), `ipc` (`unix_socket` / `named_pipe` + `XA-02` local presence), workflow job/config/sidecar modules over `storage` (`redb`), `cas` (`filesystem` keyed by 64-byte `CT-MERKLE-512-4K-V1` `asset_root`), `payment` (`native`), `custody` (`local_keystore` over `keyring` + `Q17g` `ml-kem`/`aes-gcm`), and shared domain/cryptography crates |
| Swarm transport and seed host | Rust, `librqbit` 9.0.1 soft-fork (`rqbit` `transport` concrete: uTP, magnet/BTIH translation, per-sidecar torrents, streaming Merkle verification under `CT-MERKLE-512-4K-V1` or declared `commitment_scheme_id` after SHA-1 piece checks, schedule/power limits, seeder-map injection), `discovery` (`dht`, `pex`, `tracker`, `local`, `seeder_map`), and `seed-host` (`owned` store + `rqbit` HTTP API delegated store audited by random Merkle challenges) |
| Cryptographic validation harness | Rust, `clap`, TOML configuration, `criterion`-style timing, and capability-only `hashing`, `encoding`, `kdf`, `cipher`, `kem` (`c12_mp`, `bb1_depth_one`), `envelope` (`mlwe_envelope`, `pairing_elgamal`), `proof` (`lnp22_ve`, `schnorr_fs`), `chain-forms` (`evm`, `pq`), and `chain` (`base`, `pq`) families (routing subset-only `pairing` and `hash-to-scalar` collaborators via `declaration.collaborators`), plus harness `generate` (`solidity`, `qrvm`) and `verifier` (`evm` via `alloy` against `anvil`/`Base` Sepolia; `qrvm` against `Chain_PQ` `0x09`/`0x0A`) emitting ABI-encoded vectors and JSON release-evidence reports |
| Contract suites (`Base` & `Chain_PQ`) | Stage 1 (`Base` `$0.00` public plaintext + public dogfood): Solidity + Foundry, `OpenZeppelin` `ERC-721`/`ERC-1271`, `EIP-2537`/`EIP-196`/`197` pairing verifier, `RIP-7212` `P-256` verifier, EntryPoint v0.7, Day-1 `bytes64` `pq_key_commitment` anchors (`ML-DSA-87` rotation guard), and `AdapterRegistry`. Stage 2 (`Chain_PQ` target): `theQRL/go-qrl` `QRVM` / Hyperion contracts over `64 B` `0x03` `ML-DSA-87` accounts, `CSHAKE256_512`, `0x08`–`0x0B` precompiles, `1.5 MiB` `txMaxSize`, ~2 s BFT, native sponsorship, and `R_Base(B_freeze)` genesis import |
| Relayer or paymaster | Rust, `tokio`, `rustls` (`XA-11` TLS 1.3 `0x11ED`/`0x11EC`, pinned `ML-DSA-87`), `alloy` + `bundler` family (`Base` ERC-4337) and native `Chain_PQ` sponsorship (`LC07`), `submission` (`paymaster`, `relayer`), and `LC-10` budget policy |
| Claim verifier | Rust, `tokio`, `rustls` (`XA-11` TLS 1.3), `publisher-proof` (`provenance`, `maintainer_oauth`), and `fips204` `ML-DSA-87` (+ classical dual-signing on `Base`) emitting `CT-CLAIM-VOUCHER-V1` (`voucher_nonce` `X33`) |
| Installation coordinator | Rust, `lifecycle`, `platform-paths`, `artifact-verifier`, and `redirect` families, `cargo-dist` artifacts, and checkpointed durable jobs over `storage` (`redb`) |
| Desktop application | Tauri 2 stable + plain TypeScript webview over shared Rust crates |
| CLI | Rust, `clap` |
| Visual Studio Code extension | TypeScript, VS Code extension API, authenticated IPC client |
| npm bootstrap package | Minimal `postinstall`-free JavaScript `bin` (`npx chaintorrent`) invoking the signed Rust installer |
| Demonstration harness | Rust, `anvil` and `Chain_PQ` devnet nodes, spawned daemon/service processes, and process/network/disk/chain fault injection (`XA-07`) |
| Project seed host and site | Packaged Rust daemon (`SW-08` credential-holding grantor over `XA-11` TLS 1.3) plus static site and `wasm-bindgen` shared-crate browser demonstration |

## Open Questions

Each carries a Feedback block. A blank block means the stack proceeds on the stated recommendation.

**Pairing library (`Base` & `Alternative D` collaborator).** `arkworks` (`ark-bls12-381`, `ark-bn254`) and `halo2curves` sit as distinct concretes beneath `pairing`; the validation harness benchmarks all admitted declared members without removing any on the result. Assumption if blank: benchmark the full declared set by default.

Feedback:

**Embedded database.** `redb` 4.3.0 is recommended as the initial `storage` concrete (`rusqlite` SQLite remains a candidate future concrete if relational queries are ever needed). Assumption if blank: `redb`.

Feedback:

**BitTorrent library.** `librqbit` 9.0.1 compiled into the `rqbit` `transport` concrete via the soft-fork overlay at `https://github.com/tsylvester/rqbit` under the calendar-bounded hard-fork triggers in [product-requirements.md](product-requirements.md). Assumption if blank: `librqbit` soft fork as sole MVP transport.

Feedback:

**Desktop webview UI framework.** None mandated. Assumption if blank: plain TypeScript with a lightweight component library calling Tauri commands.

Feedback:

**Bundler and paymaster provider (`Base` Stage 1).** Assumption if blank: evaluate `Pimlico`, `Alchemy`, and `Coinbase` behind the relayer's `bundler` family against `LC-10` rate-limit and cost-reporting requirements (`Chain_PQ` uses native `LC07` sponsorship).

Feedback:

**Code-signing programs (`XA-08`).** Apple Developer ID and Microsoft Authenticode require organizational enrollment lead time alongside Sigstore `cosign`. Assumption if blank: start enrollment in parallel with the cryptographic validation harness.

Feedback:

## Next Steps

- Establish the workspace lint discipline (`cargo clippy`, `cargo-deny` license/advisory gates, `eslint`/`tsc --noEmit`), the non-formattable `zeroize` secret wrapper, and the ephemeral Windows, macOS, and Linux CI runners.
- Stand up capability-only family interfaces, `<Family>CollaboratorSet` / `I<Family>Collaborators` visitor bundles, concrete settings admissions, declaration lookups, selection admissions, and composition admissions ahead of each factory, pinning each recommended crate strictly inside the concrete that wraps it (`Keccak-f[1600]` `sha3`/`tiny-keccak`, `fips204`, `ml-kem`, `aes`/`ctr`/`aes-gcm`, `arkworks`/`halo2curves`, `alloy`, `redb`, `keyring`, `rustls`).
- Configure the Stage 1 Solidity/Foundry toolchain (`anvil` and `Base` Sepolia) and the Stage 2 `theQRL/go-qrl` `QRVM` devnet (`CSHAKE256_512`, `0x08`–`0x0E`, conjunctive `0x10`–`0x19`, `receipts_root_64B`, `1.5 MiB` `txMaxSize`, ~2 s BFT, sponsorship), using the cryptographic validation harness (`solidity`/`qrvm` generators and `evm`/`qrvm` verifiers) to emit ABI-encoded vectors and benchmark classical and post-quantum suites.
- Prepare the `librqbit` overlay branch (`https://github.com/tsylvester/rqbit`) and open upstream hook proposals (piece-completion / wrappable storage for streaming Merkle verification, peer injection, and storage backend trait) while starting Apple/Microsoft code-signing enrollment (`XA-08`) and parallel cryptographic and `LI-01`/`LI-02` legal/export reviews.

## Additional Content

**Why recommendations here are not protocol commitments.** [MVP Application Requirements](../research/MVP%20Application%20Requirements.md), [cryptography.md](../research/cryptography.md), and [post-quantum-transition.md](../research/post-quantum-transition.md) fix languages, runtimes, cryptographic standards, and capability contracts. Third-party crates and external providers recommended here live strictly inside private concretes behind factory admission surfaces (`families.md`), so replacing `fips204`, `arkworks`, `redb`, or a bundler provider touches only that concrete and zero consumers.

**External context.** Third-party crate versions, Foundry, `Slither`, `theQRL/go-qrl`, Sigstore, `OpenZeppelin`, bundler providers, and wallet providers are external ecosystem inputs verified when pinned and audited in CI (`cargo-audit`, `cargo-deny`, NIST ACVP / CFRG / Core-SVP BKZ vectors).

**Relationship to ancestor and peer documents.** [technical-approach.md](technical-approach.md), [product-requirements.md](product-requirements.md), and [system-architecture.md](system-architecture.md) define the three dependency rings, the capability-only adapter families, the `<Family>CollaboratorSet` visitor bundles, and the two-stage `Base → Chain_PQ` architecture; [non-functional-requirements.md](non-functional-requirements.md) and [risk-register.md](risk-register.md) define the security, performance, compliance (`LI-01`, `LI-02`), and TLS (`XA-11`) guardrails these toolchains enforce. This document names the concrete libraries and toolchains realizing each private adapter concrete and predicates nothing on descendant planning or implementation files.
