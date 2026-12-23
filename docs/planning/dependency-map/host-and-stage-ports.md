# Dependency Subgroup: Payload Cipher, Header-Sidecar & Platform-Boundary Host Family Ports

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Checked-overflow payload cipher (`cipher-port`), separated cohesive non-irreversible header-sidecar (`sidecar-stage-port`, zero `reconcile`, zero `port_substitute`), and three non-irreversible platform-boundary family ports (`platform-paths-port`, `ipc-port`, `artifact-verifier-port`; completing, together with `{lifecycle,credential-store,firewall}-port` in [host-service-and-redirect-ports.md](./host-service-and-redirect-ports.md), `storage-port` in [ledger-and-swarm-ports.md](./ledger-and-swarm-ports.md), and the six ports in [process-and-custody-ports.md](./process-and-custody-ports.md), all thirteen injected OS/process/platform-boundary families), mapped at flat `<package>/<folder>` **source-unit** resolution with zero concrete or adapter packages.

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers)
- **Consumed by:** `cipher-port`, `sidecar-stage-port`, `platform-paths-port`, `ipc-port`, `artifact-verifier-port`

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products)
- **Consumed by:** `cipher-port`, `sidecar-stage-port`, `platform-paths-port`, `ipc-port`, `artifact-verifier-port`

### Import: telemetry-capture
- **Upstream source:** [foundation-and-core-primitives.md — Export: telemetry-capture](./foundation-and-core-primitives.md#export-telemetry-capture)
- **Consumed by (`dev-dependencies` / `test-support` only):** `{cipher,sidecar-stage}-port/call`, `{platform-paths,ipc,artifact-verifier}-port/{call,port_substitute}`

### Import: hashing-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: hashing-port](./cryptographic-delivery-families.md#export-hashing-port)
- **Consumed by:** `sidecar-stage-port/derivation_context`

---

## Components

| Source unit | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `cipher-port/declaration` | Family: `CipherIdentifier` (`name()`: `aes_256_ctr`), `64`-bit IV ‖ `64`-bit checked-overflow block-counter layout, `2^68` addressable-byte bounds, and member declaration | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-01 declared checked-overflow payload-cipher counter layout and extent bounds |
| `cipher-port/error` | Family: `CipherDisposition`, `CipherRefusalDetail`, and `CipherError` returning unconsumed single-use piece-group key wrappers on refusal | `cipher-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-01, CR-07 single-use piece-group key recovery on pre-effect refusal |
| `cipher-port/port` | Family: `dyn`-compatible `ICipherPort` encrypting/decrypting aligned piece-group slices under checked counter overflow | `cipher-port/declaration`, `cipher-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-01 dynamically dispatchable payload cipher port |
| `cipher-port/acceptance` | Family: cipher geometry-alignment and key-form acceptance function | `cipher-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, CR-01 fold and receipt cipher form check |
| `cipher-port/call` | Family: single `cipher-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `cipher-port/declaration`, `cipher-port/error`, `cipher-port/port`, `cipher-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [telemetry-capture](#import-telemetry-capture) (`test-support`) | CR-01 sole payload cipher entrypoint |
| `sidecar-stage-port/derivation_context` | Family: `DerivationContext` over 64-byte root, registry-assigned `bytes64` `deployment_id` (`FF-04`)/suite/parameter-set ids, `GroupIndex`, and `PieceGeometry` enforcing nonce-invariant uniqueness | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port) | CR-05, CR-11, FF-04 domain-separated derivation context preventing `(IV, counter)` reuse |
| `sidecar-stage-port/declaration` | Family: `SidecarStageIdentifier` (`name()`), per-live-set sidecar wrap/unwrap/build/validate product form descriptors, and member declaration | `sidecar-stage-port/derivation_context`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-06, CR-11, EC-01 declared header-sidecar and validation-order forms |
| `sidecar-stage-port/error` | Family: `SidecarStageDisposition`, `SidecarStageRefusalDetail`, and `SidecarStageError` with single-use key recovery | `sidecar-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-06, EC-01 pre-decapsulation manifest and sidecar refusal dispositions |
| `sidecar-stage-port/port` | Family: `dyn`-compatible `ISidecarStagePort` (piece-group key wrap/unwrap, per-set sidecar build, pre-decapsulation sidecar/manifest validation) | `sidecar-stage-port/derivation_context`, `sidecar-stage-port/declaration`, `sidecar-stage-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-06, CR-11, EC-01 dynamically dispatchable sidecar stage port |
| `sidecar-stage-port/acceptance` | Family: sidecar commitment-scheme, parameter-set liveness, and KDF form acceptance function | `sidecar-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, CR-06 fold and receipt sidecar form check |
| `sidecar-stage-port/call` | Family: single `sidecar-stage-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `sidecar-stage-port/derivation_context`, `sidecar-stage-port/declaration`, `sidecar-stage-port/error`, `sidecar-stage-port/port`, `sidecar-stage-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [telemetry-capture](#import-telemetry-capture) (`test-support`) | CR-06, CR-11 sole sidecar transform entrypoint |
| `platform-paths-port/declaration` | Family: `PlatformPathsIdentifier` (`name()`: `linux`, `macos`, `windows`), all 6 `ST-02` store-root directory form descriptors, and member declaration | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-03, SI-05, ST-02 declared OS store-root directory forms |
| `platform-paths-port/error` | Family: `PlatformPathsDisposition`, `PlatformPathsRefusalDetail`, and thread-safe `PlatformPathsError` carrying opaque member source | `platform-paths-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-03, SI-05, ST-02, XA-04 fail-closed platform-paths error fidelity |
| `platform-paths-port/port` | Family: `dyn`-compatible `Send`-future `IPlatformPathsPort` discovering holder-scoped OS defaults across all 6 `ST-02` store roots | `platform-paths-port/declaration`, `platform-paths-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-03, SI-05, ST-02 dynamically dispatchable platform-paths port |
| `platform-paths-port/acceptance` | Family: platform-paths OS-target and store-root slot form acceptance function | `platform-paths-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, SI-03, SI-05, ST-02 pre-run and receipt platform-paths form check |
| `platform-paths-port/call` | Family: single `platform-paths-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `platform-paths-port/declaration`, `platform-paths-port/error`, `platform-paths-port/port`, `platform-paths-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SI-03, SI-05, ST-02 sole platform-paths entrypoint |
| `platform-paths-port/port_substitute` | Family (`test-support`): stateful in-memory `IPlatformPathsPort` substitute across `linux`/`macos`/`windows` roots plus port-contract runner | `platform-paths-port/declaration`, `platform-paths-port/error`, `platform-paths-port/port`, `platform-paths-port/acceptance`, `platform-paths-port/call`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SI-03, SI-05, ST-02 deterministic cross-OS path verification without live OS |
| `ipc-port/declaration` | Family: `IpcIdentifier` (`name()`: `unix_socket`, `named_pipe`), pre-parse frame size bounds, control-principal & `XA-02` local-presence nonce form descriptors, member declaration, and `fuzz/fuzz_targets/declaration.rs` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-01, XA-02, XA-09 declared local IPC and presence-confirmation forms |
| `ipc-port/error` | Family: `IpcDisposition`, `IpcRefusalDetail`, and thread-safe `IpcError` carrying opaque member source | `ipc-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-01, XA-02, XA-04, XA-09 fail-closed IPC and principal refusal fidelity |
| `ipc-port/port` | Family: `dyn`-compatible `Send`-future `IIpcPort` enforcing package-caller isolation, control-principal authentication, and interactive `XA-02` local-presence nonce confirmation | `ipc-port/declaration`, `ipc-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-01, XA-02, XA-09 dynamically dispatchable least-authority IPC port |
| `ipc-port/acceptance` | Family: IPC frame-bound, principal-capability, and presence-confirmation form acceptance function | `ipc-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, XA-01, XA-02, XA-09 pre-run and receipt IPC form check |
| `ipc-port/call` | Family: single `ipc-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `ipc-port/declaration`, `ipc-port/error`, `ipc-port/port`, `ipc-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [telemetry-capture](#import-telemetry-capture) (`test-support`) | XA-01, XA-02, XA-09 sole local IPC entrypoint |
| `ipc-port/port_substitute` | Family (`test-support`): stateful in-memory `IIpcPort` substitute simulating unprivileged callers, size-bound refusals, and `XA-02` nonce confirmation plus port-contract runner | `ipc-port/declaration`, `ipc-port/error`, `ipc-port/port`, `ipc-port/acceptance`, `ipc-port/call`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [telemetry-capture](#import-telemetry-capture) (`test-support`) | XA-01, XA-02, XA-09 deterministic IPC principal and presence verification |
| `artifact-verifier-port/declaration` | Family: `ArtifactVerifierIdentifier` (`name()`: `sigstore`, `authenticode`, `apple_notarization`), signed-artifact bundle & provenance form descriptors, member declaration, and `fuzz/fuzz_targets/declaration.rs` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-04, IC-02, XA-08, S30 declared signed-artifact verification forms |
| `artifact-verifier-port/error` | Family: `ArtifactVerifierDisposition`, `ArtifactVerifierRefusalDetail`, and thread-safe `ArtifactVerifierError` carrying opaque member source | `artifact-verifier-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-04, IC-02, XA-04, XA-08, S30 fail-closed artifact verification error fidelity |
| `artifact-verifier-port/port` | Family: `dyn`-compatible `Send`-future `IArtifactVerifierPort` verifying native executable/installer signatures fail-closed before execution | `artifact-verifier-port/declaration`, `artifact-verifier-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-04, IC-02, XA-08, S30 dynamically dispatchable artifact-verifier port |
| `artifact-verifier-port/acceptance` | Family: artifact-verifier trust-policy and signature-bundle form acceptance function | `artifact-verifier-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, SI-04, IC-02, XA-08, S30 pre-run and receipt artifact-verifier form check |
| `artifact-verifier-port/call` | Family: single `artifact-verifier-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `artifact-verifier-port/declaration`, `artifact-verifier-port/error`, `artifact-verifier-port/port`, `artifact-verifier-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SI-04, IC-02, XA-08, S30 sole artifact verification entrypoint |
| `artifact-verifier-port/port_substitute` | Family (`test-support`): stateful in-memory `IArtifactVerifierPort` substitute simulating valid, revoked, and forged artifacts plus port-contract runner | `artifact-verifier-port/declaration`, `artifact-verifier-port/error`, `artifact-verifier-port/port`, `artifact-verifier-port/acceptance`, `artifact-verifier-port/call`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SI-04, IC-02, XA-08, S30 deterministic pre-execution signature verification |

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_bw["boundary-wrappers"]
        u_pp["protocol-products"]
        u_tc["telemetry-capture (test-support)"]
        u_hash["hashing-port"]
    end

    subgraph cipher_sidecar["cipher-port & sidecar-stage-port (source-unit)"]
        direction TB
        cp_d["cipher-port/declaration"] --> cp_e["cipher-port/error"] --> cp_p["cipher-port/port"] --> cp_c["cipher-port/call"]
        cp_d --> cp_a["cipher-port/acceptance"] --> cp_c

        sc_ctx["sidecar-stage-port/derivation_context"] --> sc_d["sidecar-stage-port/declaration"] --> sc_e["sidecar-stage-port/error"] --> sc_p["sidecar-stage-port/port"] --> sc_c["sidecar-stage-port/call"]
        sc_d --> sc_a["sidecar-stage-port/acceptance"] --> sc_c
    end

    subgraph platform_ports["Platform-Boundary Host Family Ports (source-unit)"]
        direction TB
        pp_d["platform-paths-port/declaration"] --> pp_e["platform-paths-port/error"] --> pp_p["platform-paths-port/port"] --> pp_c["platform-paths-port/call"] --> pp_s["platform-paths-port/port_substitute"]
        pp_d --> pp_a["platform-paths-port/acceptance"] --> pp_c

        ip_d["ipc-port/declaration"] --> ip_e["ipc-port/error"] --> ip_p["ipc-port/port"] --> ip_c["ipc-port/call"] --> ip_s["ipc-port/port_substitute"]
        ip_d --> ip_a["ipc-port/acceptance"] --> ip_c

        av_d["artifact-verifier-port/declaration"] --> av_e["artifact-verifier-port/error"] --> av_p["artifact-verifier-port/port"] --> av_c["artifact-verifier-port/call"] --> av_s["artifact-verifier-port/port_substitute"]
        av_d --> av_a["artifact-verifier-port/acceptance"] --> av_c
    end

    u_bw --> cipher_sidecar
    u_pp --> cipher_sidecar
    u_hash --> sc_ctx
    u_bw --> platform_ports
    u_pp --> platform_ports
    u_tc -.->|test-support| cipher_sidecar
    u_tc -.->|test-support| platform_ports

    subgraph downstream["Downstream Peer Consumers"]
        d_cconc["cryptographic-and-process-concretes.md"]
        d_hcad["host-custody-and-submission-adapters.md"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    cp_c --> d_cconc
    cp_c --> d_hcad
    sc_c --> d_hcad
    platform_ports --> d_hcad
    cp_c --> d_wf
    sc_c --> d_wf
    platform_ports --> d_wf
    cp_c --> d_shells
    sc_c --> d_shells
    platform_ports --> d_shells
```

---

## Outbound Peer Connections

### Export: cipher-port
- **Producers:** `cipher-port/declaration`, `cipher-port/error`, `cipher-port/port`, `cipher-port/acceptance`, `cipher-port/call`
- **Downstream consumers:**
  - [cryptographic-and-process-concretes.md — Import: cipher-port](./cryptographic-and-process-concretes.md#import-cipher-port)
  - [host-custody-and-submission-adapters.md — Import: cipher-port](./host-custody-and-submission-adapters.md#import-cipher-port)
  - [workflows-and-composition.md — Import: cipher-port](./workflows-and-composition.md#import-cipher-port)
  - [shells-services-and-release.md — Import: cipher-port](./shells-services-and-release.md#import-cipher-port)

### Export: sidecar-stage-port
- **Producers:** `sidecar-stage-port/derivation_context`, `sidecar-stage-port/declaration`, `sidecar-stage-port/error`, `sidecar-stage-port/port`, `sidecar-stage-port/acceptance`, `sidecar-stage-port/call`
- **Downstream consumers:**
  - [host-custody-and-submission-adapters.md — Import: sidecar-stage-port](./host-custody-and-submission-adapters.md#import-sidecar-stage-port)
  - [workflows-and-composition.md — Import: sidecar-stage-port](./workflows-and-composition.md#import-sidecar-stage-port)
  - [shells-services-and-release.md — Import: sidecar-stage-port](./shells-services-and-release.md#import-sidecar-stage-port)

### Export: platform-boundary-ports
- **Producers:** `platform-paths-port/{declaration,error,port,acceptance,call,port_substitute}`, `ipc-port/{declaration,error,port,acceptance,call,port_substitute}`, `artifact-verifier-port/{declaration,error,port,acceptance,call,port_substitute}`
- **Downstream consumers:**
  - [host-custody-and-submission-adapters.md — Import: platform-boundary-ports](./host-custody-and-submission-adapters.md#import-platform-boundary-ports)
  - [workflows-and-composition.md — Import: platform-boundary-ports](./workflows-and-composition.md#import-platform-boundary-ports)
  - [shells-services-and-release.md — Import: platform-boundary-ports](./shells-services-and-release.md#import-platform-boundary-ports)

---

## Threshold Splits

- **Folder split threshold:** All units in this subgroup (`29` internal nodes) are mapped at `<package>/<folder>` source-unit resolution; any folder whose responsibility grows beyond one primary function or `< 600` lines per file splits into two flat child node folders ([standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md), [file-length.md](../../agents/process/proof/file-length.md)).
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Whenever additions push this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges, split along the independent package seam into `cipher-and-sidecar-ports.md` (`cipher-port`, `sidecar-stage-port`) and `platform-boundary-ports.md` (`platform-paths-port`, `ipc-port`, `artifact-verifier-port`).
