# Dependency Subgroup: Payload Cipher, Header-Sidecar & Platform-Boundary Host Family Ports

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Ring 2a family port packages partitioned across **`L1-CT` `torrent-core` (`Rank 1`)** and **`L2` `host-platform` (`Rank 2`)**, mapped at flat `<package>/<folder>` **source-unit** resolution with zero concrete or adapter packages:
- **`L1-CT` `torrent-core` (`Rank 1`):** Checked-overflow payload cipher (`cipher-port`, synchronous direct returns, zero `port_substitute`) and separated cohesive non-irreversible header-sidecar (`sidecar-stage-port`, `Send`-future, zero `reconcile`, zero `port_substitute`), enforcing cross-record `(card_id_64B, target_member_index)` coherence between universal `L0` 15-slot `ct-core-types::HashCardProduct` and outside-in `L1-CT` 20-slot `BS33` `chaintorrent-products::DeploymentHashCardProduct` (**Owner Ruling A1**) plus BEP-52 outer-free (`p == 0`) vs. inner-priced (`p > 0`) `Entitlement` isolation.
- **`L2` `host-platform` (`Rank 2`):** Three non-irreversible platform-boundary family ports (`platform-paths-port`, `ipc-port`, `artifact-verifier-port`, each `+ port_substitute`, zero `reconcile`) — completing, together with `[L2]` `{lifecycle,credential-store,firewall}-port` in [host-service-and-redirect-ports.md](./host-service-and-redirect-ports.md), `[L1-CT]` `storage-port` in [ledger-and-swarm-ports.md](./ledger-and-swarm-ports.md), and the six `[L1-CT]` ports in [process-and-custody-ports.md](./process-and-custody-ports.md), all thirteen injected OS/process/platform-boundary families (`7` `L1-CT` + `6` `L2`).

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers)
- **Consumed by:** `[L1-CT]` `cipher-port`, `[L1-CT]` `sidecar-stage-port`, and `[L2]` `platform-paths-port`, `ipc-port`, `artifact-verifier-port` importing `[L0]` `ct-boundary-wrappers/{secret_wrapper,single_use_wrapper}`

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products)
- **Consumed by:** `[L1-CT]` `cipher-port`, `[L1-CT]` `sidecar-stage-port`, and `[L2]` `platform-paths-port`, `ipc-port`, `artifact-verifier-port` importing `[L0]` `ct-core-types` (15-slot `HashCardProduct`) and `[L1-CT]` `chaintorrent-products` (zero `alloy-*`, outside-in 20-slot `BS33` `DeploymentHashCardProduct` `b"CTED"`/`b"CTES"` `@v1` binding `(card_id_64B, target_member_index)`)

### Import: hashing-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: hashing-port](./cryptographic-delivery-families.md#export-hashing-port)
- **Consumed by:** `[L1-CT]` `sidecar-stage-port/derivation_context`

---

## Components

| Source unit | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `cipher-port/declaration` | `[L1-CT]` Family: `CipherIdentifier` (`name()`: `aes_256_ctr`), `64`-bit IV ‖ `64`-bit checked-overflow block-counter layout, `2^68` addressable-byte bounds, and member declaration | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-01 declared checked-overflow payload-cipher counter layout and extent bounds |
| `cipher-port/error` | `[L1-CT]` Family: `CipherDisposition`, `CipherRefusalDetail`, and `CipherError` returning unconsumed single-use piece-group key wrappers on refusal | `cipher-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-01, CR-07 single-use piece-group key recovery on pre-effect refusal |
| `cipher-port/port` | `[L1-CT]` Family: synchronous `dyn`-compatible `ICipherPort` encrypting/decrypting aligned piece-group slices under checked counter overflow | `cipher-port/declaration`, `cipher-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-01 dynamically dispatchable payload cipher port |
| `cipher-port/acceptance` | `[L1-CT]` Family: cipher geometry-alignment and key-form acceptance function | `cipher-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, CR-01 fold and receipt cipher form check |
| `cipher-port/call` | `[L1-CT]` Family: single synchronous `cipher-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `cipher-port/declaration`, `cipher-port/error`, `cipher-port/port`, `cipher-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-01 sole payload cipher entrypoint |
| `sidecar-stage-port/derivation_context` | `[L1-CT]` Family: `DerivationContext` over `(card_id_64B, target_member_index)`, `ciphertext_root_64B`, registry-assigned `bytes64` `deployment_id` (`FF-04`)/suite/parameter-set ids, `GroupIndex`, and `PieceGeometry`, isolating BEP-52 outer-free (`p == 0`) from inner-priced (`p > 0`) swarm key schedules and preventing `(IV, counter)` reuse | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port) | CR-05, CR-06, CR-11, FF-04 domain-separated derivation context and BEP-52 `p == 0`/`p > 0` key-schedule isolation |
| `sidecar-stage-port/declaration` | See [sidecar-stage-port/declaration ownership](#sidecar-stage-portdeclaration-ownership) below | `sidecar-stage-port/derivation_context`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-06, CR-11, EC-01, FF-04, BS33 declared `(card_id_64B, target_member_index)` cross-record coherence, BEP-52 `p == 0`/`p > 0` `Entitlement` isolation, and sidecar validation-order forms |
| `sidecar-stage-port/error` | `[L1-CT]` Family: `SidecarStageDisposition`, `SidecarStageRefusalDetail` (including `(card_id_64B, target_member_index)` slot-coherence and BEP-52 `p == 0` vs. `p > 0` `Entitlement` bleed refusals), and `SidecarStageError` with single-use key recovery | `sidecar-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-06, EC-01, FF-04 pre-decapsulation manifest, cross-record coherence, and sidecar refusal dispositions |
| `sidecar-stage-port/port` | `[L1-CT]` Family: `Send`-future `dyn`-compatible `ISidecarStagePort` (piece-group key wrap/unwrap, per-set sidecar build, pre-decapsulation `L0` `HashCardProduct` `<->` `L1-CT` 20-slot `BS33` `DeploymentHashCardProduct` coherence & sidecar/manifest validation) | `sidecar-stage-port/derivation_context`, `sidecar-stage-port/declaration`, `sidecar-stage-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-06, CR-11, EC-01, FF-04, BS33 dynamically dispatchable sidecar stage port |
| `sidecar-stage-port/acceptance` | `[L1-CT]` Family: sidecar commitment-scheme, `(card_id_64B, target_member_index)` slot-coherence, BEP-52 `p == 0` vs. `p > 0` `Entitlement` isolation, parameter-set liveness, and KDF form acceptance function | `sidecar-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, CR-06, FF-04, BS33 fold and receipt sidecar form check |
| `sidecar-stage-port/call` | `[L1-CT]` Family: single `sidecar-stage-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `sidecar-stage-port/derivation_context`, `sidecar-stage-port/declaration`, `sidecar-stage-port/error`, `sidecar-stage-port/port`, `sidecar-stage-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-06, CR-11 sole sidecar transform entrypoint |
| `platform-paths-port/declaration` | `[L2]` Family (`host-platform`): `PlatformPathsIdentifier` (`name()`: `linux`, `macos`, `windows`), all 6 `ST-02` store-root directory form descriptors, and member declaration | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-03, SI-05, ST-02 declared `L2` OS store-root directory forms |
| `platform-paths-port/error` | `[L2]` Family (`host-platform`): `PlatformPathsDisposition`, `PlatformPathsRefusalDetail`, and thread-safe `PlatformPathsError` carrying opaque member source | `platform-paths-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-03, SI-05, ST-02, XA-04 fail-closed platform-paths error fidelity |
| `platform-paths-port/port` | `[L2]` Family (`host-platform`): `dyn`-compatible `Send`-future `IPlatformPathsPort` discovering holder-scoped OS defaults across all 6 `ST-02` store roots | `platform-paths-port/declaration`, `platform-paths-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-03, SI-05, ST-02 dynamically dispatchable platform-paths port |
| `platform-paths-port/acceptance` | `[L2]` Family (`host-platform`): platform-paths OS-target and store-root slot form acceptance function | `platform-paths-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, SI-03, SI-05, ST-02 pre-run and receipt platform-paths form check |
| `platform-paths-port/call` | `[L2]` Family (`host-platform`): single `platform-paths-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `platform-paths-port/declaration`, `platform-paths-port/error`, `platform-paths-port/port`, `platform-paths-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-03, SI-05, ST-02 sole platform-paths entrypoint |
| `platform-paths-port/port_substitute` | `[L2]` Family (`host-platform`, `test-support`): stateful in-memory `IPlatformPathsPort` substitute across `linux`/`macos`/`windows` roots plus port-contract runner | `platform-paths-port/declaration`, `platform-paths-port/error`, `platform-paths-port/port`, `platform-paths-port/acceptance`, `platform-paths-port/call`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-03, SI-05, ST-02 deterministic cross-OS path verification without live OS |
| `ipc-port/declaration` | `[L2]` Family (`host-platform`): `IpcIdentifier` (`name()`: `unix_socket`, `named_pipe`), pre-parse frame size bounds, Surface 2 `[min, max]` domain-group handshake, `E-UX-05` `SecretWrapper`-framed local payload & pre-custody `XA-02` local-presence nonce TTL form descriptors, member declaration, and `fuzz/fuzz_targets/declaration.rs` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-01, XA-02, XA-09, E-UX-05 declared `L2` local IPC, Surface 2 negotiation, and presence-confirmation forms |
| `ipc-port/error` | `[L2]` Family (`host-platform`): `IpcDisposition`, `IpcRefusalDetail`, and thread-safe `IpcError` carrying opaque member source | `ipc-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-01, XA-02, XA-04, XA-09 fail-closed IPC and principal refusal fidelity |
| `ipc-port/port` | `[L2]` Family (`host-platform`): `dyn`-compatible `Send`-future `IIpcPort` enforcing package-caller isolation, control-principal authentication, Surface 2 `[min, max]` negotiation, `E-UX-05` `SecretWrapper`-only secret framing, and interactive `XA-02` local-presence nonce confirmation | `ipc-port/declaration`, `ipc-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-01, XA-02, XA-09, E-UX-05 dynamically dispatchable least-authority IPC port |
| `ipc-port/acceptance` | `[L2]` Family (`host-platform`): IPC frame-bound, Surface 2 `[min, max]` domain-group, principal-capability, and presence-confirmation form acceptance function | `ipc-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, XA-01, XA-02, XA-09 pre-run and receipt IPC form check |
| `ipc-port/call` | `[L2]` Family (`host-platform`): single `ipc-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `ipc-port/declaration`, `ipc-port/error`, `ipc-port/port`, `ipc-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-01, XA-02, XA-09 sole local IPC entrypoint |
| `ipc-port/port_substitute` | `[L2]` Family (`host-platform`, `test-support`): stateful in-memory `IIpcPort` substitute simulating unprivileged callers, size-bound/version refusals, and `XA-02` nonce confirmation plus port-contract runner | `ipc-port/declaration`, `ipc-port/error`, `ipc-port/port`, `ipc-port/acceptance`, `ipc-port/call`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-01, XA-02, XA-09 deterministic IPC principal and presence verification |
| `artifact-verifier-port/declaration` | `[L2]` Family (`host-platform`): `ArtifactVerifierIdentifier` (`name()`: `sigstore`, `authenticode`, `apple_notarization`), signed native executable/installer & Surface 3 signed `h1:` extension-bundle provenance form descriptors, member declaration, and `fuzz/fuzz_targets/declaration.rs` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-04, IC-02, XA-08, S30 declared `L2` signed-artifact and Surface 3 `h1:` bundle verification forms |
| `artifact-verifier-port/error` | `[L2]` Family (`host-platform`): `ArtifactVerifierDisposition`, `ArtifactVerifierRefusalDetail`, and thread-safe `ArtifactVerifierError` carrying opaque member source | `artifact-verifier-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-04, IC-02, XA-04, XA-08, S30 fail-closed artifact verification error fidelity |
| `artifact-verifier-port/port` | `[L2]` Family (`host-platform`): `dyn`-compatible `Send`-future `IArtifactVerifierPort` verifying native executable/installer and signed `h1:` extension-bundle signatures fail-closed before execution or load | `artifact-verifier-port/declaration`, `artifact-verifier-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-04, IC-02, XA-08, S30 dynamically dispatchable artifact-verifier port |
| `artifact-verifier-port/acceptance` | `[L2]` Family (`host-platform`): artifact-verifier trust-policy and signature-bundle form acceptance function | `artifact-verifier-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, SI-04, IC-02, XA-08, S30 pre-run and receipt artifact-verifier form check |
| `artifact-verifier-port/call` | `[L2]` Family (`host-platform`): single `artifact-verifier-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `artifact-verifier-port/declaration`, `artifact-verifier-port/error`, `artifact-verifier-port/port`, `artifact-verifier-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-04, IC-02, XA-08, S30 sole artifact verification entrypoint |
| `artifact-verifier-port/port_substitute` | `[L2]` Family (`host-platform`, `test-support`): stateful in-memory `IArtifactVerifierPort` substitute simulating valid, revoked, and forged artifacts plus port-contract runner | `artifact-verifier-port/declaration`, `artifact-verifier-port/error`, `artifact-verifier-port/port`, `artifact-verifier-port/acceptance`, `artifact-verifier-port/call`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-04, IC-02, XA-08, S30 deterministic pre-execution signature verification |

#### sidecar-stage-port/declaration ownership

- Declares `SidecarStageIdentifier` (`name()`), per-live-set sidecar wrap/unwrap/build/validate `BS33` product form descriptors, and pre-decapsulation validation order (`EC-01`), enforcing cross-record `(card_id_64B, target_member_index)` coherence between price-free universal `L0` 15-slot `ct-core-types::HashCardProduct` (`b"CTHC"`/`b"CTHS"` `@v1`, `ContainerMemberRefV1` commitment & `MemberViewerRole`) and outside-in `L1-CT` 20-slot `BS33` `chaintorrent-products::DeploymentHashCardProduct` (`b"CTED"`/`b"CTES"` `@v1`, zero `alloy-*`, binding `deployment_id_64B` `FF-04`, `counter_layout`, `payload_cipher_iv`, `piece_geometry`, `commitment_scheme_id`, `ciphertext_root_64B`, and `live_sidecars` under **Owner Ruling A1**; 24-slot `EvmAbiCodec`-coupled layout `Retired 2027-01-01`).
- Enforces strict BEP-52 outer-free (`p == 0`, `MemberViewerRole` `0x00..=0x03` free-grant encrypted preview/cover/trailer/manifest swarms) vs. separately encrypted, independently entitled inner-priced (`p > 0`, `0x04` `PricedPayload`) `Entitlement` and `DerivationContext` isolation so outer free-preview sidecar keys or entitlements never unlock inner priced payload piece groups (`CR-05`, `CR-06`, `CR-11`, `EC-01`, `FF-04`, `BS33`, [hash-card-conclusion.md](../../research/hash-card-conclusion.md) §3).

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports (L0 + L1-CT)"]
        u_bw["[L0] ct-boundary-wrappers"]
        u_pp["[L0] ct-core-types + [L1-CT] chaintorrent-products"]
        u_hash["[L1-CT] hashing-port"]
    end

    subgraph cipher_sidecar["L1-CT cipher-port & sidecar-stage-port (source-unit)"]
        direction TB
        cp_d["cipher-port/declaration"] --> cp_e["cipher-port/error"] --> cp_p["cipher-port/port"] --> cp_c["cipher-port/call"]
        cp_d --> cp_a["cipher-port/acceptance"] --> cp_c

        sc_ctx["sidecar-stage-port/derivation_context"] --> sc_d["sidecar-stage-port/declaration"] --> sc_e["sidecar-stage-port/error"] --> sc_p["sidecar-stage-port/port"] --> sc_c["sidecar-stage-port/call"]
        sc_d --> sc_a["sidecar-stage-port/acceptance"] --> sc_c
    end

    subgraph platform_ports["L2 Platform-Boundary Host Family Ports (host-platform, source-unit)"]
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

    subgraph downstream["Downstream Peer Consumers"]
        d_cconc["cryptographic-and-process-concretes.md"]
        d_oirsc["onboarding-identity-and-resolution-stage-concretes.md"]
        d_hcad["host-custody-and-submission-adapters.md"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    cp_c --> d_cconc
    cp_c --> d_hcad
    sc_c --> d_hcad
    platform_ports --> d_oirsc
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
- **Producers:** `[L1-CT]` `cipher-port/declaration`, `cipher-port/error`, `cipher-port/port`, `cipher-port/acceptance`, `cipher-port/call`
- **Downstream consumers:**
  - [cryptographic-and-process-concretes.md — Import: cipher-port](./cryptographic-and-process-concretes.md#import-cipher-port)
  - [host-custody-and-submission-adapters.md — Import: cipher-port](./host-custody-and-submission-adapters.md#import-cipher-port)
  - [workflows-and-composition.md — Import: cipher-port](./workflows-and-composition.md#import-cipher-port)
  - [shells-services-and-release.md — Import: cipher-port](./shells-services-and-release.md#import-cipher-port)

### Export: sidecar-stage-port
- **Producers:** `[L1-CT]` `sidecar-stage-port/derivation_context`, `sidecar-stage-port/declaration`, `sidecar-stage-port/error`, `sidecar-stage-port/port`, `sidecar-stage-port/acceptance`, `sidecar-stage-port/call`
- **Downstream consumers:**
  - [host-custody-and-submission-adapters.md — Import: sidecar-stage-port](./host-custody-and-submission-adapters.md#import-sidecar-stage-port)
  - [workflows-and-composition.md — Import: sidecar-stage-port](./workflows-and-composition.md#import-sidecar-stage-port)
  - [shells-services-and-release.md — Import: sidecar-stage-port](./shells-services-and-release.md#import-sidecar-stage-port)

### Export: platform-boundary-ports
- **Producers:** `[L2]` `platform-paths-port/{declaration,error,port,acceptance,call,port_substitute}`, `[L2]` `ipc-port/{declaration,error,port,acceptance,call,port_substitute}`, `[L2]` `artifact-verifier-port/{declaration,error,port,acceptance,call,port_substitute}`
- **Downstream consumers:**
  - [platform-boundary-adapters.md — Import: platform-boundary-ports](./platform-boundary-adapters.md#import-platform-boundary-ports)
  - [onboarding-identity-and-resolution-stage-concretes.md — Import: platform-boundary-ports](./onboarding-identity-and-resolution-stage-concretes.md#import-platform-boundary-ports)
  - [workflows-and-composition.md — Import: platform-boundary-ports](./workflows-and-composition.md#import-platform-boundary-ports)
  - [shells-services-and-release.md — Import: platform-boundary-ports](./shells-services-and-release.md#import-platform-boundary-ports)

---

## Threshold Splits

- **Folder split threshold:** All units in this subgroup (`29` internal nodes) are mapped at `<package>/<folder>` source-unit resolution; any folder whose responsibility grows beyond one primary function or `< 600` lines per file splits into two flat child node folders ([standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md), [file-length.md](../../agents/process/proof/file-length.md)).
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Whenever additions push this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges, split along the `L1-CT` → `L2` layer seam into `cipher-and-sidecar-ports.md` (`[L1-CT]` `cipher-port`, `sidecar-stage-port`) and `platform-boundary-ports.md` (`[L2]` `platform-paths-port`, `ipc-port`, `artifact-verifier-port`).
