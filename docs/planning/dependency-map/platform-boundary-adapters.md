# Dependency Subgroup: Platform-Boundary & Artifact-Verification Adapters

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** `L2` `host-platform` process-boundary adapter packages implementing the three `L2` platform-boundary ports (`platform-paths-port`, `ipc-port`, `artifact-verifier-port`) from [host-and-stage-ports.md](./host-and-stage-ports.md): `8` Story-1 (`US-DEV-SELF-HOST`) packages (`adapter-platform-paths-{linux,macos,windows}`, `adapter-ipc-{unix-socket,named-pipe}`, `adapter-artifact-verifier-{sigstore,authenticode,apple-notarization}`) mapped completely at flat `<package>/<folder>` **source-unit** resolution (`32` flat node folders, `10` coverage-guided fuzz targets: `8` `settings` + `2` untrusted-wire `adapter` targets; zero `bench.rs`, zero `L3`/`L4` edges).
Every `L2` adapter depends strictly inward on its owning `L2` family port, declared inner ports (`has_inner_family_selections == false` on `platform-paths-port`; `ZeroInnerFamilies` on `artifact-verifier-port` verifying signed `chaintorrentd`, installer, and `h1:` Surface 3 extension bundles; `L1-CT` `entropy-port` on `adapter-ipc-*`), Phase 2a `L0`/`L1-CT` shared products & `BS33` framing (`L0` `ct-boundary-wrappers`, `ct-canonical-frame` zero `alloy-*`, `ct-core-types`, and `L1-CT` `chaintorrent-products`), and lockfile-pinned OS/vendor libraries.
`adapter-ipc-{unix-socket,named-pipe}` align directly with Surface 2 `L2` `host-ipc-sdk` single-flight `Hello`/`Ping` `[min, max]` domain-group negotiation (`host/v1.x`, `content/v1.x`, `chain/v1.x`, `ext.<id>/v1.x`, `negotiated = min(client.max, daemon.max)`, `IncompatibleVersion` fail-fast, `N-2..N` minor compatibility, RFC 7234 `Warning` + `removed_in` deprecation signaling) over `0600` Unix sockets / DACL-hardened Windows Named Pipes, `SecretWrapper`-framed local IPC messages (`E-UX-05`), and daemon-owned `XA-02` presence confirmation (`E-UX-05`).
All adapters keep OS handles and verifier libraries strictly private, report spans/events directly via `tracing` with zero measured durations (asserted exclusively through `L0` `ct-test-support` `telemetry-capture/capture` in `[dev-dependencies]` / optional `test-support` on `tracing-core >= 0.1.38`, zero `[patch.crates-io]`), and are imported in production code **only** by `L2`/`L3` composition-root packages.

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers) (Phase 2a `L0` `ct-boundary-wrappers`)
- **Consumed by:** All eight `L2` `host-platform` platform-boundary and artifact-verification adapter packages

### Import: canonical-codec
- **Upstream source:** [foundation-and-core-primitives.md — Export: canonical-codec](./foundation-and-core-primitives.md#export-canonical-codec) (Phase 2a `L0` `ct-canonical-frame` `BS33` only — zero `alloy-*` / zero `L1-CT` `ct-canonical-codec-evm`)
- **Consumed by:** `adapter-ipc-unix-socket`, `adapter-ipc-named-pipe`

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products) (Phase 2a `L0` `ct-core-types` & `L1-CT` `chaintorrent-products`)
- **Consumed by:** All eight `L2` `host-platform` platform-boundary and artifact-verification adapter packages

### Import: telemetry-capture
- **Upstream source:** [foundation-and-core-primitives.md — Export: telemetry-capture](./foundation-and-core-primitives.md#export-telemetry-capture) (Phase 2a native-only `[dev-dependencies]` `L0` `ct-test-support` on `tracing` `0.1.45` + `tracing-core >= 0.1.38`, zero `[patch.crates-io]`)
- **Consumed by (`dev-dependencies` / `test-support` only):** `adapter-platform-paths-{linux,macos,windows}/adapter`, `adapter-ipc-{unix-socket,named-pipe}/adapter`, `adapter-artifact-verifier-{sigstore,authenticode,apple-notarization}/adapter`

### Import: entropy-port
- **Upstream source:** [process-and-custody-ports.md — Export: entropy-port](./process-and-custody-ports.md#export-entropy-port) (`L1-CT` `torrent-core`)
- **Consumed by:** `adapter-ipc-unix-socket`, `adapter-ipc-named-pipe` (daemon-issued `XA-02` `SingleUsePresenceNonce` generation)

### Import: platform-boundary-ports
- **Upstream source:** [host-and-stage-ports.md — Export: platform-boundary-ports](./host-and-stage-ports.md#export-platform-boundary-ports) (`L2` `host-platform`)
- **Consumed by:** All eight `L2` platform-boundary and artifact-verification adapter packages (`platform-paths-port`, `ipc-port`, `artifact-verifier-port`)

---

## Components

| Source unit | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `adapter-platform-paths-linux/settings` | Adapter (`L2` `host-platform`): Linux XDG/FHS call-bounds, path-byte ceiling, and override settings admission (`fuzz/fuzz_targets/settings.rs`) | [platform-boundary-ports](#import-platform-boundary-ports) | XA-01, SI-03, SI-05, ST-02 bounded Linux path settings admission |
| `adapter-platform-paths-linux/declaration` | Adapter (`L2` `host-platform`): static `PlatformPathsMemberDeclaration` for `linux` (`PosixAbsolute`, `has_inner_family_selections == false`) | `adapter-platform-paths-linux/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [platform-boundary-ports](#import-platform-boundary-ports) | SI-03, SI-05, ST-02 Linux platform-paths declaration |
| `adapter-platform-paths-linux/error` | Adapter (`L2` `host-platform`): thread-safe `LinuxPlatformPathsError` confining OS env/path errors locally | `adapter-platform-paths-linux/declaration`, [platform-boundary-ports](#import-platform-boundary-ports) | SI-03, SI-05, ST-02, XA-04 vendor-free Linux path error |
| `adapter-platform-paths-linux/adapter` | Adapter (`L2` `host-platform`): `IPlatformPathsPort` resolving distinct principal-exclusive Linux defaults across all 6 `ST-02` roots (zero measured durations) | `adapter-platform-paths-linux/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [platform-boundary-ports](#import-platform-boundary-ports), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SI-03, SI-05, ST-02, XA-04, RO-04, RO-05@v2 Linux platform-paths conformance |
| `adapter-platform-paths-macos/settings` | Adapter (`L2` `host-platform`): macOS Application Support/Caches/Logs call-bounds and ceiling settings admission (`fuzz/fuzz_targets/settings.rs`) | [platform-boundary-ports](#import-platform-boundary-ports) | XA-01, SI-03, SI-05, ST-02 bounded macOS path settings admission |
| `adapter-platform-paths-macos/declaration` | Adapter (`L2` `host-platform`): static `PlatformPathsMemberDeclaration` for `macos` (`PosixAbsolute`, `has_inner_family_selections == false`) | `adapter-platform-paths-macos/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [platform-boundary-ports](#import-platform-boundary-ports) | SI-03, SI-05, ST-02 macOS platform-paths declaration |
| `adapter-platform-paths-macos/error` | Adapter (`L2` `host-platform`): thread-safe `MacosPlatformPathsError` confining OS directory errors locally | `adapter-platform-paths-macos/declaration`, [platform-boundary-ports](#import-platform-boundary-ports) | SI-03, SI-05, ST-02, XA-04 vendor-free macOS path error |
| `adapter-platform-paths-macos/adapter` | Adapter (`L2` `host-platform`): `IPlatformPathsPort` resolving distinct principal-exclusive macOS defaults across all 6 `ST-02` roots (zero measured durations) | `adapter-platform-paths-macos/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [platform-boundary-ports](#import-platform-boundary-ports), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SI-03, SI-05, ST-02, XA-04, RO-04, RO-05@v2 macOS platform-paths conformance |
| `adapter-platform-paths-windows/settings` | Adapter (`L2` `host-platform`): Windows KnownFolders call-bounds and ceiling settings admission (`fuzz/fuzz_targets/settings.rs`) | [platform-boundary-ports](#import-platform-boundary-ports) | XA-01, SI-03, SI-05, ST-02 bounded Windows path settings admission |
| `adapter-platform-paths-windows/declaration` | Adapter (`L2` `host-platform`): static `PlatformPathsMemberDeclaration` for `windows` (`WindowsAbsolute`, `has_inner_family_selections == false`) | `adapter-platform-paths-windows/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [platform-boundary-ports](#import-platform-boundary-ports) | SI-03, SI-05, ST-02 Windows platform-paths declaration |
| `adapter-platform-paths-windows/error` | Adapter (`L2` `host-platform`): thread-safe `WindowsPlatformPathsError` confining Win32 directory errors locally | `adapter-platform-paths-windows/declaration`, [platform-boundary-ports](#import-platform-boundary-ports) | SI-03, SI-05, ST-02, XA-04 vendor-free Windows path error |
| `adapter-platform-paths-windows/adapter` | Adapter (`L2` `host-platform`): `IPlatformPathsPort` resolving distinct principal-exclusive Windows defaults across all 6 `ST-02` roots with ASCII case-folding non-coincidence (zero measured durations) | `adapter-platform-paths-windows/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [platform-boundary-ports](#import-platform-boundary-ports), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SI-03, SI-05, ST-02, XA-04, RO-04, RO-05@v2 Windows platform-paths conformance |
| `adapter-ipc-unix-socket/settings` | Adapter (`L2` `host-platform`): Unix socket endpoint label, pre-parse `<= 2 MiB` frame/queue ceilings, Surface 2 `host-ipc-sdk` `[min, max]` group bounds, presence TTL, and deadline settings admission (`fuzz/fuzz_targets/settings.rs`) | [platform-boundary-ports](#import-platform-boundary-ports) | XA-01@v2, XA-02@v2, XA-09@v2 bounded Unix socket IPC settings admission |
| `adapter-ipc-unix-socket/declaration` | Adapter (`L2` `host-platform`): static `IpcMemberDeclaration` for `unix_socket` (`performs_irreversible_effect == false`, Surface 2 `Hello`/`Ping` `[min, max]` domain-group transport, inner `entropy-port` selection) | `adapter-ipc-unix-socket/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [platform-boundary-ports](#import-platform-boundary-ports) | XA-01@v2, XA-02@v2, XA-09@v2 Unix socket IPC declaration |
| `adapter-ipc-unix-socket/error` | Adapter (`L2` `host-platform`): thread-safe `UnixSocketIpcError` confining OS socket handles locally, preserving inner `EntropyError`, and recovering move-only inputs | `adapter-ipc-unix-socket/declaration`, [boundary-wrappers](#import-boundary-wrappers), [entropy-port](#import-entropy-port), [platform-boundary-ports](#import-platform-boundary-ports) | XA-01@v2, XA-02@v2, XA-04, XA-09@v2 Unix socket IPC error fidelity |
| `adapter-ipc-unix-socket/adapter` | Adapter (`L2` `host-platform`): `IIpcPort` over private `0600` Unix domain sockets, `L0` `ct-canonical-frame` (`BS33`), Surface 2 `host-ipc-sdk` `Hello`/`Ping` `[min, max]` domain-group framing (`host/v1.x`, `content/v1.x`, `chain/v1.x`, `ext.<id>/v1.x`), `SecretWrapper`-framed local IPC (`E-UX-05`), `entropy-port/call`, and daemon-owned `XA-02` presence confirmation (`fuzz/fuzz_targets/adapter.rs`, zero measured durations) | `adapter-ipc-unix-socket/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [canonical-codec](#import-canonical-codec), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [platform-boundary-ports](#import-platform-boundary-ports), [telemetry-capture](#import-telemetry-capture) (`test-support`) | XA-01@v2, XA-02@v2, XA-04, XA-09@v2, E-UX-05, RO-04, RO-05@v2 Surface 2 `[min, max]` Unix socket IPC conformance |
| `adapter-ipc-named-pipe/settings` | Adapter (`L2` `host-platform`): Windows named-pipe endpoint label, pre-parse `<= 2 MiB` frame/queue ceilings, Surface 2 `host-ipc-sdk` `[min, max]` group bounds, presence TTL, and deadline settings admission (`fuzz/fuzz_targets/settings.rs`) | [platform-boundary-ports](#import-platform-boundary-ports) | XA-01@v2, XA-02@v2, XA-09@v2 bounded named-pipe IPC settings admission |
| `adapter-ipc-named-pipe/declaration` | Adapter (`L2` `host-platform`): static `IpcMemberDeclaration` for `named_pipe` (`performs_irreversible_effect == false`, Surface 2 `Hello`/`Ping` `[min, max]` domain-group transport, inner `entropy-port` selection) | `adapter-ipc-named-pipe/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [platform-boundary-ports](#import-platform-boundary-ports) | XA-01@v2, XA-02@v2, XA-09@v2 named-pipe IPC declaration |
| `adapter-ipc-named-pipe/error` | Adapter (`L2` `host-platform`): thread-safe `NamedPipeIpcError` confining Win32 pipe handles locally, preserving inner `EntropyError`, and recovering move-only inputs | `adapter-ipc-named-pipe/declaration`, [boundary-wrappers](#import-boundary-wrappers), [entropy-port](#import-entropy-port), [platform-boundary-ports](#import-platform-boundary-ports) | XA-01@v2, XA-02@v2, XA-04, XA-09@v2 named-pipe IPC error fidelity |
| `adapter-ipc-named-pipe/adapter` | Adapter (`L2` `host-platform`): `IIpcPort` over private DACL-hardened Windows named pipes, `L0` `ct-canonical-frame` (`BS33`), Surface 2 `host-ipc-sdk` `Hello`/`Ping` `[min, max]` domain-group framing (`host/v1.x`, `content/v1.x`, `chain/v1.x`, `ext.<id>/v1.x`), `SecretWrapper`-framed local IPC (`E-UX-05`), `entropy-port/call`, and daemon-owned `XA-02` presence confirmation (`fuzz/fuzz_targets/adapter.rs`, zero measured durations) | `adapter-ipc-named-pipe/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [canonical-codec](#import-canonical-codec), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [platform-boundary-ports](#import-platform-boundary-ports), [telemetry-capture](#import-telemetry-capture) (`test-support`) | XA-01@v2, XA-02@v2, XA-04, XA-09@v2, E-UX-05, RO-04, RO-05@v2 Surface 2 `[min, max]` named-pipe IPC conformance |
| `adapter-artifact-verifier-sigstore/settings` | Adapter (`L2` `host-platform`): Sigstore trusted root/signer bounds, bundle/provenance ceilings, and call-deadline settings admission (`fuzz/fuzz_targets/settings.rs`) | [platform-boundary-ports](#import-platform-boundary-ports) | XA-01, SI-04@v2, IC-02, XA-08@v2, S30@v2 Sigstore verifier settings admission |
| `adapter-artifact-verifier-sigstore/declaration` | Adapter (`L2` `host-platform`): static `ArtifactVerifierDeclaration` for `sigstore` (`ZeroInnerFamilies`, `NonIrreversiblePreExecutionCheck`) | `adapter-artifact-verifier-sigstore/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [platform-boundary-ports](#import-platform-boundary-ports) | SI-04@v2, IC-02, XA-08@v2, S30@v2 Sigstore verifier declaration |
| `adapter-artifact-verifier-sigstore/error` | Adapter (`L2` `host-platform`): thread-safe `SigstoreVerifierError` confining cosign/Rekor errors locally with single-use ticket recovery | `adapter-artifact-verifier-sigstore/declaration`, [boundary-wrappers](#import-boundary-wrappers), [platform-boundary-ports](#import-platform-boundary-ports) | SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2 Sigstore verifier error fidelity |
| `adapter-artifact-verifier-sigstore/adapter` | Adapter (`L2` `host-platform`): `IArtifactVerifierPort` verifying Sigstore bundles, Rekor inclusion, SHA-512/`h1:` extension-bundle digests, downgrade floor, and key lifecycle fail-closed (zero measured durations) | `adapter-artifact-verifier-sigstore/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [platform-boundary-ports](#import-platform-boundary-ports), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2, RO-04, RO-05@v2 Sigstore verifier conformance |
| `adapter-artifact-verifier-authenticode/settings` | Adapter (`L2` `host-platform`): Authenticode trusted root/signer bounds, bundle/countersignature ceilings, and call-deadline settings admission (`fuzz/fuzz_targets/settings.rs`) | [platform-boundary-ports](#import-platform-boundary-ports) | XA-01, SI-04@v2, IC-02, XA-08@v2, S30@v2 Authenticode verifier settings admission |
| `adapter-artifact-verifier-authenticode/declaration` | Adapter (`L2` `host-platform`): static `ArtifactVerifierDeclaration` for `authenticode` (Windows-only, `ZeroInnerFamilies`) | `adapter-artifact-verifier-authenticode/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [platform-boundary-ports](#import-platform-boundary-ports) | SI-04@v2, IC-02, XA-08@v2, S30@v2 Authenticode verifier declaration |
| `adapter-artifact-verifier-authenticode/error` | Adapter (`L2` `host-platform`): thread-safe `AuthenticodeVerifierError` confining WinVerifyTrust/PKCS#7 errors locally with single-use ticket recovery | `adapter-artifact-verifier-authenticode/declaration`, [boundary-wrappers](#import-boundary-wrappers), [platform-boundary-ports](#import-platform-boundary-ports) | SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2 Authenticode verifier error fidelity |
| `adapter-artifact-verifier-authenticode/adapter` | Adapter (`L2` `host-platform`): `IArtifactVerifierPort` verifying Authenticode signatures, countersignature timestamps, SHA-512 digest, downgrade floor, and key lifecycle fail-closed (zero measured durations) | `adapter-artifact-verifier-authenticode/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [platform-boundary-ports](#import-platform-boundary-ports), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2, RO-04, RO-05@v2 Authenticode verifier conformance |
| `adapter-artifact-verifier-apple-notarization/settings` | Adapter (`L2` `host-platform`): Apple Developer ID trusted root/signer bounds, ticket ceilings, and call-deadline settings admission (`fuzz/fuzz_targets/settings.rs`) | [platform-boundary-ports](#import-platform-boundary-ports) | XA-01, SI-04@v2, IC-02, XA-08@v2, S30@v2 Apple notarization verifier settings admission |
| `adapter-artifact-verifier-apple-notarization/declaration` | Adapter (`L2` `host-platform`): static `ArtifactVerifierDeclaration` for `apple_notarization` (macOS-only, `ZeroInnerFamilies`) | `adapter-artifact-verifier-apple-notarization/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [platform-boundary-ports](#import-platform-boundary-ports) | SI-04@v2, IC-02, XA-08@v2, S30@v2 Apple notarization verifier declaration |
| `adapter-artifact-verifier-apple-notarization/error` | Adapter (`L2` `host-platform`): thread-safe `AppleNotarizationVerifierError` confining Security.framework/notarization errors locally with single-use ticket recovery | `adapter-artifact-verifier-apple-notarization/declaration`, [boundary-wrappers](#import-boundary-wrappers), [platform-boundary-ports](#import-platform-boundary-ports) | SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2 Apple notarization verifier error fidelity |
| `adapter-artifact-verifier-apple-notarization/adapter` | Adapter (`L2` `host-platform`): `IArtifactVerifierPort` verifying Apple Developer ID signatures, stapled notarization tickets, SHA-512 digest, downgrade floor, and key lifecycle fail-closed (zero measured durations) | `adapter-artifact-verifier-apple-notarization/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [platform-boundary-ports](#import-platform-boundary-ports), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2, RO-04, RO-05@v2 Apple notarization verifier conformance |

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_found["foundation-and-core-primitives.md (L0 ct-boundary-wrappers, ct-canonical-frame BS33, ct-core-types, ct-test-support & L1-CT chaintorrent-products)"]
        u_ent["process-and-custody-ports.md (L1-CT entropy-port)"]
        u_pbp["host-and-stage-ports.md (L2 platform-paths, ipc, artifact-verifier ports)"]
    end

    subgraph paths_pkgs["Platform-Paths Adapter Packages"]
        direction TB
        pl_s["adapter-platform-paths-linux/settings"] --> pl_d["adapter-platform-paths-linux/declaration"] --> pl_e["adapter-platform-paths-linux/error"] --> pl_a["adapter-platform-paths-linux/adapter"]
        pm_s["adapter-platform-paths-macos/settings"] --> pm_d["adapter-platform-paths-macos/declaration"] --> pm_e["adapter-platform-paths-macos/error"] --> pm_a["adapter-platform-paths-macos/adapter"]
        pw_s["adapter-platform-paths-windows/settings"] --> pw_d["adapter-platform-paths-windows/declaration"] --> pw_e["adapter-platform-paths-windows/error"] --> pw_a["adapter-platform-paths-windows/adapter"]
    end

    subgraph ipc_pkgs["Local IPC Adapter Packages"]
        direction TB
        iu_s["adapter-ipc-unix-socket/settings"] --> iu_d["adapter-ipc-unix-socket/declaration"] --> iu_e["adapter-ipc-unix-socket/error"] --> iu_a["adapter-ipc-unix-socket/adapter"]
        in_s["adapter-ipc-named-pipe/settings"] --> in_d["adapter-ipc-named-pipe/declaration"] --> in_e["adapter-ipc-named-pipe/error"] --> in_a["adapter-ipc-named-pipe/adapter"]
    end

    subgraph av_pkgs["Artifact-Verifier Adapter Packages"]
        direction TB
        as_s["adapter-artifact-verifier-sigstore/settings"] --> as_d["adapter-artifact-verifier-sigstore/declaration"] --> as_e["adapter-artifact-verifier-sigstore/error"] --> as_a["adapter-artifact-verifier-sigstore/adapter"]
        aa_s["adapter-artifact-verifier-authenticode/settings"] --> aa_d["adapter-artifact-verifier-authenticode/declaration"] --> aa_e["adapter-artifact-verifier-authenticode/error"] --> aa_a["adapter-artifact-verifier-authenticode/adapter"]
        an_s["adapter-artifact-verifier-apple-notarization/settings"] --> an_d["adapter-artifact-verifier-apple-notarization/declaration"] --> an_e["adapter-artifact-verifier-apple-notarization/error"] --> an_a["adapter-artifact-verifier-apple-notarization/adapter"]
    end

    u_found --> paths_pkgs
    u_pbp --> paths_pkgs
    u_found --> ipc_pkgs
    u_ent --> ipc_pkgs
    u_pbp --> ipc_pkgs
    u_found --> av_pkgs
    u_pbp --> av_pkgs

    subgraph downstream["Downstream Peer Consumers (Composition Roots Only)"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    paths_pkgs --> d_wf
    ipc_pkgs --> d_wf
    av_pkgs --> d_wf
    paths_pkgs --> d_shells
    ipc_pkgs --> d_shells
    av_pkgs --> d_shells
```

---

## Outbound Peer Connections

### Export: platform-boundary-adapters
- **Producers:** `adapter-platform-paths-linux`, `adapter-platform-paths-macos`, `adapter-platform-paths-windows`, `adapter-ipc-unix-socket`, `adapter-ipc-named-pipe`, `adapter-artifact-verifier-sigstore`, `adapter-artifact-verifier-authenticode`, `adapter-artifact-verifier-apple-notarization`
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: platform-boundary-adapters](./workflows-and-composition.md#import-platform-boundary-adapters)
  - [shells-services-and-release.md — Import: platform-boundary-adapters](./shells-services-and-release.md#import-platform-boundary-adapters)

---

## Threshold Splits

- **Folder split threshold:** All units in this subgroup (`32` internal nodes) are mapped at `<package>/<folder>` source-unit resolution; any folder whose responsibility grows beyond one primary function or `< 600` lines per file splits into two flat child node folders ([standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md), [file-length.md](../../agents/process/proof/file-length.md)).
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Whenever additions push this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges, split along the zero-edge parallel adapter seam into `paths-and-ipc-adapters.md` (`adapter-platform-paths-*`, `adapter-ipc-*`) and `artifact-verifier-adapters.md` (`adapter-artifact-verifier-*`).
