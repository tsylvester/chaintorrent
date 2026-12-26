# Dependency Subgroup: Platform-Boundary & Artifact-Verification Adapters

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Process-boundary adapter packages implementing `platform-paths-port`, `ipc-port`, and `artifact-verifier-port` from [host-and-stage-ports.md](./host-and-stage-ports.md): `8` Story-1 (`US-DEV-SELF-HOST`) packages (`adapter-platform-paths-{linux,macos,windows}`, `adapter-ipc-{unix-socket,named-pipe}`, `adapter-artifact-verifier-{sigstore,authenticode,apple-notarization}`) mapped completely at flat `<package>/<folder>` **source-unit** resolution (`32` flat node folders, `10` coverage-guided fuzz targets: `8` `settings` + `2` untrusted-wire `adapter` targets; zero `bench.rs`).
Every adapter depends strictly inward on its owning family port, declared inner ports (`has_inner_family_selections == false` on `platform-paths-port`; `ZeroInnerFamilies` on `artifact-verifier-port`; `entropy-port` on `adapter-ipc-*`), Ring 1 shared products / fixed codecs, and lockfile-pinned OS/vendor libraries (keeping OS handles and verifier libraries strictly private, reporting spans/events directly via `tracing` with zero measured durations and asserting instrumentation exclusively through `telemetry-capture/capture` in `[dev-dependencies]` / optional `test-support`), and is imported in production code **only** by composition-root packages.

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers)
- **Consumed by:** All eight platform-boundary and artifact-verification adapter packages

### Import: canonical-codec
- **Upstream source:** [foundation-and-core-primitives.md — Export: canonical-codec](./foundation-and-core-primitives.md#export-canonical-codec)
- **Consumed by:** `adapter-ipc-unix-socket`, `adapter-ipc-named-pipe`

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products)
- **Consumed by:** All eight platform-boundary and artifact-verification adapter packages

### Import: telemetry-capture
- **Upstream source:** [foundation-and-core-primitives.md — Export: telemetry-capture](./foundation-and-core-primitives.md#export-telemetry-capture)
- **Consumed by (`dev-dependencies` / `test-support` only):** `adapter-platform-paths-{linux,macos,windows}/adapter`, `adapter-ipc-{unix-socket,named-pipe}/adapter`, `adapter-artifact-verifier-{sigstore,authenticode,apple-notarization}/adapter`

### Import: entropy-port
- **Upstream source:** [process-and-custody-ports.md — Export: entropy-port](./process-and-custody-ports.md#export-entropy-port)
- **Consumed by:** `adapter-ipc-unix-socket`, `adapter-ipc-named-pipe` (daemon-issued `XA-02` `SingleUsePresenceNonce` generation)

### Import: platform-boundary-ports
- **Upstream source:** [host-and-stage-ports.md — Export: platform-boundary-ports](./host-and-stage-ports.md#export-platform-boundary-ports)
- **Consumed by:** All eight platform-boundary and artifact-verification adapter packages (`platform-paths-port`, `ipc-port`, `artifact-verifier-port`)

---

## Components

| Source unit | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `adapter-platform-paths-linux/settings` | Adapter: Linux XDG/FHS call-bounds, path-byte ceiling, and override settings admission (`fuzz/fuzz_targets/settings.rs`) | [platform-boundary-ports](#import-platform-boundary-ports) | XA-01, SI-03, SI-05, ST-02 bounded Linux path settings admission |
| `adapter-platform-paths-linux/declaration` | Adapter: static `PlatformPathsMemberDeclaration` for `linux` (`PosixAbsolute`, `has_inner_family_selections == false`) | `adapter-platform-paths-linux/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [platform-boundary-ports](#import-platform-boundary-ports) | SI-03, SI-05, ST-02 Linux platform-paths declaration |
| `adapter-platform-paths-linux/error` | Adapter: thread-safe `LinuxPlatformPathsError` confining OS env/path errors locally | `adapter-platform-paths-linux/declaration`, [platform-boundary-ports](#import-platform-boundary-ports) | SI-03, SI-05, ST-02, XA-04 vendor-free Linux path error |
| `adapter-platform-paths-linux/adapter` | Adapter: `IPlatformPathsPort` resolving distinct principal-exclusive Linux defaults across all 6 `ST-02` roots (zero measured durations) | `adapter-platform-paths-linux/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [platform-boundary-ports](#import-platform-boundary-ports), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SI-03, SI-05, ST-02, XA-04, RO-04, RO-05@v2 Linux platform-paths conformance |
| `adapter-platform-paths-macos/settings` | Adapter: macOS Application Support/Caches/Logs call-bounds and ceiling settings admission (`fuzz/fuzz_targets/settings.rs`) | [platform-boundary-ports](#import-platform-boundary-ports) | XA-01, SI-03, SI-05, ST-02 bounded macOS path settings admission |
| `adapter-platform-paths-macos/declaration` | Adapter: static `PlatformPathsMemberDeclaration` for `macos` (`PosixAbsolute`, `has_inner_family_selections == false`) | `adapter-platform-paths-macos/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [platform-boundary-ports](#import-platform-boundary-ports) | SI-03, SI-05, ST-02 macOS platform-paths declaration |
| `adapter-platform-paths-macos/error` | Adapter: thread-safe `MacosPlatformPathsError` confining OS directory errors locally | `adapter-platform-paths-macos/declaration`, [platform-boundary-ports](#import-platform-boundary-ports) | SI-03, SI-05, ST-02, XA-04 vendor-free macOS path error |
| `adapter-platform-paths-macos/adapter` | Adapter: `IPlatformPathsPort` resolving distinct principal-exclusive macOS defaults across all 6 `ST-02` roots (zero measured durations) | `adapter-platform-paths-macos/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [platform-boundary-ports](#import-platform-boundary-ports), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SI-03, SI-05, ST-02, XA-04, RO-04, RO-05@v2 macOS platform-paths conformance |
| `adapter-platform-paths-windows/settings` | Adapter: Windows KnownFolders call-bounds and ceiling settings admission (`fuzz/fuzz_targets/settings.rs`) | [platform-boundary-ports](#import-platform-boundary-ports) | XA-01, SI-03, SI-05, ST-02 bounded Windows path settings admission |
| `adapter-platform-paths-windows/declaration` | Adapter: static `PlatformPathsMemberDeclaration` for `windows` (`WindowsAbsolute`, `has_inner_family_selections == false`) | `adapter-platform-paths-windows/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [platform-boundary-ports](#import-platform-boundary-ports) | SI-03, SI-05, ST-02 Windows platform-paths declaration |
| `adapter-platform-paths-windows/error` | Adapter: thread-safe `WindowsPlatformPathsError` confining Win32 directory errors locally | `adapter-platform-paths-windows/declaration`, [platform-boundary-ports](#import-platform-boundary-ports) | SI-03, SI-05, ST-02, XA-04 vendor-free Windows path error |
| `adapter-platform-paths-windows/adapter` | Adapter: `IPlatformPathsPort` resolving distinct principal-exclusive Windows defaults across all 6 `ST-02` roots with ASCII case-folding non-coincidence (zero measured durations) | `adapter-platform-paths-windows/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [platform-boundary-ports](#import-platform-boundary-ports), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SI-03, SI-05, ST-02, XA-04, RO-04, RO-05@v2 Windows platform-paths conformance |
| `adapter-ipc-unix-socket/settings` | Adapter: Unix socket endpoint label, pre-parse frame/queue ceilings, presence TTL, and deadline settings admission (`fuzz/fuzz_targets/settings.rs`) | [platform-boundary-ports](#import-platform-boundary-ports) | XA-01@v2, XA-02@v2, XA-09@v2 bounded Unix socket IPC settings admission |
| `adapter-ipc-unix-socket/declaration` | Adapter: static `IpcMemberDeclaration` for `unix_socket` (`performs_irreversible_effect == false`, inner `entropy-port` selection) | `adapter-ipc-unix-socket/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [platform-boundary-ports](#import-platform-boundary-ports) | XA-01@v2, XA-02@v2, XA-09@v2 Unix socket IPC declaration |
| `adapter-ipc-unix-socket/error` | Adapter: thread-safe `UnixSocketIpcError` confining OS socket handles locally, preserving inner `EntropyError`, and recovering move-only inputs | `adapter-ipc-unix-socket/declaration`, [boundary-wrappers](#import-boundary-wrappers), [entropy-port](#import-entropy-port), [platform-boundary-ports](#import-platform-boundary-ports) | XA-01@v2, XA-02@v2, XA-04, XA-09@v2 Unix socket IPC error fidelity |
| `adapter-ipc-unix-socket/adapter` | Adapter: `IIpcPort` over private Unix domain sockets, `canonical-codec`, `entropy-port/call`, and daemon-owned `XA-02` presence confirmation (`fuzz/fuzz_targets/adapter.rs`, zero measured durations) | `adapter-ipc-unix-socket/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [canonical-codec](#import-canonical-codec), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [platform-boundary-ports](#import-platform-boundary-ports), [telemetry-capture](#import-telemetry-capture) (`test-support`) | XA-01@v2, XA-02@v2, XA-04, XA-09@v2, RO-04, RO-05@v2 Unix socket IPC conformance |
| `adapter-ipc-named-pipe/settings` | Adapter: Windows named-pipe endpoint label, pre-parse frame/queue ceilings, presence TTL, and deadline settings admission (`fuzz/fuzz_targets/settings.rs`) | [platform-boundary-ports](#import-platform-boundary-ports) | XA-01@v2, XA-02@v2, XA-09@v2 bounded named-pipe IPC settings admission |
| `adapter-ipc-named-pipe/declaration` | Adapter: static `IpcMemberDeclaration` for `named_pipe` (`performs_irreversible_effect == false`, inner `entropy-port` selection) | `adapter-ipc-named-pipe/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [platform-boundary-ports](#import-platform-boundary-ports) | XA-01@v2, XA-02@v2, XA-09@v2 named-pipe IPC declaration |
| `adapter-ipc-named-pipe/error` | Adapter: thread-safe `NamedPipeIpcError` confining Win32 pipe handles locally, preserving inner `EntropyError`, and recovering move-only inputs | `adapter-ipc-named-pipe/declaration`, [boundary-wrappers](#import-boundary-wrappers), [entropy-port](#import-entropy-port), [platform-boundary-ports](#import-platform-boundary-ports) | XA-01@v2, XA-02@v2, XA-04, XA-09@v2 named-pipe IPC error fidelity |
| `adapter-ipc-named-pipe/adapter` | Adapter: `IIpcPort` over private Windows named pipes, `canonical-codec`, `entropy-port/call`, and daemon-owned `XA-02` presence confirmation (`fuzz/fuzz_targets/adapter.rs`, zero measured durations) | `adapter-ipc-named-pipe/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [canonical-codec](#import-canonical-codec), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [platform-boundary-ports](#import-platform-boundary-ports), [telemetry-capture](#import-telemetry-capture) (`test-support`) | XA-01@v2, XA-02@v2, XA-04, XA-09@v2, RO-04, RO-05@v2 named-pipe IPC conformance |
| `adapter-artifact-verifier-sigstore/settings` | Adapter: Sigstore trusted root/signer bounds, bundle/provenance ceilings, and call-deadline settings admission (`fuzz/fuzz_targets/settings.rs`) | [platform-boundary-ports](#import-platform-boundary-ports) | XA-01, SI-04@v2, IC-02, XA-08@v2, S30@v2 Sigstore verifier settings admission |
| `adapter-artifact-verifier-sigstore/declaration` | Adapter: static `ArtifactVerifierDeclaration` for `sigstore` (`ZeroInnerFamilies`, `NonIrreversiblePreExecutionCheck`) | `adapter-artifact-verifier-sigstore/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [platform-boundary-ports](#import-platform-boundary-ports) | SI-04@v2, IC-02, XA-08@v2, S30@v2 Sigstore verifier declaration |
| `adapter-artifact-verifier-sigstore/error` | Adapter: thread-safe `SigstoreVerifierError` confining cosign/Rekor errors locally with single-use ticket recovery | `adapter-artifact-verifier-sigstore/declaration`, [boundary-wrappers](#import-boundary-wrappers), [platform-boundary-ports](#import-platform-boundary-ports) | SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2 Sigstore verifier error fidelity |
| `adapter-artifact-verifier-sigstore/adapter` | Adapter: `IArtifactVerifierPort` verifying Sigstore bundles, Rekor inclusion, SHA-512 digest, downgrade floor, and key lifecycle fail-closed (zero measured durations) | `adapter-artifact-verifier-sigstore/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [platform-boundary-ports](#import-platform-boundary-ports), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2, RO-04, RO-05@v2 Sigstore verifier conformance |
| `adapter-artifact-verifier-authenticode/settings` | Adapter: Authenticode trusted root/signer bounds, bundle/countersignature ceilings, and call-deadline settings admission (`fuzz/fuzz_targets/settings.rs`) | [platform-boundary-ports](#import-platform-boundary-ports) | XA-01, SI-04@v2, IC-02, XA-08@v2, S30@v2 Authenticode verifier settings admission |
| `adapter-artifact-verifier-authenticode/declaration` | Adapter: static `ArtifactVerifierDeclaration` for `authenticode` (Windows-only, `ZeroInnerFamilies`) | `adapter-artifact-verifier-authenticode/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [platform-boundary-ports](#import-platform-boundary-ports) | SI-04@v2, IC-02, XA-08@v2, S30@v2 Authenticode verifier declaration |
| `adapter-artifact-verifier-authenticode/error` | Adapter: thread-safe `AuthenticodeVerifierError` confining WinVerifyTrust/PKCS#7 errors locally with single-use ticket recovery | `adapter-artifact-verifier-authenticode/declaration`, [boundary-wrappers](#import-boundary-wrappers), [platform-boundary-ports](#import-platform-boundary-ports) | SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2 Authenticode verifier error fidelity |
| `adapter-artifact-verifier-authenticode/adapter` | Adapter: `IArtifactVerifierPort` verifying Authenticode signatures, countersignature timestamps, SHA-512 digest, downgrade floor, and key lifecycle fail-closed (zero measured durations) | `adapter-artifact-verifier-authenticode/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [platform-boundary-ports](#import-platform-boundary-ports), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2, RO-04, RO-05@v2 Authenticode verifier conformance |
| `adapter-artifact-verifier-apple-notarization/settings` | Adapter: Apple Developer ID trusted root/signer bounds, ticket ceilings, and call-deadline settings admission (`fuzz/fuzz_targets/settings.rs`) | [platform-boundary-ports](#import-platform-boundary-ports) | XA-01, SI-04@v2, IC-02, XA-08@v2, S30@v2 Apple notarization verifier settings admission |
| `adapter-artifact-verifier-apple-notarization/declaration` | Adapter: static `ArtifactVerifierDeclaration` for `apple_notarization` (macOS-only, `ZeroInnerFamilies`) | `adapter-artifact-verifier-apple-notarization/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [platform-boundary-ports](#import-platform-boundary-ports) | SI-04@v2, IC-02, XA-08@v2, S30@v2 Apple notarization verifier declaration |
| `adapter-artifact-verifier-apple-notarization/error` | Adapter: thread-safe `AppleNotarizationVerifierError` confining Security.framework/notarization errors locally with single-use ticket recovery | `adapter-artifact-verifier-apple-notarization/declaration`, [boundary-wrappers](#import-boundary-wrappers), [platform-boundary-ports](#import-platform-boundary-ports) | SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2 Apple notarization verifier error fidelity |
| `adapter-artifact-verifier-apple-notarization/adapter` | Adapter: `IArtifactVerifierPort` verifying Apple Developer ID signatures, stapled notarization tickets, SHA-512 digest, downgrade floor, and key lifecycle fail-closed (zero measured durations) | `adapter-artifact-verifier-apple-notarization/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [platform-boundary-ports](#import-platform-boundary-ports), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2, RO-04, RO-05@v2 Apple notarization verifier conformance |

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_found["foundation-and-core-primitives.md (wrappers, canonical-codec, products & test-support telemetry-capture)"]
        u_ent["process-and-custody-ports.md (entropy-port)"]
        u_pbp["host-and-stage-ports.md (platform-paths, ipc, artifact-verifier ports)"]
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
