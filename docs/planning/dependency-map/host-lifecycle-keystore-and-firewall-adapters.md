# Dependency Subgroup: Host Lifecycle, Keystore & Firewall Adapters

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Irreversible process-boundary adapter packages implementing `lifecycle-port`, `credential-store-port`, and `firewall-port` from [host-service-and-redirect-ports.md](./host-service-and-redirect-ports.md): `10` Story-1 (`US-DEV-SELF-HOST`) packages (`adapter-lifecycle-{systemd,launchd,windows-service,scheduled-task}`, `adapter-credential-store-{macos-keychain,windows-dpapi,linux-secret-service}`, `adapter-firewall-{windows,macos,linux}`) mapped completely at flat `<package>/<folder>` **source-unit** resolution (`40` flat node folders, `10` coverage-guided `settings` fuzz targets; zero `bench.rs`).
Every adapter depends strictly inward on its owning family port, `idempotency-store-port` (plus `filesystem-port` on `adapter-lifecycle-*`), Ring 1 shared products, and lockfile-pinned OS/vendor libraries (keeping all OS supervisor, keystore, and firewall handles strictly private, reporting spans/events directly via `tracing` with zero measured durations and asserting instrumentation exclusively through `telemetry-capture/capture` in `[dev-dependencies]` / optional `test-support`), and is imported in production code **only** by composition-root packages.

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers)
- **Consumed by:** All ten host lifecycle, keystore, and firewall adapter packages

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products)
- **Consumed by:** All ten host lifecycle, keystore, and firewall adapter packages

### Import: telemetry-capture
- **Upstream source:** [foundation-and-core-primitives.md — Export: telemetry-capture](./foundation-and-core-primitives.md#export-telemetry-capture)
- **Consumed by (`dev-dependencies` / `test-support` only):** `adapter-lifecycle-{systemd,launchd,windows-service,scheduled-task}/adapter`, `adapter-credential-store-{macos-keychain,windows-dpapi,linux-secret-service}/adapter`, `adapter-firewall-{windows,macos,linux}/adapter`

### Import: filesystem-port
- **Upstream source:** [process-and-custody-ports.md — Export: filesystem-port](./process-and-custody-ports.md#export-filesystem-port)
- **Consumed by:** `adapter-lifecycle-systemd`, `adapter-lifecycle-launchd`, `adapter-lifecycle-windows-service`, `adapter-lifecycle-scheduled-task`

### Import: idempotency-store-port
- **Upstream source:** [process-and-custody-ports.md — Export: idempotency-store-port](./process-and-custody-ports.md#export-idempotency-store-port)
- **Consumed by:** All ten host lifecycle, keystore, and firewall adapter packages

### Import: host-service-and-redirect-ports
- **Upstream source:** [host-service-and-redirect-ports.md — Export: host-service-and-redirect-ports](./host-service-and-redirect-ports.md#export-host-service-and-redirect-ports)
- **Consumed by:** All ten host lifecycle, keystore, and firewall adapter packages (`lifecycle-port`, `credential-store-port`, `firewall-port`)

---

## Components

| Source unit | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `adapter-lifecycle-systemd/settings` | Adapter: Linux `systemd` unit namespace, lock root, supervisor deadline, and retry-backoff settings admission (`fuzz/fuzz_targets/settings.rs`) | [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) | XA-01, SI-06@v2, IC-03@v2 bounded `systemd` settings admission |
| `adapter-lifecycle-systemd/declaration` | Adapter: static `LifecycleMemberDeclaration` for `systemd` (`Linux`, `SystemElevated`/`UserPersistent`, compensable/resumable finality) | `adapter-lifecycle-systemd/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) | SI-06@v2, IC-03@v2 `systemd` lifecycle declaration |
| `adapter-lifecycle-systemd/error` | Adapter: thread-safe `SystemdLifecycleError` preserving inner `FilesystemError` and `IdempotencyStoreError` with single-use authorization recovery | `adapter-lifecycle-systemd/declaration`, [boundary-wrappers](#import-boundary-wrappers), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) | SI-06@v2, IC-03@v2, XA-04 `systemd` lifecycle error fidelity |
| `adapter-lifecycle-systemd/adapter` | Adapter: `ILifecyclePort` over private `systemd` unit management, `filesystem-port/call`, and `idempotency-store-port/call` (zero measured durations) | `adapter-lifecycle-systemd/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SI-06@v2, IC-03@v2, XA-03@v2, XA-04, RO-04, RO-05@v2 `systemd` lifecycle conformance |
| `adapter-lifecycle-launchd/settings` | Adapter: macOS `launchd` label namespace, plist/lock roots, supervisor deadline, and retry-backoff settings admission (`fuzz/fuzz_targets/settings.rs`) | [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) | XA-01, SI-06@v2, IC-03@v2 bounded `launchd` settings admission |
| `adapter-lifecycle-launchd/declaration` | Adapter: static `LifecycleMemberDeclaration` for `launchd` (`MacOs`, `SystemElevated`/`UserPersistent`, compensable/resumable finality) | `adapter-lifecycle-launchd/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) | SI-06@v2, IC-03@v2 `launchd` lifecycle declaration |
| `adapter-lifecycle-launchd/error` | Adapter: thread-safe `LaunchdLifecycleError` preserving inner `FilesystemError` and `IdempotencyStoreError` with single-use authorization recovery | `adapter-lifecycle-launchd/declaration`, [boundary-wrappers](#import-boundary-wrappers), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) | SI-06@v2, IC-03@v2, XA-04 `launchd` lifecycle error fidelity |
| `adapter-lifecycle-launchd/adapter` | Adapter: `ILifecyclePort` over private `launchd` management, `filesystem-port/call`, and `idempotency-store-port/call` (zero measured durations) | `adapter-lifecycle-launchd/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SI-06@v2, IC-03@v2, XA-03@v2, XA-04, RO-04, RO-05@v2 `launchd` lifecycle conformance |
| `adapter-lifecycle-windows-service/settings` | Adapter: Windows SCM service name, lock root, supervisor deadline, and retry-backoff settings admission (`fuzz/fuzz_targets/settings.rs`) | [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) | XA-01, SI-06@v2, IC-03@v2 bounded Windows SCM settings admission |
| `adapter-lifecycle-windows-service/declaration` | Adapter: static `LifecycleMemberDeclaration` for `windows_service` (`Windows`, `SystemElevated`, compensable/resumable finality) | `adapter-lifecycle-windows-service/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) | SI-06@v2, IC-03@v2 Windows SCM lifecycle declaration |
| `adapter-lifecycle-windows-service/error` | Adapter: thread-safe `WindowsServiceLifecycleError` preserving inner `FilesystemError` and `IdempotencyStoreError` with single-use authorization recovery | `adapter-lifecycle-windows-service/declaration`, [boundary-wrappers](#import-boundary-wrappers), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) | SI-06@v2, IC-03@v2, XA-04 Windows SCM lifecycle error fidelity |
| `adapter-lifecycle-windows-service/adapter` | Adapter: `ILifecyclePort` over private Windows SCM management, `filesystem-port/call`, and `idempotency-store-port/call` (zero measured durations) | `adapter-lifecycle-windows-service/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SI-06@v2, IC-03@v2, XA-03@v2, XA-04, RO-04, RO-05@v2 Windows SCM lifecycle conformance |
| `adapter-lifecycle-scheduled-task/settings` | Adapter: Windows Task Scheduler task name, lock root, supervisor deadline, and retry-backoff settings admission (`fuzz/fuzz_targets/settings.rs`) | [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) | XA-01, SI-06@v2, IC-03@v2 bounded Task Scheduler settings admission |
| `adapter-lifecycle-scheduled-task/declaration` | Adapter: static `LifecycleMemberDeclaration` for `scheduled_task` (`Windows`, `UserPersistent`, compensable/resumable finality) | `adapter-lifecycle-scheduled-task/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) | SI-06@v2, IC-03@v2 Task Scheduler lifecycle declaration |
| `adapter-lifecycle-scheduled-task/error` | Adapter: thread-safe `ScheduledTaskLifecycleError` preserving inner `FilesystemError` and `IdempotencyStoreError` with single-use authorization recovery | `adapter-lifecycle-scheduled-task/declaration`, [boundary-wrappers](#import-boundary-wrappers), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) | SI-06@v2, IC-03@v2, XA-04 Task Scheduler lifecycle error fidelity |
| `adapter-lifecycle-scheduled-task/adapter` | Adapter: `ILifecyclePort` over private Windows Task Scheduler management, `filesystem-port/call`, and `idempotency-store-port/call` (zero measured durations) | `adapter-lifecycle-scheduled-task/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SI-06@v2, IC-03@v2, XA-03@v2, XA-04, RO-04, RO-05@v2 Task Scheduler lifecycle conformance |
| `adapter-credential-store-macos-keychain/settings` | Adapter: holder-scoped macOS Keychain namespace and call-deadline settings admission (`fuzz/fuzz_targets/settings.rs`) | [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) | XA-01, IW-04, CR-07 bounded macOS Keychain settings admission |
| `adapter-credential-store-macos-keychain/declaration` | Adapter: static `CredentialStoreDeclaration` for `macos_keychain` (`ZeroInnerFamilySelections`, compensable/resumable finality) | `adapter-credential-store-macos-keychain/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) | IW-04, CR-07 macOS Keychain declaration |
| `adapter-credential-store-macos-keychain/error` | Adapter: thread-safe `MacosKeychainError` preserving inner `IdempotencyStoreError` with single-use wrapping-key recovery | `adapter-credential-store-macos-keychain/declaration`, [boundary-wrappers](#import-boundary-wrappers), [idempotency-store-port](#import-idempotency-store-port), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) | IW-04, CR-07, XA-04@v2 macOS Keychain error fidelity |
| `adapter-credential-store-macos-keychain/adapter` | Adapter: `ICredentialStorePort` over private macOS Keychain and `idempotency-store-port/call` (distinct rotation/retirement slots, zero measured durations) | `adapter-credential-store-macos-keychain/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports), [telemetry-capture](#import-telemetry-capture) (`test-support`) | IW-04, CR-07, XA-03@v2, XA-04@v2, RO-04, RO-05@v2 macOS Keychain conformance |
| `adapter-credential-store-windows-dpapi/settings` | Adapter: holder-scoped Windows DPAPI namespace and call-deadline settings admission (`fuzz/fuzz_targets/settings.rs`) | [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) | XA-01, IW-04, CR-07 bounded Windows DPAPI settings admission |
| `adapter-credential-store-windows-dpapi/declaration` | Adapter: static `CredentialStoreDeclaration` for `windows_dpapi` (`ZeroInnerFamilySelections`, compensable/resumable finality) | `adapter-credential-store-windows-dpapi/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) | IW-04, CR-07 Windows DPAPI declaration |
| `adapter-credential-store-windows-dpapi/error` | Adapter: thread-safe `WindowsDpapiError` preserving inner `IdempotencyStoreError` with single-use wrapping-key recovery | `adapter-credential-store-windows-dpapi/declaration`, [boundary-wrappers](#import-boundary-wrappers), [idempotency-store-port](#import-idempotency-store-port), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) | IW-04, CR-07, XA-04@v2 Windows DPAPI error fidelity |
| `adapter-credential-store-windows-dpapi/adapter` | Adapter: `ICredentialStorePort` over private Windows DPAPI and `idempotency-store-port/call` (distinct rotation/retirement slots, zero measured durations) | `adapter-credential-store-windows-dpapi/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports), [telemetry-capture](#import-telemetry-capture) (`test-support`) | IW-04, CR-07, XA-03@v2, XA-04@v2, RO-04, RO-05@v2 Windows DPAPI conformance |
| `adapter-credential-store-linux-secret-service/settings` | Adapter: holder-scoped Linux Secret Service namespace and call-deadline settings admission (`fuzz/fuzz_targets/settings.rs`) | [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) | XA-01, IW-04, CR-07 bounded Linux Secret Service settings admission |
| `adapter-credential-store-linux-secret-service/declaration` | Adapter: static `CredentialStoreDeclaration` for `linux_secret_service` (`ZeroInnerFamilySelections`, compensable/resumable finality) | `adapter-credential-store-linux-secret-service/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) | IW-04, CR-07 Linux Secret Service declaration |
| `adapter-credential-store-linux-secret-service/error` | Adapter: thread-safe `LinuxSecretServiceError` preserving inner `IdempotencyStoreError` with single-use wrapping-key recovery | `adapter-credential-store-linux-secret-service/declaration`, [boundary-wrappers](#import-boundary-wrappers), [idempotency-store-port](#import-idempotency-store-port), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) | IW-04, CR-07, XA-04@v2 Linux Secret Service error fidelity |
| `adapter-credential-store-linux-secret-service/adapter` | Adapter: `ICredentialStorePort` over private Linux Secret Service and `idempotency-store-port/call` (distinct rotation/retirement slots, zero measured durations) | `adapter-credential-store-linux-secret-service/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports), [telemetry-capture](#import-telemetry-capture) (`test-support`) | IW-04, CR-07, XA-03@v2, XA-04@v2, RO-04, RO-05@v2 Linux Secret Service conformance |
| `adapter-firewall-windows/settings` | Adapter: Windows Defender Firewall rule prefix, port-range envelope, consent policy, and deadline settings admission (`fuzz/fuzz_targets/settings.rs`) | [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) | XA-01, SI-19, ST-06 bounded Windows firewall settings admission |
| `adapter-firewall-windows/declaration` | Adapter: static `FirewallMemberDeclaration` for `windows` (compensable/resumable finality, mandatory single-use presence relation) | `adapter-firewall-windows/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) | SI-19, ST-06 Windows firewall declaration |
| `adapter-firewall-windows/error` | Adapter: thread-safe `WindowsFirewallError` preserving inner `IdempotencyStoreError` with single-use `FirewallPresenceNonce` recovery | `adapter-firewall-windows/declaration`, [boundary-wrappers](#import-boundary-wrappers), [idempotency-store-port](#import-idempotency-store-port), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) | SI-19, ST-06, XA-04@v2 Windows firewall error fidelity |
| `adapter-firewall-windows/adapter` | Adapter: `IFirewallPort` over private Windows Defender Firewall and `idempotency-store-port/call` (consented reversible rules, zero measured durations) | `adapter-firewall-windows/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SI-19, ST-06, XA-03@v2, XA-04@v2, RO-04, RO-05@v2 Windows firewall conformance |
| `adapter-firewall-macos/settings` | Adapter: macOS `pf`/Application Firewall rule prefix, port-range envelope, consent policy, and deadline settings admission (`fuzz/fuzz_targets/settings.rs`) | [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) | XA-01, SI-19, ST-06 bounded macOS firewall settings admission |
| `adapter-firewall-macos/declaration` | Adapter: static `FirewallMemberDeclaration` for `macos` (compensable/resumable finality, mandatory single-use presence relation) | `adapter-firewall-macos/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) | SI-19, ST-06 macOS firewall declaration |
| `adapter-firewall-macos/error` | Adapter: thread-safe `MacosFirewallError` preserving inner `IdempotencyStoreError` with single-use `FirewallPresenceNonce` recovery | `adapter-firewall-macos/declaration`, [boundary-wrappers](#import-boundary-wrappers), [idempotency-store-port](#import-idempotency-store-port), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) | SI-19, ST-06, XA-04@v2 macOS firewall error fidelity |
| `adapter-firewall-macos/adapter` | Adapter: `IFirewallPort` over private macOS firewall APIs and `idempotency-store-port/call` (consented reversible rules, zero measured durations) | `adapter-firewall-macos/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SI-19, ST-06, XA-03@v2, XA-04@v2, RO-04, RO-05@v2 macOS firewall conformance |
| `adapter-firewall-linux/settings` | Adapter: Linux `nftables`/`ufw` chain/rule prefix, port-range envelope, consent policy, and deadline settings admission (`fuzz/fuzz_targets/settings.rs`) | [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) | XA-01, SI-19, ST-06 bounded Linux firewall settings admission |
| `adapter-firewall-linux/declaration` | Adapter: static `FirewallMemberDeclaration` for `linux` (compensable/resumable finality, mandatory single-use presence relation) | `adapter-firewall-linux/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) | SI-19, ST-06 Linux firewall declaration |
| `adapter-firewall-linux/error` | Adapter: thread-safe `LinuxFirewallError` preserving inner `IdempotencyStoreError` with single-use `FirewallPresenceNonce` recovery | `adapter-firewall-linux/declaration`, [boundary-wrappers](#import-boundary-wrappers), [idempotency-store-port](#import-idempotency-store-port), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) | SI-19, ST-06, XA-04@v2 Linux firewall error fidelity |
| `adapter-firewall-linux/adapter` | Adapter: `IFirewallPort` over private Linux `nftables`/`ufw` and `idempotency-store-port/call` (consented reversible rules, zero measured durations) | `adapter-firewall-linux/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SI-19, ST-06, XA-03@v2, XA-04@v2, RO-04, RO-05@v2 Linux firewall conformance |

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_found["foundation-and-core-primitives.md (wrappers, products & test-support telemetry-capture)"]
        u_proc["process-and-custody-ports.md (filesystem & idempotency-store ports)"]
        u_hsvc["host-service-and-redirect-ports.md (lifecycle, credential-store & firewall ports)"]
    end

    subgraph life_pkgs["OS Service-Lifecycle Adapter Packages"]
        direction TB
        ls_s["adapter-lifecycle-systemd/settings"] --> ls_d["adapter-lifecycle-systemd/declaration"] --> ls_e["adapter-lifecycle-systemd/error"] --> ls_a["adapter-lifecycle-systemd/adapter"]
        ll_s["adapter-lifecycle-launchd/settings"] --> ll_d["adapter-lifecycle-launchd/declaration"] --> ll_e["adapter-lifecycle-launchd/error"] --> ll_a["adapter-lifecycle-launchd/adapter"]
        lw_s["adapter-lifecycle-windows-service/settings"] --> lw_d["adapter-lifecycle-windows-service/declaration"] --> lw_e["adapter-lifecycle-windows-service/error"] --> lw_a["adapter-lifecycle-windows-service/adapter"]
        lt_s["adapter-lifecycle-scheduled-task/settings"] --> lt_d["adapter-lifecycle-scheduled-task/declaration"] --> lt_e["adapter-lifecycle-scheduled-task/error"] --> lt_a["adapter-lifecycle-scheduled-task/adapter"]
    end

    subgraph cred_pkgs["OS Keystore Credential-Store Adapter Packages"]
        direction TB
        cm_s["adapter-credential-store-macos-keychain/settings"] --> cm_d["adapter-credential-store-macos-keychain/declaration"] --> cm_e["adapter-credential-store-macos-keychain/error"] --> cm_a["adapter-credential-store-macos-keychain/adapter"]
        cw_s["adapter-credential-store-windows-dpapi/settings"] --> cw_d["adapter-credential-store-windows-dpapi/declaration"] --> cw_e["adapter-credential-store-windows-dpapi/error"] --> cw_a["adapter-credential-store-windows-dpapi/adapter"]
        cl_s["adapter-credential-store-linux-secret-service/settings"] --> cl_d["adapter-credential-store-linux-secret-service/declaration"] --> cl_e["adapter-credential-store-linux-secret-service/error"] --> cl_a["adapter-credential-store-linux-secret-service/adapter"]
    end

    subgraph fw_pkgs["Host Firewall Adapter Packages"]
        direction TB
        fw_s["adapter-firewall-windows/settings"] --> fw_d["adapter-firewall-windows/declaration"] --> fw_e["adapter-firewall-windows/error"] --> fw_a["adapter-firewall-windows/adapter"]
        fm_s["adapter-firewall-macos/settings"] --> fm_d["adapter-firewall-macos/declaration"] --> fm_e["adapter-firewall-macos/error"] --> fm_a["adapter-firewall-macos/adapter"]
        fl_s["adapter-firewall-linux/settings"] --> fl_d["adapter-firewall-linux/declaration"] --> fl_e["adapter-firewall-linux/error"] --> fl_a["adapter-firewall-linux/adapter"]
    end

    u_found --> life_pkgs
    u_proc --> life_pkgs
    u_hsvc --> life_pkgs
    u_found --> cred_pkgs
    u_proc --> cred_pkgs
    u_hsvc --> cred_pkgs
    u_found --> fw_pkgs
    u_proc --> fw_pkgs
    u_hsvc --> fw_pkgs

    subgraph downstream["Downstream Peer Consumers (Composition Roots Only)"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    life_pkgs --> d_wf
    cred_pkgs --> d_wf
    fw_pkgs --> d_wf
    life_pkgs --> d_shells
    cred_pkgs --> d_shells
    fw_pkgs --> d_shells
```

---

## Outbound Peer Connections

### Export: host-lifecycle-keystore-and-firewall-adapters
- **Producers:** `adapter-lifecycle-systemd`, `adapter-lifecycle-launchd`, `adapter-lifecycle-windows-service`, `adapter-lifecycle-scheduled-task`, `adapter-credential-store-macos-keychain`, `adapter-credential-store-windows-dpapi`, `adapter-credential-store-linux-secret-service`, `adapter-firewall-windows`, `adapter-firewall-macos`, `adapter-firewall-linux`
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: host-lifecycle-keystore-and-firewall-adapters](./workflows-and-composition.md#import-host-lifecycle-keystore-and-firewall-adapters)
  - [shells-services-and-release.md — Import: host-lifecycle-keystore-and-firewall-adapters](./shells-services-and-release.md#import-host-lifecycle-keystore-and-firewall-adapters)

---

## Threshold Splits

- **Folder split threshold:** All units in this subgroup (`40` internal nodes) are mapped at `<package>/<folder>` source-unit resolution; any folder whose responsibility grows beyond one primary function or `< 600` lines per file splits into two flat child node folders ([standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md), [file-length.md](../../agents/process/proof/file-length.md)).
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Whenever additions push this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges, split along the zero-edge parallel adapter seam into `host-lifecycle-adapters.md` (`adapter-lifecycle-*`) and `keystore-and-firewall-adapters.md` (`adapter-credential-store-*`, `adapter-firewall-*`).
