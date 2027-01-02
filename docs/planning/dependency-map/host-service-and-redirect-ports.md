# Dependency Subgroup: OS Service, Keystore, Firewall & Redirect Family Ports

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Four irreversible host-mutation process-boundary family port packages partitioned across `L2` `host-platform` and `L3` `chaintorrent-pkg`, mapped at flat `<package>/<folder>` **source-unit** resolution (`4` packages, `28` flat node folders) with zero concrete or adapter packages.
Covers three of the thirteen injected OS/process/platform-boundary ports in `L2` `host-platform` (`lifecycle-port`, `credential-store-port` backing `L2` `adapter-custody-keyring` / `chaintorrentd` Key Custody Oracle `PC-2`, and `firewall-port`, carrying zero `L3`/`L4` edges) plus `L3` `chaintorrent-pkg`-relocated per-client registry redirect (`redirect-port`, relocated out of `L1-CT`/`L2` in Phase 2e across PURL client tools over `ConsentedExternalPathGrant` + `ProvisionalBackupSwap`; direct `L2` installer/settings coupling `Retired 2027-01-01`), each declaring `reconcile` over `L1-CT` `idempotency-store-port` and a `test-support` stateful `port_substitute`.

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers) (Phase 2a `L0` `ct-boundary-wrappers`)
- **Consumed by:** `L2` `lifecycle-port`, `credential-store-port`, `firewall-port`; `L3` `redirect-port`

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products) (Phase 2a `L0` `ct-core-types` & `L1-CT` `chaintorrent-products`)
- **Consumed by:** `L2` `lifecycle-port`, `credential-store-port`, `firewall-port`; `L3` `redirect-port`

### Import: idempotency-store-port
- **Upstream source:** [process-and-custody-ports.md — Export: idempotency-store-port](./process-and-custody-ports.md#export-idempotency-store-port) (`L1-CT` `torrent-core`)
- **Consumed by:** `L2` `lifecycle-port/{reconcile,port_substitute}`, `credential-store-port/{reconcile,port_substitute}`, `firewall-port/{reconcile,port_substitute}`; `L3` `redirect-port/{reconcile,port_substitute}`

---

## Components

| Source unit | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `lifecycle-port/declaration` | Family (`L2` `host-platform`): `LifecycleIdentifier` (`name()`: `systemd`, `launchd`, `windows_service`, `scheduled_task`), single-instance lock & OS service/socket-activation form descriptors, and `compensable`/`resumable` finality declaration | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-06, IC-03 declared OS service persistence and lock forms |
| `lifecycle-port/error` | Family (`L2` `host-platform`): `LifecycleDisposition`, `LifecycleRefusalDetail`, and thread-safe `LifecycleError` returning unconsumed single-use inputs on pre-effect refusal | `lifecycle-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-06, IC-03, XA-04 lifecycle failure dispositions |
| `lifecycle-port/port` | Family (`L2` `host-platform`): `dyn`-compatible `Send`-future `ILifecyclePort` managing single-instance locks and OS service install/start/stop/restart/enable/inspect/remove | `lifecycle-port/declaration`, `lifecycle-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-06, IC-03 dynamically dispatchable OS lifecycle port |
| `lifecycle-port/acceptance` | Family (`L2` `host-platform`): lifecycle platform, lock-scope, and `compensable`/`resumable` finality acceptance function | `lifecycle-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, SI-06, IC-03 pre-run and receipt lifecycle form check |
| `lifecycle-port/call` | Family (`L2` `host-platform`): single `lifecycle-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus producer/consumer contract runners behind `test-support` | `lifecycle-port/declaration`, `lifecycle-port/error`, `lifecycle-port/port`, `lifecycle-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-06, IC-03 sole OS lifecycle entrypoint |
| `lifecycle-port/reconcile` | Family (`L2` `host-platform`): lapsed-lease OS service registration reconciliation over `idempotency-store-port/call` and `ILifecyclePort` | `lifecycle-port/declaration`, `lifecycle-port/error`, `lifecycle-port/port`, `lifecycle-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | XA-03, SI-06, IC-03 crash-safe OS service reconciliation |
| `lifecycle-port/port_substitute` | Family (`L2` `host-platform`, `test-support`): stateful in-memory `ILifecyclePort` substitute simulating lock contention and service-state transitions plus port-contract runner | `lifecycle-port/declaration`, `lifecycle-port/error`, `lifecycle-port/port`, `lifecycle-port/acceptance`, `lifecycle-port/call`, `lifecycle-port/reconcile`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | SI-06, IC-03, XA-03 deterministic lifecycle and reconciliation verification |
| `credential-store-port/declaration` | Family (`L2` `host-platform`): `CredentialStoreIdentifier` (`name()`: `macos_keychain`, `windows_dpapi`, `linux_secret_service`), holder-scoped wrapping-key slot forms, and `compensable`/`resumable` finality declaration | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IW-04, CR-07 declared OS native keystore wrapping-key forms |
| `credential-store-port/error` | Family (`L2` `host-platform`): `CredentialStoreDisposition`, `CredentialStoreRefusalDetail`, and thread-safe `CredentialStoreError` returning unconsumed secret/single-use wrappers | `credential-store-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IW-04, CR-07, XA-04 secret-safe keystore failure dispositions |
| `credential-store-port/port` | Family (`L2` `host-platform`): `dyn`-compatible `Send`-future `ICredentialStorePort` for holder-scoped OS wrapping-key storage, load, rotation, and retirement (backing `L2` `adapter-custody-keyring` / `PC-2` Key Custody Oracle) | `credential-store-port/declaration`, `credential-store-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IW-04, CR-07 dynamically dispatchable OS keystore port |
| `credential-store-port/acceptance` | Family (`L2` `host-platform`): credential-store holder-scope, wrapping-key form, and finality acceptance function | `credential-store-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, IW-04, CR-07 pre-run and receipt keystore form check |
| `credential-store-port/call` | Family (`L2` `host-platform`): single `credential-store-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus producer/consumer contract runners behind `test-support` | `credential-store-port/declaration`, `credential-store-port/error`, `credential-store-port/port`, `credential-store-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IW-04, CR-07 sole OS native keystore entrypoint |
| `credential-store-port/reconcile` | Family (`L2` `host-platform`): lapsed-lease wrapping-key rotation and retirement reconciliation over `idempotency-store-port/call` and `ICredentialStorePort` | `credential-store-port/declaration`, `credential-store-port/error`, `credential-store-port/port`, `credential-store-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | XA-03, IW-04, CR-07 crash-safe keystore rotation reconciliation |
| `credential-store-port/port_substitute` | Family (`L2` `host-platform`, `test-support`): stateful in-memory `ICredentialStorePort` substitute simulating locked keychains and key rotation plus port-contract runner | `credential-store-port/declaration`, `credential-store-port/error`, `credential-store-port/port`, `credential-store-port/acceptance`, `credential-store-port/call`, `credential-store-port/reconcile`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | IW-04, CR-07, XA-03 deterministic keystore fault and rotation verification |
| `firewall-port/declaration` | Family (`L2` `host-platform`): `FirewallIdentifier` (`name()`: `windows`, `macos`, `linux`), consented listening-port rule form descriptors, and `compensable`/`resumable` finality declaration | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-19, ST-06 declared consented host firewall forms |
| `firewall-port/error` | Family (`L2` `host-platform`): `FirewallDisposition`, `FirewallRefusalDetail`, and thread-safe `FirewallError` with single-use input recovery | `firewall-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-19, ST-06, XA-04 firewall failure dispositions |
| `firewall-port/port` | Family (`L2` `host-platform`): `dyn`-compatible `Send`-future `IFirewallPort` applying, querying, and compensating consented host firewall rules | `firewall-port/declaration`, `firewall-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-19, ST-06 dynamically dispatchable host firewall port |
| `firewall-port/acceptance` | Family (`L2` `host-platform`): firewall consent-scope, port-range, and finality acceptance function | `firewall-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, SI-19, ST-06 pre-run and receipt firewall form check |
| `firewall-port/call` | Family (`L2` `host-platform`): single `firewall-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus producer/consumer contract runners behind `test-support` | `firewall-port/declaration`, `firewall-port/error`, `firewall-port/port`, `firewall-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-19, ST-06 sole host firewall entrypoint |
| `firewall-port/reconcile` | Family (`L2` `host-platform`): lapsed-lease firewall-rule reconciliation over `idempotency-store-port/call` and `IFirewallPort` | `firewall-port/declaration`, `firewall-port/error`, `firewall-port/port`, `firewall-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | XA-03, SI-19, ST-06 crash-safe firewall rule reconciliation |
| `firewall-port/port_substitute` | Family (`L2` `host-platform`, `test-support`): stateful in-memory `IFirewallPort` substitute simulating privilege refusals and compensating removal plus port-contract runner | `firewall-port/declaration`, `firewall-port/error`, `firewall-port/port`, `firewall-port/acceptance`, `firewall-port/call`, `firewall-port/reconcile`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | SI-19, ST-06, XA-03 deterministic firewall consent and rollback verification |
| `redirect-port/declaration` | Family (`L3` `chaintorrent-pkg`, relocated Phase 2e): `RedirectIdentifier` (per-client PURL tools: `npm_cli` / transitional `npm`, `pnpm`, `yarn_berry`, `bun`, `cargo`, `pip`, `git`), redirect scope (`user`, `project`, `workspace`, `proxy`, `custom-registry`), `ConsentedExternalPathGrant` + `ProvisionalBackupSwap` backup-snapshot forms, and `compensable` finality declaration (`L2` installer/settings coupling `Retired 2027-01-01`) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-07, IC-06 declared reversible per-client redirect forms |
| `redirect-port/error` | Family (`L3` `chaintorrent-pkg`, relocated Phase 2e): `RedirectDisposition`, `RedirectRefusalDetail`, and thread-safe `RedirectError` with single-use input recovery | `redirect-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-07, IC-06, XA-04 redirect failure dispositions |
| `redirect-port/port` | Family (`L3` `chaintorrent-pkg`, relocated Phase 2e): `dyn`-compatible `Send`-future `IRedirectPort` for idempotent consented config backup, per-client registry redirect apply, compensating restore, and finalizer | `redirect-port/declaration`, `redirect-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-07, IC-06 dynamically dispatchable reversible redirect port |
| `redirect-port/acceptance` | Family (`L3` `chaintorrent-pkg`, relocated Phase 2e): redirect scope, backup-policy, and `compensable` finality acceptance function | `redirect-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, SI-07, IC-06 pre-run and receipt redirect form check |
| `redirect-port/call` | Family (`L3` `chaintorrent-pkg`, relocated Phase 2e): single `redirect-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus producer/consumer contract runners behind `test-support` | `redirect-port/declaration`, `redirect-port/error`, `redirect-port/port`, `redirect-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-07, IC-06 sole client-redirection entrypoint |
| `redirect-port/reconcile` | Family (`L3` `chaintorrent-pkg`, relocated Phase 2e): lapsed-lease redirect backup/restore reconciliation over `idempotency-store-port/call` and `IRedirectPort` | `redirect-port/declaration`, `redirect-port/error`, `redirect-port/port`, `redirect-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | XA-03, SI-07, IC-06 crash-safe redirect reconciliation |
| `redirect-port/port_substitute` | Family (`L3` `chaintorrent-pkg`, relocated Phase 2e, `test-support`): stateful in-memory `IRedirectPort` substitute simulating config drift and compensating rollback plus port-contract runner | `redirect-port/declaration`, `redirect-port/error`, `redirect-port/port`, `redirect-port/acceptance`, `redirect-port/call`, `redirect-port/reconcile`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | SI-07, IC-06, XA-03 deterministic redirect backup and restore verification |

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_bw["boundary-wrappers"]
        u_pp["protocol-products"]
        u_ids["idempotency-store-port"]
    end

    subgraph host_mut_ports["Irreversible OS Service, Keystore, Firewall & Redirect Family Ports (source-unit)"]
        direction TB
        lf_d["lifecycle-port/declaration"] --> lf_e["lifecycle-port/error"] --> lf_p["lifecycle-port/port"] --> lf_c["lifecycle-port/call"] --> lf_s["lifecycle-port/port_substitute"]
        lf_d --> lf_a["lifecycle-port/acceptance"] --> lf_c
        lf_p --> lf_r["lifecycle-port/reconcile"] --> lf_s
        lf_a --> lf_r

        cs_d["credential-store-port/declaration"] --> cs_e["credential-store-port/error"] --> cs_p["credential-store-port/port"] --> cs_c["credential-store-port/call"] --> cs_s["credential-store-port/port_substitute"]
        cs_d --> cs_a["credential-store-port/acceptance"] --> cs_c
        cs_p --> cs_r["credential-store-port/reconcile"] --> cs_s
        cs_a --> cs_r

        fw_d["firewall-port/declaration"] --> fw_e["firewall-port/error"] --> fw_p["firewall-port/port"] --> fw_c["firewall-port/call"] --> fw_s["firewall-port/port_substitute"]
        fw_d --> fw_a["firewall-port/acceptance"] --> fw_c
        fw_p --> fw_r["firewall-port/reconcile"] --> fw_s
        fw_a --> fw_r

        rd_d["redirect-port/declaration"] --> rd_e["redirect-port/error"] --> rd_p["redirect-port/port"] --> rd_c["redirect-port/call"] --> rd_s["redirect-port/port_substitute"]
        rd_d --> rd_a["redirect-port/acceptance"] --> rd_c
        rd_p --> rd_r["redirect-port/reconcile"] --> rd_s
        rd_a --> rd_r
    end

    u_bw --> host_mut_ports
    u_pp --> host_mut_ports
    u_ids --> lf_r
    u_ids --> cs_r
    u_ids --> fw_r
    u_ids --> rd_r

    subgraph downstream["Downstream Peer Consumers"]
        d_hlkfa["host-lifecycle-keystore-and-firewall-adapters.md"]
        d_cpira["cas-package-ingest-and-redirect-adapters.md"]
        d_cciss["core-custody-identity-and-sponsored-submission-adapters.md"]
        d_oirsc["onboarding-identity-and-resolution-stage-concretes.md"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    host_mut_ports --> d_hlkfa
    host_mut_ports --> d_cpira
    host_mut_ports --> d_cciss
    host_mut_ports --> d_oirsc
    host_mut_ports --> d_wf
    host_mut_ports --> d_shells
```

---

## Outbound Peer Connections

### Export: host-service-and-redirect-ports
- **Producers:** `L2` `host-platform` `lifecycle-port/{declaration,error,port,acceptance,call,reconcile,port_substitute}`, `credential-store-port/{declaration,error,port,acceptance,call,reconcile,port_substitute}`, `firewall-port/{declaration,error,port,acceptance,call,reconcile,port_substitute}`; `L3` `chaintorrent-pkg`-relocated `redirect-port/{declaration,error,port,acceptance,call,reconcile,port_substitute}` (`L2` consumers import strictly the `3` `L2` ports; `L3` `redirect-port` is consumed solely by `L3` `adapter-redirect-*` and `L3` `ext-pkg-host`/shells/control surfaces)
- **Downstream consumers:**
  - [host-lifecycle-keystore-and-firewall-adapters.md — Import: host-service-and-redirect-ports](./host-lifecycle-keystore-and-firewall-adapters.md#import-host-service-and-redirect-ports)
  - [cas-package-ingest-and-redirect-adapters.md — Import: host-service-and-redirect-ports](./cas-package-ingest-and-redirect-adapters.md#import-host-service-and-redirect-ports)
  - [core-custody-identity-and-sponsored-submission-adapters.md — Import: host-service-and-redirect-ports](./core-custody-identity-and-sponsored-submission-adapters.md#import-host-service-and-redirect-ports)
  - [onboarding-identity-and-resolution-stage-concretes.md — Import: host-service-and-redirect-ports](./onboarding-identity-and-resolution-stage-concretes.md#import-host-service-and-redirect-ports)
  - [workflows-and-composition.md — Import: host-service-and-redirect-ports](./workflows-and-composition.md#import-host-service-and-redirect-ports)
  - [shells-services-and-release.md — Import: host-service-and-redirect-ports](./shells-services-and-release.md#import-host-service-and-redirect-ports)

---

## Threshold Splits

- **Folder split threshold:** All units in this subgroup (`28` internal nodes) are mapped at `<package>/<folder>` source-unit resolution; any folder whose responsibility grows beyond one primary function or `< 600` lines per file splits into two flat child node folders ([standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md), [file-length.md](../../agents/process/proof/file-length.md)).
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Whenever additions push this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges (or at `L2`/`L3` workspace amputation), split along the `L2`/`L3` layer and independent package seam into `L2` `os-service-keystore-and-firewall-ports.md` (`lifecycle-port`, `credential-store-port`, `firewall-port`) and `L3` `redirect-ports.md` (`redirect-port`).
