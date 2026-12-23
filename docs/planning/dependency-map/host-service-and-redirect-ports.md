# Dependency Subgroup: OS Service, Keystore, Firewall & Redirect Family Ports

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Four irreversible host-mutation process-boundary family port packages — three of the thirteen injected OS/process/platform-boundary ports (`lifecycle-port`, `credential-store-port`, `firewall-port`) plus package-manager registry redirect (`redirect-port`) — each declaring `reconcile` over `idempotency-store-port` and a `test-support` stateful `port_substitute`, mapped at flat `<package>/<folder>` **source-unit** resolution with zero concrete or adapter packages.

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers)
- **Consumed by:** `lifecycle-port`, `credential-store-port`, `firewall-port`, `redirect-port`

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products)
- **Consumed by:** `lifecycle-port`, `credential-store-port`, `firewall-port`, `redirect-port`

### Import: telemetry-capture
- **Upstream source:** [foundation-and-core-primitives.md — Export: telemetry-capture](./foundation-and-core-primitives.md#export-telemetry-capture)
- **Consumed by (`dev-dependencies` / `test-support` only):** `{lifecycle,credential-store,firewall,redirect}-port/{call,reconcile,port_substitute}`

### Import: idempotency-store-port
- **Upstream source:** [process-and-custody-ports.md — Export: idempotency-store-port](./process-and-custody-ports.md#export-idempotency-store-port)
- **Consumed by:** `lifecycle-port/{reconcile,port_substitute}`, `credential-store-port/{reconcile,port_substitute}`, `firewall-port/{reconcile,port_substitute}`, `redirect-port/{reconcile,port_substitute}`

---

## Components

| Source unit | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `lifecycle-port/declaration` | Family: `LifecycleIdentifier` (`name()`: `systemd`, `launchd`, `windows_service`, `scheduled_task`), single-instance lock & OS service form descriptors, and `compensable`/`resumable` finality declaration | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-06, IC-03 declared OS service persistence and lock forms |
| `lifecycle-port/error` | Family: `LifecycleDisposition`, `LifecycleRefusalDetail`, and thread-safe `LifecycleError` returning unconsumed single-use inputs on pre-effect refusal | `lifecycle-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-06, IC-03, XA-04 lifecycle failure dispositions |
| `lifecycle-port/port` | Family: `dyn`-compatible `Send`-future `ILifecyclePort` managing single-instance locks and OS service install/start/stop/restart/enable/inspect/remove | `lifecycle-port/declaration`, `lifecycle-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-06, IC-03 dynamically dispatchable OS lifecycle port |
| `lifecycle-port/acceptance` | Family: lifecycle platform, lock-scope, and `compensable`/`resumable` finality acceptance function | `lifecycle-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, SI-06, IC-03 pre-run and receipt lifecycle form check |
| `lifecycle-port/call` | Family: single `lifecycle-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus producer/consumer contract runners behind `test-support` | `lifecycle-port/declaration`, `lifecycle-port/error`, `lifecycle-port/port`, `lifecycle-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SI-06, IC-03 sole OS lifecycle entrypoint |
| `lifecycle-port/reconcile` | Family: lapsed-lease OS service registration reconciliation over `idempotency-store-port/call` and `ILifecyclePort` | `lifecycle-port/declaration`, `lifecycle-port/error`, `lifecycle-port/port`, `lifecycle-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | XA-03, SI-06, IC-03 crash-safe OS service reconciliation |
| `lifecycle-port/port_substitute` | Family (`test-support`): stateful in-memory `ILifecyclePort` substitute simulating lock contention and service-state transitions plus port-contract runner | `lifecycle-port/declaration`, `lifecycle-port/error`, `lifecycle-port/port`, `lifecycle-port/acceptance`, `lifecycle-port/call`, `lifecycle-port/reconcile`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SI-06, IC-03, XA-03 deterministic lifecycle and reconciliation verification |
| `credential-store-port/declaration` | Family: `CredentialStoreIdentifier` (`name()`: `macos_keychain`, `windows_dpapi`, `linux_secret_service`), holder-scoped wrapping-key slot forms, and `compensable`/`resumable` finality declaration | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IW-04, CR-07 declared OS native keystore wrapping-key forms |
| `credential-store-port/error` | Family: `CredentialStoreDisposition`, `CredentialStoreRefusalDetail`, and thread-safe `CredentialStoreError` returning unconsumed secret/single-use wrappers | `credential-store-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IW-04, CR-07, XA-04 secret-safe keystore failure dispositions |
| `credential-store-port/port` | Family: `dyn`-compatible `Send`-future `ICredentialStorePort` for holder-scoped OS wrapping-key storage, load, rotation, and retirement | `credential-store-port/declaration`, `credential-store-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IW-04, CR-07 dynamically dispatchable OS keystore port |
| `credential-store-port/acceptance` | Family: credential-store holder-scope, wrapping-key form, and finality acceptance function | `credential-store-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, IW-04, CR-07 pre-run and receipt keystore form check |
| `credential-store-port/call` | Family: single `credential-store-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus producer/consumer contract runners behind `test-support` | `credential-store-port/declaration`, `credential-store-port/error`, `credential-store-port/port`, `credential-store-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [telemetry-capture](#import-telemetry-capture) (`test-support`) | IW-04, CR-07 sole OS native keystore entrypoint |
| `credential-store-port/reconcile` | Family: lapsed-lease wrapping-key rotation and retirement reconciliation over `idempotency-store-port/call` and `ICredentialStorePort` | `credential-store-port/declaration`, `credential-store-port/error`, `credential-store-port/port`, `credential-store-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | XA-03, IW-04, CR-07 crash-safe keystore rotation reconciliation |
| `credential-store-port/port_substitute` | Family (`test-support`): stateful in-memory `ICredentialStorePort` substitute simulating locked keychains and key rotation plus port-contract runner | `credential-store-port/declaration`, `credential-store-port/error`, `credential-store-port/port`, `credential-store-port/acceptance`, `credential-store-port/call`, `credential-store-port/reconcile`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | IW-04, CR-07, XA-03 deterministic keystore fault and rotation verification |
| `firewall-port/declaration` | Family: `FirewallIdentifier` (`name()`: `windows`, `macos`, `linux`), consented listening-port rule form descriptors, and `compensable`/`resumable` finality declaration | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-19, ST-06 declared consented host firewall forms |
| `firewall-port/error` | Family: `FirewallDisposition`, `FirewallRefusalDetail`, and thread-safe `FirewallError` with single-use input recovery | `firewall-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-19, ST-06, XA-04 firewall failure dispositions |
| `firewall-port/port` | Family: `dyn`-compatible `Send`-future `IFirewallPort` applying, querying, and compensating consented host firewall rules | `firewall-port/declaration`, `firewall-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-19, ST-06 dynamically dispatchable host firewall port |
| `firewall-port/acceptance` | Family: firewall consent-scope, port-range, and finality acceptance function | `firewall-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, SI-19, ST-06 pre-run and receipt firewall form check |
| `firewall-port/call` | Family: single `firewall-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus producer/consumer contract runners behind `test-support` | `firewall-port/declaration`, `firewall-port/error`, `firewall-port/port`, `firewall-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SI-19, ST-06 sole host firewall entrypoint |
| `firewall-port/reconcile` | Family: lapsed-lease firewall-rule reconciliation over `idempotency-store-port/call` and `IFirewallPort` | `firewall-port/declaration`, `firewall-port/error`, `firewall-port/port`, `firewall-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | XA-03, SI-19, ST-06 crash-safe firewall rule reconciliation |
| `firewall-port/port_substitute` | Family (`test-support`): stateful in-memory `IFirewallPort` substitute simulating privilege refusals and compensating removal plus port-contract runner | `firewall-port/declaration`, `firewall-port/error`, `firewall-port/port`, `firewall-port/acceptance`, `firewall-port/call`, `firewall-port/reconcile`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SI-19, ST-06, XA-03 deterministic firewall consent and rollback verification |
| `redirect-port/declaration` | Family: `RedirectIdentifier` (`name()`: `npm`), redirect scope (`user`, `project`, `workspace`, `proxy`, `custom-registry`) & backup-snapshot forms, and `compensable` finality declaration | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-07, IC-06 declared reversible package-manager redirect forms |
| `redirect-port/error` | Family: `RedirectDisposition`, `RedirectRefusalDetail`, and thread-safe `RedirectError` with single-use input recovery | `redirect-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-07, IC-06, XA-04 redirect failure dispositions |
| `redirect-port/port` | Family: `dyn`-compatible `Send`-future `IRedirectPort` for idempotent config backup, registry redirect apply, compensating restore, and finalizer | `redirect-port/declaration`, `redirect-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-07, IC-06 dynamically dispatchable reversible redirect port |
| `redirect-port/acceptance` | Family: redirect scope, backup-policy, and `compensable` finality acceptance function | `redirect-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, SI-07, IC-06 pre-run and receipt redirect form check |
| `redirect-port/call` | Family: single `redirect-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus producer/consumer contract runners behind `test-support` | `redirect-port/declaration`, `redirect-port/error`, `redirect-port/port`, `redirect-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SI-07, IC-06 sole package-manager redirect entrypoint |
| `redirect-port/reconcile` | Family: lapsed-lease redirect backup/restore reconciliation over `idempotency-store-port/call` and `IRedirectPort` | `redirect-port/declaration`, `redirect-port/error`, `redirect-port/port`, `redirect-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | XA-03, SI-07, IC-06 crash-safe redirect reconciliation |
| `redirect-port/port_substitute` | Family (`test-support`): stateful in-memory `IRedirectPort` substitute simulating config drift and compensating rollback plus port-contract runner | `redirect-port/declaration`, `redirect-port/error`, `redirect-port/port`, `redirect-port/acceptance`, `redirect-port/call`, `redirect-port/reconcile`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SI-07, IC-06, XA-03 deterministic redirect backup and restore verification |

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_bw["boundary-wrappers"]
        u_pp["protocol-products"]
        u_tc["telemetry-capture (test-support)"]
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
    u_tc -.->|test-support| host_mut_ports
    u_ids --> lf_r
    u_ids --> cs_r
    u_ids --> fw_r
    u_ids --> rd_r

    subgraph downstream["Downstream Peer Consumers"]
        d_hcad["host-custody-and-submission-adapters.md"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    host_mut_ports --> d_hcad
    host_mut_ports --> d_wf
    host_mut_ports --> d_shells
```

---

## Outbound Peer Connections

### Export: host-service-and-redirect-ports
- **Producers:** `lifecycle-port/{declaration,error,port,acceptance,call,reconcile,port_substitute}`, `credential-store-port/{declaration,error,port,acceptance,call,reconcile,port_substitute}`, `firewall-port/{declaration,error,port,acceptance,call,reconcile,port_substitute}`, `redirect-port/{declaration,error,port,acceptance,call,reconcile,port_substitute}`
- **Downstream consumers:**
  - [host-custody-and-submission-adapters.md — Import: host-service-and-redirect-ports](./host-custody-and-submission-adapters.md#import-host-service-and-redirect-ports)
  - [workflows-and-composition.md — Import: host-service-and-redirect-ports](./workflows-and-composition.md#import-host-service-and-redirect-ports)
  - [shells-services-and-release.md — Import: host-service-and-redirect-ports](./shells-services-and-release.md#import-host-service-and-redirect-ports)

---

## Threshold Splits

- **Folder split threshold:** All units in this subgroup (`28` internal nodes) are mapped at `<package>/<folder>` source-unit resolution; any folder whose responsibility grows beyond one primary function or `< 600` lines per file splits into two flat child node folders ([standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md), [file-length.md](../../agents/process/proof/file-length.md)).
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Whenever additions push this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges, split along the independent package seam into `os-service-and-firewall-ports.md` (`lifecycle-port`, `firewall-port`) and `keystore-and-redirect-ports.md` (`credential-store-port`, `redirect-port`).
