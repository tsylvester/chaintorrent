# Dependency Subgroup: Resolution, Install, Publish & Claim Application Stage Family Ports

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Four write-path irreversible in-process application plan-stage family port packages — `resolution-stage-port`, `install-stage-port`, `publish-stage-port`, and `claim-stage-port` — each declaring `reconcile` over `idempotency-store-port` and zero `port_substitute`, mapped at flat `<package>/<folder>` **source-unit** resolution with zero concrete or adapter packages.

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers)
- **Consumed by:** `resolution-stage-port`, `install-stage-port`, `publish-stage-port`, `claim-stage-port`

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products)
- **Consumed by:** `resolution-stage-port`, `install-stage-port`, `publish-stage-port`, `claim-stage-port`

### Import: telemetry-capture
- **Upstream source:** [foundation-and-core-primitives.md — Export: telemetry-capture](./foundation-and-core-primitives.md#export-telemetry-capture)
- **Consumed by (`dev-dependencies` / `test-support` only):** `{resolution,install,publish,claim}-stage-port/{call,reconcile}`

### Import: idempotency-store-port
- **Upstream source:** [process-and-custody-ports.md — Export: idempotency-store-port](./process-and-custody-ports.md#export-idempotency-store-port)
- **Consumed by:** `resolution-stage-port/reconcile`, `install-stage-port/reconcile`, `publish-stage-port/reconcile`, `claim-stage-port/reconcile`

---

## Components

| Source unit | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `resolution-stage-port/declaration` | Family: `ResolutionStageIdentifier` (`name()`: `hedged_resolution`), `SI-20` `PCN-CACHE-ONLY-MODE` vs strict 5-stage hedged `PR-03`, batched `LC-12`/`PR-10` request, `SET_MATCH` prefetch (`PR-11`), health forms, and `compensable`/`resumable` finality declaration (zero `port_substitute`) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PR-03, PR-06 to PR-12, LC-12, SI-13, SI-20 declared resolution and independence-health forms |
| `resolution-stage-port/error` | Family: `ResolutionStageDisposition`, `ResolutionStageRefusalDetail`, and thread-safe `ResolutionStageError` | `resolution-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PR-03, PR-06 to PR-12, SI-20, XA-04 resolution failure dispositions |
| `resolution-stage-port/port` | Family: `dyn`-compatible `Send`-future `IResolutionStagePort` executing cache-only bypass, 5-stage hedged `PR-03` resolution, batched grant requests, `SET_MATCH` prefetch, and independence health | `resolution-stage-port/declaration`, `resolution-stage-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PR-03, PR-06 to PR-12, LC-12, SI-13, SI-20 dynamically dispatchable resolution stage port |
| `resolution-stage-port/acceptance` | Family: resolution-stage mode, hedge-deadline, request-batching, and finality acceptance function | `resolution-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, PR-03, PR-06 to PR-12, LC-12, SI-13, SI-20 pre-run and receipt resolution form check |
| `resolution-stage-port/call` | Family: single `resolution-stage-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus producer/consumer contract runners behind `test-support` | `resolution-stage-port/declaration`, `resolution-stage-port/error`, `resolution-stage-port/port`, `resolution-stage-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [telemetry-capture](#import-telemetry-capture) (`test-support`) | PR-03, PR-06 to PR-12, LC-12, SI-13, SI-20 sole resolution stage entrypoint |
| `resolution-stage-port/reconcile` | Family: lapsed-lease grant-request batch and prefetch reconciliation over `idempotency-store-port/call` and `IResolutionStagePort` | `resolution-stage-port/declaration`, `resolution-stage-port/error`, `resolution-stage-port/port`, `resolution-stage-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | XA-03, PR-10, PR-11, LC-12 crash-safe resolution request reconciliation |
| `install-stage-port/declaration` | Family: `InstallStageIdentifier` (`name()`: `coordinator`), clean-machine onboarding, 6-store-root, consent, repair, signed update, redirect, and state-preserving uninstall forms, and `compensable`/`resumable` finality declaration (zero `port_substitute`) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-01 to SI-20, IC-01 to IC-08 declared installation coordinator forms |
| `install-stage-port/error` | Family: `InstallStageDisposition`, `InstallStageRefusalDetail`, and thread-safe `InstallStageError` returning unconsumed single-use onboarding inputs | `install-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-01 to SI-20, IC-01 to IC-08, XA-04 installation failure dispositions |
| `install-stage-port/port` | Family: `dyn`-compatible `Send`-future `IInstallStagePort` executing install, store-root migration, repair, signed atomic update, reversible redirect, and state-preserving uninstall | `install-stage-port/declaration`, `install-stage-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-01 to SI-20, IC-01 to IC-08 dynamically dispatchable install stage port |
| `install-stage-port/acceptance` | Family: install-stage platform, store-root non-coincidence, consent, and `compensable` finality acceptance function | `install-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, SI-01 to SI-20, IC-01 to IC-08 pre-run and receipt install form check |
| `install-stage-port/call` | Family: single `install-stage-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus producer/consumer contract runners behind `test-support` | `install-stage-port/declaration`, `install-stage-port/error`, `install-stage-port/port`, `install-stage-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SI-01 to SI-20, IC-01 to IC-08 sole installation coordinator entrypoint |
| `install-stage-port/reconcile` | Family: lapsed-lease install/update/uninstall saga reconciliation over `idempotency-store-port/call` and `IInstallStagePort` | `install-stage-port/declaration`, `install-stage-port/error`, `install-stage-port/port`, `install-stage-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | XA-03, SI-06, SI-08, SI-14 to SI-18, IC-03, IC-06, IC-07 crash-safe install saga reconciliation |
| `publish-stage-port/declaration` | Family: `PublishStageIdentifier` (`name()`: `explicit_publisher`), `KMAC256` hierarchy, `R10` dynamic unbounded supply, `LI-01` `ContentTermsProduct`, `$0.00`-public / dogfood `Base` guard (`LC-03`), closure forms, and `compensable`/`terminal`/`resumable` finality declaration (zero `port_substitute`) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PC-01 to PC-03, CR-05, LC-03, LI-01, FF-09, R10 declared explicit-publisher forms |
| `publish-stage-port/error` | Family: `PublishStageDisposition`, `PublishStageRefusalDetail`, and thread-safe `PublishStageError` returning unconsumed single-use publisher issuance/key inputs | `publish-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PC-01 to PC-03, CR-05, LC-03, LI-01, XA-04 publisher refusal fidelity |
| `publish-stage-port/port` | Family: `dyn`-compatible `Send`-future `IPublishStagePort` executing publisher key derivation, dynamic supply/pricing publication, `LI-01` terms binding, and dependency-closure bootstrap | `publish-stage-port/declaration`, `publish-stage-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PC-01 to PC-03, CR-05, LC-03, LI-01, FF-09, R10 dynamically dispatchable publish stage port |
| `publish-stage-port/acceptance` | Family: publish-stage `LC-03` `Base` guard, `LI-01` `ContentTermsProduct`, `R10` supply, and finality acceptance function | `publish-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, PC-01 to PC-03, LC-03, LI-01, FF-09, R10 pre-run and receipt publish form check |
| `publish-stage-port/call` | Family: single `publish-stage-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus producer/consumer contract runners behind `test-support` | `publish-stage-port/declaration`, `publish-stage-port/error`, `publish-stage-port/port`, `publish-stage-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [telemetry-capture](#import-telemetry-capture) (`test-support`) | PC-01 to PC-03, CR-05, LC-03, LI-01, FF-09, R10 sole publish stage entrypoint |
| `publish-stage-port/reconcile` | Family: lapsed-lease publication and dependency-closure reconciliation over `idempotency-store-port/call` and `IPublishStagePort` | `publish-stage-port/declaration`, `publish-stage-port/error`, `publish-stage-port/port`, `publish-stage-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | XA-03, PC-01 to PC-03, FF-09 crash-safe publish stage reconciliation |
| `claim-stage-port/declaration` | Family: `ClaimStageIdentifier` (`name()`: `escrow_claim`), First-Finder-independent `CT-CLAIM-VOUCHER-V1` claim, `VoucherNonce` (`X33`), sidecar-addition & voluntary migration forms, and `compensable`/`terminal`/`resumable` finality declaration (zero `port_substitute`) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PC-03 to PC-07, CD-06, LC-09, X33 declared escrow claim and migration forms |
| `claim-stage-port/error` | Family: `ClaimStageDisposition`, `ClaimStageRefusalDetail`, and thread-safe `ClaimStageError` returning unconsumed single-use voucher/key inputs | `claim-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PC-03 to PC-07, CD-06, XA-04, X33 escrow claim refusal fidelity |
| `claim-stage-port/port` | Family: `dyn`-compatible `Send`-future `IClaimStagePort` executing voucher-backed escrow claim, claimant parameter-set registration, zero-re-encryption sidecar addition, and voluntary migration | `claim-stage-port/declaration`, `claim-stage-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PC-03 to PC-07, CD-06, LC-09, X33 dynamically dispatchable claim stage port |
| `claim-stage-port/acceptance` | Family: claim-stage voucher-form, `VoucherNonce` (`X33`), sidecar-compatibility, and finality acceptance function | `claim-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, PC-03 to PC-07, CD-06, LC-09, X33 pre-run and receipt claim form check |
| `claim-stage-port/call` | Family: single `claim-stage-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus producer/consumer contract runners behind `test-support` | `claim-stage-port/declaration`, `claim-stage-port/error`, `claim-stage-port/port`, `claim-stage-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [telemetry-capture](#import-telemetry-capture) (`test-support`) | PC-03 to PC-07, CD-06, LC-09, X33 sole claim stage entrypoint |
| `claim-stage-port/reconcile` | Family: lapsed-lease escrow claim and sidecar-addition reconciliation over `idempotency-store-port/call` and `IClaimStagePort` | `claim-stage-port/declaration`, `claim-stage-port/error`, `claim-stage-port/port`, `claim-stage-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | XA-03, PC-03 to PC-07, CD-06, LC-09 crash-safe claim stage reconciliation |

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

    subgraph workflow_stage_ports["Resolution, Install, Publish & Claim Application Stage Ports (source-unit)"]
        direction TB
        rs_d["resolution-stage-port/declaration"] --> rs_e["resolution-stage-port/error"] --> rs_p["resolution-stage-port/port"] --> rs_c["resolution-stage-port/call"]
        rs_d --> rs_a["resolution-stage-port/acceptance"] --> rs_c
        rs_p --> rs_r["resolution-stage-port/reconcile"]
        rs_a --> rs_r

        in_d["install-stage-port/declaration"] --> in_e["install-stage-port/error"] --> in_p["install-stage-port/port"] --> in_c["install-stage-port/call"]
        in_d --> in_a["install-stage-port/acceptance"] --> in_c
        in_p --> in_r["install-stage-port/reconcile"]
        in_a --> in_r

        pu_d["publish-stage-port/declaration"] --> pu_e["publish-stage-port/error"] --> pu_p["publish-stage-port/port"] --> pu_c["publish-stage-port/call"]
        pu_d --> pu_a["publish-stage-port/acceptance"] --> pu_c
        pu_p --> pu_r["publish-stage-port/reconcile"]
        pu_a --> pu_r

        cl_d["claim-stage-port/declaration"] --> cl_e["claim-stage-port/error"] --> cl_p["claim-stage-port/port"] --> cl_c["claim-stage-port/call"]
        cl_d --> cl_a["claim-stage-port/acceptance"] --> cl_c
        cl_p --> cl_r["claim-stage-port/reconcile"]
        cl_a --> cl_r
    end

    u_bw --> workflow_stage_ports
    u_pp --> workflow_stage_ports
    u_tc -.->|test-support| workflow_stage_ports
    u_ids --> rs_r
    u_ids --> in_r
    u_ids --> pu_r
    u_ids --> cl_r

    subgraph downstream["Downstream Peer Consumers"]
        d_hcad["host-custody-and-submission-adapters.md"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    workflow_stage_ports --> d_hcad
    workflow_stage_ports --> d_wf
    workflow_stage_ports --> d_shells
```

---

## Outbound Peer Connections

### Export: resolution-install-and-publish-stage-ports
- **Producers:** `resolution-stage-port/{declaration,error,port,acceptance,call,reconcile}`, `install-stage-port/{declaration,error,port,acceptance,call,reconcile}`, `publish-stage-port/{declaration,error,port,acceptance,call,reconcile}`, `claim-stage-port/{declaration,error,port,acceptance,call,reconcile}`
- **Downstream consumers:**
  - [host-custody-and-submission-adapters.md — Import: resolution-install-and-publish-stage-ports](./host-custody-and-submission-adapters.md#import-resolution-install-and-publish-stage-ports)
  - [workflows-and-composition.md — Import: resolution-install-and-publish-stage-ports](./workflows-and-composition.md#import-resolution-install-and-publish-stage-ports)
  - [shells-services-and-release.md — Import: resolution-install-and-publish-stage-ports](./shells-services-and-release.md#import-resolution-install-and-publish-stage-ports)

---

## Threshold Splits

- **Folder split threshold:** All units in this subgroup (`24` internal nodes) are mapped at `<package>/<folder>` source-unit resolution; any folder whose responsibility grows beyond one primary function or `< 600` lines per file splits into two flat child node folders ([standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md), [file-length.md](../../agents/process/proof/file-length.md)).
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Whenever additions push this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges, split along the independent package seam into `resolution-and-install-stage-ports.md` (`resolution-stage-port`, `install-stage-port`) and `publish-and-claim-stage-ports.md` (`publish-stage-port`, `claim-stage-port`).
