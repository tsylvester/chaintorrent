# Dependency Subgroup: Resolution, Install, Publish & Claim Application Stage Family Ports

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Four write-path irreversible in-process application plan-stage family port packages partitioned across **`L3` (`chaintorrent-pkg`)**, **`L2` (`host-platform`)**, and **`L1-CT` (`torrent-core`)** — `L3`-relocated PURL 5-axis `resolution-stage-port`, `L2` neutralized `install-stage-port` (managing `chaintorrentd` only, stripped of all `L3` UI-shell and package-redirect variants with zero lower-layer extension-hook registry), `L1-CT` neutral `u64` streaming `publish-stage-port`, and `L1-CT` object-hash-bound `claim-stage-port` — each declaring `reconcile` over `idempotency-store-port` and zero `port_substitute`, mapped at flat `<package>/<folder>` **source-unit** resolution with zero concrete or adapter packages.

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers) (`L0` `ct-boundary-wrappers` in `chain-foundation`, evolved from `boundary-wrappers`)
- **Consumed by:** `L3` `resolution-stage-port`; `L2` `install-stage-port`; `L1-CT` `publish-stage-port`, `claim-stage-port`

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products) (`L0` `ct-core-types` + `ct-canonical-frame` + `ct-crypto-merkle` in `chain-foundation` & `L1-CT` 20-slot `BS33` `chaintorrent-products` in `torrent-core`, split from `protocol-products`)
- **Consumed by:** `L3` `resolution-stage-port`; `L2` `install-stage-port`; `L1-CT` `publish-stage-port`, `claim-stage-port`

### Import: idempotency-store-port
- **Upstream source:** [process-and-custody-ports.md — Export: idempotency-store-port](./process-and-custody-ports.md#export-idempotency-store-port) (`L1-CT` `torrent-core`)
- **Consumed by:** `resolution-stage-port/reconcile`, `install-stage-port/reconcile`, `publish-stage-port/reconcile`, `claim-stage-port/reconcile`

---

## Components

| Source unit | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `resolution-stage-port/declaration` | `L3` Family (`chaintorrent-pkg`): `ResolutionStageIdentifier` (`hedged_resolution`), ECMA-427 PURL 5-axis coordinate & neutral `u64` streaming CAS forms, `SI-20` `PCN-CACHE-ONLY-MODE` vs. strict 5-stage hedged `PR-03`, zero-metadata-store `PR-09` synthesis, batched `LC-12`/`PR-10` request, `SET_MATCH` prefetch (`PR-11`), health forms, and `compensable`/`resumable` finality declaration (zero `port_substitute`) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PR-03, PR-06 to PR-12, LC-12, SI-13, SI-20 declared `L3` PURL resolution and independence-health forms |
| `resolution-stage-port/error` | `L3` Family (`chaintorrent-pkg`): `ResolutionStageDisposition`, `ResolutionStageRefusalDetail`, and thread-safe `ResolutionStageError` | `resolution-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PR-03, PR-06 to PR-12, SI-20, XA-04 `L3` resolution failure dispositions |
| `resolution-stage-port/port` | `L3` Family (`chaintorrent-pkg`): `dyn`-compatible `Send`-future `IResolutionStagePort` executing cache-only bypass, 5-stage hedged `PR-03` resolution over streaming `u64` Content Objects, batched grant requests, `SET_MATCH` prefetch, and independence health | `resolution-stage-port/declaration`, `resolution-stage-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PR-03, PR-06 to PR-12, LC-12, SI-13, SI-20 dynamically dispatchable `L3` resolution stage port |
| `resolution-stage-port/acceptance` | `L3` Family (`chaintorrent-pkg`): resolution-stage mode, PURL coordinate, hedge-deadline, request-batching, and finality acceptance function | `resolution-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, PR-03, PR-06 to PR-12, LC-12, SI-13, SI-20 pre-run and receipt `L3` resolution form check |
| `resolution-stage-port/call` | `L3` Family (`chaintorrent-pkg`): single `resolution-stage-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus producer/consumer contract runners behind `test-support` | `resolution-stage-port/declaration`, `resolution-stage-port/error`, `resolution-stage-port/port`, `resolution-stage-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PR-03, PR-06 to PR-12, LC-12, SI-13, SI-20 sole `L3` resolution stage entrypoint |
| `resolution-stage-port/reconcile` | `L3` Family (`chaintorrent-pkg`): lapsed-lease grant-request batch and prefetch reconciliation over `idempotency-store-port/call` and `IResolutionStagePort` | `resolution-stage-port/declaration`, `resolution-stage-port/error`, `resolution-stage-port/port`, `resolution-stage-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | XA-03, PR-10, PR-11, LC-12 crash-safe `L3` resolution request reconciliation |
| `install-stage-port/declaration` | See [install-stage-port/declaration ownership](#install-stage-portdeclaration-ownership) below (`L2` `host-platform`, neutralized to `chaintorrentd` only; zero `port_substitute`) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-01, SI-03 to SI-06, SI-08 to SI-20, IC-01 to IC-05, IC-07, IC-08 declared neutral `L2` `chaintorrentd` base installer forms (`L3` `SI-02`/`SI-07`/`IC-06` shell & redirect arms relocated to `L3` `chaintorrent-pkg`) |
| `install-stage-port/error` | `L2` Family (`host-platform`): `InstallStageDisposition`, `InstallStageRefusalDetail` (product-neutral `chaintorrentd` host errors only), and thread-safe `InstallStageError` returning unconsumed single-use onboarding inputs | `install-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-01, SI-03 to SI-06, SI-08 to SI-20, IC-01 to IC-05, IC-07, IC-08, XA-04 neutral `L2` installation failure dispositions |
| `install-stage-port/port` | `L2` Family (`host-platform`): `dyn`-compatible `Send`-future `IInstallStagePort` executing clean-machine `chaintorrentd` install, 6-store-root provisioning/migration, OS service lifecycle, custody/identity setup, readiness probes, repair, signed atomic update, and state-preserving uninstall (zero `L3` redirect/shell stages, arbitrary shell/script hooks forbidden) | `install-stage-port/declaration`, `install-stage-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-01, SI-03 to SI-06, SI-08 to SI-20, IC-01 to IC-05, IC-07, IC-08 dynamically dispatchable neutral `L2` install stage port |
| `install-stage-port/acceptance` | `L2` Family (`host-platform`): install-stage OS/arch platform, 6-store-root non-coincidence, host consent, and `compensable`/`resumable` finality acceptance function (`chaintorrentd` only) | `install-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, SI-01, SI-03 to SI-06, SI-08 to SI-20, IC-01 to IC-04, IC-07, IC-08 pre-run and receipt `L2` install form check |
| `install-stage-port/call` | `L2` Family (`host-platform`): single `install-stage-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus producer/consumer contract runners behind `test-support` | `install-stage-port/declaration`, `install-stage-port/error`, `install-stage-port/port`, `install-stage-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-01, SI-03 to SI-06, SI-08 to SI-20, IC-01 to IC-05, IC-07, IC-08 sole `L2` `chaintorrentd` installation coordinator entrypoint |
| `install-stage-port/reconcile` | `L2` Family (`host-platform`): lapsed-lease `chaintorrentd` install/update/uninstall saga reconciliation over `idempotency-store-port/call` and `IInstallStagePort` | `install-stage-port/declaration`, `install-stage-port/error`, `install-stage-port/port`, `install-stage-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | XA-03, SI-06, SI-08, SI-14 to SI-18, IC-03, IC-07 crash-safe `L2` install saga reconciliation |
| `publish-stage-port/declaration` | `L1-CT` Family (`torrent-core`): `PublishStageIdentifier` (`explicit_publisher`), neutral `u64` streaming Content Object (`0`-byte valid, `<= 1 MiB` slice / `<= 2 MiB` frame, `O(log N)` streaming `CT-MERKLE-512-4K-V1` outboard, adapter `ContentByteLimitPolicy`, zero logical-object cap beyond `u64` Merkle framing; monolithic caps `Retired 2027-01-01`), `KMAC256` hierarchy, outside-in 20-slot `BS33` `DeploymentHashCardProduct` (`(card_id_64B, target_member_index)`, BEP-52 `p == 0`/`p > 0` isolation, zero `L3` `PublisherProof` edge), `R10` dynamic unbounded supply, `LI-01` `ContentTermsProduct`, `p == 0` (`$0.00`)-public / dogfood `Base` guard (`LC-03`), closure forms, and `compensable`/`terminal`/`resumable` finality (zero `port_substitute`) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PC-01 to PC-03, CR-05, LC-03, LI-01, FF-09, R10 declared neutral `u64` streaming explicit-publisher forms |
| `publish-stage-port/error` | `L1-CT` Family (`torrent-core`): `PublishStageDisposition`, `PublishStageRefusalDetail` (including streaming Content Object / `ContentByteLimitPolicy` and `LC-03` `Base` guard refusals), and thread-safe `PublishStageError` returning unconsumed single-use publisher issuance/key inputs | `publish-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PC-01 to PC-03, CR-05, LC-03, LI-01, XA-04 publisher refusal fidelity |
| `publish-stage-port/port` | `L1-CT` Family (`torrent-core`): `dyn`-compatible `Send`-future `IPublishStagePort` executing publisher key derivation, streaming `u64` Content Object encryption/publication, dynamic `R10` supply/pricing, `LI-01` terms binding, and `FF-09` dependency-closure bootstrap | `publish-stage-port/declaration`, `publish-stage-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PC-01 to PC-03, CR-05, LC-03, LI-01, FF-09, R10 dynamically dispatchable streaming publish stage port |
| `publish-stage-port/acceptance` | `L1-CT` Family (`torrent-core`): publish-stage `LC-03` `Base` guard, neutral `u64` Content Object / `ContentByteLimitPolicy`, 20-slot `BS33` `DeploymentHashCardProduct` `(card_id_64B, target_member_index)`, `LI-01` `ContentTermsProduct`, `R10` supply, and finality acceptance function | `publish-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, PC-01 to PC-03, LC-03, LI-01, FF-09, R10 pre-run and receipt publish form check |
| `publish-stage-port/call` | `L1-CT` Family (`torrent-core`): single `publish-stage-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus producer/consumer contract runners behind `test-support` | `publish-stage-port/declaration`, `publish-stage-port/error`, `publish-stage-port/port`, `publish-stage-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PC-01 to PC-03, CR-05, LC-03, LI-01, FF-09, R10 sole publish stage entrypoint |
| `publish-stage-port/reconcile` | `L1-CT` Family (`torrent-core`): lapsed-lease streaming publication and dependency-closure reconciliation over `idempotency-store-port/call` and `IPublishStagePort` | `publish-stage-port/declaration`, `publish-stage-port/error`, `publish-stage-port/port`, `publish-stage-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | XA-03, PC-01 to PC-03, FF-09 crash-safe publish stage reconciliation |
| `claim-stage-port/declaration` | `L1-CT` Family (`torrent-core`): `ClaimStageIdentifier` (`escrow_claim`), First-Finder-independent 11-slot object-hash-bound `L0` `ct-core-types::ClaimVoucherProduct` (`CT-CLAIM-VOUCHER-V1`, `ClaimSubjectKind { ContentObjectRoot64, HashCardId64 }`, `1..=64` sorted `subject_hashes_64B`, `claimant_key_commitment_64B`, explicit `voucher_nonce` `X33`, plain `VerifierKeys`; `ClaimProofClassIdentifier` `Retired 2027-01-01`), 20-slot `BS33` `DeploymentHashCardProduct` sidecar-addition & voluntary migration forms, and `compensable`/`terminal`/`resumable` finality (zero `port_substitute`) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PC-03 to PC-07, CD-06, LC-09, X33 declared object-hash-bound escrow claim and migration forms |
| `claim-stage-port/error` | `L1-CT` Family (`torrent-core`): `ClaimStageDisposition`, `ClaimStageRefusalDetail`, and thread-safe `ClaimStageError` returning unconsumed single-use voucher/key inputs | `claim-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PC-03 to PC-07, CD-06, XA-04, X33 escrow claim refusal fidelity |
| `claim-stage-port/port` | `L1-CT` Family (`torrent-core`): `dyn`-compatible `Send`-future `IClaimStagePort` executing object-hash-bound voucher escrow claim (`1..=64` `subject_hashes_64B`), claimant parameter-set registration, zero-re-encryption sidecar addition, and voluntary migration | `claim-stage-port/declaration`, `claim-stage-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PC-03 to PC-07, CD-06, LC-09, X33 dynamically dispatchable claim stage port |
| `claim-stage-port/acceptance` | `L1-CT` Family (`torrent-core`): claim-stage 11-slot `ClaimVoucherProduct` (`claimant_key_commitment_64B`, `voucher_nonce` `X33`, plain `VerifierKeys`), sidecar-compatibility, and finality acceptance function | `claim-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, PC-03 to PC-07, CD-06, LC-09, X33 pre-run and receipt claim form check |
| `claim-stage-port/call` | `L1-CT` Family (`torrent-core`): single `claim-stage-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus producer/consumer contract runners behind `test-support` | `claim-stage-port/declaration`, `claim-stage-port/error`, `claim-stage-port/port`, `claim-stage-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PC-03 to PC-07, CD-06, LC-09, X33 sole claim stage entrypoint |
| `claim-stage-port/reconcile` | `L1-CT` Family (`torrent-core`): lapsed-lease escrow claim and sidecar-addition reconciliation over `idempotency-store-port/call` and `IClaimStagePort` | `claim-stage-port/declaration`, `claim-stage-port/error`, `claim-stage-port/port`, `claim-stage-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | XA-03, PC-03 to PC-07, CD-06, LC-09 crash-safe claim stage reconciliation |

#### install-stage-port/declaration ownership

- Neutralized inside **`L2` `host-platform`** (`L0..L2 ↛ L3`, preserving `IW-05` zero-churn `R-PORT-COMPAT`): declares `InstallStageIdentifier` (`coordinator`), OS/arch detection, pre-execution binary signature verification, base 6-store-root XDG/platform directory provisioning and non-coincidence migration, backup/rollback, OS service lifecycle, custody/identity setup, active readiness probes, guided repair, signed atomic update, state-preserving uninstall, and `compensable`/`resumable` finality for **`chaintorrentd` only**.
- Deletes all `L3` developer-product, UI-shell, and package-manager redirect variants (`VsCodeExtension`, `NpmBootstrap`, `DesktopTauri`, `RedirectApplied`, `SupportedPackageManager`, and `PackageManagerRedirect`, `Retired 2027-01-01`) with **zero** lower-layer extension-hook or consent-contribution registry ([directionality.md](../../agents/standards/structure/boundaries/directionality.md); arbitrary installer shell/script hooks remain forbidden, and each `L3` product handles its own shell installation and `IRedirectPort` client redirection independently).

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_bw["boundary-wrappers (L0 ct-boundary-wrappers)"]
        u_pp["protocol-products (L0 ct-core-types/ct-crypto-merkle & L1-CT 20-slot BS33 chaintorrent-products)"]
        u_ids["idempotency-store-port (L1-CT)"]
    end

    subgraph workflow_stage_ports["L3 Resolution, L2 Base-Host Install, & L1-CT Publish / Claim Application Stage Ports (source-unit)"]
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
    u_ids --> rs_r
    u_ids --> in_r
    u_ids --> pu_r
    u_ids --> cl_r

    subgraph downstream["Downstream Peer Consumers"]
        d_oirsc["onboarding-identity-and-resolution-stage-concretes.md"]
        d_hcad["host-custody-and-submission-adapters.md"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    workflow_stage_ports --> d_oirsc
    workflow_stage_ports --> d_hcad
    workflow_stage_ports --> d_wf
    workflow_stage_ports --> d_shells
```

---

## Outbound Peer Connections

### Export: resolution-install-and-publish-stage-ports
- **Producers:** `L3` (`chaintorrent-pkg`) `resolution-stage-port/{declaration,error,port,acceptance,call,reconcile}`; `L2` (`host-platform`) `install-stage-port/{declaration,error,port,acceptance,call,reconcile}` (`chaintorrentd` only); `L1-CT` (`torrent-core`) `publish-stage-port/{declaration,error,port,acceptance,call,reconcile}`, `claim-stage-port/{declaration,error,port,acceptance,call,reconcile}`
- **Downstream consumers:**
  - [onboarding-identity-and-resolution-stage-concretes.md — Import: resolution-install-and-publish-stage-ports](./onboarding-identity-and-resolution-stage-concretes.md#import-resolution-install-and-publish-stage-ports)
  - [host-custody-and-submission-adapters.md — Import: resolution-install-and-publish-stage-ports](./host-custody-and-submission-adapters.md#import-resolution-install-and-publish-stage-ports)
  - [workflows-and-composition.md — Import: resolution-install-and-publish-stage-ports](./workflows-and-composition.md#import-resolution-install-and-publish-stage-ports)
  - [shells-services-and-release.md — Import: resolution-install-and-publish-stage-ports](./shells-services-and-release.md#import-resolution-install-and-publish-stage-ports)

---

## Threshold Splits

- **Folder split threshold:** All units in this subgroup (`24` internal nodes) are mapped at `<package>/<folder>` source-unit resolution; any folder whose responsibility grows beyond one primary function or `< 600` lines per file splits into two flat child node folders ([standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md), [file-length.md](../../agents/process/proof/file-length.md)).
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Whenever additions push this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges (or at Phase 3c/4 repository amputation), split along the zero-edge `L1-CT` / `L2` / `L3` repository boundaries into `publish-and-claim-stage-ports.md` (`L1-CT` `torrent-core` `publish-stage-port`, `claim-stage-port`), `install-stage-ports.md` (`L2` `host-platform` `install-stage-port`), and `resolution-stage-ports.md` (`L3` `chaintorrent-pkg` `resolution-stage-port`).
