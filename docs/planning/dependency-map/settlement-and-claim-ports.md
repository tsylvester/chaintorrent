# Dependency Subgroup: Payment Settlement, Submission, Publisher-Proof & Claim-Verifier Family Ports

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Four outside-service settlement and claim-verification boundary family port packages partitioned across `L1-CT` `torrent-core` and `L3` `chaintorrent-pkg`, each exporting a `test-support` stateful `port_substitute`, mapped at flat `<package>/<folder>` **source-unit** resolution (`4` packages, `26` flat node folders) with zero concrete or adapter packages.
Covers `L1-CT` `CAIP-19` `bytes64` `payment-port` (`+ reconcile`), `L1-CT` explicit-`IntentNonce` `submission-port` (`+ reconcile`, zero separate `bundler` family), `L3` `chaintorrent-pkg`-relocated strength-ordered package-evidence `publisher-proof-port` (relocated out of `L1-CT` in Phase 2e alongside `L3` `services/package-claim-verifier`), and `L1-CT` 11-slot object-hash-bound `CT-CLAIM-VOUCHER-V1` `claim-verifier-port` (`L0` `ct-core-types::ClaimVoucherProduct` `b"CTCV"`/`b"CTCS"` `<= 16 KiB`, `ClaimSubjectKind` [`ContentObjectRoot64`, `HashCardId64`], `1..=64` sorted `subject_hashes_64B`, `claimant_key_commitment_64B`, `voucher_nonce` `X33`, plain `VerifierKeys`; `ClaimProofClassIdentifier` & `upstream_package_identifier` `Retired 2027-01-01`).

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers) (Phase 2a `L0` `ct-boundary-wrappers`)
- **Consumed by:** `L1-CT` `payment-port`, `submission-port`, `claim-verifier-port`; `L3` `publisher-proof-port`

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products) (Phase 2a `L0` `ct-core-types` — including 11-slot object-hash-bound `ClaimVoucherProduct` `b"CTCV"`/`b"CTCS"` `<= 16 KiB` — & `L1-CT` `chaintorrent-products`)
- **Consumed by:** `L1-CT` `payment-port`, `submission-port`, `claim-verifier-port`; `L3` `publisher-proof-port`

### Import: idempotency-store-port
- **Upstream source:** [process-and-custody-ports.md — Export: idempotency-store-port](./process-and-custody-ports.md#export-idempotency-store-port) (`L1-CT` `torrent-core`)
- **Consumed by:** `L1-CT` `payment-port/{reconcile,port_substitute}`, `submission-port/{reconcile,port_substitute}`

---

## Components

| Source unit | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `payment-port/declaration` | Family (`L1-CT` `torrent-core`): `PaymentIdentifier` (`name()`: `native`, `contract_asset`), `CAIP-19` `bytes64` `payment_asset_id` (`BS28`) & lock/release/expiry-refund forms, and `compensable`/`terminal` finality declaration | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | LC-05, LC-10, RO-02, BS28 declared payment-asset settlement forms |
| `payment-port/error` | Family (`L1-CT` `torrent-core`): `PaymentDisposition`, `PaymentRefusalDetail`, and thread-safe `PaymentError` returning unconsumed single-use lock/settlement inputs | `payment-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | LC-05, LC-10, RO-02, XA-04, BS28 payment failure dispositions |
| `payment-port/port` | Family (`L1-CT` `torrent-core`): `dyn`-compatible `Send`-future `IPaymentPort` executing payment locks, delivery-gated releases, and lapsed/`B_freeze` expiry auto-refunds | `payment-port/declaration`, `payment-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | LC-05, LC-10, RO-02, BS28 dynamically dispatchable payment settlement port |
| `payment-port/acceptance` | Family (`L1-CT` `torrent-core`): payment asset-id, checked-amount, and `compensable`/`terminal` finality acceptance function | `payment-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, LC-05, LC-10, RO-02, BS28 pre-run and receipt payment form check |
| `payment-port/call` | Family (`L1-CT` `torrent-core`): single `payment-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus producer/consumer contract runners behind `test-support` | `payment-port/declaration`, `payment-port/error`, `payment-port/port`, `payment-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | LC-05, LC-10, RO-02, BS28 sole payment settlement entrypoint |
| `payment-port/reconcile` | Family (`L1-CT` `torrent-core`): lapsed-lease payment lock/release/refund reconciliation over `idempotency-store-port/call` and `IPaymentPort` | `payment-port/declaration`, `payment-port/error`, `payment-port/port`, `payment-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | XA-03, LC-05, LC-10, BS28 crash-safe payment settlement reconciliation |
| `payment-port/port_substitute` | Family (`L1-CT` `torrent-core`, `test-support`): stateful in-memory `IPaymentPort` substitute simulating lock expiry, insufficient balance, and settled release plus port-contract runner | `payment-port/declaration`, `payment-port/error`, `payment-port/port`, `payment-port/acceptance`, `payment-port/call`, `payment-port/reconcile`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | LC-05, LC-10, RO-02, XA-03, BS28 deterministic payment lock and refund verification |
| `submission-port/declaration` | See [submission-port/declaration ownership](#submission-portdeclaration-ownership) below | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | LC-13, LC07, RO-01, RO-02, XA-11, X33 declared explicit-nonce intent submission forms |
| `submission-port/error` | Family (`L1-CT` `torrent-core`): `SubmissionDisposition`, `SubmissionRefusalDetail`, and thread-safe `SubmissionError` returning unconsumed single-use signed intents | `submission-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | LC-13, LC07, RO-01, RO-02, XA-04, XA-11, X33 submission failure dispositions |
| `submission-port/port` | Family (`L1-CT` `torrent-core`): `dyn`-compatible `Send`-future `ISubmissionPort` routing nonzero paid intents via `self_funded` (`RO-02`), sponsored intents via `paymaster`/`relayer` (`RO-01`, `LC07`), and receipt queries | `submission-port/declaration`, `submission-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | LC-13, LC07, RO-01, RO-02, XA-11, X33 dynamically dispatchable intent submission port |
| `submission-port/acceptance` | Family (`L1-CT` `torrent-core`): submission nonce-policy (`X33`), nonzero-paid `self_funded` guard (`RO-02`), `XA-11` TLS 1.3, and finality acceptance function | `submission-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, LC-13@v2, LC07, RO-01, RO-02, XA-11, X33 pre-run and receipt submission form check |
| `submission-port/call` | Family (`L1-CT` `torrent-core`): single `submission-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus producer/consumer contract runners behind `test-support` | `submission-port/declaration`, `submission-port/error`, `submission-port/port`, `submission-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | LC-13, LC07, RO-01, RO-02, XA-11, X33 sole intent submission entrypoint |
| `submission-port/reconcile` | Family (`L1-CT` `torrent-core`): lapsed-lease intent-submission chain-state reconciliation over `idempotency-store-port/call` and `ISubmissionPort` | `submission-port/declaration`, `submission-port/error`, `submission-port/port`, `submission-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | XA-03, LC-13, LC07, X33 crash-safe intent submission reconciliation |
| `submission-port/port_substitute` | Family (`L1-CT` `torrent-core`, `test-support`): stateful in-memory `ISubmissionPort` substitute simulating nonce replay, budget exhaustion, and chain confirmation plus port-contract runner | `submission-port/declaration`, `submission-port/error`, `submission-port/port`, `submission-port/acceptance`, `submission-port/call`, `submission-port/reconcile`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | LC-13, LC07, RO-01, RO-02, XA-03, XA-11, X33 deterministic submission and sponsorship verification |
| `publisher-proof-port/declaration` | Family (`L3` `chaintorrent-pkg`, relocated Phase 2e): `PublisherProofIdentifier` (`name()`: `provenance`, `maintainer_oauth`), strength-ordered Sigstore/OAuth/PEP 740 package-authority proof forms, member declaration, and `fuzz/fuzz_targets/declaration.rs` (`L1-CT`/`L2` coupling `Retired 2027-01-01`) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PC-01, PC-02, PC-03 declared `L3` publisher authority proof forms |
| `publisher-proof-port/error` | Family (`L3` `chaintorrent-pkg`, relocated Phase 2e): `PublisherProofDisposition`, `PublisherProofRefusalDetail`, and thread-safe `PublisherProofError` | `publisher-proof-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PC-01, PC-02, PC-03, XA-04 publisher proof failure dispositions |
| `publisher-proof-port/port` | Family (`L3` `chaintorrent-pkg`, relocated Phase 2e): `dyn`-compatible `Send`-future `IPublisherProofPort` verifying strength-ordered package-publisher authority proofs inside `L3` `services/package-claim-verifier` | `publisher-proof-port/declaration`, `publisher-proof-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PC-01, PC-02, PC-03 dynamically dispatchable `L3` publisher-proof port |
| `publisher-proof-port/acceptance` | Family (`L3` `chaintorrent-pkg`, relocated Phase 2e): publisher-proof strength-class and evidence form acceptance function | `publisher-proof-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, PC-01, PC-02, PC-03 pre-run and receipt publisher-proof form check |
| `publisher-proof-port/call` | Family (`L3` `chaintorrent-pkg`, relocated Phase 2e): single `publisher-proof-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `publisher-proof-port/declaration`, `publisher-proof-port/error`, `publisher-proof-port/port`, `publisher-proof-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PC-01, PC-02, PC-03 sole `L3` publisher-proof entrypoint |
| `publisher-proof-port/port_substitute` | Family (`L3` `chaintorrent-pkg`, relocated Phase 2e, `test-support`): stateful in-memory `IPublisherProofPort` substitute simulating provenance/OAuth proofs and revocations plus port-contract runner | `publisher-proof-port/declaration`, `publisher-proof-port/error`, `publisher-proof-port/port`, `publisher-proof-port/acceptance`, `publisher-proof-port/call`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PC-01, PC-02, PC-03 deterministic publisher authority proof verification |
| `claim-verifier-port/declaration` | See [claim-verifier-port/declaration ownership](#claim-verifier-portdeclaration-ownership) below | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PC-03, PC-04, PC-06, PC-07, FF-05, BS33, XA-11, X33 declared object-hash-bound claim-voucher verification forms |
| `claim-verifier-port/error` | Family (`L1-CT` `torrent-core`): `ClaimVerifierDisposition`, `ClaimVerifierRefusalDetail`, and thread-safe `ClaimVerifierError` returning unconsumed single-use verification secrets and `L0` `ClaimVoucherProduct`s | `claim-verifier-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PC-03, PC-04, PC-06, PC-07, XA-04, XA-11, X33 claim-verifier failure dispositions |
| `claim-verifier-port/port` | Family (`L1-CT` `torrent-core`): `dyn`-compatible `Send`-future `IClaimVerifierPort` requesting 11-slot object-hash-bound `L0` `ClaimVoucherProduct`s (`claimant_key_commitment_64B`, `1..=64` `subject_hashes_64B`), querying plain `VerifierKeys`, and verifying `ML-DSA-87` + `Base` dual signatures | `claim-verifier-port/declaration`, `claim-verifier-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PC-03, PC-04, PC-06, PC-07, FF-05, BS33, XA-11, X33 dynamically dispatchable claim-verifier port |
| `claim-verifier-port/acceptance` | Family (`L1-CT` `torrent-core`): claim-verifier 11-slot `L0` `ClaimVoucherProduct` subject-kind, `voucher_nonce` (`X33`), plain `VerifierKeys` status, and `XA-11` TLS acceptance function | `claim-verifier-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, PC-03, PC-04, PC-06, PC-07, BS33, XA-11, X33 pre-run and receipt claim-verifier form check |
| `claim-verifier-port/call` | Family (`L1-CT` `torrent-core`): single `claim-verifier-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `claim-verifier-port/declaration`, `claim-verifier-port/error`, `claim-verifier-port/port`, `claim-verifier-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PC-03, PC-04, PC-06, PC-07, BS33, XA-11, X33 sole claim-verifier entrypoint |
| `claim-verifier-port/port_substitute` | Family (`L1-CT` `torrent-core`, `test-support`): stateful in-memory `IClaimVerifierPort` substitute simulating plain `VerifierKeys` rotation/revocation, `1..=64` `subject_hashes_64B` claims, and `voucher_nonce` replay plus port-contract runner | `claim-verifier-port/declaration`, `claim-verifier-port/error`, `claim-verifier-port/port`, `claim-verifier-port/acceptance`, `claim-verifier-port/call`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PC-03, PC-04, PC-06, PC-07, FF-05, BS33, XA-11, X33 deterministic voucher and key-revocation verification |

#### submission-port/declaration ownership

- Family (`L1-CT` `torrent-core`): declares `SubmissionIdentifier` (`name()`: `self_funded`, `paymaster`, `relayer`, with zero separate `bundler` family `RO-01` and nonzero paid intents routed directly via `self_funded` `RO-02`), spanning Stage-1 `Base` `ERC-4337` and Stage-2 external `L1-TC` `TorrentChain` (`Chain_PQ`) native `LC07` `Sponsorship Envelope`s & `QuotaAllowance`s.
- Enforces explicit monotonic `IntentNonce` deduplication identity (`X33`, never signature bytes), `0-RTT`-rejecting `XA-11` TLS 1.3 profile descriptors, declared finality modes (`compensable` provisional locks/requests, `terminal` on-chain settlement commit, `resumable` idempotent post-commit receipt confirmation), additive-versioned data-only settlement outcome forms, and `fuzz/fuzz_targets/declaration.rs`.

#### claim-verifier-port/declaration ownership

- Family (`L1-CT` `torrent-core`): declares `ClaimVerifierIdentifier` (`name()`: `attestor`) and re-binds `CT-CLAIM-VOUCHER-V1` directly to the universal 11-slot object-hash-bound `@v1` `L0` `ct-core-types::ClaimVoucherProduct` (`b"CTCV"` unsigned / `b"CTCS"` signed `<= 16 KiB`, `voucher_digest_64B` `X33`) binding `ClaimSubjectKind` (`ContentObjectRoot64`, `HashCardId64`), `1..=64` sorted deduplicated `subject_hashes_64B` (`CT-MERKLE-512-4K-V1` Content Object roots or `HashCard` IDs supporting atomic `FF-05` multi-deployment claims), Day-1 `claimant_key_commitment_64B` (`B_freeze` PQ cutover), and explicit `voucher_nonce` (`[u8; 32]`, `X33`).
- Verifies vouchers against a plain set of revocable `VerifierKeys` (`MlDsa87Primary`, `BaseDualClassical`, `BoundSchemeAlternate`) with zero `ClaimDomainId` or `authorized_claim_domains` registry, `0-RTT`-rejecting `XA-11` TLS 1.3 forms, non-reusable memory-only raw-proof custody (`PC-06`), member declaration, and `fuzz/fuzz_targets/declaration.rs` (package-only `ClaimProofClassIdentifier` and `upstream_package_identifier` fields `Retired 2027-01-01`).

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_bw["boundary-wrappers"]
        u_pp["protocol-products"]
        u_ids["idempotency-store-port"]
    end

    subgraph settle_claim_ports["Payment Settlement, Submission, Publisher-Proof & Claim-Verifier Ports (source-unit)"]
        direction TB
        py_d["payment-port/declaration"] --> py_e["payment-port/error"] --> py_p["payment-port/port"] --> py_c["payment-port/call"] --> py_s["payment-port/port_substitute"]
        py_d --> py_a["payment-port/acceptance"] --> py_c
        py_p --> py_r["payment-port/reconcile"] --> py_s
        py_a --> py_r

        sb_d["submission-port/declaration"] --> sb_e["submission-port/error"] --> sb_p["submission-port/port"] --> sb_c["submission-port/call"] --> sb_s["submission-port/port_substitute"]
        sb_d --> sb_a["submission-port/acceptance"] --> sb_c
        sb_p --> sb_r["submission-port/reconcile"] --> sb_s
        sb_a --> sb_r

        pb_d["publisher-proof-port/declaration"] --> pb_e["publisher-proof-port/error"] --> pb_p["publisher-proof-port/port"] --> pb_c["publisher-proof-port/call"] --> pb_s["publisher-proof-port/port_substitute"]
        pb_d --> pb_a["publisher-proof-port/acceptance"] --> pb_c

        cv_d["claim-verifier-port/declaration"] --> cv_e["claim-verifier-port/error"] --> cv_p["claim-verifier-port/port"] --> cv_c["claim-verifier-port/call"] --> cv_s["claim-verifier-port/port_substitute"]
        cv_d --> cv_a["claim-verifier-port/acceptance"] --> cv_c
    end

    u_bw --> settle_claim_ports
    u_pp --> settle_claim_ports
    u_ids --> py_r
    u_ids --> sb_r

    subgraph downstream["Downstream Peer Consumers"]
        d_cciss["core-custody-identity-and-sponsored-submission-adapters.md"]
        d_oirsc["onboarding-identity-and-resolution-stage-concretes.md"]
        d_hcad["host-custody-and-submission-adapters.md"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    settle_claim_ports --> d_cciss
    settle_claim_ports --> d_oirsc
    settle_claim_ports --> d_hcad
    settle_claim_ports --> d_wf
    settle_claim_ports --> d_shells
```

---

## Outbound Peer Connections

### Export: settlement-and-claim-ports
- **Producers:** `L1-CT` `torrent-core` `payment-port/{declaration,error,port,acceptance,call,reconcile,port_substitute}`, `submission-port/{declaration,error,port,acceptance,call,reconcile,port_substitute}`, `claim-verifier-port/{declaration,error,port,acceptance,call,port_substitute}`; `L3` `chaintorrent-pkg`-relocated `publisher-proof-port/{declaration,error,port,acceptance,call,port_substitute}` (`L1-CT` and `L2` consumers import strictly the `3` `L1-CT` ports; `L3` `publisher-proof-port` is consumed solely by `L3` `adapter-publisher-proof-*` and `L3` `services/package-claim-verifier`)
- **Downstream consumers:**
  - [core-custody-identity-and-sponsored-submission-adapters.md — Import: settlement-and-claim-ports](./core-custody-identity-and-sponsored-submission-adapters.md#import-settlement-and-claim-ports)
  - [onboarding-identity-and-resolution-stage-concretes.md — Import: settlement-and-claim-ports](./onboarding-identity-and-resolution-stage-concretes.md#import-settlement-and-claim-ports)
  - [host-custody-and-submission-adapters.md — Import: settlement-and-claim-ports](./host-custody-and-submission-adapters.md#import-settlement-and-claim-ports)
  - [workflows-and-composition.md — Import: settlement-and-claim-ports](./workflows-and-composition.md#import-settlement-and-claim-ports)
  - [shells-services-and-release.md — Import: settlement-and-claim-ports](./shells-services-and-release.md#import-settlement-and-claim-ports)

---

## Threshold Splits

- **Folder split threshold:** All units in this subgroup (`26` internal nodes) are mapped at `<package>/<folder>` source-unit resolution; any folder whose responsibility grows beyond one primary function or `< 600` lines per file splits into two flat child node folders ([standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md), [file-length.md](../../agents/process/proof/file-length.md)).
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Whenever additions push this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges (or at `L1-CT`/`L3` workspace amputation), split along the `L1-CT`/`L3` layer and independent package seam into `L1-CT` `payment-submission-and-claim-verifier-ports.md` (`payment-port`, `submission-port`, `claim-verifier-port`) and `L3` `publisher-proof-ports.md` (`publisher-proof-port`).
