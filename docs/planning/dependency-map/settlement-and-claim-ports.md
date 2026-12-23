# Dependency Subgroup: Payment Settlement, Submission, Publisher-Proof & Claim-Verifier Family Ports

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Four outside-service settlement and publisher-claim boundary family port packages — `CAIP-19` `bytes64` `payment-port` (`+ reconcile`), explicit-`IntentNonce` `submission-port` (`+ reconcile`, zero separate `bundler` family), strength-ordered `publisher-proof-port`, and `CT-CLAIM-VOUCHER-V1` `claim-verifier-port` — each exporting a `test-support` stateful `port_substitute`, mapped at flat `<package>/<folder>` **source-unit** resolution with zero concrete or adapter packages.

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers)
- **Consumed by:** `payment-port`, `submission-port`, `publisher-proof-port`, `claim-verifier-port`

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products)
- **Consumed by:** `payment-port`, `submission-port`, `publisher-proof-port`, `claim-verifier-port`

### Import: telemetry-capture
- **Upstream source:** [foundation-and-core-primitives.md — Export: telemetry-capture](./foundation-and-core-primitives.md#export-telemetry-capture)
- **Consumed by (`dev-dependencies` / `test-support` only):** `{payment,submission,publisher-proof,claim-verifier}-port/{call,port_substitute}`, `{payment,submission}-port/reconcile`

### Import: idempotency-store-port
- **Upstream source:** [process-and-custody-ports.md — Export: idempotency-store-port](./process-and-custody-ports.md#export-idempotency-store-port)
- **Consumed by:** `payment-port/{reconcile,port_substitute}`, `submission-port/{reconcile,port_substitute}`

---

## Components

| Source unit | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `payment-port/declaration` | Family: `PaymentIdentifier` (`name()`: `native`, `contract_asset`), `CAIP-19` `bytes64` `payment_asset_id` (`BS28`) & lock/release/expiry-refund forms, and `compensable`/`terminal` finality declaration | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | LC-05, LC-10, RO-02, BS28 declared payment-asset settlement forms |
| `payment-port/error` | Family: `PaymentDisposition`, `PaymentRefusalDetail`, and thread-safe `PaymentError` returning unconsumed single-use lock/settlement inputs | `payment-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | LC-05, LC-10, RO-02, XA-04, BS28 payment failure dispositions |
| `payment-port/port` | Family: `dyn`-compatible `Send`-future `IPaymentPort` executing payment locks, delivery-gated releases, and lapsed/`B_freeze` expiry auto-refunds | `payment-port/declaration`, `payment-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | LC-05, LC-10, RO-02, BS28 dynamically dispatchable payment settlement port |
| `payment-port/acceptance` | Family: payment asset-id, checked-amount, and `compensable`/`terminal` finality acceptance function | `payment-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, LC-05, LC-10, RO-02, BS28 pre-run and receipt payment form check |
| `payment-port/call` | Family: single `payment-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus producer/consumer contract runners behind `test-support` | `payment-port/declaration`, `payment-port/error`, `payment-port/port`, `payment-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [telemetry-capture](#import-telemetry-capture) (`test-support`) | LC-05, LC-10, RO-02, BS28 sole payment settlement entrypoint |
| `payment-port/reconcile` | Family: lapsed-lease payment lock/release/refund reconciliation over `idempotency-store-port/call` and `IPaymentPort` | `payment-port/declaration`, `payment-port/error`, `payment-port/port`, `payment-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | XA-03, LC-05, LC-10, BS28 crash-safe payment settlement reconciliation |
| `payment-port/port_substitute` | Family (`test-support`): stateful in-memory `IPaymentPort` substitute simulating lock expiry, insufficient balance, and settled release plus port-contract runner | `payment-port/declaration`, `payment-port/error`, `payment-port/port`, `payment-port/acceptance`, `payment-port/call`, `payment-port/reconcile`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | LC-05, LC-10, RO-02, XA-03, BS28 deterministic payment lock and refund verification |
| `submission-port/declaration` | See [submission-port/declaration ownership](#submission-portdeclaration-ownership) below | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | LC-13, LC07, RO-01, RO-02, XA-11, X33 declared explicit-nonce intent submission forms |
| `submission-port/error` | Family: `SubmissionDisposition`, `SubmissionRefusalDetail`, and thread-safe `SubmissionError` returning unconsumed single-use signed intents | `submission-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | LC-13, LC07, RO-01, RO-02, XA-04, XA-11, X33 submission failure dispositions |
| `submission-port/port` | Family: `dyn`-compatible `Send`-future `ISubmissionPort` routing nonzero paid intents via `self_funded` (`RO-02`), sponsored intents via `paymaster`/`relayer` (`RO-01`, `LC07`), and receipt queries | `submission-port/declaration`, `submission-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | LC-13, LC07, RO-01, RO-02, XA-11, X33 dynamically dispatchable intent submission port |
| `submission-port/acceptance` | Family: submission nonce-policy (`X33`), nonzero-paid `self_funded` guard (`RO-02`), `XA-11` TLS 1.3, and finality acceptance function | `submission-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, LC-13, LC07, RO-01, RO-02, XA-11, X33 pre-run and receipt submission form check |
| `submission-port/call` | Family: single `submission-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus producer/consumer contract runners behind `test-support` | `submission-port/declaration`, `submission-port/error`, `submission-port/port`, `submission-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [telemetry-capture](#import-telemetry-capture) (`test-support`) | LC-13, LC07, RO-01, RO-02, XA-11, X33 sole intent submission entrypoint |
| `submission-port/reconcile` | Family: lapsed-lease intent-submission chain-state reconciliation over `idempotency-store-port/call` and `ISubmissionPort` | `submission-port/declaration`, `submission-port/error`, `submission-port/port`, `submission-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | XA-03, LC-13, LC07, X33 crash-safe intent submission reconciliation |
| `submission-port/port_substitute` | Family (`test-support`): stateful in-memory `ISubmissionPort` substitute simulating nonce replay, budget exhaustion, and chain confirmation plus port-contract runner | `submission-port/declaration`, `submission-port/error`, `submission-port/port`, `submission-port/acceptance`, `submission-port/call`, `submission-port/reconcile`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | LC-13, LC07, RO-01, RO-02, XA-03, XA-11, X33 deterministic submission and sponsorship verification |
| `publisher-proof-port/declaration` | Family: `PublisherProofIdentifier` (`name()`: `provenance`, `maintainer_oauth`), strength-ordered Sigstore/OAuth proof forms, member declaration, and `fuzz/fuzz_targets/declaration.rs` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PC-01, PC-02, PC-03 declared publisher authority proof forms |
| `publisher-proof-port/error` | Family: `PublisherProofDisposition`, `PublisherProofRefusalDetail`, and thread-safe `PublisherProofError` | `publisher-proof-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PC-01, PC-02, PC-03, XA-04 publisher proof failure dispositions |
| `publisher-proof-port/port` | Family: `dyn`-compatible `Send`-future `IPublisherProofPort` verifying strength-ordered publisher authority proofs | `publisher-proof-port/declaration`, `publisher-proof-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PC-01, PC-02, PC-03 dynamically dispatchable publisher-proof port |
| `publisher-proof-port/acceptance` | Family: publisher-proof strength-class and evidence form acceptance function | `publisher-proof-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, PC-01, PC-02, PC-03 pre-run and receipt publisher-proof form check |
| `publisher-proof-port/call` | Family: single `publisher-proof-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `publisher-proof-port/declaration`, `publisher-proof-port/error`, `publisher-proof-port/port`, `publisher-proof-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [telemetry-capture](#import-telemetry-capture) (`test-support`) | PC-01, PC-02, PC-03 sole publisher-proof entrypoint |
| `publisher-proof-port/port_substitute` | Family (`test-support`): stateful in-memory `IPublisherProofPort` substitute simulating provenance/OAuth proofs and revocations plus port-contract runner | `publisher-proof-port/declaration`, `publisher-proof-port/error`, `publisher-proof-port/port`, `publisher-proof-port/acceptance`, `publisher-proof-port/call`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [telemetry-capture](#import-telemetry-capture) (`test-support`) | PC-01, PC-02, PC-03 deterministic publisher authority proof verification |
| `claim-verifier-port/declaration` | Family: `ClaimVerifierIdentifier` (`name()`: `attestor`), `CT-CLAIM-VOUCHER-V1`, explicit `VoucherNonce` (`X33`), revocable `VerifierKeys`, `XA-11` TLS 1.3 forms, member declaration, and `fuzz/fuzz_targets/declaration.rs` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PC-03, PC-04, PC-06, PC-07, XA-11, X33 declared claim-voucher verification forms |
| `claim-verifier-port/error` | Family: `ClaimVerifierDisposition`, `ClaimVerifierRefusalDetail`, and thread-safe `ClaimVerifierError` | `claim-verifier-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PC-03, PC-04, PC-06, PC-07, XA-04, XA-11, X33 claim-verifier failure dispositions |
| `claim-verifier-port/port` | Family: `dyn`-compatible `Send`-future `IClaimVerifierPort` requesting `CT-CLAIM-VOUCHER-V1` vouchers, querying active `VerifierKeys`, and verifying `ML-DSA-87` + `Base` dual signatures | `claim-verifier-port/declaration`, `claim-verifier-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PC-03, PC-04, PC-06, PC-07, XA-11, X33 dynamically dispatchable claim-verifier port |
| `claim-verifier-port/acceptance` | Family: claim-verifier voucher-version, `VoucherNonce` (`X33`), key-status, and `XA-11` TLS acceptance function | `claim-verifier-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, PC-03, PC-04, PC-06, PC-07, XA-11, X33 pre-run and receipt claim-verifier form check |
| `claim-verifier-port/call` | Family: single `claim-verifier-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `claim-verifier-port/declaration`, `claim-verifier-port/error`, `claim-verifier-port/port`, `claim-verifier-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [telemetry-capture](#import-telemetry-capture) (`test-support`) | PC-03, PC-04, PC-06, PC-07, XA-11, X33 sole claim-verifier entrypoint |
| `claim-verifier-port/port_substitute` | Family (`test-support`): stateful in-memory `IClaimVerifierPort` substitute simulating key rotation, revoked keys, and `VoucherNonce` replay plus port-contract runner | `claim-verifier-port/declaration`, `claim-verifier-port/error`, `claim-verifier-port/port`, `claim-verifier-port/acceptance`, `claim-verifier-port/call`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [telemetry-capture](#import-telemetry-capture) (`test-support`) | PC-03, PC-04, PC-06, PC-07, XA-11, X33 deterministic voucher and key-revocation verification |

#### submission-port/declaration ownership

- Declares `SubmissionIdentifier` (`name()`: `self_funded`, `paymaster`, `relayer`, with zero separate `bundler` family `RO-01` and nonzero paid intents routed directly via `self_funded` `RO-02`), spanning Stage-1 `Base` `ERC-4337` and Stage-2 `Chain_PQ` native `LC07` `Sponsorship Envelope`s & `QuotaAllowance`s.
- Enforces explicit monotonic `IntentNonce` deduplication identity (`X33`, never signature bytes), `0-RTT`-rejecting `XA-11` TLS 1.3 profile descriptors, declared finality modes (`compensable` provisional locks/requests, `terminal` on-chain settlement commit, `resumable` idempotent post-commit receipt confirmation), additive-versioned data-only settlement outcome forms, and `fuzz/fuzz_targets/declaration.rs`.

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
    u_tc -.->|test-support| settle_claim_ports
    u_ids --> py_r
    u_ids --> sb_r

    subgraph downstream["Downstream Peer Consumers"]
        d_hcad["host-custody-and-submission-adapters.md"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    settle_claim_ports --> d_hcad
    settle_claim_ports --> d_wf
    settle_claim_ports --> d_shells
```

---

## Outbound Peer Connections

### Export: settlement-and-claim-ports
- **Producers:** `payment-port/{declaration,error,port,acceptance,call,reconcile,port_substitute}`, `submission-port/{declaration,error,port,acceptance,call,reconcile,port_substitute}`, `publisher-proof-port/{declaration,error,port,acceptance,call,port_substitute}`, `claim-verifier-port/{declaration,error,port,acceptance,call,port_substitute}`
- **Downstream consumers:**
  - [host-custody-and-submission-adapters.md — Import: settlement-and-claim-ports](./host-custody-and-submission-adapters.md#import-settlement-and-claim-ports)
  - [workflows-and-composition.md — Import: settlement-and-claim-ports](./workflows-and-composition.md#import-settlement-and-claim-ports)
  - [shells-services-and-release.md — Import: settlement-and-claim-ports](./shells-services-and-release.md#import-settlement-and-claim-ports)

---

## Threshold Splits

- **Folder split threshold:** All units in this subgroup (`26` internal nodes) are mapped at `<package>/<folder>` source-unit resolution; any folder whose responsibility grows beyond one primary function or `< 600` lines per file splits into two flat child node folders ([standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md), [file-length.md](../../agents/process/proof/file-length.md)).
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Whenever additions push this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges, split along the independent package seam into `payment-and-submission-ports.md` (`payment-port`, `submission-port`) and `publisher-and-claim-verifier-ports.md` (`publisher-proof-port`, `claim-verifier-port`).
