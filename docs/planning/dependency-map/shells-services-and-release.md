# Dependency Subgroup: Onboarding Shells, Service Composition Roots & Calibration

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Terminal composition-root packages mapped as **refined `<package>/<folder>` source-unit rows** for Stage-1 `Base` `ERC-4337` `apps/relayer` (`7` flat node folders + thin `src/main.rs`, `2` coverage-guided fuzz targets, named plan tests; Stage-2 `Chain_PQ` `LC07` widening deferred to `Sponsored relayer Stage-2 Chain_PQ widening`) and **composition-root clusters** for the remaining surfaces.
The remaining unrefined clusters cover TypeScript onboarding and control shells (`shells/vscode-extension`, `shells/npm-bootstrap` holding flat `[folder].ts` `/** @module */` and `[folder].fuzz.ts` node folders under zero-advisory `npm audit`/`pnpm audit` `NF-M13`), desktop and CLI control surfaces (`apps/desktop`, `apps/cli` carrying per-story end-to-end test folders kept outside package checks per [e2e.md](../../agents/standards/testing/scopes/e2e.md)), remaining off-read-path network services (`apps/claim-verifier`, non-authoritative `apps/seed-host` `SW-08` + static `site`), and zero-read-network browser read-path demonstration (`apps/wasm-demo`, `US-DEV-BROWSER-DEMO`).
Also maps the unshipped developer-only end-to-end compatibility-matrix and empirical calibration composition root (`apps/calibration`, `publish = false`, `US-DEV-COMPAT-CALIBRATION`, `IC-09`, `CD-07`, `Q15`, `AS-21`), containing zero non-code prose gates and zero outbound compile-time dependencies.

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers)
- **Consumed by:** All Rust composition-root packages in this subgroup

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products)
- **Consumed by:** `apps/desktop`, `apps/cli`, `apps/relayer/{settings,error,budget_ledger,http_codec,composition,server}`, `apps/claim-verifier`, `apps/seed-host`, `apps/wasm-demo`, `apps/calibration`

### Import: entropy-port
- **Upstream source:** [process-and-custody-ports.md — Export: entropy-port](./process-and-custody-ports.md#export-entropy-port)
- **Consumed by:** `apps/desktop`, `apps/cli`, `apps/relayer/composition`, `apps/claim-verifier`, `apps/seed-host`, `apps/wasm-demo`, `apps/calibration`

### Import: clock-port
- **Upstream source:** [process-and-custody-ports.md — Export: clock-port](./process-and-custody-ports.md#export-clock-port)
- **Consumed by:** `apps/relayer/{budget_ledger,composition,server}`, `apps/claim-verifier`, `apps/seed-host`, `apps/wasm-demo`, `apps/calibration`

### Import: filesystem-port
- **Upstream source:** [process-and-custody-ports.md — Export: filesystem-port](./process-and-custody-ports.md#export-filesystem-port)
- **Consumed by:** `apps/desktop`, `apps/cli`, `apps/relayer/composition`, `apps/claim-verifier`, `apps/seed-host`, `apps/calibration`

### Import: idempotency-store-port
- **Upstream source:** [process-and-custody-ports.md — Export: idempotency-store-port](./process-and-custody-ports.md#export-idempotency-store-port)
- **Consumed by:** `apps/relayer/{composition,server}`, `apps/claim-verifier`, `apps/seed-host`, `apps/calibration`

### Import: at-rest-cipher-port
- **Upstream source:** [process-and-custody-ports.md — Export: at-rest-cipher-port](./process-and-custody-ports.md#export-at-rest-cipher-port)
- **Consumed by:** `apps/relayer/composition`, `apps/claim-verifier`, `apps/seed-host`, `apps/calibration`

### Import: operator-escalation-port
- **Upstream source:** [process-and-custody-ports.md — Export: operator-escalation-port](./process-and-custody-ports.md#export-operator-escalation-port)
- **Consumed by:** `apps/relayer/composition`, `apps/claim-verifier`, `apps/seed-host`

### Import: hashing-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: hashing-port](./cryptographic-delivery-families.md#export-hashing-port)
- **Consumed by:** `apps/relayer/composition`, `apps/claim-verifier`, `apps/seed-host`, `apps/wasm-demo`, `apps/calibration`

### Import: kdf-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: kdf-port](./cryptographic-delivery-families.md#export-kdf-port)
- **Consumed by:** `apps/relayer/composition`, `apps/seed-host`, `apps/wasm-demo`, `apps/calibration`

### Import: signature-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: signature-port](./cryptographic-delivery-families.md#export-signature-port)
- **Consumed by:** `apps/relayer/composition`, `apps/claim-verifier`, `apps/seed-host`, `apps/calibration`

### Import: chain-forms-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: chain-forms-port](./cryptographic-delivery-families.md#export-chain-forms-port)
- **Consumed by:** `apps/relayer/composition`, `apps/claim-verifier`, `apps/seed-host`, `apps/calibration`

### Import: kem-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: kem-port](./cryptographic-delivery-families.md#export-kem-port)
- **Consumed by:** `apps/relayer/composition`, `apps/seed-host`, `apps/wasm-demo`, `apps/calibration`

### Import: envelope-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: envelope-port](./cryptographic-delivery-families.md#export-envelope-port)
- **Consumed by:** `apps/relayer/composition`, `apps/seed-host`, `apps/wasm-demo`, `apps/calibration`

### Import: proof-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: proof-port](./cryptographic-delivery-families.md#export-proof-port)
- **Consumed by:** `apps/relayer/composition`, `apps/seed-host`, `apps/calibration`

### Import: chain-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: chain-port](./ledger-and-swarm-ports.md#export-chain-port)
- **Consumed by:** `apps/relayer/composition`, `apps/claim-verifier`, `apps/seed-host`, `apps/wasm-demo`, `apps/calibration`

### Import: storage-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: storage-port](./ledger-and-swarm-ports.md#export-storage-port)
- **Consumed by:** `apps/desktop`, `apps/cli`, `apps/relayer/{budget_ledger,composition}`, `apps/claim-verifier`, `apps/seed-host`

### Import: transport-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: transport-port](./ledger-and-swarm-ports.md#export-transport-port)
- **Consumed by:** `apps/seed-host`

### Import: discovery-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: discovery-port](./ledger-and-swarm-ports.md#export-discovery-port)
- **Consumed by:** `apps/seed-host`

### Import: seed-host-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: seed-host-port](./ledger-and-swarm-ports.md#export-seed-host-port)
- **Consumed by:** `apps/desktop`, `apps/cli`, `apps/seed-host`

### Import: cipher-port
- **Upstream source:** [host-and-stage-ports.md — Export: cipher-port](./host-and-stage-ports.md#export-cipher-port)
- **Consumed by:** `apps/seed-host`, `apps/wasm-demo`, `apps/calibration`

### Import: sidecar-stage-port
- **Upstream source:** [host-and-stage-ports.md — Export: sidecar-stage-port](./host-and-stage-ports.md#export-sidecar-stage-port)
- **Consumed by:** `apps/seed-host`, `apps/wasm-demo`, `apps/calibration`

### Import: platform-boundary-ports
- **Upstream source:** [host-and-stage-ports.md — Export: platform-boundary-ports](./host-and-stage-ports.md#export-platform-boundary-ports)
- **Consumed by:** `apps/desktop`, `apps/cli`

### Import: host-service-and-redirect-ports
- **Upstream source:** [host-service-and-redirect-ports.md — Export: host-service-and-redirect-ports](./host-service-and-redirect-ports.md#export-host-service-and-redirect-ports)
- **Consumed by:** `apps/desktop`, `apps/cli`

### Import: cas-package-and-ingest-ports
- **Upstream source:** [cas-package-and-ingest-ports.md — Export: cas-package-and-ingest-ports](./cas-package-and-ingest-ports.md#export-cas-package-and-ingest-ports)
- **Consumed by:** `apps/claim-verifier`, `apps/seed-host`

### Import: custody-and-identity-ports
- **Upstream source:** [custody-and-identity-ports.md — Export: custody-and-identity-ports](./custody-and-identity-ports.md#export-custody-and-identity-ports)
- **Consumed by:** `apps/desktop`, `apps/cli`, `apps/seed-host`, `apps/calibration`

### Import: settlement-and-claim-ports
- **Upstream source:** [settlement-and-claim-ports.md — Export: settlement-and-claim-ports](./settlement-and-claim-ports.md#export-settlement-and-claim-ports)
- **Consumed by:** `apps/desktop`, `apps/cli`, `apps/relayer/{settings,error,budget_ledger,http_codec,composition,server}`, `apps/claim-verifier`, `apps/seed-host`, `apps/calibration`

### Import: consumption-and-delivery-stage-ports
- **Upstream source:** [consumption-and-delivery-stage-ports.md — Export: consumption-and-delivery-stage-ports](./consumption-and-delivery-stage-ports.md#export-consumption-and-delivery-stage-ports)
- **Consumed by:** `apps/seed-host`, `apps/wasm-demo`, `apps/calibration`

### Import: resolution-install-and-publish-stage-ports
- **Upstream source:** [resolution-install-and-publish-stage-ports.md — Export: resolution-install-and-publish-stage-ports](./resolution-install-and-publish-stage-ports.md#export-resolution-install-and-publish-stage-ports)
- **Consumed by:** `apps/seed-host`, `apps/calibration`

### Import: primary-entropy-adapter
- **Upstream source:** [cryptographic-and-process-concretes.md — Export: primary-entropy-adapter](./cryptographic-and-process-concretes.md#export-primary-entropy-adapter)
- **Consumed by:** `apps/desktop`, `apps/cli`, `apps/relayer/composition`, `apps/claim-verifier`, `apps/seed-host`, `apps/wasm-demo`, `apps/calibration`

### Import: primary-and-symmetric-cryptographic-concretes
- **Upstream source:** [cryptographic-and-process-concretes.md — Export: primary-and-symmetric-cryptographic-concretes](./cryptographic-and-process-concretes.md#export-primary-and-symmetric-cryptographic-concretes)
- **Consumed by:** `apps/relayer/composition`, `apps/claim-verifier`, `apps/seed-host`, `apps/wasm-demo`, `apps/calibration`

### Import: process-and-custody-adapters
- **Upstream source:** [process-and-custody-adapters.md — Export: process-and-custody-adapters](./process-and-custody-adapters.md#export-process-and-custody-adapters)
- **Consumed by:** `apps/desktop`, `apps/cli`, `apps/relayer/composition`, `apps/claim-verifier`, `apps/seed-host`, `apps/calibration`

### Import: signature-and-chain-forms-concretes
- **Upstream source:** [signature-and-chain-forms-concretes.md — Export: signature-and-chain-forms-concretes](./signature-and-chain-forms-concretes.md#export-signature-and-chain-forms-concretes)
- **Consumed by:** `apps/relayer/composition`, `apps/claim-verifier`, `apps/seed-host`, `apps/calibration`

### Import: kem-concretes
- **Upstream source:** [kem-concretes.md — Export: kem-concretes](./kem-concretes.md#export-kem-concretes)
- **Consumed by:** `apps/relayer/composition`, `apps/seed-host`, `apps/wasm-demo`, `apps/calibration`

### Import: envelope-concretes
- **Upstream source:** [envelope-concretes.md — Export: envelope-concretes](./envelope-concretes.md#export-envelope-concretes)
- **Consumed by:** `apps/relayer/composition`, `apps/seed-host`, `apps/wasm-demo`, `apps/calibration`

### Import: delivery-proof-concretes
- **Upstream source:** [delivery-proof-concretes.md — Export: delivery-proof-concretes](./delivery-proof-concretes.md#export-delivery-proof-concretes)
- **Consumed by:** `apps/relayer/composition`, `apps/seed-host`, `apps/calibration`

### Import: swarm-and-storage-adapters
- **Upstream source:** [swarm-and-storage-adapters.md — Export: swarm-and-storage-adapters](./swarm-and-storage-adapters.md#export-swarm-and-storage-adapters)
- **Consumed by:** `apps/relayer/composition`, `apps/claim-verifier`, `apps/seed-host`

### Import: platform-boundary-adapters
- **Upstream source:** [platform-boundary-adapters.md — Export: platform-boundary-adapters](./platform-boundary-adapters.md#export-platform-boundary-adapters)
- **Consumed by:** `apps/desktop`, `apps/cli`

### Import: host-lifecycle-keystore-and-firewall-adapters
- **Upstream source:** [host-lifecycle-keystore-and-firewall-adapters.md — Export: host-lifecycle-keystore-and-firewall-adapters](./host-lifecycle-keystore-and-firewall-adapters.md#export-host-lifecycle-keystore-and-firewall-adapters)
- **Consumed by:** `apps/desktop`, `apps/cli`

### Import: cas-package-ingest-and-redirect-adapters
- **Upstream source:** [cas-package-ingest-and-redirect-adapters.md — Export: cas-package-ingest-and-redirect-adapters](./cas-package-ingest-and-redirect-adapters.md#export-cas-package-ingest-and-redirect-adapters)
- **Consumed by:** `apps/claim-verifier`, `apps/seed-host`

### Import: core-custody-identity-and-sponsored-submission-adapters
- **Upstream source:** [core-custody-identity-and-sponsored-submission-adapters.md — Export: core-custody-identity-and-sponsored-submission-adapters](./core-custody-identity-and-sponsored-submission-adapters.md#export-core-custody-identity-and-sponsored-submission-adapters)
- **Consumed by:** `apps/desktop`, `apps/cli`, `apps/relayer/composition`, `apps/seed-host`, `apps/calibration`

### Import: onboarding-identity-and-resolution-stage-concretes
- **Upstream source:** [onboarding-identity-and-resolution-stage-concretes.md — Export: onboarding-identity-and-resolution-stage-concretes](./onboarding-identity-and-resolution-stage-concretes.md#export-onboarding-identity-and-resolution-stage-concretes)
- **Consumed by:** `apps/seed-host`, `apps/calibration`

### Import: chain-and-settlement-adapters
- **Upstream source:** [host-custody-and-submission-adapters.md — Export: chain-and-settlement-adapters](./host-custody-and-submission-adapters.md#export-chain-and-settlement-adapters)
- **Consumed by:** `apps/relayer/composition`, `apps/claim-verifier`, `apps/seed-host`, `apps/calibration`

### Import: host-cas-and-custody-adapters
- **Upstream source:** [host-custody-and-submission-adapters.md — Export: host-cas-and-custody-adapters](./host-custody-and-submission-adapters.md#export-host-cas-and-custody-adapters)
- **Consumed by:** `apps/desktop`, `apps/cli`, `apps/claim-verifier`, `apps/seed-host`

### Import: application-stage-concretes
- **Upstream source:** [host-custody-and-submission-adapters.md — Export: application-stage-concretes](./host-custody-and-submission-adapters.md#export-application-stage-concretes)
- **Consumed by:** `apps/seed-host`, `apps/wasm-demo`, `apps/calibration`

### Import: plan-orchestrator
- **Upstream source:** [workflows-and-composition.md — Export: plan-orchestrator](./workflows-and-composition.md#export-plan-orchestrator)
- **Consumed by:** `apps/desktop`, `apps/cli`, `apps/relayer/{error,composition,server}`, `apps/claim-verifier`, `apps/seed-host`, `apps/wasm-demo`, `apps/calibration`

### Import: settings-catalogue
- **Upstream source:** [workflows-and-composition.md — Export: settings-catalogue](./workflows-and-composition.md#export-settings-catalogue)
- **Consumed by:** `shells/vscode-extension`, `shells/npm-bootstrap`, `apps/desktop`, `apps/cli`

### Import: installer-and-daemon-roots
- **Upstream source:** [workflows-and-composition.md — Export: installer-and-daemon-roots](./workflows-and-composition.md#export-installer-and-daemon-roots)
- **Consumed by:** `shells/vscode-extension`, `shells/npm-bootstrap`, `apps/desktop`, `apps/cli`, `apps/calibration`

---

## Components

| Source unit / Composition-root cluster | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `shells/vscode-extension` | See [shells/vscode-extension ownership](#shellsvscode-extension-ownership) below | [settings-catalogue](#import-settings-catalogue), [installer-and-daemon-roots](#import-installer-and-daemon-roots) | SI-01, SI-16, SI-19, SI-20, IC-01, IC-04, IC-08, IC-10, IW-05, PR-12, SW-07, ST-01 to ST-08, RO-05, XA-04, NF-M13 primary VS Code onboarding and control shell |
| `shells/npm-bootstrap` | TypeScript composition root: `postinstall`-free `npx chaintorrent` CLI package (flat child node folders under `src/` with `[folder].ts` carrying `/** @module */` executable spec & implementation, runtime `unknown` guards, `[folder].fuzz.ts`, `npm audit`/`pnpm audit` `NF-M13`, and outer-boundary integration tests) invoking signed `apps/installer` | [settings-catalogue](#import-settings-catalogue), [installer-and-daemon-roots](#import-installer-and-daemon-roots) | SI-02, SI-19, SI-20, IC-01, NF-M13 single-command `npx chaintorrent` onboarding shell |
| `apps/desktop` | See [apps/desktop and apps/cli ownership](#appsdesktop-and-appscli-ownership) below | See [apps/desktop and apps/cli ownership](#appsdesktop-and-appscli-ownership) below | SI-16, SI-19, SI-20, IC-04, IC-08, IC-10, IW-05, PR-12, SW-07, ST-01 to ST-08, RO-05, XA-04, NF-R13 desktop control application and plan tests |
| `apps/cli` | See [apps/desktop and apps/cli ownership](#appsdesktop-and-appscli-ownership) below | See [apps/desktop and apps/cli ownership](#appsdesktop-and-appscli-ownership) below | SI-16, SI-19, SI-20, IC-04, IC-08, IC-10, IW-05, PR-12, SW-07, ST-01 to ST-08, RO-05, XA-04, NF-R13 scriptable CLI control surface and plan tests |
| `apps/relayer/settings` | Composition root: Phase (1) pre-parse JSON byte-ceiling & additive `v1` settings admission narrowing `serde_json::Value` on entry for listen address, `0-RTT`-rejecting `XA-11@v2` TLS 1.3 profile (`0x11ED`/`0x11EC`, `FIPS 203` §7.2 `ek`, pinned `ML-DSA-87`), checked-arithmetic `LC-10` global/per-identity budget & liability caps, `RO-01`/`RO-02`/`X33` guards, `NF-R13` drain deadline, Stage-1 `Base` member settings envelopes, & `fuzz/fuzz_targets/settings.rs` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [settlement-and-claim-ports](#import-settlement-and-claim-ports) | LC-10, LC-13@v3, RO-01@v3, RO-02@v2, XA-01, XA-11@v2, NF-R13, X33@v3 Stage-1 `Base` relayer configuration admission |
| `apps/relayer/error` | Composition root: uniquely owned secret-free `Send + Sync + 'static` `RelayerError` (zero vendor HTTP/TLS/alloy/redb types) preserving `ConfigurationRefusal`, `ServiceDeclarationRefusal`, `CompositionRefusal`, opaque `OrchestratorError`, `LC-10` budget refusals, `RO-02` nonzero/lock refusals, and HTTP/TLS intake refusals with deterministic HTTP status & JSON error mapping | `apps/relayer/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [settlement-and-claim-ports](#import-settlement-and-claim-ports), [plan-orchestrator](#import-plan-orchestrator) | LC-10, RO-01@v3, RO-02@v2, XA-04@v4, XA-11@v2 intact typed relayer error fidelity |
| `apps/relayer/budget_ledger` | Composition root: checked-arithmetic `LC-10` global per-window expenditure budgets, max sponsored liability caps, & per-identity window/intent-count limits persisted via `storage-port/call` and stamped via direct-return no-deadline `clock-port/call` (`XA-10@v3`), refusing nonzero purchases & `IntentActionKind::Lock`, enforcing `X33@v3` `IntentNonce` monotonicity, & serving `GET /cost` and `GET /budget` snapshots (zero lock guards across `.await`) | `apps/relayer/settings`, `apps/relayer/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [storage-port](#import-storage-port), [settlement-and-claim-ports](#import-settlement-and-claim-ports) | LC-10, LC-13@v3, RO-01@v3, RO-02@v2, XA-03@v2, XA-10@v3, X33@v3 checked-arithmetic sponsorship budget accounting |
| `apps/relayer/http_codec` | Composition root: pre-parse HTTP body byte-ceiling check (`XA-01`), closed 6-endpoint router (`POST /sponsor/{binding,device,requests,mint}`, `GET /{cost,budget}`) narrowing untrusted JSON into `SignedIntentProduct` & `StageIdempotencyKey` while refusing `IntentActionKind::Lock` and nonzero purchases (`RO-02@v2`), secret-free receipt/cost/budget/`XA-04@v4` error encoding, & `fuzz/fuzz_targets/http_codec.rs` | `apps/relayer/settings`, `apps/relayer/error`, `apps/relayer/budget_ledger`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [settlement-and-claim-ports](#import-settlement-and-claim-ports) | LC-10, LC-13@v3, RO-01@v3, RO-02@v2, XA-01, XA-04@v4, X33@v3 bounded relayer HTTP request/response framing |
| `apps/relayer/telemetry_collector` | Composition root: private-library instrumentation collector using its own time (never `clock-port`), timestamping adapter spans and outcome events with zero measured durations, rendering `SecretWrapper`/`SingleUseWrapper` solely via closed form descriptors (`CR-07`, `RO-03`), & exposing idempotent `flush()` invoked strictly last on `NF-R13` teardown | `apps/relayer/settings`, `apps/relayer/error`, [boundary-wrappers](#import-boundary-wrappers) | CR-07, RO-03, RO-04, RO-05@v2, NF-R13 private-library collector and last-flush teardown |
| `apps/relayer/composition` | See [apps/relayer/composition ownership](#appsrelayercomposition-ownership) below | See [apps/relayer/composition ownership](#appsrelayercomposition-ownership) below | IC-05, IC-09, SI-10, LC-10, LC-13@v3, RO-01@v3, RO-02@v2, XA-03@v2, XA-04@v4, XA-10@v3, XA-11@v2, NF-R13, X33@v3, AS-27 Stage-1 `Base` 5-phase startup, reverse-order teardown, & named plan tests |
| `apps/relayer/server` | See [apps/relayer/server ownership](#appsrelayerserver-ownership) below | See [apps/relayer/server ownership](#appsrelayerserver-ownership) below | LC-10, LC-13@v3, RO-01@v3, RO-02@v2, XA-03@v2, XA-04@v4, XA-11@v2, NF-R13, X33@v3, AS-27 Stage-1 `Base` `XA-11` TLS 1.3 driving relayer server |
| `apps/claim-verifier` | See [apps/claim-verifier ownership](#appsclaim-verifier-ownership) below | See [apps/claim-verifier ownership](#appsclaim-verifier-ownership) below | PC-03 to PC-07, XA-11, NF-R13, X33 claim-verifier service and plan tests |
| `apps/seed-host` | See [apps/seed-host ownership](#appsseed-host-ownership) below | See [apps/seed-host ownership](#appsseed-host-ownership) below | SW-08, FF-09, LI-01, XA-11, NF-R13 non-authoritative first-seeder, grantor, and static-site composition root |
| `apps/wasm-demo` | See [apps/wasm-demo ownership](#appswasm-demo-ownership) below | See [apps/wasm-demo ownership](#appswasm-demo-ownership) below | Zero-read-network browser WASM read-path demonstration over real concretes |
| `apps/calibration` | See [apps/calibration ownership](#appscalibration-ownership) below | See [apps/calibration ownership](#appscalibration-ownership) below | IC-05, IC-09, CD-07, IW-05, Q15, AS-17, AS-21 end-to-end adapter compatibility-matrix verification, empirical multi-plan & `Argon2id` calibration, and JSON release-evidence emission (`US-DEV-COMPAT-CALIBRATION`) |

#### shells/vscode-extension ownership

- TypeScript composition root: flat child node folders under `src/` (`[folder].ts` carrying `/** @module */` executable spec & implementation, `[folder].interface.test.ts`, `[folder].interface.ts`, `[folder].mock.ts`, `[folder].guard.test.ts`, `[folder].guard.ts`, `[folder].test.ts`, and coverage-guided `[folder].fuzz.ts` omitted from `exports`, explicit subpath `exports`, zero `index.ts`/`provides.ts` barrels, `npm audit`/`pnpm audit` `NF-M13`).
- Exposes `IC-08` 5-state health and W3C WCAG 2.2 AA & WCAG2ICT (`IC-10`, `SC 3.3.8`, high-contrast/CSP/`F6`, `1.1.1` monospace QR text alt, `role="alert"`/`role="status"`) UI invoking `apps/installer` and `ipc-port`, enforcing strictly zero-secret webviews (`X-UX-01`: never receives `holder_seed`, `publisher_derivation_seed`, or recovery passphrases, delegating `IW-05` custody/presence/native passphrase flows to `apps/daemon`; [root-custody-recovery-ux-conclusion.md](../../research/root-custody-recovery-ux-conclusion.md)).

#### apps/desktop and apps/cli ownership

- Upstream product & port imports: [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [filesystem-port](#import-filesystem-port), [storage-port](#import-storage-port), [seed-host-port](#import-seed-host-port), [platform-boundary-ports](#import-platform-boundary-ports), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports), [custody-and-identity-ports](#import-custody-and-identity-ports), and [settlement-and-claim-ports](#import-settlement-and-claim-ports).
- Upstream implementation & orchestrator imports: [primary-entropy-adapter](#import-primary-entropy-adapter), [process-and-custody-adapters](#import-process-and-custody-adapters), [platform-boundary-adapters](#import-platform-boundary-adapters), [host-lifecycle-keystore-and-firewall-adapters](#import-host-lifecycle-keystore-and-firewall-adapters), [core-custody-identity-and-sponsored-submission-adapters](#import-core-custody-identity-and-sponsored-submission-adapters), [host-cas-and-custody-adapters](#import-host-cas-and-custody-adapters), [plan-orchestrator](#import-plan-orchestrator), [settings-catalogue](#import-settings-catalogue), and [installer-and-daemon-roots](#import-installer-and-daemon-roots).
- `apps/desktop` (`Tauri 2` graphical composition root + zero-secret plain TypeScript flat-folder webview `[folder].ts` / `[folder].fuzz.ts`, `X-UX-01`, W3C WCAG 2.2 AA & WCAG2ICT `IC-10`/`SC 3.3.8` audited across Windows UIA/WebView2, macOS NSAccessibility/WKWebView, and Linux AT-SPI2/WebKitGTK) and `apps/cli` (`clap` scriptable CLI supporting `--identity=new|restore`, hidden-echo `/dev/tty`/`CONIN$` or non-bypassing `--passphrase-fd <N>` transmitted exclusively in `SecretWrapper`-framed local `ipc-port` messages `E-UX-05` with zero CLI/env secrets `X-UX-03`, and UTF-8 `C-KIT-COMPANION-SHEET` + `NO_COLOR` parity).
- Both surfaces expose identical `SI-19`/`SI-20` consent & `PCN-CACHE-ONLY-MODE` (zero recovery UX), `ST-01`–`ST-08` settings across all 6 `ST-02` store roots, `concrete-q17g-pairing-stage` pairing, device admission/revocation, `IW-04`/`IW-05` custody upgrade and `.ctrecovery.json` `v1` backup/restore/4-phase verification ([root-custody-recovery-ux-conclusion.md](../../research/root-custody-recovery-ux-conclusion.md)), seeding archive (`SW-07`), 5-state independence health (`IC-08`, `PR-12`), `RO-05`/`XA-04` intact two-arm diagnostics, repair (`SI-16`), and state-preserving uninstall with reverse-order drain-to-deadline teardown (`NF-R13`).

#### apps/relayer/composition ownership

- Local imports: `apps/relayer/settings`, `apps/relayer/error`, `apps/relayer/budget_ledger`, and `apps/relayer/telemetry_collector`.
- Upstream product & port imports: [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [clock-port](#import-clock-port), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [operator-escalation-port](#import-operator-escalation-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), [proof-port](#import-proof-port), [chain-port](#import-chain-port), [storage-port](#import-storage-port), and [settlement-and-claim-ports](#import-settlement-and-claim-ports).
- Upstream Stage-1 `Base` implementation & orchestrator imports: [primary-entropy-adapter](#import-primary-entropy-adapter), [primary-and-symmetric-cryptographic-concretes](#import-primary-and-symmetric-cryptographic-concretes), [process-and-custody-adapters](#import-process-and-custody-adapters), [signature-and-chain-forms-concretes](#import-signature-and-chain-forms-concretes), [kem-concretes](#import-kem-concretes), [envelope-concretes](#import-envelope-concretes), [delivery-proof-concretes](#import-delivery-proof-concretes), [swarm-and-storage-adapters](#import-swarm-and-storage-adapters), [core-custody-identity-and-sponsored-submission-adapters](#import-core-custody-identity-and-sponsored-submission-adapters) (`adapter-submission-paymaster`), [chain-and-settlement-adapters](#import-chain-and-settlement-adapters) (`adapter-chain-base`), and [plan-orchestrator](#import-plan-orchestrator) (zero `telemetry-capture` dependency).
- Executes Phases (1)–(4) startup (`plan_intake`, `declaration_graph` cycle check, member `settings` admissions, pre-fold read-only `adapter-chain-base/service_declaration` probes, `plan-orchestrator/fold` across `sponsor_binding`/`sponsor_device`/`sponsor_requests`/`sponsor_mint`, deepest-inner-first least-authority construction, and `telemetry_collector` initialization), reverse-order drain-to-deadline teardown flushing `telemetry_collector` last (`NF-R13`), and Stage-1 `Base` `ERC-4337` named plan tests over `plan-orchestrator`, real in-process concretes, and external-service `port_substitute`s (`AS-27`; Stage-2 `Chain_PQ` `LC07` widening via `adapter-submission-relayer`, `adapter-chain-pq`, and `concrete-chain-forms-pq` deferred to `Sponsored relayer Stage-2 Chain_PQ widening`).

#### apps/relayer/server ownership

- Local imports: `apps/relayer/settings`, `apps/relayer/error`, `apps/relayer/budget_ledger`, `apps/relayer/http_codec`, `apps/relayer/telemetry_collector`, and `apps/relayer/composition`.
- Upstream imports: [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [idempotency-store-port](#import-idempotency-store-port), [settlement-and-claim-ports](#import-settlement-and-claim-ports), and [plan-orchestrator](#import-plan-orchestrator).
- Phase (5) driving `0-RTT`-rejecting `XA-11@v2` `rustls` (`aws-lc-rs`, `tokio-rustls`, `hyper`) TLS 1.3 HTTP listener (`RFC 10024` `0x11ED`/`0x11EC`, `FIPS 203` §7.2 `ek`, pinned pure `ML-DSA-87`) serving the 6 closed endpoints via `http_codec`, `budget_ledger`, and `composition`'s folded Stage-1 `Base` plans over `plan-orchestrator/saga_runner`, driving background `plan-orchestrator/completer`, and stopping intake on shutdown ahead of `composition` teardown (invoked by thin `src/main.rs`).

#### apps/claim-verifier ownership

- Upstream product & port imports: [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [clock-port](#import-clock-port), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [operator-escalation-port](#import-operator-escalation-port), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [chain-port](#import-chain-port), [storage-port](#import-storage-port), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports), and [settlement-and-claim-ports](#import-settlement-and-claim-ports).
- Upstream implementation & orchestrator imports: [primary-entropy-adapter](#import-primary-entropy-adapter), [primary-and-symmetric-cryptographic-concretes](#import-primary-and-symmetric-cryptographic-concretes), [process-and-custody-adapters](#import-process-and-custody-adapters), [signature-and-chain-forms-concretes](#import-signature-and-chain-forms-concretes), [swarm-and-storage-adapters](#import-swarm-and-storage-adapters), [cas-package-ingest-and-redirect-adapters](#import-cas-package-ingest-and-redirect-adapters), [chain-and-settlement-adapters](#import-chain-and-settlement-adapters), [host-cas-and-custody-adapters](#import-host-cas-and-custody-adapters), and [plan-orchestrator](#import-plan-orchestrator).
- Rust service composition root (`0-RTT`-rejecting `XA-11` TLS 1.3, reverse-order drain-to-deadline teardown `NF-R13`): wires `publisher-proof-port` verification and additive-versioned `CT-CLAIM-VOUCHER-V1` (`concrete-signature-ml-dsa-87` `ctx = "chaintorrent.claim-voucher.v1"` + `Base` dual-signing, explicit `VoucherNonce` `X33`, revocable `VerifierKeys`) attestation plans through `plan-orchestrator` and proves them via named plan tests (`PC-03`–`PC-07`).

#### apps/seed-host ownership

- Upstream product, process & cryptographic port imports: [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [clock-port](#import-clock-port), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [operator-escalation-port](#import-operator-escalation-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), and [proof-port](#import-proof-port).
- Upstream ledger, swarm, host & stage port imports: [chain-port](#import-chain-port), [storage-port](#import-storage-port), [transport-port](#import-transport-port), [discovery-port](#import-discovery-port), [seed-host-port](#import-seed-host-port), [cipher-port](#import-cipher-port), [sidecar-stage-port](#import-sidecar-stage-port), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports), [custody-and-identity-ports](#import-custody-and-identity-ports), [settlement-and-claim-ports](#import-settlement-and-claim-ports), [consumption-and-delivery-stage-ports](#import-consumption-and-delivery-stage-ports), and [resolution-install-and-publish-stage-ports](#import-resolution-install-and-publish-stage-ports).
- Upstream cryptographic, process & swarm concrete/adapter imports: [primary-entropy-adapter](#import-primary-entropy-adapter), [primary-and-symmetric-cryptographic-concretes](#import-primary-and-symmetric-cryptographic-concretes), [process-and-custody-adapters](#import-process-and-custody-adapters), [signature-and-chain-forms-concretes](#import-signature-and-chain-forms-concretes), [kem-concretes](#import-kem-concretes), [envelope-concretes](#import-envelope-concretes), [delivery-proof-concretes](#import-delivery-proof-concretes), and [swarm-and-storage-adapters](#import-swarm-and-storage-adapters).
- Upstream CAS, chain, custody, stage & orchestrator imports: [cas-package-ingest-and-redirect-adapters](#import-cas-package-ingest-and-redirect-adapters), [core-custody-identity-and-sponsored-submission-adapters](#import-core-custody-identity-and-sponsored-submission-adapters), [onboarding-identity-and-resolution-stage-concretes](#import-onboarding-identity-and-resolution-stage-concretes), [chain-and-settlement-adapters](#import-chain-and-settlement-adapters), [host-cas-and-custody-adapters](#import-host-cas-and-custody-adapters), [application-stage-concretes](#import-application-stage-concretes), and [plan-orchestrator](#import-plan-orchestrator).
- Rust service composition root + static education `site` (`SW-08`, `LI-01`, `0-RTT`-rejecting `XA-11` TLS 1.3, reverse-order teardown `NF-R13`): non-authoritative persistent first seeder and credential-holding asset-scope grantor of the core package closure (`FF-09`) with **zero client dependency (`SW-08`)**.

#### apps/wasm-demo ownership

- Upstream product & port imports: [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [clock-port](#import-clock-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), [chain-port](#import-chain-port), [cipher-port](#import-cipher-port), [sidecar-stage-port](#import-sidecar-stage-port), and [consumption-and-delivery-stage-ports](#import-consumption-and-delivery-stage-ports).
- Upstream implementation & orchestrator imports: [primary-entropy-adapter](#import-primary-entropy-adapter), [primary-and-symmetric-cryptographic-concretes](#import-primary-and-symmetric-cryptographic-concretes), [kem-concretes](#import-kem-concretes), [envelope-concretes](#import-envelope-concretes), [application-stage-concretes](#import-application-stage-concretes), and [plan-orchestrator](#import-plan-orchestrator).
- Rust `wasm-bindgen` browser read-path composition root executing real `CT-MERKLE-512-4K-V1` / `BLAKE3` verification, `KMAC256` sidecar unwrap, `c12_mp_{cat5,cat3}` / `bb1` decapsulation, and `AES-256-CTR` decryption over a bundled sample deployment with **zero read-path network, chain, or swarm access**.

#### apps/calibration ownership

- Upstream product, process & cryptographic port imports: [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [clock-port](#import-clock-port), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), and [proof-port](#import-proof-port).
- Upstream ledger, cipher, custody, settlement & stage port imports: [chain-port](#import-chain-port), [cipher-port](#import-cipher-port), [sidecar-stage-port](#import-sidecar-stage-port), [custody-and-identity-ports](#import-custody-and-identity-ports), [settlement-and-claim-ports](#import-settlement-and-claim-ports), [consumption-and-delivery-stage-ports](#import-consumption-and-delivery-stage-ports), and [resolution-install-and-publish-stage-ports](#import-resolution-install-and-publish-stage-ports).
- Upstream crypto & custody implementation imports: [primary-entropy-adapter](#import-primary-entropy-adapter), [primary-and-symmetric-cryptographic-concretes](#import-primary-and-symmetric-cryptographic-concretes), [process-and-custody-adapters](#import-process-and-custody-adapters), [signature-and-chain-forms-concretes](#import-signature-and-chain-forms-concretes), [kem-concretes](#import-kem-concretes), [envelope-concretes](#import-envelope-concretes), [delivery-proof-concretes](#import-delivery-proof-concretes), and [core-custody-identity-and-sponsored-submission-adapters](#import-core-custody-identity-and-sponsored-submission-adapters).
- Upstream chain, stage & orchestrator imports: [onboarding-identity-and-resolution-stage-concretes](#import-onboarding-identity-and-resolution-stage-concretes), [chain-and-settlement-adapters](#import-chain-and-settlement-adapters), [application-stage-concretes](#import-application-stage-concretes), [plan-orchestrator](#import-plan-orchestrator), and [installer-and-daemon-roots](#import-installer-and-daemon-roots).
- Thin, unshipped developer-only driving composition root (`apps/calibration`, `publish = false`, excluded from end-user `cargo-dist` and Tauri installers, closing `US-DEV-COMPAT-CALIBRATION`), placed strictly downstream of every application family port, concrete, adapter, and named plan it drives, owning zero parallel transforms and zero application transform requirements ([placement.md](../../agents/standards/structure/boundaries/placement.md), [refine.md](../../agents/process/roles/planning/refine.md)).
- Sweeps selectable `(chain, chain-forms, contracts, kem, envelope, proof, signature, hashing, kdf, cipher)` combinations end-to-end across classical (`Base` Sepolia) and post-quantum (`C12-MP` + `MlweEnvelope` + `Lnp22Ve` and `Chain_PQ` `0x03`/`0x06`/`0x08`–`0x0E`/conjunctive `0x10`–`0x19` + `CT-JMT-512` 3D vector-fee benchmarks `Q15`) selections through `plan-orchestrator`, predetermines the adapter compatibility matrix (`IC-09`, failing closed on incompatible combinations `IC-05`/`AS-17`), calibrates cross-host `Argon2id` recovery KDF latency (`IW-05`, `I-KDF-AND-ENTROPY`, `64 MiB`/`19 MiB`/`256 MiB` presets), reads adapter instrumentation timestamps, byte sizes, and live gas/CPU, confirms piece-group defaults (`16 KiB` classical; `4 MiB` post-quantum), and writes deterministic JSON calibration release evidence (`CD-07`, `Q15`, `AS-21`).

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_ports["Upstream Shared Products & Family Ports (foundation, process/custody, crypto, ledger/swarm, host/stage)"]
        u_impls["Upstream Concrete & Adapter Packages (cryptographic/process, swarm/storage, host/custody/settlement/stage)"]
        u_orch["workflows-and-composition.md (plan-orchestrator, settings-catalogue, installer-and-daemon-roots)"]
    end

    subgraph user_shells["Onboarding Shells & Control Surfaces"]
        direction TB
        sh_vsc["shells/vscode-extension (TypeScript)"]
        sh_npm["shells/npm-bootstrap (TypeScript)"]
        app_desk["apps/desktop (Tauri 2)"]
        app_cli["apps/cli (clap)"]
    end

    subgraph relayer_root["apps/relayer (Refined Stage-1 Base ERC-4337 Composition Root)"]
        direction TB
        rel_set["apps/relayer/settings (+ fuzz)"]
        rel_err["apps/relayer/error"]
        rel_bud["apps/relayer/budget_ledger"]
        rel_http["apps/relayer/http_codec (+ fuzz)"]
        rel_tel["apps/relayer/telemetry_collector"]
        rel_comp["apps/relayer/composition (+ plan tests)"]
        rel_srv["apps/relayer/server (XA-11 TLS 1.3)"]
        rel_set --> rel_err
        rel_err --> rel_bud
        rel_bud --> rel_http
        rel_err --> rel_tel
        rel_bud --> rel_comp
        rel_tel --> rel_comp
        rel_http --> rel_srv
        rel_comp --> rel_srv
    end

    subgraph svc_roots["Remaining Off-Read-Path Services & Browser Read-Path Demo"]
        direction TB
        app_clm["apps/claim-verifier (XA-11 TLS 1.3 vouchers)"]
        app_seed["apps/seed-host (+ static site)"]
        app_wasm["apps/wasm-demo (wasm-bindgen)"]
    end

    subgraph dev_roots["Unshipped Compatibility & Calibration Composition Root"]
        direction TB
        app_cal["apps/calibration (publish = false; US-DEV-COMPAT-CALIBRATION; IC-09, CD-07, Q15, AS-21)"]
    end

    u_orch --> user_shells
    u_ports --> app_desk
    u_ports --> app_cli
    u_impls --> app_desk
    u_impls --> app_cli
    u_ports --> relayer_root
    u_impls --> rel_comp
    u_orch --> relayer_root
    u_ports --> svc_roots
    u_impls --> svc_roots
    u_orch --> svc_roots
    u_ports --> dev_roots
    u_impls --> dev_roots
    u_orch --> dev_roots
```

---

## Outbound Peer Connections

None (terminal subgroup).

---

## Threshold Splits

- **Cluster split threshold:** Under `refine`, each composition-root cluster expands in place into flat `<package>/<folder>` source-unit rows (one primary function per node folder and `< 600` lines per file per [standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md) and [file-length.md](../../agents/process/proof/file-length.md); any folder serving multiple concerns splits into two leaf-to-entry folders).
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Whenever `refine` pushes this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges, split along atomic composition-root seams into `onboarding-shells-and-control-surfaces.md` (`shells/{vscode-extension,npm-bootstrap}`, `apps/{desktop,cli}`), `off-read-path-services-and-wasm-demo.md` (`apps/{relayer,claim-verifier,seed-host,wasm-demo}`, `site`), and `calibration-runner.md` (`apps/calibration`).
