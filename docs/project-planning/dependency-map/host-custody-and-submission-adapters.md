# Dependency Subgroup: Host, Local Serving, Custody, Identity & Submission Adapters

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** All remaining `adapters/*` families for local host lifecycle/IPC/telemetry, plaintext CAS/package serving/ingest, key custody/wallet/identity, and payment/submission/publisher-proof/claim-verifier, each kept atomic in one subgroup (Rule A) at **epic / milestone** family-cluster resolution ahead of re-mapping to source-file tickets. Placing these adapter families together upstream of `crates/workflows` and `apps/*` services eliminates every two-way edge between daemon workflows, installer shells, and the relayer/claim-verifier services (Rule B).

---

## Inbound Peer Connections

### Import: hashing/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: hashing/factory](./foundation-and-core-primitives.md#export-hashingfactory)
- **Consumed by:** `adapters/cas`, `adapters/package-host`, `adapters/ingest`

### Import: encoding/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: encoding/factory](./foundation-and-core-primitives.md#export-encodingfactory)
- **Consumed by:** `adapters/telemetry`, `adapters/ipc`, `adapters/cas`, `adapters/package-host`, `adapters/custody`, `adapters/submission`, `adapters/claim-verifier`

### Import: kdf/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: kdf/factory](./foundation-and-core-primitives.md#export-kdffactory)
- **Consumed by:** `adapters/custody` (`holder_seed`, `device_key`)

### Import: signature/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: signature/factory](./foundation-and-core-primitives.md#export-signaturefactory)
- **Consumed by:** `adapters/custody`, `adapters/wallet`, `adapters/identity`, `adapters/submission`, `adapters/claim-verifier`

### Import: envelope/factory
- **Upstream source:** [cryptographic-delivery-families.md — Export: envelope/factory](./cryptographic-delivery-families.md#export-envelopefactory)
- **Consumed by:** `adapters/custody`

### Import: chain-forms/factory
- **Upstream source:** [cryptographic-delivery-families.md — Export: chain-forms/factory](./cryptographic-delivery-families.md#export-chain-formsfactory)
- **Consumed by:** `adapters/submission`, `adapters/identity`

### Import: domain-model
- **Upstream source:** [cryptographic-delivery-families.md — Export: domain-model](./cryptographic-delivery-families.md#export-domain-model)
- **Consumed by:** All host, custody, package, and submission adapter families

### Import: chain/factory
- **Upstream source:** [chain-client-family.md — Export: chain/factory](./chain-client-family.md#export-chainfactory)
- **Consumed by:** `adapters/custody` (`upgrade` chain verification), `adapters/identity`, `adapters/payment`, `adapters/submission`

### Import: contracts/evm/registry-and-entitlements
- **Upstream source:** [contract-suites.md — Export: contracts/evm/registry-and-entitlements](./contract-suites.md#export-contractsevmregistry-and-entitlements)
- **Consumed by:** `adapters/submission`, `adapters/payment`, `adapters/identity`, `adapters/claim-verifier`

### Import: storage/factory
- **Upstream source:** [swarm-and-storage-adapters.md — Export: storage/factory](./swarm-and-storage-adapters.md#export-storagefactory)
- **Consumed by:** `adapters/telemetry` (`local_metrics`), `adapters/cas` (`filesystem` index)

---

## Components

| Family cluster | Owns (concretes, settings admissions, family functions, and factory) | Depends on | Proves |
| --- | --- | --- | --- |
| `adapters/telemetry` | `telemetry/local_metrics` over `storage/factory` (authoring exporter interface, declaration, mock; creating crate), `telemetry/tracing` (per-request correlation ids), `telemetry/opentelemetry`, settings admissions where settable, lookup/selection/composition admissions, and `telemetry/factory` | [domain-model](#import-domain-model), [storage/factory](#import-storagefactory), [encoding/factory](#import-encodingfactory) | RO-03 to RO-08 secret-free metrics and correlated tracing |
| `adapters/platform-paths` | `platform-paths/linux` (authoring application-directory interface; creating crate), `macos`, `windows`, settings admissions where settable, lookup/selection/composition admissions, and `platform-paths/factory` | [domain-model](#import-domain-model) | Store-root platform defaults across Linux, macOS, and Windows |
| `adapters/ipc` | Family-owned `ipc/framing` and `ipc/principals` (creating crate), `ipc/unix_socket` (authoring IPC transport interface), `ipc/named_pipe`, `ipc/server` (control-principal and local-presence rules), settings admissions, lookup/selection/composition admissions, and `ipc/factory` | [domain-model](#import-domain-model), [encoding/factory](#import-encodingfactory) | XA-02 authenticated local IPC and principal rules |
| `adapters/lifecycle` | Family-owned `lifecycle/lock` (single-instance lock; creating crate), `systemd` (authoring service-lifecycle interface), `launchd`, `windows_service`, `scheduled_task`, settings admissions, lookup/selection/composition admissions over declared platform identifiers, and `lifecycle/factory` | `adapters/platform-paths`, [domain-model](#import-domain-model) | SI-04 to SI-07 single-instance lock and OS service lifecycle |
| `adapters/artifact-verifier` | `artifact-verifier/sigstore` (authoring signed-artifact verification interface; creating crate), `authenticode`, `apple_notarization`, settings admissions, lookup/selection/composition admissions, and `artifact-verifier/factory` | [domain-model](#import-domain-model) | IC-02, IC-03, IC-06 pre-execution artifact signature verification |
| `adapters/redirect` | `redirect/npm` (authoring detect, redirect, back-up, and restore interface; creating crate), settings admission where settable, lookup/selection/composition admissions, and `redirect/factory` | `adapters/platform-paths`, [domain-model](#import-domain-model) | ST-02 reversible package-manager registry redirect |
| `adapters/cas` | `cas/filesystem`: verified atomic tarball CAS (extracted per project with nothing linking into store), quota, pinning, eviction, `storage`-backed index, settings admission, lookup/selection/composition admissions, and `cas/factory` | `adapters/platform-paths`, `adapters/telemetry`, [storage/factory](#import-storagefactory), [hashing/factory](#import-hashingfactory), [encoding/factory](#import-encodingfactory) | PR-04 to PR-06 verified atomic plaintext CAS |
| `adapters/package-host` | See [adapters/package-host ownership](#adapterspackage-host-ownership) below | `adapters/cas`, [hashing/factory](#import-hashingfactory), [encoding/factory](#import-encodingfactory) | PR-01, PR-02, PR-09 local npm registry protocol and evidence-checked alias lookup |
| `adapters/ingest` | `ingest/npm`: upstream tarball fetch with attestation validation or recorded absence, writing alias entry beside root with signed statement/absence (never inspecting payload bytes), `IIngestSourceAdapter` sharing `package-host`'s namespace identifier, settings/family admissions, and `ingest/factory` | `adapters/package-host`, [hashing/factory](#import-hashingfactory) | FF-01 upstream ingest and attestation preservation |
| `adapters/custody` | Family-owned `custody/holder_seed` (control + envelope branches; creating crate) and `custody/device_key`, `custody/local_keystore` over `keyring` (version-headed blobs, authoring `IKeyCustodyAdapter`, custody-role identifiers, mock), `custody/upgrade` (chain-verified in-place concrete migration), settings/family admissions, and `custody/factory` | [domain-model](#import-domain-model), [kdf/factory](#import-kdffactory), [envelope/factory](#import-envelopefactory), [signature/factory](#import-signaturefactory), [chain/factory](#import-chainfactory), [encoding/factory](#import-encodingfactory) | IW-02, IW-04, IW-05 `holder_seed` and credential custody |
| `adapters/wallet` | `wallet/eip1193` (authoring signing-only external wallet interface; creating crate), `wallet/walletconnect`, settings admissions, lookup/selection/composition admissions, and `wallet/factory` | [domain-model](#import-domain-model), [signature/factory](#import-signaturefactory) | IW-07 signing-only external wallet boundary |
| `adapters/identity` | `identity/publisher_authority` (authoring `IIdentityAdapter` and binding schema; creating crate), `identity/escrow`, settings admissions, lookup/selection/composition admissions, and `identity/factory` | [domain-model](#import-domain-model), [signature/factory](#import-signaturefactory), [chain-forms/factory](#import-chain-formsfactory), [chain/factory](#import-chainfactory), [contracts/evm/registry-and-entitlements](#import-contractsevmregistry-and-entitlements) | IW-01, IW-03, PC-01, PC-02 publisher and escrow identity adapters |
| `adapters/payment` | `payment/native` (authoring `IPaymentAssetAdapter`, payment-asset identifier, settled-asset declaration, mock; creating crate), settings/family admissions, and `payment/factory` | [domain-model](#import-domain-model), [chain/factory](#import-chainfactory), [contracts/evm/registry-and-entitlements](#import-contractsevmregistry-and-entitlements) | LC-05, LC-10, RO-02 payment-asset seam |
| `adapters/submission` | See [adapters/submission ownership](#adapterssubmission-ownership) below | [chain/factory](#import-chainfactory), [chain-forms/factory](#import-chain-formsfactory), [signature/factory](#import-signaturefactory), [encoding/factory](#import-encodingfactory), [contracts/evm/registry-and-entitlements](#import-contractsevmregistry-and-entitlements) | LC-13, RO-01 signed-intent submission across self-funded, paymaster, and relayer paths |
| `adapters/publisher-proof` | `publisher-proof/provenance` (authoring `IPublisherProofAdapter`; creating crate), `publisher-proof/maintainer_oauth`, settings admissions, lookup/selection/composition admissions over declared proof-class identifiers, and `publisher-proof/factory` | `adapters/ingest`, `adapters/identity` | PC-01 to PC-03 publisher authority proof classes |
| `adapters/claim-verifier` | `claim-verifier/attestor` (authoring `IClaimVerifierAdapter`, voucher types, declaration naming voucher signature-scheme id; creating crate), settings/family admissions, and `claim-verifier/factory` | `adapters/publisher-proof`, [signature/factory](#import-signaturefactory), [encoding/factory](#import-encodingfactory), [contracts/evm/registry-and-entitlements](#import-contractsevmregistry-and-entitlements) | PC-04 to PC-07 claim-voucher client surface |

#### adapters/package-host ownership

- `package-host/npm`: serves npm registry protocol locally with canonical tarball URLs and zero metadata store; authors npm name type, `IPackageHostAdapter` with namespace identifier, evidence-checked name-to-root alias lookup (signed statement checked against lockfile `integrity`/source or unsigned entry decrypted and compared; fails closed without evidence naming competing roots, `PR-02`), and packument assembly from alias records, decrypted `package.json`, and signed statements (`PR-09`).

#### adapters/submission ownership

- Complete `adapters/submission` family kept atomic (Rule A): `submission/self_funded` (authoring signed-intent submission interface and declaration; creating crate), `submission/paymaster`, and `submission/relayer` (authoring relayer request/response types as their first consumer while depending on zero modules of `apps/relayer`, since `apps/relayer` depends on `adapters/submission`), settings admissions, lookup/selection/composition admissions, and `submission/factory`.

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_found["foundation-and-core-primitives.md (hashing, encoding, kdf, signature)"]
        u_crypto["cryptographic-delivery-families.md (envelope, chain-forms, Domain model)"]
        u_chain["chain-client-family.md (chain/factory)"]
        u_contracts["contract-suites.md (registry & entitlement contracts)"]
        u_swarm["swarm-and-storage-adapters.md (storage/factory)"]
    end

    subgraph host_grp["Host, IPC & Installer Adapters"]
        direction TB
        f_paths["adapters/platform-paths"]
        f_tel["adapters/telemetry"]
        f_ipc["adapters/ipc"]
        f_life["adapters/lifecycle"]
        f_art["adapters/artifact-verifier"]
        f_red["adapters/redirect"]
        f_paths --> f_life
        f_paths --> f_red
    end

    subgraph pkg_grp["CAS, Package Host & Ingest Adapters"]
        direction TB
        f_cas["adapters/cas"]
        f_pkg["adapters/package-host"]
        f_ing["adapters/ingest"]
        f_paths --> f_cas
        f_tel --> f_cas
        f_cas --> f_pkg --> f_ing
    end

    subgraph cust_sub_grp["Custody, Identity, Payment, Submission & Claim Adapters"]
        direction TB
        f_cust["adapters/custody"]
        f_wal["adapters/wallet"]
        f_id["adapters/identity"]
        f_pay["adapters/payment"]
        f_sub["adapters/submission"]
        f_pubp["adapters/publisher-proof"]
        f_clm["adapters/claim-verifier"]
        f_ing --> f_pubp
        f_id --> f_pubp --> f_clm
    end

    u_crypto --> f_paths
    u_swarm --> f_tel
    u_found --> f_ipc
    u_swarm --> f_cas
    u_found --> f_cust
    u_crypto --> f_cust
    u_chain --> f_cust
    u_chain --> f_id
    u_contracts --> f_pay
    u_contracts --> f_sub

    subgraph downstream["Downstream Peer Consumers"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    f_life --> d_wf
    f_art --> d_wf
    f_red --> d_wf
    f_ipc --> d_wf
    f_ing --> d_wf
    f_cust --> d_wf
    f_pay --> d_wf
    f_sub --> d_wf
    f_clm --> d_wf
    f_tel --> d_shells
    f_cust --> d_shells
    f_sub --> d_shells
```

---

## Outbound Peer Connections

### Export: host-and-ipc-families
- **Producers:** `adapters/telemetry`, `adapters/platform-paths`, `adapters/ipc`, `adapters/lifecycle`, `adapters/artifact-verifier`, `adapters/redirect`
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: host-and-ipc-families](./workflows-and-composition.md#import-host-and-ipc-families)
  - [shells-services-and-release.md — Import: host-and-ipc-families](./shells-services-and-release.md#import-host-and-ipc-families)

### Export: cas-package-and-ingest-families
- **Producers:** `adapters/cas`, `adapters/package-host`, `adapters/ingest`
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: cas-package-and-ingest-families](./workflows-and-composition.md#import-cas-package-and-ingest-families)

### Export: custody-wallet-and-identity-families
- **Producers:** `adapters/custody`, `adapters/wallet`, `adapters/identity`
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: custody-wallet-and-identity-families](./workflows-and-composition.md#import-custody-wallet-and-identity-families)
  - [shells-services-and-release.md — Import: custody-wallet-and-identity-families](./shells-services-and-release.md#import-custody-wallet-and-identity-families)

### Export: payment-and-submission-families
- **Producers:** `adapters/payment`, `adapters/submission`
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: payment-and-submission-families](./workflows-and-composition.md#import-payment-and-submission-families)
  - [shells-services-and-release.md — Import: payment-and-submission-families](./shells-services-and-release.md#import-payment-and-submission-families)

### Export: publisher-and-claim-families
- **Producers:** `adapters/publisher-proof`, `adapters/claim-verifier`
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: publisher-and-claim-families](./workflows-and-composition.md#import-publisher-and-claim-families)
