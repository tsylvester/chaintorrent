# Dependency Subgroup: Host, Local Serving, Custody, Identity & Submission Adapters

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** All remaining `adapters/*` families for local host lifecycle/`XA-02` IPC/telemetry, `CT-MERKLE-512-4K-V1` plaintext CAS/package serving/ingest, key custody (`Q17g` pairing)/wallet/identity (`W3C CID`/`AKP` DID), and payment/submission/publisher-proof/claim-verifier (`CT-CLAIM-VOUCHER-V1`), each kept atomic in one subgroup (`Rule A`) at **family-cluster** resolution (16 families) ahead of refinement to source units. Placing these adapter families upstream of `crates/workflows` and `apps/*` services eliminates every two-way edge between daemon workflows, installer shells, and the relayer/claim-verifier services (`Rule B`).

---

## Inbound Peer Connections

### Import: random/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: random/factory](./foundation-and-core-primitives.md#export-randomfactory)
- **Consumed by:** `adapters/custody` (`Q17g` hedged `ML-KEM-1024` coin `m` & custody draws)

### Import: hashing/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: hashing/factory](./foundation-and-core-primitives.md#export-hashingfactory)
- **Consumed by:** `adapters/cas`, `adapters/package-host`, `adapters/ingest`, `adapters/identity` (`bytes64` JCS `DID Document` anchor), `adapters/claim-verifier` (`bytes64` `claim_set_root`)

### Import: encoding/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: encoding/factory](./foundation-and-core-primitives.md#export-encodingfactory)
- **Consumed by:** `adapters/telemetry`, `adapters/ipc`, `adapters/cas`, `adapters/package-host`, `adapters/custody`, `adapters/submission`, `adapters/claim-verifier`

### Import: kdf/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: kdf/factory](./foundation-and-core-primitives.md#export-kdffactory)
- **Consumed by:** `adapters/custody` (Option H1 `KMAC256` `holder_seed` & publisher hierarchies)

### Import: signature/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: signature/factory](./foundation-and-core-primitives.md#export-signaturefactory)
- **Consumed by:** `adapters/custody`, `adapters/wallet`, `adapters/identity`, `adapters/submission`, `adapters/claim-verifier`

### Import: envelope/factory
- **Upstream source:** [cryptographic-delivery-families.md — Export: envelope/factory](./cryptographic-delivery-families.md#export-envelopefactory)
- **Consumed by:** `adapters/custody` (`mlwe_envelope`, `pairing_elgamal`, and `ml_kem_pairwise` for `Q17g` reader pairing)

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

### Import: contracts/pq/suite-and-migration
- **Upstream source:** [contract-suites.md — Export: contracts/pq/suite-and-migration](./contract-suites.md#export-contractspqsuite-and-migration)
- **Consumed by:** `adapters/submission`, `adapters/payment`, `adapters/identity`, `adapters/claim-verifier`

### Import: storage/factory
- **Upstream source:** [swarm-and-storage-adapters.md — Export: storage/factory](./swarm-and-storage-adapters.md#export-storagefactory)
- **Consumed by:** `adapters/telemetry` (`local_metrics`), `adapters/cas` (`filesystem` index)

---

## Components

| Family cluster | Owns (concretes, settings admissions, family functions, and factory) | Depends on | Proves |
| --- | --- | --- | --- |
| `adapters/telemetry` | `telemetry/local_metrics` over `storage/factory` (authoring exporter interface, declaration, mock; creating crate), `telemetry/tracing` (per-request correlation ids), `telemetry/opentelemetry` (over `XA-11` `rustls` TLS 1.3), admissions, and `telemetry/factory` | [domain-model](#import-domain-model), [storage/factory](#import-storagefactory), [encoding/factory](#import-encodingfactory) | RO-03 to RO-08 secret-free metrics and correlated tracing |
| `adapters/platform-paths` | `platform-paths/linux` (authoring application-directory interface; creating crate), `macos`, `windows`, admissions, and `platform-paths/factory` | [domain-model](#import-domain-model) | Store-root platform defaults across Linux, macOS, and Windows |
| `adapters/ipc` | Family-owned `ipc/framing` and `ipc/principals` (creating crate), `ipc/unix_socket` (authoring IPC transport interface), `ipc/named_pipe`, `ipc/server` (control-principal checks & interactive `XA-02` daemon-owned local-presence nonce confirmation, `XA-09`), admissions, and `ipc/factory` | [domain-model](#import-domain-model), [encoding/factory](#import-encodingfactory) | XA-02, XA-09 authenticated local IPC and interactive local presence |
| `adapters/lifecycle` | Family-owned `lifecycle/lock` (single-instance lock; creating crate), `systemd` (authoring service-lifecycle interface), `launchd`, `windows_service`, `scheduled_task`, admissions over declared platform identifiers, and `lifecycle/factory` | `adapters/platform-paths`, [domain-model](#import-domain-model) | SI-04 to SI-07, IC-03 single-instance lock and OS service lifecycle |
| `adapters/artifact-verifier` | `artifact-verifier/sigstore` (authoring signed-artifact verification interface; creating crate), `authenticode`, `apple_notarization`, admissions (`XA-08`, `S30`), and `artifact-verifier/factory` | [domain-model](#import-domain-model) | SI-04, IC-02, XA-08 pre-execution artifact signature verification |
| `adapters/redirect` | `redirect/npm` (authoring detect, redirect, backup, and restore interface; creating crate), settings/family admissions, and `redirect/factory` | `adapters/platform-paths`, [domain-model](#import-domain-model) | SI-07, IC-06 reversible package-manager registry redirect |
| `adapters/cas` | `cas/filesystem`: atomic temp-then-rename tarball CAS keyed universally by 64-byte `CT-MERKLE-512-4K-V1` `asset_root` (Option C1, extracted per project with zero symlinks into store), quota, pinning, eviction, `storage`-backed index, admissions, and `cas/factory` | `adapters/platform-paths`, `adapters/telemetry`, [storage/factory](#import-storagefactory), [hashing/factory](#import-hashingfactory), [encoding/factory](#import-encodingfactory) | PR-04 to PR-06 verified atomic 64-byte `CT-MERKLE-512-4K-V1` plaintext CAS |
| `adapters/package-host` | See [adapters/package-host ownership](#adapterspackage-host-ownership) below | `adapters/cas`, [hashing/factory](#import-hashingfactory), [encoding/factory](#import-encodingfactory) | PR-01, PR-02, PR-09 local npm registry protocol and evidence-checked alias lookup |
| `adapters/ingest` | `ingest/npm`: as-is tarball fetch with `ECDSA P-256` release attestation validation (`p256`/`p384`, `LC08`, `S30`) or recorded absence, appending alias entry beside 64-byte `CT-MERKLE-512-4K-V1` `asset_root`, `IIngestSourceAdapter` sharing `package-host`'s namespace id, admissions, and `ingest/factory` | `adapters/package-host`, [hashing/factory](#import-hashingfactory) | FF-01, `LC08` upstream ingest and attestation preservation |
| `adapters/custody` | `custody/holder_seed` (`root`-only Option H1 `KMAC256` control + envelope branches; creating crate), `custody/device_key` (`ML-DSA-87`), `custody/pairing_q17g` (`Q17g` commit-then-reveal `ML-KEM-1024` `0x0042`/`0x0051` + `aes-gcm` `envelope_secrets` wrap, §7.2 `ek` check, hedged coin `m` `X33`, immediate `dk_pair` erasure), `custody/local_keystore` over `keyring` 4.2.0 (holding `issuance secrets` with `R_Z` erased, never decrypted credentials), `custody/upgrade`, admissions, and `custody/factory` | [domain-model](#import-domain-model), [random/factory](#import-randomfactory), [kdf/factory](#import-kdffactory), [envelope/factory](#import-envelopefactory), [signature/factory](#import-signaturefactory), [chain/factory](#import-chainfactory), [encoding/factory](#import-encodingfactory) | IW-02, IW-04, IW-05, `X33` `root`-confined `holder_seed`, `Q17g` pairing, and custody |
| `adapters/wallet` | `wallet/eip1193` (`Frame` evaluated first on desktop; authoring signing-only external wallet interface; creating crate), `wallet/walletconnect` (`eip155` EIP-712 on `Base` and `CAIP-2`/`CAIP-10` `chainpq:<chain_id>` `ct_signIntent` `ML-DSA-87` on `Chain_PQ`, `BS32`), admissions, and `wallet/factory` | [domain-model](#import-domain-model), [signature/factory](#import-signaturefactory) | IW-07 signing-only external wallet boundary across `Base` & `Chain_PQ` (never envelope or issuance secrets) |
| `adapters/identity` | `identity/publisher_authority` (authoring `IIdentityAdapter`, `(scheme_id: uint16, key_commitment: bytes64)` + Day-1 `pq_key_commitment`, and `W3C CID v1.0` `RFC 9964` `AKP` `SHA-512` thumbprint + `ChainTorrentModuleLweEnvelopeKey2026` over `serde_json_canonicalizer` JCS `bytes64` DID schema; creating crate), `identity/escrow`, admissions, and `identity/factory` | [domain-model](#import-domain-model), [hashing/factory](#import-hashingfactory), [signature/factory](#import-signaturefactory), [chain-forms/factory](#import-chain-formsfactory), [chain/factory](#import-chainfactory), [contracts/evm/registry-and-entitlements](#import-contractsevmregistry-and-entitlements), [contracts/pq/suite-and-migration](#import-contractspqsuite-and-migration) | IW-01, IW-03, PC-01, PC-02, `S42` publisher/escrow identity and `W3C CID`/`AKP` DID |
| `adapters/payment` | `payment/native` (`Base` dogfood & Era-2 `Chain_PQ`; authoring `IPaymentAssetAdapter`, `CAIP-19`-mapped `bytes64` `payment_asset_id`, settled-asset declaration, mock; creating crate), `payment/contract_asset` (tokenless Era-1 `Chain_PQ` publisher-named `token_xyz` fungible token contracts, reserving `IExternalEscrowVerifier` and keeping cross-currency conversion in the deferred Cross-Chain Forex Payment Translator workstream, `BS28`), admissions, and `payment/factory` | [domain-model](#import-domain-model), [chain/factory](#import-chainfactory), [contracts/evm/registry-and-entitlements](#import-contractsevmregistry-and-entitlements), [contracts/pq/suite-and-migration](#import-contractspqsuite-and-migration) | LC-05, LC-10, RO-02 publisher-named payment-asset seam across `Base` & `Chain_PQ` |
| `adapters/submission` | See [adapters/submission ownership](#adapterssubmission-ownership) below | [chain/factory](#import-chainfactory), [chain-forms/factory](#import-chain-formsfactory), [signature/factory](#import-signaturefactory), [encoding/factory](#import-encodingfactory), [contracts/evm/registry-and-entitlements](#import-contractsevmregistry-and-entitlements), [contracts/pq/suite-and-migration](#import-contractspqsuite-and-migration) | LC-13, RO-01, XA-11, `X33` explicit-nonce signed-intent submission |
| `adapters/publisher-proof` | `publisher-proof/provenance` (Sigstore + GitHub OAuth; authoring `IPublisherProofAdapter`; creating crate), `publisher-proof/maintainer_oauth`, admissions over strength-ordered proof-class identifiers, and `publisher-proof/factory` | `adapters/ingest`, `adapters/identity` | PC-01 to PC-03 publisher authority proof classes |
| `adapters/claim-verifier` | `claim-verifier/attestor` over `XA-11` `rustls` TLS 1.3 (authoring `IClaimVerifierAdapter` and `CT-CLAIM-VOUCHER-V1` types under `ML-DSA-87` `ctx = "chaintorrent.claim-voucher.v1"`, explicit `voucher_nonce` `X33`, dual-signed on `Base`, revocable `(verifier_key_id, scheme_id, key_commitment: bytes64, status, validity_window)`; creating crate), admissions, and `claim-verifier/factory` | `adapters/publisher-proof`, [hashing/factory](#import-hashingfactory), [signature/factory](#import-signaturefactory), [encoding/factory](#import-encodingfactory), [contracts/evm/registry-and-entitlements](#import-contractsevmregistry-and-entitlements), [contracts/pq/suite-and-migration](#import-contractspqsuite-and-migration) | PC-03 to PC-07, XA-11, `X33` `CT-CLAIM-VOUCHER-V1` client surface |

#### adapters/package-host ownership

- `package-host/npm`: serves npm registry protocol locally with canonical tarball URLs and zero metadata store; authors npm name type, `IPackageHostAdapter` with namespace identifier, evidence-checked `name@version` to 64-byte `CT-MERKLE-512-4K-V1` `asset_root` alias lookup (`PR-02`), and packument assembly from ledger alias records, decrypted `package.json`, and signed statements (`PR-09`).

#### adapters/submission ownership

- Complete `adapters/submission` family kept atomic (`Rule A`): `submission/self_funded` (authoring explicit-nonce signed-intent submission interface `X33` and declaration; creating crate), `submission/paymaster`, and `submission/relayer` over `XA-11` `rustls` `RFC 10024` `0x11ED`/`0x11EC` TLS 1.3 + pinned pure `ML-DSA-87` (authoring relayer request/response types while depending on zero modules of `apps/relayer`), admissions, and `submission/factory`.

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
