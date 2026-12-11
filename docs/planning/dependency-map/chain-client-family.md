# Dependency Subgroup: Chain Client Family

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** The entire `adapters/chain` family kept atomic in one subgroup (`Rule A`): public-plaintext `Base` concrete settings admission and client (`chain/base/settings`, `chain/base`, authoring `contracts/evm/abi/{Registry,IEntitlement}.json` and Day-1 `bytes64` `pq_key_commitment` support), first-party `Chain_PQ` concrete settings admission and client (`chain/pq/settings`, `chain/pq` on `theQRL/go-qrl` `QRVM`, authoring `contracts/pq/abi/{Registry,IEntitlement}.json` with zero `pairing` dependency), declaration lookup, selection admission, forms-binding composition admission, and `chain/factory` at **source-unit** resolution (8 source units), plus family-owned 2-of-3 quorum state aggregation (`chain/quorum_view`) at **module-cluster** resolution (1 cluster).

---

## Inbound Peer Connections

### Import: domain/deployment_identity
- **Upstream source:** [foundation-and-core-primitives.md — Export: domain/deployment_identity](./foundation-and-core-primitives.md#export-domaindeployment_identity)
- **Consumed by:** `chain/base`, `chain/pq`

### Import: domain/handshake_key_commitment
- **Upstream source:** [foundation-and-core-primitives.md — Export: domain/handshake_key_commitment](./foundation-and-core-primitives.md#export-domainhandshake_key_commitment)
- **Consumed by:** `chain/base`, `chain/pq`

### Import: hashing/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: hashing/factory](./foundation-and-core-primitives.md#export-hashingfactory)
- **Consumed by:** `chain/base`, `chain/pq`

### Import: encoding/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: encoding/factory](./foundation-and-core-primitives.md#export-encodingfactory)
- **Consumed by:** `chain/base`, `chain/pq`

### Import: pairing/factory
- **Upstream source:** [cryptographic-delivery-families.md — Export: pairing/factory](./cryptographic-delivery-families.md#export-pairingfactory)
- **Consumed by:** `chain/base/settings`, `chain/base` (EVM pairing precompile encodings only; never `chain/pq` or generic `chain` surfaces)

### Import: envelope/factory
- **Upstream source:** [cryptographic-delivery-families.md — Export: envelope/factory](./cryptographic-delivery-families.md#export-envelopefactory)
- **Consumed by:** `chain/base`, `chain/pq`

### Import: chain-forms/lookup_chain_forms_declaration
- **Upstream source:** [cryptographic-delivery-families.md — Export: chain-forms/lookup_chain_forms_declaration](./cryptographic-delivery-families.md#export-chain-formslookup_chain_forms_declaration)
- **Consumed by:** `chain/admit_chain_composition`

### Import: chain-forms/factory
- **Upstream source:** [cryptographic-delivery-families.md — Export: chain-forms/factory](./cryptographic-delivery-families.md#export-chain-formsfactory)
- **Consumed by:** `chain/base/settings`, `chain/base`, `chain/pq/settings`, `chain/pq`

### Import: proof/factory
- **Upstream source:** [cryptographic-delivery-families.md — Export: proof/factory](./cryptographic-delivery-families.md#export-prooffactory)
- **Consumed by:** `chain/base`, `chain/pq`

---

## Components

| Source unit / Cluster | Owns | Depends on | Proves |
| --- | --- | --- | --- |
| `chain/base/settings` | See [chain/base/settings ownership](#chainbasesettings-ownership) below | [chain-forms/factory](#import-chain-formsfactory), [pairing/factory](#import-pairingfactory) | `Base` settings admitted within declared bounds, unknown keys refused, defaults applied |
| `chain/base` | See [chain/base ownership](#chainbase-ownership) below | `chain/base/settings`, [chain-forms/factory](#import-chain-formsfactory), [domain/handshake_key_commitment](#import-domainhandshake_key_commitment), [domain/deployment_identity](#import-domaindeployment_identity), [hashing/factory](#import-hashingfactory), [envelope/factory](#import-envelopefactory), [proof/factory](#import-prooffactory), [pairing/factory](#import-pairingfactory), [encoding/factory](#import-encodingfactory) | `contracts/evm/abi/{Registry,IEntitlement}.json`; LC-03 `$0.00` public-plaintext `Base` stage + Day-1 `bytes64` `pq_key_commitment`; LC-04; CD-04; LC-06 |
| `chain/pq/settings` | Trusted-form settings admission and optional-field guard for `Chain_PQ` (`Chain_PQ` mainnet/testnet/devnet profile, `XA-11` TLS 1.3 RPC & archive endpoints, contract addresses, sponsorship endpoint, backoff ceiling; zero `pairing` dependency) | `chain/base/settings`, [chain-forms/factory](#import-chain-formsfactory) | `Chain_PQ` settings admitted within declared bounds |
| `chain/pq` | See [chain/pq ownership](#chainpq-ownership) below | `chain/pq/settings`, `chain/base`, [chain-forms/factory](#import-chain-formsfactory), [domain/handshake_key_commitment](#import-domainhandshake_key_commitment), [domain/deployment_identity](#import-domaindeployment_identity), [hashing/factory](#import-hashingfactory), [envelope/factory](#import-envelopefactory), [proof/factory](#import-prooffactory), [encoding/factory](#import-encodingfactory) | `contracts/pq/abi/{Registry,IEntitlement}.json`; `LC04` `64 B` addresses; `LC05` ~2 s BFT tiers; `LC06` archive `E_n` recovery; `B_freeze` state views |
| `chain/lookup_chain_declaration` | Chain declaration lookup returning a member's declaration (`base` or `pq`) without constructing the member | `chain/base`, `chain/pq` | Declaration read without construction |
| `chain/admit_chain_selection` | Chain selection admission narrowing the selected member's own settings table via its guard and returning the settings-carrying selection | `chain/base/settings`, `chain/base`, `chain/pq/settings`, `chain/pq`, `chain/lookup_chain_declaration` | Settings-carrying selection built only inside `adapters/chain` |
| `chain/admit_chain_composition` | Chain composition admission comparing the member's declared forms identifier (`evm` vs. `pq`) against the resolved forms declaration before construction or side effects | `chain/lookup_chain_declaration`, `chain/admit_chain_selection`, [chain-forms/lookup_chain_forms_declaration](#import-chain-formslookup_chain_forms_declaration) | Incompatible forms concrete refused as `Incompatible` before construction |
| `chain/factory` | Chain factory calling composition admission before constructing `base` or `pq` and handing it to the generic chain consumer; public crate surface and family integration test | `chain/base`, `chain/pq`, `chain/admit_chain_composition` | Single capability surface every chain consumer receives a chain through |
| `chain/quorum_view` (module cluster) | Family-owned 2-of-3 quorum view aggregation across configured `XA-11` RPC endpoints at a common settlement reference (verifying `ct_getProof` `CT-JMT-512`/`MMR` state proofs and `receipts_root_64B` event proofs on `Chain_PQ`, `BS23`, `BS30`): stale endpoints ignored, divergent or `> τ_soft` views failing closed | `chain/factory` | XA-06 quorum authorization & event view without single-provider trust |

#### chain/base/settings ownership

- First source unit of `adapters/chain` (creating the crate): trusted-form settings admission over narrowed `BaseSettingsDocument` and guard refusing undeclared keys.
- Authors in `chain/factory`: member identifier (`base`, `pq`), `ChainDeclaration`, setting-statement and fee-entry declaration types, interface version, and endpoint type.
- Authors `Base`'s declaration constant (fixing `evm` forms binding, gas price oracle, chain id, and `BLS12-381`/`BN254` EVM precompile encodings; gas price oracle and pairing encodings stay inside `base`'s declaration and never reach the generic `chain` surface).

#### chain/base ownership

- Classical public-plaintext `Base` concrete via `alloy` 2.5.0 (`XA-11` `rustls` TLS 1.3), binding resolved `IChainForms` and authoring complete language-neutral ABI descriptions `contracts/evm/abi/Registry.json` and `contracts/evm/abi/IEntitlement.json` with zero Solidity source or Foundry toolchain files.
- Implements `Base` settlement tier mapping (`INCLUDED`, `SOFT`, `HARD`, `SETTLED`), `evaluateAuthorization` / batch views, calldata/event envelope recovery, Day-1 `bytes64` `pq_key_commitment` (`ML-DSA-87` rotation calldata signature verification `X33`), and unsigned L2+L1 fee estimation.
- Authors in `chain/factory`: `ISettlementAdapter`, `IEntitlementStateAdapter`, forms-associated / 64-byte-capable `SettlementReference` (block hash) and `RecoveredEnvelope` (`txid`) types (`BS32`), three-state authorization result, generic `AttemptContext` consuming `domain/handshake_key_commitment` (`bytes64`, removing duplicate 32-byte `HandshakeKeyCommitment`), `ct_getProof` and `ct_getEvents` verification hooks (`BS23`, `BS30`), selection, declared set, error unions, consumer surface, family mock, and estimated-fee description.

#### chain/pq ownership

- First-party `Chain_PQ` client concrete targeting open-source `theQRL/go-qrl` `QRVM` (`XA-11` `rustls` `RFC 10024` `0x11ED`/`0x11EC` TLS 1.3): binds `chain-forms/pq` (`64 B` `bytes64` native account addresses, `64 B` block/`txid` hashes, `512`-bit words) and authors `contracts/pq/abi/Registry.json` and `contracts/pq/abi/IEntitlement.json` with zero unconditional `pairing` dependency (isolating optional `Alternative D` `0x10`–`0x19` pairing encodings behind subset-only `Gate A` collaborator bundles, `BS29`).
- Maps ~2 s BFT finality (`LC05`) onto `INCLUDED`, `SOFT`, `HARD`, and `SETTLED`, reads paginated `evaluateAuthorization` + `ct_getProof` (`CT-JMT-512`/`MMR`) and `receipts_root_64B`-verified `ct_getEvents`/`ct_subscribeEvents` (`BS23`, `BS30`), recovers `1.5 MiB`-calldata 1-step `E_n` envelopes (`LC06`), verifies `R_Base(B_freeze)` imported snapshot records (`LC09`, `S43`), and produces unsigned `QRVM` 3D vector gas/fee descriptions (`0x03` `ML-DSA-87`/`65` `125k` gas, `0x08`–`0x0E`, and conjunctive `0x10`–`0x19`).

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_hkc["domain/handshake_key_commitment"]
        u_dep["domain/deployment_identity"]
        u_hash["hashing/factory"]
        u_enc["encoding/factory"]
        u_pair["pairing/factory (base only)"]
        u_env["envelope/factory"]
        u_cf_look["chain-forms/lookup_chain_forms_declaration"]
        u_cf["chain-forms/factory"]
        u_proof["proof/factory"]
    end

    subgraph chain_fam["adapters/chain"]
        direction TB
        chain_base_set["chain/base/settings"]
        chain_base["chain/base"]
        chain_pq_set["chain/pq/settings"]
        chain_pq["chain/pq"]
        chain_look["chain/lookup_chain_declaration"]
        chain_sel["chain/admit_chain_selection"]
        chain_comp["chain/admit_chain_composition"]
        chain_fac["chain/factory"]
        chain_qv["Cluster: chain/quorum_view"]

        chain_base_set --> chain_base --> chain_pq --> chain_look --> chain_sel --> chain_comp --> chain_fac --> chain_qv
        chain_base_set --> chain_pq_set --> chain_pq
    end

    u_cf --> chain_base_set
    u_pair --> chain_base_set
    u_hkc --> chain_base
    u_dep --> chain_base
    u_hash --> chain_base
    u_enc --> chain_base
    u_env --> chain_base
    u_proof --> chain_base
    u_cf_look --> chain_comp

    subgraph downstream["Downstream Peer Consumers"]
        d_hgen["harness-generators-and-verifiers.md"]
        d_hcfg["harness-config-and-runner.md"]
        d_contracts["contract-suites.md"]
        d_swarm["swarm-and-storage-adapters.md"]
        d_host["host-custody-and-submission-adapters.md"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    chain_base --> d_contracts
    chain_pq --> d_contracts
    chain_look --> d_hgen
    chain_fac --> d_hgen
    chain_look --> d_hcfg
    chain_sel --> d_hcfg
    chain_fac --> d_hcfg
    chain_fac --> d_swarm
    chain_fac --> d_host
    chain_fac --> d_wf
    chain_qv --> d_wf
    chain_fac --> d_shells
```

---

## Outbound Peer Connections

### Export: chain/base-abi-descriptions
- **Producer:** `chain/base` (`contracts/evm/abi/Registry.json` and `contracts/evm/abi/IEntitlement.json`)
- **Downstream consumers:**
  - [contract-suites.md — Import: chain/base-abi-descriptions](./contract-suites.md#import-chainbase-abi-descriptions)

### Export: chain/pq-abi-descriptions
- **Producer:** `chain/pq` (`contracts/pq/abi/Registry.json` and `contracts/pq/abi/IEntitlement.json`)
- **Downstream consumers:**
  - [contract-suites.md — Import: chain/pq-abi-descriptions](./contract-suites.md#import-chainpq-abi-descriptions)

### Export: chain/lookup_chain_declaration
- **Producer:** `chain/lookup_chain_declaration`
- **Downstream consumers:**
  - [harness-generators-and-verifiers.md — Import: chain/lookup_chain_declaration](./harness-generators-and-verifiers.md#import-chainlookup_chain_declaration)
  - [harness-config-and-runner.md — Import: chain/lookup_chain_declaration](./harness-config-and-runner.md#import-chainlookup_chain_declaration)
  - [workflows-and-composition.md — Import: chain/lookup_chain_declaration](./workflows-and-composition.md#import-chainlookup_chain_declaration)

### Export: chain/admit_chain_selection
- **Producer:** `chain/admit_chain_selection`
- **Downstream consumers:**
  - [harness-config-and-runner.md — Import: chain/admit_chain_selection](./harness-config-and-runner.md#import-chainadmit_chain_selection)
  - [workflows-and-composition.md — Import: chain/admit_chain_selection](./workflows-and-composition.md#import-chainadmit_chain_selection)

### Export: chain/factory
- **Producer:** `chain/factory`
- **Downstream consumers:**
  - [harness-generators-and-verifiers.md — Import: chain/factory](./harness-generators-and-verifiers.md#import-chainfactory)
  - [harness-config-and-runner.md — Import: chain/factory](./harness-config-and-runner.md#import-chainfactory)
  - [swarm-and-storage-adapters.md — Import: chain/factory](./swarm-and-storage-adapters.md#import-chainfactory)
  - [host-custody-and-submission-adapters.md — Import: chain/factory](./host-custody-and-submission-adapters.md#import-chainfactory)
  - [workflows-and-composition.md — Import: chain/factory](./workflows-and-composition.md#import-chainfactory)
  - [shells-services-and-release.md — Import: chain/factory](./shells-services-and-release.md#import-chainfactory)

### Export: chain/quorum_view
- **Producer:** `chain/quorum_view`
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: chain/quorum_view](./workflows-and-composition.md#import-chainquorum_view)
