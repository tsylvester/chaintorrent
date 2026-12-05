# Dependency Subgroup: Chain Client Family

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** The entire `adapters/chain` family kept atomic in one subgroup (Rule A): Base concrete settings admission (`chain/base/settings`), Base client concrete (`chain/base`, which authors the language-neutral `Registry.json` and `IEntitlement.json` ABI boundary descriptions), declaration lookup, selection admission, forms-binding composition admission, and `chain/factory` at **ticket** resolution, together with the family-owned 2-of-3 quorum state aggregation (`chain/quorum_view`) mapped at **sprint** resolution. Placing `adapters/chain` upstream of both the validation harness and the contract suites eliminates back-edges while preserving `chain/factory` ahead of `harness-crypto/verifier/evm`.

---

## Inbound Peer Connections

### Import: domain/deployment_identity
- **Upstream source:** [foundation-and-core-primitives.md — Export: domain/deployment_identity](./foundation-and-core-primitives.md#export-domaindeployment_identity)
- **Consumed by:** `chain/base`

### Import: domain/handshake_key_commitment
- **Upstream source:** [foundation-and-core-primitives.md — Export: domain/handshake_key_commitment](./foundation-and-core-primitives.md#export-domainhandshake_key_commitment)
- **Consumed by:** `chain/base`

### Import: hashing/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: hashing/factory](./foundation-and-core-primitives.md#export-hashingfactory)
- **Consumed by:** `chain/base`

### Import: encoding/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: encoding/factory](./foundation-and-core-primitives.md#export-encodingfactory)
- **Consumed by:** `chain/base`

### Import: pairing/factory
- **Upstream source:** [cryptographic-delivery-families.md — Export: pairing/factory](./cryptographic-delivery-families.md#export-pairingfactory)
- **Consumed by:** `chain/base/settings`, `chain/base`

### Import: envelope/factory
- **Upstream source:** [cryptographic-delivery-families.md — Export: envelope/factory](./cryptographic-delivery-families.md#export-envelopefactory)
- **Consumed by:** `chain/base`

### Import: chain-forms/lookup_chain_forms_declaration
- **Upstream source:** [cryptographic-delivery-families.md — Export: chain-forms/lookup_chain_forms_declaration](./cryptographic-delivery-families.md#export-chain-formslookup_chain_forms_declaration)
- **Consumed by:** `chain/admit_chain_composition`

### Import: chain-forms/factory
- **Upstream source:** [cryptographic-delivery-families.md — Export: chain-forms/factory](./cryptographic-delivery-families.md#export-chain-formsfactory)
- **Consumed by:** `chain/base/settings`, `chain/base`

### Import: proof/factory
- **Upstream source:** [cryptographic-delivery-families.md — Export: proof/factory](./cryptographic-delivery-families.md#export-prooffactory)
- **Consumed by:** `chain/base`

---

## Components

| Unit | Owns | Depends on | Proves |
| --- | --- | --- | --- |
| `chain/base/settings` | See [chain/base/settings ownership](#chainbasesettings-ownership) below | [chain-forms/factory](#import-chain-formsfactory), [pairing/factory](#import-pairingfactory) | Chain settings admitted within declared bounds, unknown keys refused, defaults applied; declaration read by every chain consumer |
| `chain/base` | See [chain/base ownership](#chainbase-ownership) below | `chain/base/settings`, [chain-forms/factory](#import-chain-formsfactory), [domain/handshake_key_commitment](#import-domainhandshake_key_commitment), [domain/deployment_identity](#import-domaindeployment_identity), [hashing/factory](#import-hashingfactory), [envelope/factory](#import-envelopefactory), [proof/factory](#import-prooffactory), [pairing/factory](#import-pairingfactory), [encoding/factory](#import-encodingfactory) | `Registry.json` & `IEntitlement.json` ABI descriptions; LC-04 tier mapping; CD-04 envelope recovery; LC-06 per-context bindings; unsigned fee estimation |
| `chain/lookup_chain_declaration` | Chain declaration lookup returning a member's declaration without constructing the member | `chain/base` | No caller restates a chain member's declared value; declaration read without construction |
| `chain/admit_chain_selection` | Chain selection admission narrowing the member's own settings table via its guard, invoking its settings admission over the looked-up declaration, and returning the settings-carrying selection | `chain/base/settings`, `chain/base`, `chain/lookup_chain_declaration` | Settings-carrying selection built only inside `adapters/chain`; guard and admission refusals carried intact |
| `chain/admit_chain_composition` | Chain composition admission comparing the member's declared forms identifier against the resolved forms declaration before construction or side effects | `chain/lookup_chain_declaration`, `chain/admit_chain_selection`, [chain-forms/lookup_chain_forms_declaration](#import-chain-formslookup_chain_forms_declaration) | Incompatible forms concrete refused as `Incompatible` before construction |
| `chain/factory` | Chain factory calling composition admission before constructing `base` and handing it to the generic chain consumer; public crate surface and family integration test | `chain/base`, `chain/admit_chain_composition` | Single surface every chain consumer receives a chain through (harness verifier/config/run first) |
| `chain/quorum_view` (sprint) | Family-owned 2-of-3 quorum view aggregation across configured RPC nodes at a common settlement reference: stale nodes ignored, divergence and views older than `τ_soft` failing closed | `chain/factory` | XA-06 quorum authorization view without single-provider trust |

#### chain/base/settings ownership

- First ticket of `adapters/chain` (creating the crate depending on `adapters/chain-forms` and `adapters/pairing`, plus `base` and `base/settings`): trusted-form settings admission over the narrowed `BaseSettingsDocument` and guard refusing undeclared keys.
- Authors in `chain/factory`: member identifier, `ChainDeclaration`, setting-statement and fee-entry declaration types, interface version, and endpoint type.
- Authors Base's declaration constant (fixing gas price oracle, chain id, and pairing precompile encodings as provided values; declaring bounds and defaults for network profile, RPC endpoints, archive endpoint preferring own node, contract addresses per profile, relayer endpoint, and backoff ceiling; gas price oracle never reaches the family surface).

#### chain/base ownership

- Base concrete via `alloy`, binding resolved `IChainForms` (authoring no form of its own) and authoring complete language-neutral ABI descriptions `contracts/evm/abi/Registry.json` and `contracts/evm/abi/IEntitlement.json` bound via `alloy::sol!` with zero contract source or Foundry toolchain files.
- Implements Base settlement tier mapping (`INCLUDED`, `SOFT`, `HARD`, `SETTLED` with reference age), `evaluateAuthorization` and batch views, and calldata/event envelope recovery.
- Authors in `chain/factory`: `ISettlementAdapter`, `IEntitlementStateAdapter`, settlement reference/tier types, three-state authorization result, generic `AttemptContext`, selection, declared set, error unions, consumer surface, family mock, and estimated-fee description (Base execution gas + L1 data fee described via declaration names/units without signing or sending).

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_hkc["domain/handshake_key_commitment"]
        u_dep["domain/deployment_identity"]
        u_hash["hashing/factory"]
        u_enc["encoding/factory"]
        u_pair["pairing/factory"]
        u_env["envelope/factory"]
        u_cf_look["chain-forms/lookup_chain_forms_declaration"]
        u_cf["chain-forms/factory"]
        u_proof["proof/factory"]
    end

    subgraph chain_fam["adapters/chain"]
        direction TB
        chain_base_set["chain/base/settings"]
        chain_base["chain/base"]
        chain_look["chain/lookup_chain_declaration"]
        chain_sel["chain/admit_chain_selection"]
        chain_comp["chain/admit_chain_composition"]
        chain_fac["chain/factory"]
        chain_qv["Sprint: chain/quorum_view"]

        chain_base_set --> chain_base --> chain_look --> chain_sel --> chain_comp --> chain_fac --> chain_qv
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
