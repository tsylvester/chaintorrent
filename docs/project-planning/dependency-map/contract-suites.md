# Dependency Subgroup: On-Chain Contract Suites

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** On-chain contract suites under `contracts/`: foundational EVM verifier, account, binding, parameter-set, registry, and deployment units (`contracts/evm/*`) mapped at **ticket** resolution alongside the remaining **registry and entitlement contracts** sprint and **on-chain adapter registry and factory** sprint. Consumes language-neutral ABI boundary descriptions from [chain-client-family.md](./chain-client-family.md) and [harness-generators-and-verifiers.md](./harness-generators-and-verifiers.md); reads generated vector and constants files at Foundry build/test runtime.

---

## Inbound Peer Connections

### Import: workspace/ci
- **Upstream source:** [foundation-and-core-primitives.md — Export: workspace/ci](./foundation-and-core-primitives.md#export-workspaceci)
- **Consumed by:** `contracts/evm/ParameterSets`

### Import: domain-model
- **Upstream source:** [cryptographic-delivery-families.md — Export: domain-model](./cryptographic-delivery-families.md#export-domain-model)
- **Consumed by:** `Registry and entitlement contracts, the EVM suite`

### Import: chain/base-abi-descriptions
- **Upstream source:** [chain-client-family.md — Export: chain/base-abi-descriptions](./chain-client-family.md#export-chainbase-abi-descriptions)
- **Consumed by:** `contracts/evm/Registry` (realizes `contracts/evm/abi/Registry.json` and `IEntitlement.json` authored by `chain/base`)

### Import: harness-crypto/generate/solidity/constants
- **Upstream source:** [harness-generators-and-verifiers.md — Export: harness-crypto/generate/solidity/constants](./harness-generators-and-verifiers.md#export-harness-cryptogeneratesolidityconstants)
- **Consumed by:** `contracts/evm/IdentityAccount`, `contracts/evm/Binding`, `contracts/evm/Registry`

### Import: harness-crypto/generate/factory
- **Upstream source:** [harness-generators-and-verifiers.md — Export: harness-crypto/generate/factory](./harness-generators-and-verifiers.md#export-harness-cryptogeneratefactory)
- **Consumed by:** `contracts/evm/PairingLib`

### Import: harness-crypto/verifier/evm-abi-description
- **Upstream source:** [harness-generators-and-verifiers.md — Export: harness-crypto/verifier/evm-abi-description](./harness-generators-and-verifiers.md#export-harness-cryptoverifierevm-abi-description)
- **Consumed by:** `contracts/evm/DeliveryVerifier` (realizes `contracts/evm/abi/IDeliveryVerifier.json` authored by `harness-crypto/verifier/evm`)

---

## Components

| Unit | Owns | Depends on | Proves |
| --- | --- | --- | --- |
| `contracts/evm/ParameterSets` | Parameter-set records (digest, asset, suite id, suite-tagged material, identity scope, liveness); creates `contracts/evm/foundry.toml` (`fs_permissions` restricted to `generated/`, `abi/`, `deployments/`; `ffi = false`; `via_ir = true`) and `.github/workflows/contracts.yml` (`forge build`, `forge fmt --check`, `forge test`) | [workspace/ci](#import-workspaceci) | Sidecar-per-live-set liveness rule and Foundry CI toolchain |
| `contracts/evm/PairingLib` | Solidity precompile library in both verifier forms with contract-side subgroup checks where needed; enumerates committed cell directories and decodes committed constants/vector lines | `contracts/evm/ParameterSets`, [harness-crypto/generate/factory](#import-harness-cryptogeneratefactory) | CR-10 on-chain pairing and subgroup checks |
| `contracts/evm/DeliveryVerifier` | See [contracts/evm/DeliveryVerifier ownership](#contractsevmdeliveryverifier-ownership) below | `contracts/evm/PairingLib`, [harness-crypto/verifier/evm-abi-description](#import-harness-cryptoverifierevm-abi-description) | CD-03, CR-09 bit-for-bit on-chain mint and transfer verification |
| `contracts/evm/IdentityAccount` | See [contracts/evm/IdentityAccount ownership](#contractsevmidentityaccount-ownership) below | `contracts/evm/ParameterSets`, [harness-crypto/generate/solidity/constants](#import-harness-cryptogeneratesolidityconstants) | LC-13 ERC-1271 intent verification refusing foreign, expired, replayed, revoked, or unauthorized intents |
| `contracts/evm/Binding` | `bindHandshakeKey` signed intent storing signature scheme id, calldata handshake key commitment, and anchor hash while creating the identity account; authors its ABI description | `contracts/evm/IdentityAccount`, [harness-crypto/generate/solidity/constants](#import-harness-cryptogeneratesolidityconstants) | On-chain handshake key binding checked by every attempt context |
| `contracts/evm/Registry` | See [contracts/evm/Registry ownership](#contractsevmregistry-ownership) below | `contracts/evm/ParameterSets`, `contracts/evm/Binding`, `contracts/evm/IdentityAccount`, [chain/base-abi-descriptions](#import-chainbase-abi-descriptions), [harness-crypto/generate/solidity/constants](#import-harness-cryptogeneratesolidityconstants) | LC-06 three-state & batch authorization; LC-12 non-authorizing open requests; append-only aliases; ABI selector parity |
| `contracts/evm/deploy` | See [contracts/evm/deploy ownership](#contractsevmdeploy-ownership) below | `contracts/evm/DeliveryVerifier` | CD-07 Anvil & Base Sepolia verifier deployment records and committed generated vectors |
| `Registry and entitlement contracts, the EVM suite` (sprint) | See [Registry and entitlement contracts, the EVM suite ownership](#registry-and-entitlement-contracts-the-evm-suite-ownership) below | `contracts/evm/Registry`, `contracts/evm/DeliveryVerifier`, [domain-model](#import-domain-model) | Complete EVM suite contracts (`Erc721Entitlement`, `EnvelopeKeys`, `Locks`, `IPaymentAsset`, `Escrow`, `Claims`, `VerifierKeys`, `P256AttestationVerifier`, identity adapters) |
| `Adapter registry and factory, on chain` (sprint) | Governance-keyed `AdapterRegistry` and constructor-injecting factory immutably binding identity, signature, attestation, entitlement-form, delivery-verifier, and payment-asset adapters per declared identifier | `Registry and entitlement contracts, the EVM suite` | Immutable on-chain adapter bindings decoupled from entitlement state |

#### contracts/evm/DeliveryVerifier ownership

- Solidity mint and transfer verification bit-for-bit with `proof/schnorr_fs`; authors and implements `contracts/evm/src/IDeliveryVerifier.sol` proven against `IDeliveryVerifier.json` selector texts with builders, mock, and interface test; declares delivery-statement version and verifier-form identifiers; takes scalar order and generator encodings via constructor and runs tests across all committed cell directories.

#### contracts/evm/IdentityAccount ownership

- ERC-1271 contract account with scheme-tagged device registry (`admitDevice`, `rescopeDevice`, `revokeDevice`, `isDeviceAdmitted`, intent nonce) and EIP-712 signed-intent verification against committed constants; authors the per-scheme signature verifier interface and its own interface, ABI descriptions, builders, mocks, and interface tests.

#### contracts/evm/Registry ownership

- Root-keyed asset records, append-only namespace/opaque-key alias records with signed attestation or recorded absence, `registerAsset`, `registerDeployment`, `addSidecar`, parameter-set registration/retirement, `resolve`/`resolveBatch`, signed-intent `requestGrants`/`withdrawRequests`/`openRequests`, and `evaluateAuthorization`/`evaluateAuthorizationBatch` (`AUTHORIZED` / `PENDING_SETTLEMENT` / `DENIED`); authors `IEntitlement`, `IIdentityAdapter`, and `IAttestationVerifier` realized against `chain/base`'s ABI descriptions.

#### contracts/evm/deploy ownership

- Enumerates generated cell directories, deploys `DeliveryVerifier` once per distinct curve identifier in its declared verifier form to Anvil and Base Sepolia, writes `contracts/evm/deployments/base-sepolia.toml` (`[deployment_records]` `FixedBytes20` `0x` addresses), and carries the harness/verifier commit with generated vectors and deployment records.

#### Registry and entitlement contracts, the EVM suite ownership

- Completes `contracts/evm` beyond the harness-mapped contract tickets: `Erc721Entitlement` (interval state, standard transfers disabled, verifier-gated mint/grant/transfer), `EnvelopeKeys`, `Locks` (lock expiry, no volume limit, payment-asset id routed solely through `IPaymentAsset` with native concrete), `Escrow`, `Claims` (batch/paginated claim-set layout), `VerifierKeys` (scheme id + key commitment), npm P-256 attestation verifier + source-key table, and publisher-authority / escrow identity adapters.

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_ci["workspace/ci"]
        u_dom["Domain model"]
        u_chain_abi["chain/base ABI descriptions"]
        u_gen_const["generate/solidity/constants"]
        u_gen_fac["generate/factory"]
        u_ver_abi["verifier/evm ABI description"]
    end

    subgraph evm_suite["contracts/evm Suite"]
        direction TB
        sol_pset["contracts/evm/ParameterSets"]
        sol_pair["contracts/evm/PairingLib"]
        sol_ver["contracts/evm/DeliveryVerifier"]
        sol_dep["contracts/evm/deploy"]
        sol_acct["contracts/evm/IdentityAccount"]
        sol_bind["contracts/evm/Binding"]
        sol_reg["contracts/evm/Registry"]
        s_reg["Sprint: Registry and entitlement contracts, the EVM suite"]
        s_adreg["Sprint: Adapter registry and factory, on chain"]

        sol_pset --> sol_pair --> sol_ver --> sol_dep
        sol_pset --> sol_acct --> sol_bind --> sol_reg
        sol_ver --> s_reg
        sol_reg --> s_reg
        s_reg --> s_adreg
    end

    u_ci --> sol_pset
    u_gen_fac --> sol_pair
    u_ver_abi --> sol_ver
    u_gen_const --> sol_acct
    u_gen_const --> sol_bind
    u_gen_const --> sol_reg
    u_chain_abi --> sol_reg
    u_dom --> s_reg

    subgraph downstream["Downstream Peer Consumers"]
        d_host["host-custody-and-submission-adapters.md"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    s_reg --> d_host
    s_reg --> d_wf
    s_adreg --> d_wf
    s_reg --> d_shells
    s_adreg --> d_shells
```

---

## Outbound Peer Connections

### Export: contracts/evm/registry-and-entitlements
- **Producer:** `Registry and entitlement contracts, the EVM suite` (including `contracts/evm/Registry`, `IdentityAccount`, `Binding`, `ParameterSets`, `DeliveryVerifier`)
- **Downstream consumers:**
  - [host-custody-and-submission-adapters.md — Import: contracts/evm/registry-and-entitlements](./host-custody-and-submission-adapters.md#import-contractsevmregistry-and-entitlements)
  - [workflows-and-composition.md — Import: contracts/evm/registry-and-entitlements](./workflows-and-composition.md#import-contractsevmregistry-and-entitlements)
  - [shells-services-and-release.md — Import: contracts/evm/registry-and-entitlements](./shells-services-and-release.md#import-contractsevmregistry-and-entitlements)

### Export: contracts/evm/adapter-registry
- **Producer:** `Adapter registry and factory, on chain`
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: contracts/evm/adapter-registry](./workflows-and-composition.md#import-contractsevmadapter-registry)
  - [shells-services-and-release.md — Import: contracts/evm/adapter-registry](./shells-services-and-release.md#import-contractsevmadapter-registry)
