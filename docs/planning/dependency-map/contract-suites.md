# Dependency Subgroup: On-Chain Contract Suites

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Two-stage on-chain contract suites under `contracts/`: foundational public-plaintext `Base` EVM units (`contracts/evm/*`, 7 **source-units** plus 2 **module-clusters** for remaining EVM contracts and `AdapterRegistry`) alongside the first-party **`Chain_PQ`** target suite (`contracts/pq/*` on `theQRL/go-qrl` `QRVM` / Hyperion, 3 **module-clusters** covering the `go-qrl` `QRVM` VM/precompile substrate, `64 B` `0x03` `ML-DSA-87` contracts + `AdapterRegistry`, and `importFrozenSnapshot` `B_freeze` migration + `deploy`). Consumes language-neutral ABI descriptions from [chain-client-family.md](./chain-client-family.md) and [harness-generators-and-verifiers.md](./harness-generators-and-verifiers.md); reads committed `generated/` vector and constants files at build/test runtime.

---

## Inbound Peer Connections

### Import: workspace/ci
- **Upstream source:** [foundation-and-core-primitives.md — Export: workspace/ci](./foundation-and-core-primitives.md#export-workspaceci)
- **Consumed by:** `contracts/evm/ParameterSets`, `Chain_PQ go-qrl QRVM substrate & precompiles`

### Import: domain-model
- **Upstream source:** [cryptographic-delivery-families.md — Export: domain-model](./cryptographic-delivery-families.md#export-domain-model)
- **Consumed by:** `Registry and entitlement contracts, the EVM suite`, `Registry, entitlements, and AdapterRegistry, the Chain_PQ suite`

### Import: chain/base-abi-descriptions
- **Upstream source:** [chain-client-family.md — Export: chain/base-abi-descriptions](./chain-client-family.md#export-chainbase-abi-descriptions)
- **Consumed by:** `contracts/evm/Registry` (realizes `contracts/evm/abi/{Registry,IEntitlement}.json` authored by `chain/base`)

### Import: chain/pq-abi-descriptions
- **Upstream source:** [chain-client-family.md — Export: chain/pq-abi-descriptions](./chain-client-family.md#export-chainpq-abi-descriptions)
- **Consumed by:** `Registry, entitlements, and AdapterRegistry, the Chain_PQ suite` (realizes `contracts/pq/abi/{Registry,IEntitlement}.json` authored by `chain/pq`)

### Import: harness-crypto/generate/solidity/constants
- **Upstream source:** [harness-generators-and-verifiers.md — Export: harness-crypto/generate/solidity/constants](./harness-generators-and-verifiers.md#export-harness-cryptogeneratesolidityconstants)
- **Consumed by:** `contracts/evm/IdentityAccount`, `contracts/evm/Binding`, `contracts/evm/Registry`

### Import: harness-crypto/generate/qrvm
- **Upstream source:** [harness-generators-and-verifiers.md — Export: harness-crypto/generate/qrvm](./harness-generators-and-verifiers.md#export-harness-cryptogenerateqrvm)
- **Consumed by:** `Chain_PQ go-qrl QRVM substrate & precompiles`, `Registry, entitlements, and AdapterRegistry, the Chain_PQ suite`

### Import: harness-crypto/generate/factory
- **Upstream source:** [harness-generators-and-verifiers.md — Export: harness-crypto/generate/factory](./harness-generators-and-verifiers.md#export-harness-cryptogeneratefactory)
- **Consumed by:** `contracts/evm/PairingLib`, `Chain_PQ go-qrl QRVM substrate & precompiles`

### Import: harness-crypto/verifier/evm-abi-description
- **Upstream source:** [harness-generators-and-verifiers.md — Export: harness-crypto/verifier/evm-abi-description](./harness-generators-and-verifiers.md#export-harness-cryptoverifierevm-abi-description)
- **Consumed by:** `contracts/evm/DeliveryVerifier` (realizes `contracts/evm/abi/IDeliveryVerifier.json` authored by `harness-crypto/verifier/evm`)

### Import: harness-crypto/verifier/qrvm-abi-description
- **Upstream source:** [harness-generators-and-verifiers.md — Export: harness-crypto/verifier/qrvm-abi-description](./harness-generators-and-verifiers.md#export-harness-cryptoverifierqrvm-abi-description)
- **Consumed by:** `Registry, entitlements, and AdapterRegistry, the Chain_PQ suite` (realizes `contracts/pq/abi/IDeliveryVerifier.json` authored by `harness-crypto/verifier/qrvm`)

---

## Components

| Source unit / Cluster | Owns | Depends on | Proves |
| --- | --- | --- | --- |
| `contracts/evm/ParameterSets` | `bytes64`-digest parameter-set records (asset, compatibility-statement id, suite-tagged material, `identityScope`, liveness); creates `contracts/evm/foundry.toml` (`fs_permissions` restricted to `generated/`, `abi/`, `deployments/`; `ffi = false`; `via_ir = true`) and `.github/workflows/contracts.yml` | [workspace/ci](#import-workspaceci) | LC-09 sidecar-per-live-set liveness rule and hermetic Foundry CI |
| `contracts/evm/PairingLib` | Solidity precompile library in both verifier forms (`BLS12-381` `EIP-2537` primary, `BN254` `EIP-196`/`197` retained) with subgroup checks; decodes committed `generated/` vector lines | `contracts/evm/ParameterSets`, [harness-crypto/generate/factory](#import-harness-cryptogeneratefactory) | CR-10 on-chain pairing and subgroup checks |
| `contracts/evm/DeliveryVerifier` | See [contracts/evm/DeliveryVerifier ownership](#contractsevmdeliveryverifier-ownership) below | `contracts/evm/PairingLib`, [harness-crypto/verifier/evm-abi-description](#import-harness-cryptoverifierevm-abi-description) | CD-03, CR-09 bit-for-bit `Base` mint and `E_o`-chained transfer verification |
| `contracts/evm/IdentityAccount` | See [contracts/evm/IdentityAccount ownership](#contractsevmidentityaccount-ownership) below | `contracts/evm/ParameterSets`, [harness-crypto/generate/solidity/constants](#import-harness-cryptogeneratesolidityconstants) | LC-13, `X33` `ERC-1271` + explicit `IntentNonce` verification |
| `contracts/evm/Binding` | `bindHandshakeKey` & `rotatePqKeyCommitment` signed intents storing `(schemeId: uint16, handshakeKeyCommitment: bytes64)`, Day-1 `bytes64` `pqKeyCommitment` (`ML-DSA-87` calldata rotation guard `X33`), and `bytes64` JCS DID `anchorHash` | `contracts/evm/IdentityAccount`, [harness-crypto/generate/solidity/constants](#import-harness-cryptogeneratesolidityconstants) | LC-01, IW-03, `S43`, `X33` handshake & Day-1 PQ anchor binding |
| `contracts/evm/Registry` | See [contracts/evm/Registry ownership](#contractsevmregistry-ownership) below | `contracts/evm/ParameterSets`, `contracts/evm/Binding`, `contracts/evm/IdentityAccount`, [chain/base-abi-descriptions](#import-chainbase-abi-descriptions), [harness-crypto/generate/solidity/constants](#import-harness-cryptogeneratesolidityconstants) | LC-01, LC-03 `$0.00` public-plaintext `Base` guard, Option C1 roots, LC-06, LC-12 |
| `contracts/evm/deploy` | See [contracts/evm/deploy ownership](#contractsevmdeploy-ownership) below | `contracts/evm/DeliveryVerifier` | CD-07 `Anvil` & `Base` Sepolia verifier deployment records and committed vectors |
| `Registry and entitlement contracts, the EVM suite` (module cluster) | See [Registry and entitlement contracts, the EVM suite ownership](#registry-and-entitlement-contracts-the-evm-suite-ownership) below | `contracts/evm/Registry`, `contracts/evm/DeliveryVerifier`, [domain-model](#import-domain-model) | Complete `contracts/evm` suite (`Erc721Entitlement`, `EnvelopeKeys`, `Locks`, `Escrow`, `Claims` dual-signed `CT-CLAIM-VOUCHER-V1` + `VoucherNonce` `X33`, `VerifierKeys`, `RIP-7212` `P256AttestationVerifier`) |
| `Adapter registry and factory, on chain` (module cluster) | Governance-keyed `AdapterRegistry` and constructor-injecting factory immutably binding identity, `uint16` signature, attestation, entitlement-form, delivery-verifier, and payment-asset adapters | `Registry and entitlement contracts, the EVM suite` | LC-01, `R-14` immutable on-chain adapter bindings |
| `Chain_PQ go-qrl QRVM substrate & precompiles` (module cluster) | See [Chain_PQ substrate & precompiles ownership](#chain_pq-substrate-and-precompiles-ownership) below | [workspace/ci](#import-workspaceci), [harness-crypto/generate/qrvm](#import-harness-cryptogenerateqrvm), [harness-crypto/generate/factory](#import-harness-cryptogeneratefactory) | `LC01`–`LC08`, `S43`, `E89`, `E93`, `BS27`–`BS31` native PQ VM & precompile parity |
| `Registry, entitlements, and AdapterRegistry, the Chain_PQ suite` (module cluster) | See [Chain_PQ contract suite ownership](#chain_pq-contract-suite-ownership) below | `Chain_PQ go-qrl QRVM substrate & precompiles`, [chain/pq-abi-descriptions](#import-chainpq-abi-descriptions), [harness-crypto/verifier/qrvm-abi-description](#import-harness-cryptoverifierqrvm-abi-description), [domain-model](#import-domain-model) | LC-01 to LC-13, CD-03, PC-03, `X33`, `BS28`–`BS31` full `Chain_PQ` contract suite |
| `contracts/pq B_freeze snapshot importer & deploy` (module cluster) | `importFrozenSnapshot` importing `HARD`-finalized `R_Base(B_freeze)` assets, entitlements, escrow records, and `pqKeyCommitment` owners at `Chain_PQ` genesis (`0` `secp256k1` migration authority `X33`, offline holders preserved), plus `contracts/pq/deploy` (`chain-pq-devnet.toml`) | `Registry, entitlements, and AdapterRegistry, the Chain_PQ suite`, `Adapter registry and factory, on chain` | `LC09`, `S43`, `X33` non-deniable `Base → Chain_PQ` migration and devnet deployment records |

#### contracts/evm/DeliveryVerifier ownership

- Solidity mint and `E_o`-chained transfer verification bit-for-bit with `proof/schnorr_fs`; implements `contracts/evm/src/IDeliveryVerifier.sol` proven against `IDeliveryVerifier.json` selector texts across committed cell directories.

#### contracts/evm/IdentityAccount ownership

- `20 B` `ERC-1271` contract account with `(schemeId: uint16, keyCommitment: bytes64)` device registry (`admitDevice`, `rescopeDevice`, `revokeDevice`, `isDeviceAdmitted`), explicit monotonic `IntentNonce` (`X33`), and EIP-712 signed-intent verification against committed constants.

#### contracts/evm/Registry ownership

- Universal 64-byte `CT-MERKLE-512-4K-V1` `asset_root` records (`bytes64`), Option C1 per-deployment `commitmentSchemeId`, `$0.00` public-plaintext-only enforcement on `Base` (`LC-03`, admitting only `$0.00` public packages + nominal public dogfood package), append-only `AliasRecord`, `registerAsset`/`registerDeployment`/`addSidecar`, `requestGrants`/`withdrawRequests`/`openRequests`, and `evaluateAuthorization`/`evaluateAuthorizationBatch`.

#### contracts/evm/deploy ownership

- Deploys `DeliveryVerifier` per curve/verifier form to `Anvil` and `Base` Sepolia, writing `contracts/evm/deployments/base-sepolia.toml` (`[deployment_records]`).

#### Registry and entitlement contracts, the EVM suite ownership

- Completes `contracts/evm`: `Erc721Entitlement` (disabled direct transfers `LC-11`, verifier-gated mint/grant/deliver, `bytes64` envelope digests), `EnvelopeKeys` (Schnorr PoP + identity rejection `LC-08`), `Locks` (`IPaymentAsset`), `Escrow` (zero maintainer commitment `PC-02`), `Claims` (dual-signed `CT-CLAIM-VOUCHER-V1` + explicit `VoucherNonce` `X33`, `PC-03`), `VerifierKeys` (`(verifierKeyId, schemeId: uint16, keyCommitment: bytes64, status, validityWindow)` `PC-07`), and `RIP-7212` `P-256` `0x100` attestation verifier (`LC08`).

#### Chain_PQ substrate and precompiles ownership

- Open-source `theQRL/go-qrl` `QRVM` extensions (`64 B` addresses `LC04`, `512`-bit words, `Hyperion` + PQ Solidity stdlib in v1 with V2+ `(vm_id, code_hash_64B)` `WASM`/multi-VM seams `BS27`, `1.5 MiB` `txMaxSize`, `65,536 B` `MaxCodeSize`, ~2 s BFT `LC05`, native sponsorship `LC07`, `receipts_root_64B` event proofs `BS30`, and bounded system `EndBlock` hooks `BS31`).
- Native opcodes/precompiles + differential Rust-vs-Go vector CI: `CSHAKE256_512`, `0x03` `ML-DSA-87`/`65` (`125k` gas `LC01`), `0x08` `KMAC256`, `0x09` `ctMlwePopVerify`, `0x0A` `ctMlweDeliverVerify`, `0x0B` `p256`/`p384` (`LC08`), V2+ `0x0C` `pqStarkVerify`, `0x0D` `sha512hash`, `0x0E` `ctRandaoBeacon`, and conjunctive-only `0x10`–`0x19` `Alternative D` pairing precompiles (`BS29`).

#### Chain_PQ contract suite ownership

- `contracts/pq` `QRVM` / Hyperion contracts: `64 B` native `0x03` `ML-DSA-87` `IdentityAccount`, Option C1 `Registry`, `0x09` `EnvelopeKeys`, 1-step unchained `0x0A` delivery-gated `Entitlement` (+ optional conjunctive `0x10`–`0x19` `Alternative D` verifier), `Escrow`, `CT-CLAIM-VOUCHER-V1` `Claims` + `VoucherNonce` (`X33`), `0x0B`/`0x0D` attestation & `RFC 10073` verifiers, `0x0E`-driven retention hooks, and `AdapterRegistry`.
- `Locks` unlocks confidential paid catalogs in any publisher-named `CAIP-19`-mapped `bytes64` `payment_asset_id` settled atomically via `AdapterRegistry`-bound `IPaymentAsset` fungible token contracts or `IExternalEscrowVerifier` home-chain escrows (`BS28`).

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_ci["workspace/ci"]
        u_dom["Domain model"]
        u_chain_abi["chain/{base,pq} ABI descriptions"]
        u_gen_const["generate/{solidity/constants,qrvm}"]
        u_gen_fac["generate/factory"]
        u_ver_abi["verifier/{evm,qrvm} ABI descriptions"]
    end

    subgraph evm_suite["contracts/evm Suite (Public-Plaintext Base + Day-1 PQ Anchors)"]
        direction TB
        sol_pset["contracts/evm/ParameterSets"]
        sol_pair["contracts/evm/PairingLib"]
        sol_ver["contracts/evm/DeliveryVerifier"]
        sol_dep["contracts/evm/deploy"]
        sol_acct["contracts/evm/IdentityAccount"]
        sol_bind["contracts/evm/Binding"]
        sol_reg["contracts/evm/Registry"]
        s_reg["Cluster: EVM Registry & Entitlement Suite"]
        s_adreg["Cluster: EVM AdapterRegistry & Factory"]

        sol_pset --> sol_pair --> sol_ver --> sol_dep
        sol_pset --> sol_acct --> sol_bind --> sol_reg
        sol_ver --> s_reg
        sol_reg --> s_reg --> s_adreg
    end

    subgraph pq_suite["contracts/pq Suite (First-Party Chain_PQ on theQRL/go-qrl QRVM)"]
        direction TB
        pq_vm["Cluster: Chain_PQ go-qrl QRVM + 0x08-0x0E/0x10-0x19 + ~2s BFT"]
        pq_reg["Cluster: Chain_PQ 64B 0x03 ML-DSA-87 Suite & AdapterRegistry"]
        pq_mig["Cluster: importFrozenSnapshot B_freeze & deploy"]
        pq_vm --> pq_reg --> pq_mig
    end

    u_ci --> sol_pset
    u_ci --> pq_vm
    u_gen_fac --> sol_pair
    u_gen_fac --> pq_vm
    u_ver_abi --> sol_ver
    u_ver_abi --> pq_reg
    u_gen_const --> sol_acct
    u_gen_const --> sol_bind
    u_gen_const --> sol_reg
    u_gen_const --> pq_vm
    u_chain_abi --> sol_reg
    u_chain_abi --> pq_reg
    u_dom --> s_reg
    u_dom --> pq_reg
    s_adreg --> pq_mig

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
    pq_mig --> d_host
    pq_mig --> d_wf
    pq_mig --> d_shells
```

---

## Outbound Peer Connections

### Export: contracts/evm/registry-and-entitlements
- **Producer:** `Registry and entitlement contracts, the EVM suite` (including `contracts/evm/{Registry,IdentityAccount,Binding,ParameterSets,DeliveryVerifier}`)
- **Downstream consumers:**
  - [host-custody-and-submission-adapters.md — Import: contracts/evm/registry-and-entitlements](./host-custody-and-submission-adapters.md#import-contractsevmregistry-and-entitlements)
  - [workflows-and-composition.md — Import: contracts/evm/registry-and-entitlements](./workflows-and-composition.md#import-contractsevmregistry-and-entitlements)
  - [shells-services-and-release.md — Import: contracts/evm/registry-and-entitlements](./shells-services-and-release.md#import-contractsevmregistry-and-entitlements)

### Export: contracts/evm/adapter-registry
- **Producer:** `Adapter registry and factory, on chain`
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: contracts/evm/adapter-registry](./workflows-and-composition.md#import-contractsevmadapter-registry)
  - [shells-services-and-release.md — Import: contracts/evm/adapter-registry](./shells-services-and-release.md#import-contractsevmadapter-registry)

### Export: contracts/pq/suite-and-migration
- **Producer:** `Chain_PQ go-qrl QRVM substrate & precompiles`, `Registry, entitlements, and AdapterRegistry, the Chain_PQ suite`, and `contracts/pq B_freeze snapshot importer & deploy`
- **Downstream consumers:**
  - [host-custody-and-submission-adapters.md — Import: contracts/pq/suite-and-migration](./host-custody-and-submission-adapters.md#import-contractspqsuite-and-migration)
  - [workflows-and-composition.md — Import: contracts/pq/suite-and-migration](./workflows-and-composition.md#import-contractspqsuite-and-migration)
  - [shells-services-and-release.md — Import: contracts/pq/suite-and-migration](./shells-services-and-release.md#import-contractspqsuite-and-migration)
