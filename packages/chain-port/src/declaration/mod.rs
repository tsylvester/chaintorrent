//! Holder-scoped least-authority chain access scope, pre-fold service-read capability descriptors, operation and slot identifiers, stage plan parameters, and thirteen-operation boundary slot form bundles over [`crate::ledger_views`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], [`protocol_products::compatibility_suite`], [`chain_forms_port::declaration`], and [`envelope_port::declaration`].
//!
//! This family-port declaration folder sits directly above [`crate::ledger_views`] with zero process-boundary, concrete, adapter, vendor RPC, or algebraic-capability dependencies, owning the operation, slot, cross-slot-relation, and read-only effect/finality/crash-repetition identifiers, holder-scoped least-authority `ChainAccessScope`, pre-fold service-read capability declarations (`BaseServiceCapabilities`, `ChainPqBFreezeContinuitySummary`, `ChainPqServiceCapabilities`, `ChainServiceCapabilities`, and `ChainMemberDeclaration`), stage plan parameters (`ChainStagePlanParams`), and thirteen-operation `*InputForms` / `*OutputForms` descriptors consumed across `chain-port` sibling folders, `adapter-chain-base`, `adapter-chain-pq`, `settings-catalogue`, and pre-fold DAG composition.
//! Reusing `ChainIdentifier`, closed policy/status identifiers, proof-packet and pagination bounds, and post-admission ledger views directly from [`crate::ledger_views`] separates pre-fold service-capability and form-acceptance metadata from post-admission state, proof, archive, and estimation views while keeping `chain-port` strictly read-only (`performs_irreversible_effect == false`) because state-mutating intent submissions and payment-lock movements execute exclusively through their dedicated irreversible ports.
//! Every form descriptor, slot expectation, and output-inheritance rule is computable strictly from static or pre-fold service-read declarations, stage plan parameters, and closed upstream form descriptors, never reading runtime payload bytes into form descriptors.
//!
//! Requirements:
//! - `LC-01`
//! - `LC-03`
//! - `LC-04`
//! - `LC-05`
//! - `LC-06`
//! - `LC-07`
//! - `LC-08`
//! - `LC-10`
//! - `LC-11`
//! - `FF-04`
//! - `LI-01`
//! - `R10`
//! - `R11`
//! - `R13`
//! - `LC04`
//! - `LC09`
//! - `BS29`
//! - `S23`
//! - `S43`
//! - `X33`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Scope, runtime-capability, validator-set, quorum, and `KMAC256` customization constants:
//!   - Upstream ledger-view, identity, and commitment constants reused without redeclaration: `CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES` (`4_096`), `MAX_CT_PROOF_PACKET_BYTES` (`4_095`), `MAX_AUTHORIZATION_BATCH_PAGE_ITEMS` (`256`), `MAX_GRANT_REQUEST_BATCH_PAGE_ITEMS` (`256`), and `MAX_ALIAS_OPAQUE_KEY_BYTES` (`256`) from [`crate::ledger_views`]; `BYTES64_IDENTIFIER_BYTES` (`64`), `EVM_PRINCIPAL_ID_BYTES` (`20`), `EVM_UINT256_ENTITLEMENT_ID_BYTES` (`32`), `MAX_PRODUCT_DIGEST_CONTEXT_BYTES` (`32_768`), and `ProductKeyedDigestParams` from [`protocol_products::deployment_identity`]; and `MERKLE_ROOT_BYTE_LENGTH` (`64`) from [`protocol_products::merkle_commitment`].
//!   - Upstream key-commitment, intent, and chain-forms constants reused without redeclaration: `ML_DSA_87_PUBLIC_KEY_BYTES` (`2_592`) and `ML_DSA_87_SIGNATURE_BYTES` (`4_627`) from [`protocol_products::key_commitment`]; `MAX_INTENT_CALL_PAYLOAD_BYTES` (`1_572_864`) from [`protocol_products::intent_and_voucher_forms`]; and `EVM_WORD_BYTES` (`32`), `PQ_QRVM_WORD_BYTES` (`64`), `EVM_TRANSCRIPT_DIGEST_BYTES` (`32`), and `PQ_TRANSCRIPT_DIGEST_BYTES` (`64`) from [`chain_forms_port::declaration`].
//!   - Least-authority scope and alias-namespace bounds (`LC-01`): `MIN_ALIAS_NAMESPACE_BYTES` (`1`) and `MAX_ALIAS_NAMESPACE_BYTES` (`128`, bounding printable-ASCII append-only `AliasRecord` namespace identifiers in `ChainNamespaceTargetScope`), `MAX_SCOPE_ALLOWED_CONTRACTS` (`32`, bounding explicit contract `PrincipalId` allowlists per holder-scoped adapter handle), and `MAX_SCOPE_ALLOWED_NAMESPACES` (`64`, bounding explicit alias-namespace allowlists per holder-scoped adapter handle).
//!   - `B_freeze` digest, `QRVM` contract-code, validator-operator, quorum, and keyed-digest bounds: `EVM_BLOCK_HASH_BYTES` (`32`, `256`-bit `Base` block-hash and state-root width anchored inside `ChainPqBFreezeContinuitySummary`), `CHAIN_PQ_MAX_CONTRACT_CODE_BYTES` (`65_536`, `64 KiB` `QRVM` `MaxCodeSize` capability floor enclosing post-quantum `Hyperion` registry and verifier contracts), `MIN_POA_VALIDATOR_OPERATOR_COUNT` (`21_u16`, federated PoA independent operator floor with `< 1/3` BFT power per operator, `LC09`, `R13`), `MIN_QUORUM_ENDPOINT_COUNT` (`3_u8`) with `REQUIRED_QUORUM_AGREEMENT_COUNT` (`2_u8`, preventing unilateral operator read censorship while tolerating one stale or unreachable endpoint, `LC-06`, `R13`), and `CHAIN_DECLARATION_KEYED_DIGEST_CUSTOMIZATION` (`b"chaintorrent.chain-port.declaration.digest.v1"`, non-empty `45`-byte `NIST SP 800-185` `KMAC256` customization tag within `SecretWrapper`'s `256`-byte ceiling isolating `chain-port/declaration` fingerprints).
//! - Reused upstream closed member and policy identifiers from [`crate::ledger_views`] (never redeclared in `declaration`): `ChainIdentifier` (`Base` `"base"`, `ChainPq` `"chain_pq"`), `BaseCatalogPricingPolicy` (`PublicPlaintextZeroPrice`, `ProjectDogfoodFlowProof`), `PqPairingPrecompileMode` (`DisabledStandaloneClassical`, `ConjunctiveAlternativeDOnly`), `PqUtilityPrecompilePosture` (`PendingPreWorkGate`, `RetainedQrvm512Adapted`, `RemovedFromGenesis`), `PqStarkVerifierPosture` (`ReservedFutureSeamInactive`, `ActiveHashBasedFriStark`), `BFreezeContinuityPosture` (`PreCutoverBaseLive`, `ImportedHardBFreezeSnapshot`), and `ArchiveEnvelopeSourceKind` (`BaseCalldataOrEventLog`, `ChainPqSegregatedTxEnvelopeTree`).
//! - Closed domain, operation, slot, cross-slot-relation, effect, finality, crash-repetition, and narrowed priced-tier identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved and refused so zero-initialized memory and ABI zero-padding never alias a valid variant), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (delegated by `TryFrom<u8>`) returning its named two-arm `*AdmissionReturn` alias (`Result<Self, ChainDeclarationError>`):
//!   - `ChainDeclarationDomain` (`ChainDeclarationDomainAdmissionReturn`; `Domain`, `Operation`, `InputSlot`, `OutputSlot`, `CrossSlotRelation`, `EffectPosture`, `FinalityMode`, `CrashRepetition`, `PricedSettlementTier`, spellings `"domain"`, `"operation"`, `"input_slot"`, `"output_slot"`, `"cross_slot_relation"`, `"effect_posture"`, `"finality_mode"`, `"crash_repetition"`, and `"priced_settlement_tier"`, wire codes `1_u8..=9_u8`) typing unknown-spelling and unknown-wire-code refusals without carrying closed-set domain names as text.
//!   - `ChainOperation` (`ChainOperationAdmissionReturn`; `ReadServiceDeclaration`, `CurrentSettlementReference`, `InspectReferenceTier`, `EvaluateAuthorization`, `EvaluateAuthorizationBatch`, `ReadDeploymentAndLocators`, `ReadAssetSupplyAndParameterSets`, `ReadEntitlementTransitionsAndLocks`, `ReadGrantRequestsBatch`, `ReadAccountAndEnvelopeKeys`, `VerifyStateAndEventProofs`, `RecoverArchiveEnvelope`, `EstimateFeeAndResources`, canonical snake-case `name()` spellings, wire codes `1_u8..=13_u8`) naming all thirteen cohesive read-only `IChainPort` operations.
//!   - `ChainInputSlot` (`ChainInputSlotAdmissionReturn`; `TargetSettlementTier`, `ReferenceCheckpoint`, `SingleAttemptContext`, `AttemptContextBatch`, `AssetRootQuery`, `AliasLookupQuery`, `DeploymentLookup`, `EntitlementLookup`, `GrantRequestFilter`, `AccountPrincipalQuery`, `StateAndEventProofQuery`, `ArchiveEnvelopeQuery`, `ResourceEstimationTarget`, wire codes `1_u8..=13_u8`) with `const fn accepts_borrowed_single_use_inspection(self) -> bool` returning `true` solely for `ResourceEstimationTarget` and `const fn consumes_single_use_input(self) -> bool` returning `false` across all thirteen slots because `chain-port` performs zero irreversible mutations and never consumes `SingleUseWrapper` custody.
//!   - `ChainOutputSlot` (`ChainOutputSlotAdmissionReturn`; `ServiceDeclarationCapabilities`, `CurrentReference`, `InspectedReferenceStatus`, `SingleAuthorizationEvaluation`, `PaginatedAuthorizationBatch`, `DeploymentAndLocatorsRecord`, `AssetSupplyAndParameterSetsRecord`, `EntitlementTransitionsAndLocksRecord`, `PaginatedGrantRequests`, `AccountAndEnvelopeKeysRecord`, `VerifiedStateAndEventProofs`, `RecoveredEnvelopeRecord`, `ResourceAndSponsorshipEstimate`, wire codes `1_u8..=13_u8`).
//!   - `ChainCrossSlotRelation` (`ChainCrossSlotRelationAdmissionReturn`; `HolderScopeContainsOperationAndTargets`, `ChainFormsMatchesPrincipalAndEntitlementWidth`, `PricedDeploymentRequiresSoftOrHigherTier`, `BaseRestrictsToPublicOrProjectDogfoodPolicy`, `ChainPqDisablesStandaloneClassicalAndRequiresProofs`, `AuthorizationPreservesCompleteAttemptContext`, `EntitlementRemainsSingleAssetBound`, `DeploymentCoversEveryLiveParameterSetSidecar`, `RecoveredEnvelopeRestrictsToRecipientDeliveryRole`, wire codes `1_u8..=9_u8`).
//!   - `ChainEffectPosture` (`ChainEffectPostureAdmissionReturn`; `ReadOnlyExternalView` `"read_only_external_view"` at `1_u8`, `IrreversibleMutation` `"irreversible_mutation"` at `2_u8`), `ChainFinalityMode` (`ChainFinalityModeAdmissionReturn`; `Compensable` `"compensable"` at `1_u8`, `Resumable` `"resumable"` at `2_u8`, `Terminal` `"terminal"` at `3_u8`), and `ChainCrashRepetitionPolicy` (`ChainCrashRepetitionPolicyAdmissionReturn`; `IdempotentReadOnlyQuery` `"idempotent_read_only_query"` at `1_u8`, `NonIdempotentWrite` `"non_idempotent_write"` at `2_u8`).
//!   - `PricedSettlementTier` (`PricedSettlementTierAdmissionReturn`; `Soft` `"soft"` at `1_u8`, `Hard` `"hard"` at `2_u8`, `Settled` `"settled"` at `3_u8`, `LC-04`) narrowing `SettlementTierIdentifier` from [`protocol_products::deployment_identity`] by excluding `Included` so infallible priced stage-plan construction makes `Included` unrepresentable, and exposing total infallible widening `const fn into_settlement_tier(self) -> SettlementTierIdentifier`.
//!   - Narrowed closed-set subsets for infallible construction (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, each declaring `ALL` in strictly ascending `Ord` order, `const fn name(self) -> &'static str`, and total infallible widening with zero shared variant prefix or suffix):
//!     - `NonArchiveChainOperation` (twelve variants `ReadServiceDeclaration` through `VerifyStateAndEventProofs` plus `EstimateFeeAndResources`, excluding `RecoverArchiveEnvelope`, widening via `const fn into_chain_operation(self) -> ChainOperation`).
//!     - `BaseUnpricedHashCardForm` (`FirstFinderEscrowPublic`, `PublicRightsHolder`, `ProjectPackageDogfood`, `LC-03`, `S23`) and `ChainPqPricedHashCardForm` (`PublicRightsHolder`, `ProjectPackageDogfood`, `ConfidentialCatalog`, `LC-03`, `S43`), each widening via `const fn into_hash_card_form(self) -> DeploymentHashCardFormDescriptor` over [`protocol_products::compatibility_suite`].
//!     - `PureLatticePqVerifierForm` (`Cat5RegimeB`, `Cat5RegimeA`, `Cat3RegimeB`, `Cat3RegimeA`) and `ChainPqAdmittedVerifierForm` (`Lnp22VeCat5RegimeB`, `Lnp22VeCat5RegimeA`, `AlternativeDConjunctiveRegimeB`, `AlternativeDConjunctiveRegimeA`, `Lnp22VeCat3RegimeB`, `Lnp22VeCat3RegimeA`, `BS29`), each widening via `const fn into_verifier_form(self) -> VerifierForm` over [`protocol_products::delivery_statements`].
//!     - `BaseRecipientArchiveEnvelopeForm` (`C12MpCat5AssetMlwe`, `BonehBoyenBls12_381AssetElGamal`, `BonehBoyenBls12_381EntitlementElGamal`, `BonehBoyenBn254AssetElGamal`, `BonehBoyenBn254EntitlementElGamal`, `AlternativeDDualEntitlement`, `C12MpCat3AssetMlwe`) and `ChainPqRecipientArchiveEnvelopeForm` (`Cat5AssetMlwe`, `ConjunctiveAlternativeDEntitlement`, `Cat3AssetMlwe`, `LC-05`, `BS29`), each widening via `const fn into_envelope_form(self) -> EnvelopeProductFormDescriptor` over [`protocol_products::envelope_and_pop_forms`].
//! - Holder-scoped least-authority access scope (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), ensuring every constructed chain adapter handle is restricted to the exact chain, contracts, alias namespaces, and operations its holder declares rather than the whole outside service:
//!   - `ChainContractTargetScope` (`RegistryBoundDefaultsOnly`, `AllowlistedPrincipals(BTreeSet<PrincipalId>)`), `ChainNamespaceTargetScope` (`NoAliasNamespaceReads`, `AllowlistedNamespaces(BTreeSet<String>)`), and invariant-checked allowlist witnesses `VerifiedBaseContractAllowlist` (`try_new(params: VerifiedBaseContractAllowlistConstructorParams) -> VerifiedBaseContractAllowlistTryNewReturn`), `VerifiedChainPqContractAllowlist` (`try_new(params: VerifiedChainPqContractAllowlistConstructorParams) -> VerifiedChainPqContractAllowlistTryNewReturn`), and `VerifiedAliasNamespaceAllowlist` (`try_new(params: VerifiedAliasNamespaceAllowlistConstructorParams) -> VerifiedAliasNamespaceAllowlistTryNewReturn`), each encapsulating a private non-empty bounded `BTreeSet` with `*TryNewReturn = Result<Self, ChainDeclarationError>`.
//!     Reuses `Caip2ChainId`, namespace-narrowed `Eip155Caip2ChainId` and `ChainPqCaip2ChainId`, consuming `Caip2ChainIdNarrowing` (`Eip155(Eip155Caip2ChainId)`, `ChainPq(ChainPqCaip2ChainId)`), and `Caip2ChainId::into_narrowing` directly from [`protocol_products::intent_and_voucher_forms`] without redeclaring local narrowed `CAIP-2` wrappers.
//!   - `ChainAccessScope` (private validated fields `chain_identifier: ChainIdentifier`, `caip2_chain_id: Caip2ChainId`, `allowed_operations: BTreeSet<ChainOperation>`, `contract_scope: ChainContractTargetScope`, `namespace_scope: ChainNamespaceTargetScope`, and `permits_archive_history_reads: bool`):
//!     - Boundary admission via `ChainAccessScope::try_new(params: ChainAccessScopeConstructorParams) -> ChainAccessScopeTryNewReturn` (`Result<ChainAccessScope, ChainDeclarationError>`) narrows `caip2_chain_id` via `Caip2ChainId::into_narrowing` against `chain_identifier` (`Caip2ChainIdNarrowing::Eip155` on `Base`, `Caip2ChainIdNarrowing::ChainPq` on `ChainPq`), enforcing non-empty `allowed_operations`, `1..=MAX_SCOPE_ALLOWED_CONTRACTS` contract `PrincipalId`s all passing `PrincipalId::decode_receipt` under `chain_identifier.principal_form()` (`20` B `EvmBytes20` on `Base` vs `64` B `ProtocolBytes64` on `ChainPq`, `LC04`), `1..=MAX_SCOPE_ALLOWED_NAMESPACES` non-whitespace printable-ASCII namespaces in `MIN_ALIAS_NAMESPACE_BYTES..=MAX_ALIAS_NAMESPACE_BYTES` (`LC-01`), refusal of `RecoverArchiveEnvelope` in `allowed_operations` when `!permits_archive_history_reads`, and refusal of `AllowlistedNamespaces` when `ReadAssetSupplyAndParameterSets` is absent from `allowed_operations`.
//!     - Infallible construction from typed state via `ChainAccessScope::from_validated(params: ValidatedChainAccessScopeParams) -> Self` (`ValidatedChainAccessScopeParams { pub contract_binding: ValidatedChainContractBinding, pub operations_and_namespaces: ValidatedOperationsAndNamespaces }`) reaches every valid `ChainAccessScope` state with zero runtime checks and zero defaulted or backfilled fields:
//!       `ValidatedChainContractBinding` (`Base { caip2_chain_id: Eip155Caip2ChainId, allowlisted_contracts: Option<VerifiedBaseContractAllowlist> }`, `ChainPq { caip2_chain_id: ChainPqCaip2ChainId, allowlisted_contracts: Option<VerifiedChainPqContractAllowlist> }`) pairs narrowed `CAIP-2` chain identity (`Eip155Caip2ChainId` / `ChainPqCaip2ChainId` from [`protocol_products::intent_and_voucher_forms`]) with width-matched contracts.
//!       `ValidatedOperationsAndNamespaces` (`NoNamespacesArchiveDisallowed { primary_operation: NonArchiveChainOperation, additional_operations: BTreeSet<NonArchiveChainOperation> }`, `NoNamespacesArchivePermitted { primary_operation: ChainOperation, additional_operations: BTreeSet<ChainOperation> }`, `AllowlistedNamespacesArchiveDisallowed { allowlisted_namespaces: VerifiedAliasNamespaceAllowlist, additional_operations: BTreeSet<NonArchiveChainOperation> }`, `AllowlistedNamespacesArchivePermitted { allowlisted_namespaces: VerifiedAliasNamespaceAllowlist, additional_operations: BTreeSet<ChainOperation> }`) guarantees non-empty `allowed_operations`, `ReadAssetSupplyAndParameterSets` inclusion whenever namespaces are allowlisted, and `RecoverArchiveEnvelope` exclusion whenever `!permits_archive_history_reads`.
//!     - Exposes typed getters, consuming chain narrowing `into_chain_narrowing(self) -> ChainAccessScopeChainNarrowing` (`Base(BaseChainAccessScope)`, `ChainPq(ChainPqChainAccessScope)`, exhaustive `match` on `self.chain_identifier` checking nothing again, each arm exposing `as_access_scope` and `into_access_scope`), `admits_operation(&self, operation: ChainOperation) -> bool`, `admits_contract(&self, contract: &PrincipalId, registry_contract: &PrincipalId, adapter_registry_contract: &PrincipalId) -> bool`, `admits_namespace(&self, namespace: &str) -> bool`, and `contains_subscope(&self, requested: &ChainAccessScope) -> bool` so `chain-port/acceptance` refuses any stage plan attempting to widen its holder handle's authority.
//! - Pre-fold service-read capability descriptors and member declarations (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), read ahead of the DAG fold without performing state-mutating side effects:
//!   - Capability, contract-pair, digest, and bound witnesses (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, private validated fields admitted via `try_new` over single-class-per-file `*ConstructorParams` parameter bundles returning `*TryNewReturn = Result<Self, ChainDeclarationError>`): `DistinctBaseContractPair` (`DistinctBaseContractPairConstructorParams` -> `DistinctBaseContractPairTryNewReturn`) and `DistinctChainPqContractPair` (`DistinctChainPqContractPairConstructorParams` -> `DistinctChainPqContractPairTryNewReturn`, distinct non-zero `20`-byte `EvmBytes20` vs `64`-byte `ProtocolBytes64` `registry_contract` and `adapter_registry_contract`), and `Copy` `NonZeroEvmDigest32` (`NonZeroEvmDigest32ConstructorParams` -> `NonZeroEvmDigest32TryNewReturn`, non-zero `[u8; EVM_BLOCK_HASH_BYTES]`).
//!     Runtime and quorum bound `Copy` witnesses: `BoundedCtJmtProofCeilingBytes` (`BoundedCtJmtProofCeilingBytesConstructorParams` -> `BoundedCtJmtProofCeilingBytesTryNewReturn`, `1..=MAX_CT_PROOF_PACKET_BYTES`), `BoundedChainPqTxMaxBytes` (`BoundedChainPqTxMaxBytesConstructorParams` -> `BoundedChainPqTxMaxBytesTryNewReturn`, `>= MAX_INTENT_CALL_PAYLOAD_BYTES`), `BoundedChainPqMaxContractCodeBytes` (`BoundedChainPqMaxContractCodeBytesConstructorParams` -> `BoundedChainPqMaxContractCodeBytesTryNewReturn`, `>= CHAIN_PQ_MAX_CONTRACT_CODE_BYTES`), `BoundedPoaValidatorCount` (`BoundedPoaValidatorCountConstructorParams` -> `BoundedPoaValidatorCountTryNewReturn`, `>= MIN_POA_VALIDATOR_OPERATOR_COUNT`), and `BoundedQuorumEndpointCount` (`BoundedQuorumEndpointCountConstructorParams` -> `BoundedQuorumEndpointCountTryNewReturn`, `>= MIN_QUORUM_ENDPOINT_COUNT`).
//!     Closed `Copy` `ValidatedBasePricingPolicySet` (`ZeroPricePublicOnly` `"zero_price_public_only"`, `WithProjectDogfoodFlowProof` `"with_project_dogfood_flow_proof"`; `ALL`, `const fn name(self) -> &'static str`, and `fn into_pricing_policy_set(self) -> BTreeSet<BaseCatalogPricingPolicy>`) types non-empty `Base` pricing-policy sets for infallible construction with zero shared variant prefix or suffix.
//!   - `BaseServiceCapabilities` (private validated fields, constructed at boundaries via `BaseServiceCapabilities::try_new(params: BaseServiceCapabilitiesConstructorParams) -> BaseServiceCapabilitiesTryNewReturn` where `BaseServiceCapabilitiesTryNewReturn = Result<BaseServiceCapabilities, ChainDeclarationError>`, and infallibly from typed state via `BaseServiceCapabilities::from_validated(params: ValidatedBaseServiceCapabilitiesParams) -> Self`):
//!     - Binds `caip2_chain_id: Caip2ChainId` (`Caip2ChainNamespace::Eip155`), distinct non-zero `20`-byte `registry_contract: PrincipalId` and `adapter_registry_contract: PrincipalId` (`PrincipalIdFormDescriptor::EvmBytes20`), non-empty `admitted_pricing_policies: BTreeSet<BaseCatalogPricingPolicy>` (over `BaseCatalogPricingPolicy::{PublicPlaintextZeroPrice, ProjectDogfoodFlowProof}` from [`crate::ledger_views`], requiring `PublicPlaintextZeroPrice` membership) paired with `confidential_paid_catalogs_disabled: bool` required `true` (`LC-03`, `S23`), non-empty `admitted_content_terms_forms: BTreeSet<ContentTermsFormDescriptor>` with `requires_mandatory_content_terms: bool` required `true` (`LI-01`), and `requires_day_one_pq_key_commitment: bool` plus `requires_mldsa87_rotation_self_signature: bool` both required `true` (`LC-01`, `X33`).
//!     - Binds `rip7212_p256_attestation_verifier_enabled: bool` required `true` (`LC-08`), `direct_entitlement_transfer_and_approval_disabled: bool` and `reentrancy_and_envelope_recording_enforced: bool` both required `true` (`LC-11`), `dynamic_unbounded_supply_enabled: bool` required `true` (`R10`), `state_locked_deployment_id_allocation_enabled: bool` required `true` (`FF-04`), non-empty `admitted_verifier_forms: BTreeSet<VerifierForm>` and `admitted_payment_asset_forms: BTreeSet<PaymentAssetIdFormDescriptor>`, `tls_profile_form: TlsProfileDescriptorFormDescriptor`, and `quorum_endpoint_count: u8` (`>= MIN_QUORUM_ENDPOINT_COUNT`, `LC-06`, `R13`).
//!     - `from_validated` accepts `ValidatedBaseServiceCapabilitiesParams` holding `caip2_chain_id: Eip155Caip2ChainId` (from [`protocol_products::intent_and_voucher_forms`]), `contracts: DistinctBaseContractPair`, `pricing_policy_set: ValidatedBasePricingPolicySet`, `(primary_content_terms_form, additional_content_terms_forms)`, `(primary_verifier_form, additional_verifier_forms)`, `(primary_payment_asset_form, additional_payment_asset_forms)`, `tls_profile_form: TlsProfileDescriptorFormDescriptor`, and `quorum_endpoint_count: BoundedQuorumEndpointCount`, reaching every valid `BaseServiceCapabilities` state with zero runtime checks and zero defaulted or backfilled fields.
//!   - `ImportedHardBFreezeSnapshot` (`Copy`; private validated fields `base_freeze_block_height: u64`, `base_freeze_block_hash: [u8; EVM_BLOCK_HASH_BYTES]`, `base_freeze_state_root: [u8; EVM_BLOCK_HASH_BYTES]`, narrowed `imported_genesis_state_root: CtMerkle512Root` from [`protocol_products::merkle_commitment`], `verified_mldsa87_anchor_records: u64`, and `auto_refunded_undelivered_locks: u64`, exposing typed getters plus `const fn secp256k1_migration_authority_admitted(&self) -> bool` returning `false` and `const fn swarm_ciphertext_reencryption_required(&self) -> bool` returning `false`) and closed sum `ChainPqBFreezeContinuitySummary` (`Copy`; `PreCutoverBaseLive`, `ImportedHardSnapshot(ImportedHardBFreezeSnapshot)` with `const fn posture(&self) -> BFreezeContinuityPosture` over [`crate::ledger_views`]):
//!     `ImportedHardBFreezeSnapshot::try_new(params: ImportedHardBFreezeSnapshotConstructorParams) -> ImportedHardBFreezeSnapshotTryNewReturn` enforces `base_freeze_block_height >= 1`, non-zero `base_freeze_block_hash` and `base_freeze_state_root`, `imported_genesis_state_root.into_narrowing()` matching `MerkleRootNarrowing::CtMerkle512_4kV1(ct_root)`, `!secp256k1_migration_authority_admitted` (`X33`), and `!swarm_ciphertext_reencryption_required` (`LC09`, `S43`, `R11`, `R13`), while `ImportedHardBFreezeSnapshot::from_validated(params: ValidatedImportedHardBFreezeSnapshotParams) -> Self` maps `std::num::NonZeroU64`, `NonZeroEvmDigest32`, and `CtMerkle512Root` infallibly so illegal `B_freeze` states are unrepresentable.
//!   - `ChainPqServiceCapabilities` (private validated fields, constructed at boundaries via `ChainPqServiceCapabilities::try_new(params: ChainPqServiceCapabilitiesConstructorParams) -> ChainPqServiceCapabilitiesTryNewReturn` where `ChainPqServiceCapabilitiesTryNewReturn = Result<ChainPqServiceCapabilities, ChainDeclarationError>`, and infallibly from typed state via `ChainPqServiceCapabilities::from_validated(params: ValidatedChainPqServiceCapabilitiesParams) -> Self`):
//!     - Binds `caip2_chain_id: Caip2ChainId` (`Caip2ChainNamespace::ChainPq`), distinct non-zero `64`-byte `registry_contract: PrincipalId` and `adapter_registry_contract: PrincipalId` (`PrincipalIdFormDescriptor::ProtocolBytes64`, `LC04`), `native_mldsa87_0x03_and_cshake256_512_enabled: bool`, `shake256_0x06_and_kmac256_0x08_enabled: bool`, `mlwe_pop_0x09_and_deliver_0x0a_enabled: bool`, `contract_only_p256_p384_0x0b_enabled: bool`, `p256_p384_0x0b_sender_auth_disabled: bool`, `sha512_0x0d_and_randao_0x0e_enabled: bool`, `legacy_0x01_ecrecover_disabled_from_genesis: bool`, and `legacy_0x07_disabled_from_genesis: bool` (all required `true` so standalone classical sender or curve precompiles cannot execute on native `QRVM`, `LC-01`, `LC-08`, `BS29`).
//!     - Binds `pairing_precompile_mode: PqPairingPrecompileMode` (`DisabledStandaloneClassical` or `ConjunctiveAlternativeDOnly` from [`crate::ledger_views`], `BS29`), `utility_precompile_posture: PqUtilityPrecompilePosture`, `stark_verifier_posture: PqStarkVerifierPosture`, `ct_jmt_512_proof_ceiling_bytes: usize` (`1..=MAX_CT_PROOF_PACKET_BYTES`, strictly `< CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES` `4_096` `< 4 KiB` `ct_getProof`, `LC-06`), `receipts_root_64b_and_segregated_witness_enabled: bool` (`true`, `LC-06`), `tx_max_size_bytes: usize` (`>= MAX_INTENT_CALL_PAYLOAD_BYTES` `1_572_864`), `max_contract_code_bytes: usize` (`>= CHAIN_PQ_MAX_CONTRACT_CODE_BYTES` `65_536`), and `poa_validator_operator_count: u16` (`>= MIN_POA_VALIDATOR_OPERATOR_COUNT` `21` with `single_operator_power_below_one_third: bool` required `true`, `LC09`, `R13`).
//!     - Binds `native_sponsorship_and_quota_allowances_enabled: bool` (`true`, `LC-07`, `LC-10`), `three_dimensional_vector_metering_enabled: bool` (`true`, `LC-07`, `LC-10`, `R13`), `requires_mandatory_content_terms: bool` (`true`, `LI-01`), `direct_entitlement_transfer_and_approval_disabled: bool` and `reentrancy_and_envelope_recording_enforced: bool` (`true`, `LC-11`), `dynamic_unbounded_supply_enabled: bool` (`true`, `R10`), `state_locked_deployment_id_allocation_enabled: bool` (`true`, `FF-04`), and `b_freeze_continuity: ChainPqBFreezeContinuitySummary` (`LC09`, `S43`, `R11`, `R13`, `X33`).
//!     - Binds non-empty `admitted_verifier_forms: BTreeSet<VerifierForm>` (refusing standalone classical `SchnorrG2Direct` and `SchnorrBn254G2FirstMessage` on `Chain_PQ` and admitting `AlternativeDConjunctive*` solely when `pairing_precompile_mode == PqPairingPrecompileMode::ConjunctiveAlternativeDOnly`, `BS29`), non-empty `admitted_content_terms_forms: BTreeSet<ContentTermsFormDescriptor>` and `admitted_payment_asset_forms: BTreeSet<PaymentAssetIdFormDescriptor>`, `tls_profile_form: TlsProfileDescriptorFormDescriptor`, and `quorum_endpoint_count: u8` (`>= MIN_QUORUM_ENDPOINT_COUNT`, `LC-06`, `R13`).
//!     - `from_validated` accepts `ValidatedChainPqServiceCapabilitiesParams` pairing `caip2_chain_id: ChainPqCaip2ChainId` (from [`protocol_products::intent_and_voucher_forms`]), `contracts: DistinctChainPqContractPair`, closed `ValidatedChainPqVerifierPolicy` (`DisabledStandaloneClassical { primary_verifier: PureLatticePqVerifierForm, additional_verifiers: BTreeSet<PureLatticePqVerifierForm> }`, `ConjunctiveAlternativeDOnly { primary_verifier: ChainPqAdmittedVerifierForm, additional_verifiers: BTreeSet<ChainPqAdmittedVerifierForm> }`), `utility_precompile_posture`, `stark_verifier_posture`, `BoundedCtJmtProofCeilingBytes`, `BoundedChainPqTxMaxBytes`, `BoundedChainPqMaxContractCodeBytes`, `BoundedPoaValidatorCount`, `b_freeze_continuity`, non-empty `(primary, additional)` content-terms and payment-asset sets, `tls_profile_form`, and `BoundedQuorumEndpointCount` with zero runtime checks and zero defaulted fields.
//!   - Closed sum `ChainServiceCapabilities` (`Base(BaseServiceCapabilities)`, `ChainPq(ChainPqServiceCapabilities)`), exposing `chain_identifier(&self) -> ChainIdentifier`, `chain_forms_identifier(&self) -> ChainFormsIdentifier`, `caip2_chain_id(&self) -> &Caip2ChainId`, `registry_contract(&self) -> &PrincipalId`, `adapter_registry_contract(&self) -> &PrincipalId`, `tls_profile_form(&self) -> TlsProfileDescriptorFormDescriptor`, and `quorum_endpoint_count(&self) -> u8`.
//!     Also exposes `admits_verifier_form(&self, verifier_form: VerifierForm) -> bool`, `admits_content_terms_form(&self, terms_form: ContentTermsFormDescriptor) -> bool`, `admits_payment_asset_form(&self, asset_form: PaymentAssetIdFormDescriptor) -> bool`, and `admits_hash_card_form(&self, hash_card_form: DeploymentHashCardFormDescriptor, is_priced: bool) -> bool` (enforcing `$0.00`-only `FirstFinderEscrowPublic` across both chains, refusing `ExplicitPublisherConfidential` and priced `ExplicitPublisherPublicRightsHolder` on `Base`, and requiring `BaseCatalogPricingPolicy::ProjectDogfoodFlowProof` membership for priced `ExplicitPublisherPublicProjectPackage` on `Base` per `LC-03`, `S23`, and `S43`).
//!   - `ChainDeclaredEffect` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `ReadOnlyExternalView`, `IrreversibleMutation { finality_mode: ChainFinalityMode, refusal_can_follow_own_effect: bool }`, exposing `const fn effect_posture(self) -> ChainEffectPosture`, `const fn performs_irreversible_effect(self) -> bool`, `const fn finality_mode(self) -> Option<ChainFinalityMode>`, and `const fn refusal_can_follow_own_effect(self) -> bool`).
//!   - `ChainMemberDeclaration` (private validated fields, constructed at boundaries via `ChainMemberDeclaration::try_new(params: ChainMemberDeclarationConstructorParams) -> ChainMemberDeclarationTryNewReturn` where `ChainMemberDeclarationTryNewReturn = Result<ChainMemberDeclaration, ChainDeclarationError>`, and infallibly from typed state via `ChainMemberDeclaration::from_validated(params: ValidatedChainMemberDeclarationParams) -> Self`):
//!     - Binds `identifier: ChainIdentifier`, `access_scope: ChainAccessScope`, `service_capabilities: ChainServiceCapabilities`, `expected_chain_forms: ChainFormsIdentifier`, and `deployment_id_allocation_form: DeploymentIdFormDescriptor` (projecting `SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::DeploymentId, .. }` via `DeploymentIdFormDescriptor::single_use_form_descriptor` from [`protocol_products::deployment_identity`] over [`boundary_wrappers::single_use_wrapper`], `FF-04`).
//!     - Binds non-empty `admitted_archive_envelope_forms: BTreeSet<EnvelopeProductFormDescriptor>` (restricted strictly to `EnvelopeChannelRole::RecipientDelivery` over [`envelope_port::declaration`] and `identifier.admits_capability_choice(...)` so `Q17g` pairwise `MlKem1024*PairwiseSecretSync` forms and standalone classical `Chain_PQ` forms are refused, `LC-05`, `BS29`), `operation_declarations: &'static [ChainOperationSlotDeclaration]` (matching `CHAIN_OPERATION_DECLARATIONS` in strictly ascending `ChainOperation` `Ord` order with zero repeats and empty `single_use_consumed_input_slots`), `declared_effect: ChainDeclaredEffect` (requiring `ReadOnlyExternalView`), `crash_repetition_policy: ChainCrashRepetitionPolicy` (requiring `IdempotentReadOnlyQuery`), and `can_raise_post_admission_refusal: bool` (requiring `true`).
//!     - `from_validated` accepts `ValidatedChainMemberDeclarationParams { pub member_binding: ValidatedChainMemberBinding, pub deployment_id_allocation_form: DeploymentIdFormDescriptor }` over relational witnesses `VerifiedBaseScopeAndCapabilities` (`try_new(params: VerifiedBaseScopeAndCapabilitiesConstructorParams) -> VerifiedBaseScopeAndCapabilitiesTryNewReturn`, `from_validated(params: ValidatedBaseScopeAndCapabilitiesParams) -> Self`) and `VerifiedChainPqScopeAndCapabilities` (`try_new(params: VerifiedChainPqScopeAndCapabilitiesConstructorParams) -> VerifiedChainPqScopeAndCapabilitiesTryNewReturn`, `from_validated(params: ValidatedChainPqScopeAndCapabilitiesParams) -> Self`).
//!       Each witness pairs `(BaseChainAccessScope, BaseServiceCapabilities)` or `(ChainPqChainAccessScope, ChainPqServiceCapabilities)` via `try_new` checking `caip2_chain_id` equality (`*TryNewReturn = Result<Self, ChainDeclarationError>`), or constructs infallibly via `from_validated` sharing one `Eip155Caip2ChainId` or `ChainPqCaip2ChainId` from [`protocol_products::intent_and_voucher_forms`].
//!       `ValidatedChainMemberBinding` (`Base { scope_and_capabilities: VerifiedBaseScopeAndCapabilities, primary_archive_envelope_form: BaseRecipientArchiveEnvelopeForm, additional_archive_envelope_forms: BTreeSet<BaseRecipientArchiveEnvelopeForm> }`, `ChainPq { scope_and_capabilities: VerifiedChainPqScopeAndCapabilities, primary_archive_envelope_form: ChainPqRecipientArchiveEnvelopeForm, additional_archive_envelope_forms: BTreeSet<ChainPqRecipientArchiveEnvelopeForm> }`) binds `&CHAIN_OPERATION_DECLARATIONS`, `ChainDeclaredEffect::ReadOnlyExternalView`, `ChainCrashRepetitionPolicy::IdempotentReadOnlyQuery`, and `can_raise_post_admission_refusal = true` with zero runtime checks and zero defaulted fields.
//!     - Exposes typed getters alongside `deployment_id_single_use_form(&self) -> SingleUseFormDescriptor`, `operation_declaration(&self, operation: ChainOperation) -> &ChainOperationSlotDeclaration`, `performs_irreversible_effect(&self) -> bool`, `finality_mode(&self) -> Option<ChainFinalityMode>`, `refusal_can_follow_own_effect(&self) -> bool`, and pre-fold declaration fingerprinter `fingerprint_declaration(&self, params: ProductKeyedDigestParams<'_>) -> ChainDeclarationFingerprintReturn` (`Result<InputFingerprint, ChainDeclarationError>`, delegating `KeyedDigestParams` under `CHAIN_DECLARATION_KEYED_DIGEST_CUSTOMIZATION` to `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`] via checked `u32::try_from` / `usize::checked_add` and wrapping the `KeyedDigest` in `InputFingerprint::try_new` from [`boundary_wrappers::idempotency_primitives`] without exposing raw secret bytes).
//! - Stage plan parameters, borrowed resource-estimation target forms, thirteen-operation slot form bundles, and static operation-declaration tables (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - `ValidatedStageSettlementTierPolicy` (`Copy`; `Unpriced { minimum_tier: SettlementTierIdentifier }`, `PricedSoftOrHigher(PricedSettlementTier)`, exposing `const fn is_priced(self) -> bool` and `const fn minimum_settlement_tier(self) -> SettlementTierIdentifier`, making `Included` unrepresentable on priced plans, `LC-04`).
//!   - Operation-admitting scope witnesses `VerifiedBaseOperationScope` (`try_new(params: VerifiedBaseOperationScopeConstructorParams) -> VerifiedBaseOperationScopeTryNewReturn`, `from_validated(params: ValidatedBaseOperationScopeParams) -> Self`) and `VerifiedChainPqOperationScope` (`try_new(params: VerifiedChainPqOperationScopeConstructorParams) -> VerifiedChainPqOperationScopeTryNewReturn`, `from_validated(params: ValidatedChainPqOperationScopeParams) -> Self`), encapsulating private `(operation: ChainOperation, required_access_scope: BaseChainAccessScope | ChainPqChainAccessScope)` with `*TryNewReturn = Result<Self, ChainDeclarationError>`.
//!     Constructed at boundaries from an existing narrowed scope via `try_new` checking `scope.as_access_scope().admits_operation(operation)`, or infallibly via `from_validated` over `Eip155Caip2ChainId` or `ChainPqCaip2ChainId` from [`protocol_products::intent_and_voucher_forms`], optional contract allowlist witness, and `ValidatedOperationIncludedScope` (`NoNamespacesArchiveDisallowed`, `NoNamespacesArchivePermitted`, `AllowlistedNamespacesArchiveDisallowed`, `AllowlistedNamespacesArchivePermitted`) inserting `target_operation` directly into `allowed_operations` with zero runtime checks.
//!   - `ChainStagePlanParams` (private validated fields, constructed at boundaries via `ChainStagePlanParams::try_new(params: ChainStagePlanParamsConstructorParams) -> ChainStagePlanParamsTryNewReturn` where `ChainStagePlanParamsTryNewReturn = Result<ChainStagePlanParams, ChainDeclarationError>`, and constructed infallibly from typed state via `ChainStagePlanParams::from_validated(params: ValidatedChainStagePlanParams) -> Self` with zero redundant post-construction `validate(&self)` re-checks):
//!     - Binds `operation: ChainOperation`, `expected_chain: ChainIdentifier`, `expected_chain_forms: ChainFormsIdentifier` (`== expected_chain.chain_forms_identifier()`), `required_access_scope: ChainAccessScope` (matching `expected_chain` and admitting `operation`), `release_compatibility_form: ReleaseCompatibilitySetFormDescriptor` (refusing `PostQuantumOnly` on `Base`), `minimum_settlement_tier: SettlementTierIdentifier`, `is_priced_deployment: bool` (enforcing `Soft` or higher when `is_priced_deployment` via `SettlementTierIdentifier::validate_for_deployment_pricing`, `LC-04`), and `observation_correlation_scope: Option<ExecutionIdempotencyScopeKind>` over [`boundary_wrappers::idempotency_primitives`].
//!     - Binds optional form filters `expected_hash_card_form: Option<DeploymentHashCardFormDescriptor>` (refusing priced `FirstFinderEscrowPublic` across both chains and refusing `ExplicitPublisherConfidential` or priced `ExplicitPublisherPublicRightsHolder` on `Base`, `LC-03`, `S23`), `expected_content_terms_form: Option<ContentTermsFormDescriptor>` (`LI-01`), `expected_verifier_form: Option<VerifierForm>` (requiring `expected_chain.admits_capability_choice(verifier_form.capability_choice())`, `BS29`), `expected_payment_asset_form: Option<PaymentAssetIdFormDescriptor>` (`LC-10`), and `expected_archive_envelope_form: Option<EnvelopeProductFormDescriptor>` (restricted to `EnvelopeChannelRole::RecipientDelivery` and `expected_chain.admits_capability_choice(...)`, `LC-05`, `BS29`).
//!     - `from_validated` accepts `ValidatedChainStagePlanParams { pub chain_binding: ValidatedChainStagePlanBinding, pub expected_content_terms_form: Option<ContentTermsFormDescriptor>, pub expected_payment_asset_form: Option<PaymentAssetIdFormDescriptor>, pub observation_correlation_scope: Option<ExecutionIdempotencyScopeKind> }`, reaching every valid `ChainStagePlanParams` state with zero runtime checks and zero defaulted or backfilled fields:
//!       `ValidatedChainStagePlanBinding::Base` pairs `VerifiedBaseOperationScope`, `ValidatedBaseStagePricingAndHashCard` (`Copy`; `Unpriced { minimum_tier: SettlementTierIdentifier, expected_hash_card_form: Option<BaseUnpricedHashCardForm> }`, `PricedProjectDogfood { minimum_tier: PricedSettlementTier, constrain_to_project_package_hash_card: bool }`), `Option<VerifierForm>`, and `Option<BaseRecipientArchiveEnvelopeForm>` (fixing `ReleaseCompatibilitySetFormDescriptor::DualStage` as the sole valid `Base` release set).
//!       `ValidatedChainStagePlanBinding::ChainPq` pairs `VerifiedChainPqOperationScope`, `ReleaseCompatibilitySetFormDescriptor`, `ValidatedChainPqStagePricingAndHashCard` (`Copy`; `UnpricedCatalog { minimum_tier: SettlementTierIdentifier, expected_hash_card_form: Option<DeploymentHashCardFormDescriptor> }`, `PricedSoftOrHigher { minimum_tier: PricedSettlementTier, expected_hash_card_form: Option<ChainPqPricedHashCardForm> }`), `Option<ChainPqAdmittedVerifierForm>`, and `Option<ChainPqRecipientArchiveEnvelopeForm>`.
//!   - `ResourceEstimationInputForm` (`Copy`; `UnsignedIntentTranscript(ChainIntentTranscriptFormDescriptor)` and `StatementTranscript(ChainStatementTranscriptFormDescriptor)` over [`chain_forms_port::declaration`], plus borrow-only non-consuming `BorrowedSignedIntent(SignedIntentFormDescriptor)` and `BorrowedClaimVoucher(ClaimVoucherFormDescriptor)` over [`protocol_products::intent_and_voucher_forms`] and [`boundary_wrappers::single_use_wrapper`], exposing `const fn chain_forms_identifier(self) -> ChainFormsIdentifier` and `const fn borrows_single_use_product(self) -> bool`, `LC-07`, `LC-10`, `X33`).
//!   - Per-operation `*InputForms` and `*OutputForms` (`Copy` structs) wrapped by thirteen-variant closed sums `ChainInputForms` and `ChainOutputForms` (`Copy`, variants `ReadServiceDeclaration` through `EstimateFeeAndResources` matching `ChainOperation` with zero shared prefix or suffix, each exposing `const fn operation(&self) -> ChainOperation` and `const fn chain_identifier(&self) -> ChainIdentifier`):
//!     - Service declaration and settlement reference forms (`LC-04`, `LC04`):
//!       `ReadServiceDeclarationInputForms { pub chain_identifier: ChainIdentifier, pub expected_chain_forms: ChainFormsIdentifier, pub tls_profile_form: TlsProfileDescriptorFormDescriptor }` and `ReadServiceDeclarationOutputForms { pub chain_identifier: ChainIdentifier, pub chain_forms: ChainFormsIdentifier, pub word_layout: ChainWordLayout, pub identity_form: ChainIdentityFormDescriptor, pub principal_form: PrincipalIdFormDescriptor, pub entitlement_form: EntitlementIdFormDescriptor, pub tls_profile_form: TlsProfileDescriptorFormDescriptor }`;
//!       `CurrentSettlementReferenceInputForms { pub chain_identifier: ChainIdentifier, pub word_layout: ChainWordLayout, pub target_settlement_tier: SettlementTierIdentifier }` and `CurrentSettlementReferenceOutputForms { pub chain_identifier: ChainIdentifier, pub word_layout: ChainWordLayout, pub settlement_tier: SettlementTierIdentifier }`;
//!       `InspectReferenceTierInputForms { pub chain_identifier: ChainIdentifier, pub word_layout: ChainWordLayout, pub required_minimum_tier: SettlementTierIdentifier, pub is_priced_deployment: bool, pub requires_ct_jmt_and_receipt_proofs: bool }` and `InspectReferenceTierOutputForms { pub chain_identifier: ChainIdentifier, pub word_layout: ChainWordLayout, pub effective_minimum_tier: SettlementTierIdentifier, pub is_priced_deployment: bool, pub requires_ct_jmt_and_receipt_proofs: bool }`.
//!     - Authorization and deployment/locator forms (`LC-06`, `FF-04`, `LI-01`, `R11`):
//!       `EvaluateAuthorizationInputForms` and `EvaluateAuthorizationBatchInputForms` (`{ pub chain_identifier: ChainIdentifier, pub asset_root_scheme: CommitmentSchemeId, pub deployment_id_form: DeploymentIdFormDescriptor, pub principal_form: PrincipalIdFormDescriptor, pub entitlement_form: EntitlementIdFormDescriptor, pub handshake_key_form: HandshakeKeyCommitmentFormDescriptor, pub interval_form: IntervalIndexFormDescriptor }`) paired with `EvaluateAuthorizationOutputForms` and `EvaluateAuthorizationBatchOutputForms` (the same seven `pub` fields plus `pub carries_ct_jmt_state_proof: bool`);
//!       `ReadDeploymentAndLocatorsInputForms` and `ReadDeploymentAndLocatorsOutputForms` (`{ pub chain_identifier: ChainIdentifier, pub deployment_id_form: DeploymentIdFormDescriptor, pub compatibility_statement_form: CompatibilityStatementFormDescriptor, pub hash_card_form: DeploymentHashCardFormDescriptor, pub piece_geometry_form: PieceGeometryForm, pub content_terms_form: ContentTermsFormDescriptor, pub ciphertext_locator_form: SwarmLocatorForm, pub sidecar_locator_form: SwarmLocatorForm }` over [`protocol_products::compatibility_suite`], [`protocol_products::piece_geometry`], and [`protocol_products::swarm_locators`]).
//!     - Asset and entitlement forms (`LC-01`, `LC-05`, `LC-07`, `LC-10`, `LC-11`, `R10`):
//!       `ReadAssetSupplyAndParameterSetsInputForms { pub chain_identifier: ChainIdentifier, pub asset_root_form: MerkleRootForm, pub uses_alias_lookup: bool, pub principal_form: PrincipalIdFormDescriptor, pub pq_anchor_form: PqKeyCommitmentFormDescriptor, pub content_terms_form: ContentTermsFormDescriptor, pub parameter_set_form: ParameterSetFormDescriptor, pub claim_voucher_form: ClaimVoucherFormDescriptor }` and `ReadAssetSupplyAndParameterSetsOutputForms { pub chain_identifier: ChainIdentifier, pub asset_root_form: MerkleRootForm, pub principal_form: PrincipalIdFormDescriptor, pub pq_anchor_form: PqKeyCommitmentFormDescriptor, pub content_terms_form: ContentTermsFormDescriptor, pub parameter_set_form: ParameterSetFormDescriptor, pub claim_voucher_form: ClaimVoucherFormDescriptor }` over [`protocol_products::merkle_commitment`] and [`protocol_products::credential_forms`];
//!       `ReadEntitlementTransitionsAndLocksInputForms` and `ReadEntitlementTransitionsAndLocksOutputForms` (`{ pub chain_identifier: ChainIdentifier, pub principal_form: PrincipalIdFormDescriptor, pub entitlement_form: EntitlementIdFormDescriptor, pub interval_form: IntervalIndexFormDescriptor, pub envelope_public_key_form: EnvelopePublicKeyFormDescriptor, pub delivery_statement_form: DeliveryStatementFormDescriptor, pub verifier_form: VerifierForm, pub payment_asset_form: PaymentAssetIdFormDescriptor }` over [`protocol_products::delivery_statements`]).
//!     - Grant-request and account forms (`LC-06`, `LC-08`, `X33`):
//!       `ReadGrantRequestsBatchInputForms { pub chain_identifier: ChainIdentifier, pub asset_root_form: MerkleRootForm, pub requester_principal_form: PrincipalIdFormDescriptor, pub fulfilling_entitlement_form: EntitlementIdFormDescriptor }` and `ReadGrantRequestsBatchOutputForms { pub chain_identifier: ChainIdentifier, pub asset_root_form: MerkleRootForm, pub requester_principal_form: PrincipalIdFormDescriptor, pub fulfilling_entitlement_form: EntitlementIdFormDescriptor, pub carries_ct_jmt_state_proof: bool }`;
//!       `ReadAccountAndEnvelopeKeysInputForms` and `ReadAccountAndEnvelopeKeysOutputForms` (`{ pub chain_identifier: ChainIdentifier, pub identity_form: ChainIdentityFormDescriptor, pub account_principal_form: PrincipalIdFormDescriptor, pub handshake_key_form: HandshakeKeyCommitmentFormDescriptor, pub pq_anchor_form: PqKeyCommitmentFormDescriptor, pub did_anchor_form: DidDocumentAnchorFormDescriptor, pub envelope_public_key_form: EnvelopePublicKeyFormDescriptor, pub pop_statement_form: PopStatementFormDescriptor }`).
//!     - Proof, archive-recovery, and resource-estimation forms (`LC-05`, `LC-06`, `LC-07`, `LC-10`, `R13`, `BS29`):
//!       `VerifyStateAndEventProofsInputForms` and `VerifyStateAndEventProofsOutputForms` (`{ pub chain_identifier: ChainIdentifier, pub target_principal_form: PrincipalIdFormDescriptor, pub word_layout: ChainWordLayout, pub reference_tier: SettlementTierIdentifier, pub includes_ct_jmt_state_proofs: bool, pub includes_receipt_event_proofs: bool }`);
//!       `RecoverArchiveEnvelopeInputForms { pub chain_identifier: ChainIdentifier, pub principal_form: PrincipalIdFormDescriptor, pub entitlement_form: EntitlementIdFormDescriptor, pub interval_form: IntervalIndexFormDescriptor, pub envelope_member: EnvelopeIdentifier, pub channel_role: EnvelopeChannelRole, pub source_kind: ArchiveEnvelopeSourceKind, pub envelope_form: EnvelopeProductFormDescriptor }` and `RecoverArchiveEnvelopeOutputForms` (the same eight `pub` fields plus `pub carries_tx_envelope_inclusion_proof: bool`) over [`envelope_port::declaration`], [`crate::ledger_views`], and [`protocol_products::envelope_and_pop_forms`];
//!       `EstimateFeeAndResourcesInputForms` and `EstimateFeeAndResourcesOutputForms` (`{ pub chain_identifier: ChainIdentifier, pub word_layout: ChainWordLayout, pub acting_principal_form: PrincipalIdFormDescriptor, pub action_kind: IntentActionKind, pub target_form: ResourceEstimationInputForm, pub includes_sponsorship_evaluation: bool }`).
//!   - `ChainOutputSlotInheritance { pub output_slot: ChainOutputSlot, pub inherited_from_inputs: &'static [ChainInputSlot] }`, `ChainOperationSlotDeclaration { pub operation: ChainOperation, pub input_slots: &'static [ChainInputSlot], pub single_use_consumed_input_slots: &'static [ChainInputSlot], pub borrowed_single_use_inspection_slots: &'static [ChainInputSlot], pub output_slots: &'static [ChainOutputSlot], pub cross_slot_relations: &'static [ChainCrossSlotRelation], pub output_inheritances: &'static [ChainOutputSlotInheritance] }`, and static table `CHAIN_OPERATION_DECLARATIONS: [ChainOperationSlotDeclaration; 13]` (every `&'static [...]` slice ordered strictly in ascending `Ord` order with zero repeated entries, `single_use_consumed_input_slots` empty across all thirteen entries, and `borrowed_single_use_inspection_slots` holding `&[ChainInputSlot::ResourceEstimationTarget]` solely on `EstimateFeeAndResources`).
//! - Uniquely owned secret-free thread-safe error `ChainDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc` or `Rc` handles, zero raw secret bytes, and zero shared variant prefix or suffix):
//!   - Upstream callee-error variants surfaced intact via `std::error::Error::source` (with `From<ChainLedgerViewError>`): `LedgerViews(ChainLedgerViewError)` from [`crate::ledger_views`], `IdempotencyPrimitives(IdempotencyPrimitiveError)` from [`boundary_wrappers::idempotency_primitives`], `SecretWrapper(SecretWrapperError)` from [`boundary_wrappers::secret_wrapper`], and `DeploymentIdentity(DeploymentIdentityError)` from [`protocol_products::deployment_identity`].
//!   - Identifier, digest-bounds, and least-authority scope domain variants (`Error::source` returning `None`): `UnknownIdentifierName { domain: ChainDeclarationDomain, unrecognized_name: String }`, `UnknownWireCode { domain: ChainDeclarationDomain, wire_code: u8 }`, `DigestContextExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, `DigestTranscriptLengthOverflow`, `ScopeCaip2NamespaceMismatch { chain: ChainIdentifier, actual_namespace: Caip2ChainNamespace }`, `EmptyAllowedOperations`, `ArchiveRecoveryDisallowedByScope`, `ContractAllowlistCountOutOfBounds { actual_count: usize, max_count: usize }`, `NamespaceAllowlistRequiresAssetReadOperation`, `NamespaceAllowlistCountOutOfBounds { actual_count: usize, max_count: usize }`, and `InvalidAliasNamespaceSpelling { byte_length: usize }`.
//!   - Service-capability domain variants (`Error::source` returning `None`): `ServiceCaip2NamespaceMismatch { expected_namespace: Caip2ChainNamespace, actual_namespace: Caip2ChainNamespace }`, `DuplicateRegistryAndAdapterContracts`, `BaseConfidentialOrUnrestrictedPricingDisallowed`, `EmptyAdmittedFormSet`, `MandatoryProtocolGuardDisabled`, `QuorumEndpointCountBelowMinimum { actual_count: u8, min_count: u8 }`, `StandaloneClassicalVerifierOnChainPq { verifier_form: VerifierForm }`, `ConjunctivePairingVerifierDisallowedByMode { verifier_form: VerifierForm, pairing_mode: PqPairingPrecompileMode }`, `ProofCeilingOutOfBounds { actual_bytes: usize, max_bytes: usize }`, `ChainPqRuntimeLimitBelowFloor { actual_bytes: usize, min_bytes: usize }`, `ValidatorSetBelowBftFloor { operator_count: u16, min_operator_count: u16, single_operator_power_below_one_third: bool }`, and `InvalidBFreezeContinuitySnapshot`.
//!   - Member-declaration and stage-plan domain variants (`Error::source` returning `None`): `MemberChainMismatch { declared_chain: ChainIdentifier, actual_chain: ChainIdentifier }`, `MemberCaip2ChainIdMismatch`, `ChainFormsMismatch { expected_forms: ChainFormsIdentifier, actual_forms: ChainFormsIdentifier }`, `DisallowedArchiveEnvelopeForm { envelope_form: EnvelopeProductFormDescriptor }`, `InvalidOperationDeclarationTable`, `NonReadOnlyChainEffectDeclared { effect_posture: ChainEffectPosture, crash_repetition: ChainCrashRepetitionPolicy, can_raise_post_admission_refusal: bool }`, `StageOperationOutsideAccessScope { operation: ChainOperation }`, `PostQuantumOnlyReleaseSetOnBase`, `DisallowedStageHashCardPolicy { chain: ChainIdentifier, hash_card_form: DeploymentHashCardFormDescriptor, is_priced: bool }`, and `DisallowedStageVerifierForm { chain: ChainIdentifier, verifier_form: VerifierForm }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `#[derive(Default)]` `<Type>Overrides` and `build_<type>` builders for every owned single-class-per-file `*ConstructorParams` parameter-bundle struct, `Validated*Params` carrier struct, witness struct, `ChainAccessScope`, narrowed scope wrappers `BaseChainAccessScope` (`BaseChainAccessScopeOverrides`, `build_base_chain_access_scope`) and `ChainPqChainAccessScope` (`ChainPqChainAccessScopeOverrides`, `build_chain_pq_chain_access_scope`), capability struct, `ImportedHardBFreezeSnapshot`, `ChainMemberDeclaration`, `ChainStagePlanParams`, `ChainOutputSlotInheritance` (`ChainOutputSlotInheritanceOverrides`, `build_chain_output_slot_inheritance`), `ChainOperationSlotDeclaration` (`ChainOperationSlotDeclarationOverrides`, `build_chain_operation_slot_declaration`), and per-operation `*InputForms` / `*OutputForms` struct across both `ChainIdentifier::Base` and `ChainIdentifier::ChainPq`.
//!     Reuses `build_product_keyed_digest_params` from [`protocol_products::deployment_identity`] plus `build_eip155_caip2_chain_id` and `build_chain_pq_caip2_chain_id` from [`protocol_products::intent_and_voucher_forms`] without re-mocking imported types, and declares zero enum builders on closed sums whose arm structs carry their own builders.
//!   - Multi-sample deterministic seeded `proptest` form strategy aliases (`*Strategy = proptest::strategy::BoxedStrategy<...>`) and paired `arb_*` generators across `Base` (`20`/`32` B) and `Chain_PQ` (`64` B) boundary extremes and interior combinations:
//!     - Wire-coded closed identifier strategies: `ChainDeclarationDomainStrategy` (`arb_chain_declaration_domain`), `ChainOperationStrategy` (`arb_chain_operation`), `ChainInputSlotStrategy` (`arb_chain_input_slot`), `ChainOutputSlotStrategy` (`arb_chain_output_slot`), `ChainCrossSlotRelationStrategy` (`arb_chain_cross_slot_relation`), `ChainEffectPostureStrategy` (`arb_chain_effect_posture`), `ChainFinalityModeStrategy` (`arb_chain_finality_mode`), `ChainCrashRepetitionPolicyStrategy` (`arb_chain_crash_repetition_policy`), and `PricedSettlementTierStrategy` (`arb_priced_settlement_tier`).
//!     - Narrowed closed-set subset and pricing-policy-set strategies (`ALL`): `NonArchiveChainOperationStrategy` (`arb_non_archive_chain_operation`), `BaseUnpricedHashCardFormStrategy` (`arb_base_unpriced_hash_card_form`), `ChainPqPricedHashCardFormStrategy` (`arb_chain_pq_priced_hash_card_form`), `PureLatticePqVerifierFormStrategy` (`arb_pure_lattice_pq_verifier_form`), `ChainPqAdmittedVerifierFormStrategy` (`arb_chain_pq_admitted_verifier_form`), `BaseRecipientArchiveEnvelopeFormStrategy` (`arb_base_recipient_archive_envelope_form`), `ChainPqRecipientArchiveEnvelopeFormStrategy` (`arb_chain_pq_recipient_archive_envelope_form`), and `ValidatedBasePricingPolicySetStrategy` (`arb_validated_base_pricing_policy_set`).
//!     - Scope, capability, snapshot, member-declaration, stage-plan, and thirteen-operation slot-form strategies: `ChainAccessScopeStrategy` (`arb_chain_access_scope`), `BaseServiceCapabilitiesStrategy` (`arb_base_service_capabilities`), `ImportedHardBFreezeSnapshotStrategy` (`arb_imported_hard_b_freeze_snapshot`), `ChainPqBFreezeContinuitySummaryStrategy` (`arb_chain_pq_b_freeze_continuity_summary`), `ChainPqServiceCapabilitiesStrategy` (`arb_chain_pq_service_capabilities`), `ChainServiceCapabilitiesStrategy` (`arb_chain_service_capabilities`), `ChainMemberDeclarationStrategy` (`arb_chain_member_declaration`), `ResourceEstimationInputFormStrategy` (`arb_resource_estimation_input_form`), `ChainStagePlanParamsStrategy` (`arb_chain_stage_plan_params`), `ChainInputFormsStrategy` (`arb_chain_input_forms`), and `ChainOutputFormsStrategy` (`arb_chain_output_forms`).
//!
//! Branches (`name`, `wire_code`, `try_from_name`, `TryFrom<&str>`, `try_from_wire_code`, and `TryFrom<u8>` across all nine owned closed identifier enums):
//! - `BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE`:
//!   Condition: any closed variant of `ChainDeclarationDomain`, `ChainOperation`, `ChainInputSlot`, `ChainOutputSlot`, `ChainCrossSlotRelation`, `ChainEffectPosture`, `ChainFinalityMode`, `ChainCrashRepetitionPolicy`, or `PricedSettlementTier` is queried via `name(self)` or `wire_code(self)`.
//!   Decision: exhaustive `match` with zero wildcard arms maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling or distinct nonzero `u8` wire code (`0_u8` reserved).
//!   Dependency: none.
//!   Outcome: returns the variant's exact `&'static str` spelling or nonzero `u8` wire code.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name: &str` matches one spelling in the target identifier's `ALL` slice. Decision: total spelling scan locates the unique closed variant owning `name`. Dependency: `<Identifier>::name`. Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name: &str` matches no spelling in the target identifier's `ALL` slice (including empty, uppercase, whitespace-padded, or unrecognized spellings). Decision: spelling scan exhausts `ALL` without a match and fails closed with the target `ChainDeclarationDomain`. Dependency: `<Identifier>::name`. Outcome: returns `Err(ChainDeclarationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code: u8` matches the declared nonzero `u8` code of a variant in the target identifier's `ALL` slice. Decision: total wire-code check maps `wire_code` to its owning closed variant. Dependency: `<Identifier>::wire_code`. Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code: u8` matches no variant in the target identifier's `ALL` slice (including reserved `0_u8` and out-of-range codes). Decision: boundary check fails closed with the target `ChainDeclarationDomain`. Dependency: `<Identifier>::wire_code`. Outcome: returns `Err(ChainDeclarationError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`ChainInputSlot` single-use predicates, `PricedSettlementTier` and narrowed closed-set subset projections, `ValidatedStageSettlementTierPolicy` projections, `ResourceEstimationInputForm` projections, and `ChainDeclaredEffect` projections):
//! - `BRANCH-INPUT-SLOT-BORROWED-INSPECTION-AND-NON-CONSUMING`: Condition: any `ChainInputSlot` variant is queried via `accepts_borrowed_single_use_inspection(self)` or `consumes_single_use_input(self)`. Decision: exhaustive `match` returns `true` for `accepts_borrowed_single_use_inspection` solely on `ResourceEstimationTarget` (`false` on the remaining twelve slots) and returns `false` for `consumes_single_use_input` across all thirteen slots so read-only `chain-port` calls never consume `SingleUseWrapper` custody. Dependency: none. Outcome: returns the exact `bool`.
//! - `BRANCH-PRICED-TIER-SUBSET-AND-ESTIMATION-FORM-PROJECTIONS`: Condition: `PricedSettlementTier::into_settlement_tier`, `name` or `into_*` on `NonArchiveChainOperation`, `BaseUnpricedHashCardForm`, `ChainPqPricedHashCardForm`, `PureLatticePqVerifierForm`, `ChainPqAdmittedVerifierForm`, `BaseRecipientArchiveEnvelopeForm`, `ChainPqRecipientArchiveEnvelopeForm`, or `ValidatedBasePricingPolicySet`, `ValidatedStageSettlementTierPolicy::{is_priced, minimum_settlement_tier}`, or `ResourceEstimationInputForm::{chain_forms_identifier, borrows_single_use_product}` is evaluated across its closed arms.
//!   Decision: exhaustive `match` maps each narrowed subset or policy-set variant to its canonical `&'static str` spelling and widened target identifier or `BTreeSet<BaseCatalogPricingPolicy>` (`LC-03`–`LC-05`, `BS29`, `S23`, `S43`), projects pricing and tier floor from `ValidatedStageSettlementTierPolicy`, maps `ResourceEstimationInputForm` arms onto `ChainFormsIdentifier::{Evm, Pq}`, and flags `borrows_single_use_product == true` solely on `BorrowedSignedIntent` and `BorrowedClaimVoucher`.
//!   Dependency: `BaseCatalogPricingPolicy` from [`crate::ledger_views`], `ChainIntentTranscriptFormDescriptor` and `ChainStatementTranscriptFormDescriptor` from [`chain_forms_port::declaration`], `SignedIntentFormDescriptor::caip2_namespace` and `ClaimVoucherFormDescriptor::principal_form` from [`protocol_products::intent_and_voucher_forms`], `DeploymentHashCardFormDescriptor` from [`protocol_products::compatibility_suite`], `VerifierForm` from [`protocol_products::delivery_statements`], and `EnvelopeProductFormDescriptor` from [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns the exact `&'static str`, widened identifier, `BTreeSet<BaseCatalogPricingPolicy>`, `ChainFormsIdentifier`, or `bool`.
//! - `BRANCH-DECLARED-EFFECT-READ-ONLY`: Condition: `self` is `ChainDeclaredEffect::ReadOnlyExternalView`. Decision: exhaustive `match` projects `ChainEffectPosture::ReadOnlyExternalView`, `performs_irreversible_effect = false`, `finality_mode = None`, and `refusal_can_follow_own_effect = false`. Dependency: none. Outcome: returns `ChainEffectPosture::ReadOnlyExternalView`, `false`, `None`, or `false`.
//! - `BRANCH-DECLARED-EFFECT-IRREVERSIBLE`: Condition: `self` is `ChainDeclaredEffect::IrreversibleMutation { finality_mode, refusal_can_follow_own_effect }`. Decision: exhaustive `match` projects `ChainEffectPosture::IrreversibleMutation`, `performs_irreversible_effect = true`, `Some(finality_mode)`, and `refusal_can_follow_own_effect`. Dependency: none. Outcome: returns `ChainEffectPosture::IrreversibleMutation`, `true`, `Some(finality_mode)`, or `refusal_can_follow_own_effect`.
//!
//! Branches (allowlist witnesses, `ChainAccessScope::try_new`, `from_validated`, `into_chain_narrowing`, `admits_operation`, `admits_contract`, `admits_namespace`, and `contains_subscope`):
//! - `BRANCH-SCOPE-NAMESPACE-OR-OPERATION-REFUSAL`:
//!   Condition: `ChainAccessScope::try_new` receives `params.caip2_chain_id.into_narrowing()` disagreeing with `params.chain_identifier` (`Caip2ChainIdNarrowing::ChainPq` for `ChainIdentifier::Base` or `Caip2ChainIdNarrowing::Eip155` for `ChainIdentifier::ChainPq`), `params.allowed_operations.is_empty()`, or `params.allowed_operations` including `ChainOperation::RecoverArchiveEnvelope` while `!params.permits_archive_history_reads`.
//!   Decision: refuses cross-chain `CAIP-2` namespaces, empty `BTreeSet` operation allowlists, or archive-recovery authority without `permits_archive_history_reads`.
//!   Dependency: `Caip2ChainId::into_narrowing` and `Caip2ChainIdNarrowing::namespace` from [`protocol_products::intent_and_voucher_forms`] and `ChainIdentifier` from [`crate::ledger_views`].
//!   Outcome: returns `Err(ChainDeclarationError::ScopeCaip2NamespaceMismatch { .. })`, `Err(ChainDeclarationError::EmptyAllowedOperations)`, or `Err(ChainDeclarationError::ArchiveRecoveryDisallowedByScope)`.
//! - `BRANCH-SCOPE-CONTRACT-OR-ALIAS-ALLOWLIST-REFUSAL`: Condition: `VerifiedBaseContractAllowlist::try_new`, `VerifiedChainPqContractAllowlist::try_new`, `VerifiedAliasNamespaceAllowlist::try_new`, or `ChainAccessScope::try_new` receives `principals.len()` outside `1..=MAX_SCOPE_ALLOWED_CONTRACTS` or any `PrincipalId` failing `decode_receipt` under `EvmBytes20` vs `ProtocolBytes64` (`LC04`), `AllowlistedNamespaces` when `ReadAssetSupplyAndParameterSets` is absent from `params.allowed_operations`, or `namespaces.len()` outside `1..=MAX_SCOPE_ALLOWED_NAMESPACES`, non-printable-ASCII or whitespace characters, or byte lengths outside `MIN_ALIAS_NAMESPACE_BYTES..=MAX_ALIAS_NAMESPACE_BYTES` (`LC-01`).
//!   Decision: refuses out-of-bounds or wrong-width `BTreeSet` contract and namespace allowlists so least-authority adapter handles never carry malformed or unexercised permissions.
//!   Dependency: `PrincipalId::decode_receipt` from [`protocol_products::deployment_identity`] and `ChainIdentifier::principal_form` from [`crate::ledger_views`].
//!   Outcome: returns `Err(ChainDeclarationError::DeploymentIdentity(error))`, `Err(ChainDeclarationError::ContractAllowlistCountOutOfBounds { .. })`, `Err(ChainDeclarationError::NamespaceAllowlistRequiresAssetReadOperation)`, `Err(ChainDeclarationError::NamespaceAllowlistCountOutOfBounds { .. })`, or `Err(ChainDeclarationError::InvalidAliasNamespaceSpelling { .. })`.
//! - `BRANCH-SCOPE-TRY-NEW-INFALLIBLE-AND-NARROWING-VALID`:
//!   Condition: `VerifiedBaseContractAllowlist::try_new`, `VerifiedChainPqContractAllowlist::try_new`, `VerifiedAliasNamespaceAllowlist::try_new`, or `ChainAccessScope::try_new` receives valid boundary inputs, `ChainAccessScope::from_validated` receives `ValidatedChainAccessScopeParams` carrying `Eip155Caip2ChainId` or `ChainPqCaip2ChainId` from [`protocol_products::intent_and_voucher_forms`], or `ChainAccessScope::into_chain_narrowing` narrows a validated `ChainAccessScope`.
//!   Decision: encapsulates validated least-authority scope state in private fields, widening `Eip155Caip2ChainId` / `ChainPqCaip2ChainId` via `into_caip2_chain_id` while mapping `ValidatedChainContractBinding` and `ValidatedOperationsAndNamespaces` or narrowing `ChainAccessScope` exhaustively with zero runtime checks and zero defaulted fields.
//!   Dependency: `PrincipalId::decode_receipt` from [`protocol_products::deployment_identity`] and `Caip2ChainId::into_narrowing`, `Eip155Caip2ChainId::into_caip2_chain_id`, and `ChainPqCaip2ChainId::into_caip2_chain_id` from [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: returns `Ok(...)` from `try_new`, `ChainAccessScope` from `from_validated`, or `ChainAccessScopeChainNarrowing` round-tripping cleanly.
//! - `BRANCH-SCOPE-CONTAINMENT-CHECKS`: Condition: `admits_operation`, `admits_contract`, `admits_namespace`, or `contains_subscope(&self, requested)` is evaluated on a validated `ChainAccessScope`.
//!   Decision: verifies `BTreeSet` operation membership, contract membership against `RegistryBoundDefaultsOnly` (`{registry_contract, adapter_registry_contract}`) or `AllowlistedPrincipals`, namespace membership against `AllowlistedNamespaces` (`false` under `NoAliasNamespaceReads`), and `BTreeSet::is_subset` inclusion across chain ID, operations, archive flag, contracts, and namespaces without widening authority.
//!   Dependency: none.
//!   Outcome: returns `true` when contained within `self` and `false` otherwise.
//!
//! Branches (capability and contract witnesses, `BaseServiceCapabilities`, `ImportedHardBFreezeSnapshot` and `ChainPqBFreezeContinuitySummary`, `ChainPqServiceCapabilities`, `ChainServiceCapabilities`, and `ChainMemberDeclaration`):
//! - `BRANCH-BASE-CAPABILITIES-POLICY-OR-GUARD-REFUSAL`:
//!   Condition: `DistinctBaseContractPair::try_new`, `BoundedQuorumEndpointCount::try_new`, or `BaseServiceCapabilities::try_new` receives `params.caip2_chain_id.into_narrowing()` yielding `Caip2ChainIdNarrowing::ChainPq(_)`, `registry_contract` or `adapter_registry_contract` failing `PrincipalId::decode_receipt` under `PrincipalIdFormDescriptor::EvmBytes20` or equaling the other, `!params.confidential_paid_catalogs_disabled` or `!params.admitted_pricing_policies.contains(&BaseCatalogPricingPolicy::PublicPlaintextZeroPrice)` (`LC-03`, `S23`), `!params.requires_mandatory_content_terms` or empty `params.admitted_content_terms_forms` (`LI-01`), or `!params.requires_day_one_pq_key_commitment` or `!params.requires_mldsa87_rotation_self_signature` (`LC-01`, `X33`).
//!   This branch likewise selects when `!params.rip7212_p256_attestation_verifier_enabled` (`LC-08`), `!params.direct_entitlement_transfer_and_approval_disabled` or `!params.reentrancy_and_envelope_recording_enforced` (`LC-11`), `!params.dynamic_unbounded_supply_enabled` (`R10`), `!params.state_locked_deployment_id_allocation_enabled` (`FF-04`), `admitted_verifier_forms` or `admitted_payment_asset_forms` is empty, or `quorum_endpoint_count < MIN_QUORUM_ENDPOINT_COUNT` (`LC-06`, `R13`).
//!   Decision: refuses misconfigured classical-launch `Base` service capabilities before the DAG fold.
//!   Dependency: `PrincipalId::decode_receipt` from [`protocol_products::deployment_identity`], `Caip2ChainId::into_narrowing` and `Caip2ChainIdNarrowing::namespace` from [`protocol_products::intent_and_voucher_forms`], and `BaseCatalogPricingPolicy` from [`crate::ledger_views`].
//!   Outcome: returns `Err(ChainDeclarationError::ServiceCaip2NamespaceMismatch { .. })`, `Err(ChainDeclarationError::DeploymentIdentity(error))`, `Err(ChainDeclarationError::DuplicateRegistryAndAdapterContracts)`, `Err(ChainDeclarationError::BaseConfidentialOrUnrestrictedPricingDisallowed)`, `Err(ChainDeclarationError::EmptyAdmittedFormSet)`, `Err(ChainDeclarationError::MandatoryProtocolGuardDisabled)`, or `Err(ChainDeclarationError::QuorumEndpointCountBelowMinimum { .. })`.
//! - `BRANCH-BASE-CAPABILITIES-TRY-NEW-AND-INFALLIBLE-VALID`:
//!   Condition: `DistinctBaseContractPair::try_new`, `BoundedQuorumEndpointCount::try_new`, or `BaseServiceCapabilities::try_new` satisfies all `Eip155`, `20`-byte contract, `$0.00` public/dogfood policy, mandatory `LI-01` terms, Day-1 `ML-DSA-87` anchor and rotation self-signature guard, `RIP-7212` `P-256`, `LC-11` delivery-only/reentrancy, `R10` unbounded supply, `FF-04` state-locked `deployment_id`, and `>= 3` quorum invariants, or `BaseServiceCapabilities::from_validated` receives `ValidatedBaseServiceCapabilitiesParams` holding `Eip155Caip2ChainId`.
//!   Decision: encapsulates validated `Base` capabilities in `BaseServiceCapabilities` (mapping `ValidatedBaseServiceCapabilitiesParams` exhaustively with zero runtime checks and zero defaulted fields in `from_validated`).
//!   Dependency: `PrincipalId::decode_receipt` from [`protocol_products::deployment_identity`] and `Caip2ChainId::into_narrowing` and `Eip155Caip2ChainId::into_caip2_chain_id` from [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: returns `Ok(...)` from `try_new` or `BaseServiceCapabilities` directly from `from_validated`.
//! - `BRANCH-BFREEZE-SUMMARY-POSTURE-AND-VALID-SNAPSHOT`: Condition: `ChainPqBFreezeContinuitySummary::posture` is queried on `PreCutoverBaseLive` or `ImportedHardSnapshot`, `NonZeroEvmDigest32::try_new` receives a non-zero `[u8; 32]`, `ImportedHardBFreezeSnapshot::try_new` receives `base_freeze_block_height >= 1`, non-zero `base_freeze_block_hash` and `base_freeze_state_root`, `CtMerkle512_4kV1` `imported_genesis_state_root`, `!secp256k1_migration_authority_admitted` (`X33`), and `!swarm_ciphertext_reencryption_required` (`LC09`, `S43`, `R11`, `R13`), or `ImportedHardBFreezeSnapshot::from_validated` receives `ValidatedImportedHardBFreezeSnapshotParams`.
//!   Decision: projects `BFreezeContinuityPosture::{PreCutoverBaseLive, ImportedHardBFreezeSnapshot}` from [`crate::ledger_views`] and encapsulates validated `ImportedHardBFreezeSnapshot` fields over narrowed `CtMerkle512Root` (with zero runtime checks in `from_validated`).
//!   Dependency: `MerkleRoot::into_narrowing` and `CtMerkle512Root` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `BFreezeContinuityPosture`, `Ok(NonZeroEvmDigest32)`, `Ok(ImportedHardBFreezeSnapshot)`, or `ImportedHardBFreezeSnapshot`.
//! - `BRANCH-BFREEZE-SUMMARY-REFUSE-INVALID-SNAPSHOT`: Condition: `NonZeroEvmDigest32::try_new` receives `[0_u8; 32]`, or `ImportedHardBFreezeSnapshot::try_new` receives `base_freeze_block_height == 0`, all-zero `base_freeze_block_hash` or `base_freeze_state_root`, `imported_genesis_state_root.into_narrowing()` matching `MerkleRootNarrowing::Blake3Bao1k(_)`, `secp256k1_migration_authority_admitted == true` (`X33`), or `swarm_ciphertext_reencryption_required == true` (`LC09`, `S43`, `R11`, `R13`).
//!   Decision: refuses zeroed, wrong-scheme, `secp256k1`-authorized, or re-encrypting `B_freeze` snapshot metadata at the boundary.
//!   Dependency: `MerkleRoot::into_narrowing` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Err(ChainDeclarationError::InvalidBFreezeContinuitySnapshot)`.
//! - `BRANCH-PQ-CAPABILITIES-PRECOMPILE-VERIFIER-OR-WIDTH-REFUSAL`:
//!   Condition: `DistinctChainPqContractPair::try_new` or `ChainPqServiceCapabilities::try_new` receives `params.caip2_chain_id.into_narrowing()` yielding `Caip2ChainIdNarrowing::Eip155(_)`, `registry_contract` or `adapter_registry_contract` failing `PrincipalId::decode_receipt` under `PrincipalIdFormDescriptor::ProtocolBytes64` (`LC04`) or equaling the other, any mandatory `QRVM` capability flag (`0x03` + `CSHAKE256_512`, `0x06` + `0x08`, `0x09` + `0x0A`, contract-only `0x0B` with `p256_p384_0x0b_sender_auth_disabled`, `0x0D` + `0x0E`, `legacy_0x01_ecrecover_disabled_from_genesis`, or `legacy_0x07_disabled_from_genesis`) equal to `false`, or `admitted_verifier_forms` empty, containing standalone classical `SchnorrG2Direct` or `SchnorrBn254G2FirstMessage`, or containing `AlternativeDConjunctive*` while `params.pairing_precompile_mode == PqPairingPrecompileMode::DisabledStandaloneClassical` (`LC-01`, `LC-08`, `BS29`).
//!   Decision: fails closed if native `Chain_PQ` lacks `64`-byte contracts, enables `0x01` or `0x07`, enables `0x0B` sender authentication, or admits standalone classical or unconfigured conjunctive pairing verifiers.
//!   Dependency: `PrincipalId::decode_receipt` from [`protocol_products::deployment_identity`], `VerifierForm::{is_conjunctive_hybrid, uses_lattice_verifier}` from [`protocol_products::delivery_statements`], `PqPairingPrecompileMode` from [`crate::ledger_views`], and `Caip2ChainId::into_narrowing` and `Caip2ChainIdNarrowing::namespace` from [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: returns `Err(ChainDeclarationError::ServiceCaip2NamespaceMismatch { .. })`, `Err(ChainDeclarationError::DeploymentIdentity(error))`, `Err(ChainDeclarationError::DuplicateRegistryAndAdapterContracts)`, `Err(ChainDeclarationError::MandatoryProtocolGuardDisabled)`, `Err(ChainDeclarationError::EmptyAdmittedFormSet)`, `Err(ChainDeclarationError::StandaloneClassicalVerifierOnChainPq { .. })`, or `Err(ChainDeclarationError::ConjunctivePairingVerifierDisallowedByMode { .. })`.
//! - `BRANCH-PQ-CAPABILITIES-PROOF-RUNTIME-OR-POA-REFUSAL`: Condition: `BoundedCtJmtProofCeilingBytes::try_new`, `BoundedChainPqTxMaxBytes::try_new`, `BoundedChainPqMaxContractCodeBytes::try_new`, `BoundedPoaValidatorCount::try_new`, or `ChainPqServiceCapabilities::try_new` (once precompile and `64`-byte contract invariants hold) receives `ct_jmt_512_proof_ceiling_bytes` outside `1..=MAX_CT_PROOF_PACKET_BYTES` (`4_095`, strictly `< CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES` `4_096`, `LC-06`), `!receipts_root_64b_and_segregated_witness_enabled`, `tx_max_size_bytes < MAX_INTENT_CALL_PAYLOAD_BYTES`, `max_contract_code_bytes < CHAIN_PQ_MAX_CONTRACT_CODE_BYTES`, `poa_validator_operator_count < MIN_POA_VALIDATOR_OPERATOR_COUNT` or `!single_operator_power_below_one_third`, any `LC-07`/`LC-10`/`LI-01`/`LC-11`/`R10`/`FF-04` flag equal to `false`, empty `admitted_content_terms_forms` or `admitted_payment_asset_forms`, or `quorum_endpoint_count < MIN_QUORUM_ENDPOINT_COUNT`.
//!   Decision: refuses `>= 4 KiB` proof ceilings, undersized `txMaxSize`/`MaxCodeSize`, concentrated validator sets, or disabled sponsorship/vector/terms/settlement/supply/`deployment_id` guards.
//!   Dependency: `MAX_CT_PROOF_PACKET_BYTES` from [`crate::ledger_views`].
//!   Outcome: returns `Err(ChainDeclarationError::ProofCeilingOutOfBounds { .. })`, `Err(ChainDeclarationError::ChainPqRuntimeLimitBelowFloor { .. })`, `Err(ChainDeclarationError::ValidatorSetBelowBftFloor { .. })`, `Err(ChainDeclarationError::MandatoryProtocolGuardDisabled)`, `Err(ChainDeclarationError::EmptyAdmittedFormSet)`, or `Err(ChainDeclarationError::QuorumEndpointCountBelowMinimum { .. })`.
//! - `BRANCH-PQ-CAPABILITIES-TRY-NEW-AND-INFALLIBLE-VALID`:
//!   Condition: `DistinctChainPqContractPair::try_new`, the `Chain_PQ` runtime/PoA bound witnesses, or `ChainPqServiceCapabilities::try_new` satisfies all `64`-byte contract, `0x03`–`0x19` precompile (`0x01`/`0x07` disabled, `0x10`–`0x19` conjunctive-only), `< 4 KiB` `ct_getProof`, `receipts_root_64B`, `1.5 MiB` `txMaxSize`, `64 KiB` `MaxCodeSize`, `21+` `< 1/3` PoA operators, `B_freeze` continuity, `LC-07`/`LC-10`/`LI-01`/`LC-11`/`R10`/`FF-04`, and `>= 3` quorum invariants, or `ChainPqServiceCapabilities::from_validated` receives `ValidatedChainPqServiceCapabilitiesParams` holding `ChainPqCaip2ChainId`.
//!   Decision: encapsulates validated `Chain_PQ` capabilities in `ChainPqServiceCapabilities` (mapping `ValidatedChainPqVerifierPolicy` and bounded witnesses exhaustively with zero runtime checks and zero defaulted fields in `from_validated`).
//!   Dependency: `PrincipalId::decode_receipt` from [`protocol_products::deployment_identity`] and `Caip2ChainId::into_narrowing` and `ChainPqCaip2ChainId::into_caip2_chain_id` from [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: returns `Ok(...)` from `try_new` or `ChainPqServiceCapabilities` directly from `from_validated`.
//! - `BRANCH-SERVICE-CAPABILITIES-HASH-CARD-AND-FORM-PREDICATES`: Condition: `ChainServiceCapabilities` is queried via `chain_identifier`, `chain_forms_identifier`, `caip2_chain_id`, `registry_contract`, `adapter_registry_contract`, `tls_profile_form`, `quorum_endpoint_count`, `admits_verifier_form`, `admits_content_terms_form`, `admits_payment_asset_form`, or `admits_hash_card_form(&self, hash_card_form, is_priced)`.
//!   Decision: exhaustive `match` over `Base` and `ChainPq` evaluates `BTreeSet` membership and enforces `LC-03`/`S23`/`S43` (refusing priced `FirstFinderEscrowPublic` across both chains; on `Base`, refusing `ExplicitPublisherConfidential` and priced `ExplicitPublisherPublicRightsHolder`, and admitting priced `ExplicitPublisherPublicProjectPackage` iff `admitted_pricing_policies` includes `BaseCatalogPricingPolicy::ProjectDogfoodFlowProof`).
//!   Dependency: `DeploymentHashCardFormDescriptor` from [`protocol_products::compatibility_suite`] and `BaseCatalogPricingPolicy` from [`crate::ledger_views`].
//!   Outcome: returns the exact projected identifier, reference, count, or `bool`.
//! - `BRANCH-MEMBER-DECLARATION-SCOPE-FORMS-TABLE-OR-EFFECT-REFUSAL`:
//!   Condition: `VerifiedBaseScopeAndCapabilities::try_new` or `VerifiedChainPqScopeAndCapabilities::try_new` receives mismatched `caip2_chain_id`, or `ChainMemberDeclaration::try_new` receives `params.access_scope.chain_identifier() != params.identifier`, `params.service_capabilities.chain_identifier() != params.identifier`, `params.access_scope.caip2_chain_id() != params.service_capabilities.caip2_chain_id()`, `params.expected_chain_forms != params.identifier.chain_forms_identifier()`, or `params.admitted_archive_envelope_forms` empty or containing any form outside `EnvelopeChannelRole::RecipientDelivery` (`MlKem1024*PairwiseSecretSync`) or disallowed by `params.identifier.admits_capability_choice` (`LC-05`, `BS29`).
//!   This branch likewise selects when `params.operation_declarations` omits, duplicates, or misorders any of the thirteen `ChainOperation` entries or declares non-empty `single_use_consumed_input_slots` or non-`ResourceEstimationTarget` `borrowed_single_use_inspection_slots`, `params.declared_effect != ChainDeclaredEffect::ReadOnlyExternalView`, `params.crash_repetition_policy != ChainCrashRepetitionPolicy::IdempotentReadOnlyQuery`, or `!params.can_raise_post_admission_refusal`.
//!   Decision: refuses mismatched scope/service/chain-forms declarations, pairwise or classical-on-`Chain_PQ` archive envelope forms, malformed operation-declaration tables, irreversible effect claims on read-only `chain-port`, or missing post-admission `ValueRefusal` capability.
//!   Dependency: `ChainIdentifier` projections from [`crate::ledger_views`], `EnvelopeProductFormDescriptor::envelope_algebra` and `EnvelopeAlgebraIdentifier::{is_recipient_delivery_algebra, capability_choice}` from [`protocol_products::envelope_and_pop_forms`], and `EnvelopeChannelRole` from [`envelope_port::declaration`].
//!   Outcome: returns `Err(ChainDeclarationError::MemberChainMismatch { .. })`, `Err(ChainDeclarationError::MemberCaip2ChainIdMismatch)`, `Err(ChainDeclarationError::ChainFormsMismatch { .. })`, `Err(ChainDeclarationError::EmptyAdmittedFormSet)`, `Err(ChainDeclarationError::DisallowedArchiveEnvelopeForm { .. })`, `Err(ChainDeclarationError::InvalidOperationDeclarationTable)`, or `Err(ChainDeclarationError::NonReadOnlyChainEffectDeclared { .. })`.
//! - `BRANCH-MEMBER-DECLARATION-TRY-NEW-INFALLIBLE-VALID-AND-ACCESSORS`: Condition: `VerifiedBaseScopeAndCapabilities::try_new` or `VerifiedChainPqScopeAndCapabilities::try_new` receives matching `caip2_chain_id`, `VerifiedBaseScopeAndCapabilities::from_validated` or `VerifiedChainPqScopeAndCapabilities::from_validated` shares one narrowed `Eip155Caip2ChainId` or `ChainPqCaip2ChainId` from [`protocol_products::intent_and_voucher_forms`], `ChainMemberDeclaration::try_new` passes all scope, capability, archive-envelope, thirteen-operation table, and read-only effect checks, or `ChainMemberDeclaration::from_validated` receives `ValidatedChainMemberDeclarationParams`.
//!   Decision: constructs `ChainMemberDeclaration` (with zero runtime checks and zero defaulted fields in `from_validated`), projects `deployment_id_single_use_form` via `DeploymentIdFormDescriptor::single_use_form_descriptor` (`FF-04`), and exposes typed getters and exhaustive thirteen-operation slot lookup.
//!   Dependency: `DeploymentIdFormDescriptor::single_use_form_descriptor` from [`protocol_products::deployment_identity`] over [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Ok(...)` from `try_new`, `ChainMemberDeclaration` from `from_validated`, or the queried typed field, `SingleUseFormDescriptor`, or `&ChainOperationSlotDeclaration`.
//! - `BRANCH-MEMBER-DECLARATION-FINGERPRINT-VALID`: Condition: `ChainMemberDeclaration::fingerprint_declaration(&self, params)` receives `params.context.len() <= MAX_PRODUCT_DIGEST_CONTEXT_BYTES` with valid `params.digest_key` and checked `u32::try_from` / `usize::checked_add` transcript sizing.
//!   Decision: frames canonical member identity, `CAIP-2` chain ID, registry/adapter contract bindings, and `u32le(context.len()) || params.context`, delegates `KeyedDigestParams` under `CHAIN_DECLARATION_KEYED_DIGEST_CUSTOMIZATION` to `SecretWrapper::keyed_digest`, and wraps the `KeyedDigest` in `InputFingerprint::try_new` without exposing raw secret bytes.
//!   Dependency: `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`], `InputFingerprint::try_new` from [`boundary_wrappers::idempotency_primitives`], `u32::try_from`, and `usize::checked_add`.
//!   Outcome: returns `Ok(InputFingerprint)`.
//! - `BRANCH-MEMBER-DECLARATION-FINGERPRINT-BOUNDS-OR-WRAPPER-REFUSAL`: Condition: `ChainMemberDeclaration::fingerprint_declaration` receives `params.context.len() > MAX_PRODUCT_DIGEST_CONTEXT_BYTES`, checked `u32::try_from` or `usize::checked_add` overflows, `params.secret.keyed_digest(...)` rejects `params.digest_key`, or `InputFingerprint::try_new` rejects an all-zero digest.
//!   Decision: refuses oversized context or propagates `SecretWrapperError` / `IdempotencyPrimitiveError` intact without exposing raw secret bytes.
//!   Dependency: `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`], `InputFingerprint::try_new` from [`boundary_wrappers::idempotency_primitives`], `u32::try_from`, and `usize::checked_add`.
//!   Outcome: returns `Err(ChainDeclarationError::DigestContextExceedsMaximum { .. })`, `Err(ChainDeclarationError::DigestTranscriptLengthOverflow)`, `Err(ChainDeclarationError::SecretWrapper(error))`, or `Err(ChainDeclarationError::IdempotencyPrimitives(error))`.
//!
//! Branches (`VerifiedBaseOperationScope`, `VerifiedChainPqOperationScope`, `ChainStagePlanParams::try_new` and `from_validated`, `ChainInputForms` and `ChainOutputForms` projections, and `ChainDeclarationError` `From<ChainLedgerViewError>`, `Display`, and `Error::source`):
//! - `BRANCH-STAGE-PLAN-PARAMS-SCOPE-TIER-OR-POLICY-REFUSAL`:
//!   Condition: `VerifiedBaseOperationScope::try_new` or `VerifiedChainPqOperationScope::try_new` receives an operation outside the narrowed scope's `allowed_operations`, or `ChainStagePlanParams::try_new` receives `expected_chain_forms != expected_chain.chain_forms_identifier()`, `required_access_scope.chain_identifier() != expected_chain`, `!required_access_scope.admits_operation(operation)`, `expected_chain == ChainIdentifier::Base && release_compatibility_form == ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly`, or `minimum_settlement_tier.validate_for_deployment_pricing(is_priced_deployment)` failing (`LC-04`).
//!   This branch likewise selects when `ChainStagePlanParams::try_new` receives `expected_hash_card_form` violating `LC-03`/`S23` (priced `FirstFinderEscrowPublic` on either chain; `ExplicitPublisherConfidential` or priced `ExplicitPublisherPublicRightsHolder` on `Base`), standalone classical `expected_verifier_form` on `ChainPq` (`BS29`), or `expected_archive_envelope_form` outside `EnvelopeChannelRole::RecipientDelivery` or disallowed by `expected_chain.admits_capability_choice` (`LC-05`, `BS29`).
//!   Decision: refuses inconsistent, under-scoped, under-tiered, or policy-violating stage plan parameters at the boundary ahead of DAG fold and receipt acceptance.
//!   Dependency: `ChainIdentifier` projections from [`crate::ledger_views`], `ChainAccessScope::admits_operation`, `SettlementTierIdentifier::validate_for_deployment_pricing` from [`protocol_products::deployment_identity`], `EnvelopeProductFormDescriptor::envelope_algebra` from [`protocol_products::envelope_and_pop_forms`], and `EnvelopeChannelRole` from [`envelope_port::declaration`].
//!   Outcome: returns `Err(ChainDeclarationError::ChainFormsMismatch { .. })`, `Err(ChainDeclarationError::MemberChainMismatch { .. })`, `Err(ChainDeclarationError::StageOperationOutsideAccessScope { .. })`, `Err(ChainDeclarationError::PostQuantumOnlyReleaseSetOnBase)`, `Err(ChainDeclarationError::DeploymentIdentity(error))`, `Err(ChainDeclarationError::DisallowedStageHashCardPolicy { .. })`, `Err(ChainDeclarationError::DisallowedStageVerifierForm { .. })`, or `Err(ChainDeclarationError::DisallowedArchiveEnvelopeForm { .. })`.
//! - `BRANCH-STAGE-PLAN-PARAMS-VALID-INFALLIBLE-AND-SLOT-FORMS`: Condition: `VerifiedBaseOperationScope::try_new` or `VerifiedChainPqOperationScope::try_new` confirms `scope.as_access_scope().admits_operation(operation)`, `VerifiedBaseOperationScope::from_validated` or `VerifiedChainPqOperationScope::from_validated` constructs an operation-including scope over `Eip155Caip2ChainId` or `ChainPqCaip2ChainId`, `ChainStagePlanParams::try_new` passes all chain-forms, holder-scope, pricing-tier, `Base` `$0.00`/dogfood, `Chain_PQ` verifier, and recipient-delivery archive checks, `ChainStagePlanParams::from_validated` receives `ValidatedChainStagePlanParams`, or any `ChainInputForms` / `ChainOutputForms` variant is queried via `operation(&self)` or `chain_identifier(&self)`.
//!   Decision: constructs `ChainStagePlanParams` (mapping `ValidatedChainStagePlanBinding` exhaustively with zero runtime checks and zero defaulted or backfilled fields in `from_validated`) or projects the exact `ChainOperation` and `ChainIdentifier` via exhaustive thirteen-arm `match`.
//!   Dependency: `ChainIdentifier` projections, `ChainAccessScope::from_validated`, and `ChainAccessScope::admits_operation`.
//!   Outcome: returns `Ok(...)` from `try_new`, `VerifiedBaseOperationScope` / `VerifiedChainPqOperationScope` / `ChainStagePlanParams` from `from_validated`, `ChainOperation`, or `ChainIdentifier`.
//! - `BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE-LOCAL`: Condition: any domain-local `ChainDeclarationError` variant is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` renders secret-free diagnostics using closed-set `name()` spellings and scalar bounds (never `Debug` text or raw secret bytes) and returns `None` from `source()`.
//!   Dependency: `name()` on owned and upstream closed identifiers and `std::fmt::Formatter::write_fmt`.
//!   Outcome: `fmt` writes a secret-free diagnostic message (`std::fmt::Result`) and `source` returns `None`.
//! - `BRANCH-DECLARATION-ERROR-SOURCE-UPSTREAM`: Condition: `ChainDeclarationError::from(ledger_view_error)` converts a `ChainLedgerViewError`, or any upstream-wrapping `ChainDeclarationError` variant (`LedgerViews`, `IdempotencyPrimitives`, `SecretWrapper`, or `DeploymentIdentity`) is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: wraps `ChainLedgerViewError` unchanged in `ChainDeclarationError::LedgerViews` and, via exhaustive `match`, delegates formatting and surfaces `Some(source)` referencing the carried upstream error intact without erasing type recovery.
//!   Dependency: `ChainLedgerViewError` from [`crate::ledger_views`], `IdempotencyPrimitiveError` from [`boundary_wrappers::idempotency_primitives`], `SecretWrapperError` from [`boundary_wrappers::secret_wrapper`], and `DeploymentIdentityError` from [`protocol_products::deployment_identity`].
//!   Outcome: `From::from` returns `ChainDeclarationError::LedgerViews(error)`, `fmt` writes the secret-free diagnostic (`std::fmt::Result`), and `source` returns `Some(inner)`.
//!
//! Branches (canonical closed-set ordering across all nine wire-coded identifier enums, all seven narrowed closed-set subsets, `ValidatedBasePricingPolicySet`, `ChainContractTargetScope`, `ChainNamespaceTargetScope`, `ChainAccessScope`, `BaseServiceCapabilities`, `ImportedHardBFreezeSnapshot`, `ChainPqBFreezeContinuitySummary`, `ChainPqServiceCapabilities`, `ChainServiceCapabilities`, `ChainDeclaredEffect`, `ChainMemberDeclaration`, `ValidatedStageSettlementTierPolicy`, `ResourceEstimationInputForm`, `ChainStagePlanParams`, `ChainInputForms`, `ChainOutputForms`, `ChainOutputSlotInheritance`, and `ChainOperationSlotDeclaration`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set values in `declaration` are compared through `PartialOrd` or `Ord` or collected into `BTreeSet`. Decision: derived `Ord` orders every parameterless closed set strictly in declaration order matching its `ALL` slice (and ascending `wire_code` `1_u8..=N_u8` on wire-coded identifiers) and orders composite declaration, capability, plan-parameter, and slot-form records deterministically by declared fields. Dependency: `Ord::cmp` and each wire-coded identifier's `wire_code`. Outcome: `ALL` and `BTreeSet` iteration orders match identically in strictly ascending order.

mod capabilities;
mod error_fmt;
mod forms_and_tables;
mod identifiers;
mod interface;
mod interface_capabilities;
mod interface_error;
mod interface_forms_and_tables;
mod interface_member_and_plan;
mod interface_scope;
mod interface_slot_tables;
mod interface_stage_plan;
mod member_and_plan;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_capabilities;
#[cfg(any(test, feature = "test-support"))]
mod mock_forms;
#[cfg(any(test, feature = "test-support"))]
mod mock_forms_assets;
#[cfg(any(test, feature = "test-support"))]
mod mock_forms_tail;
#[cfg(any(test, feature = "test-support"))]
mod mock_member_and_plan;
#[cfg(any(test, feature = "test-support"))]
mod mock_pq_capabilities;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest_forms;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest_member_and_plan;
#[cfg(any(test, feature = "test-support"))]
mod mock_stage_plan;
mod pq_capabilities;
mod scope;
mod service_capabilities;
mod stage_plan;
mod subset_projections;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_capabilities;
#[cfg(test)]
mod test_errors_and_proptest;
#[cfg(test)]
mod test_member_and_plan;
#[cfg(test)]
mod test_pq_capabilities;
#[cfg(test)]
mod test_projections;
#[cfg(test)]
mod test_scope;
#[cfg(test)]
mod test_stage_plan;

pub use self::forms_and_tables::CHAIN_OPERATION_DECLARATIONS;
pub use self::interface::{
    BaseRecipientArchiveEnvelopeForm, BaseUnpricedHashCardForm,
    CHAIN_DECLARATION_KEYED_DIGEST_CUSTOMIZATION, CHAIN_PQ_MAX_CONTRACT_CODE_BYTES,
    ChainCrashRepetitionPolicy, ChainCrashRepetitionPolicyAdmissionReturn, ChainCrossSlotRelation,
    ChainCrossSlotRelationAdmissionReturn, ChainDeclarationDomain,
    ChainDeclarationDomainAdmissionReturn, ChainEffectPosture, ChainEffectPostureAdmissionReturn,
    ChainFinalityMode, ChainFinalityModeAdmissionReturn, ChainInputSlot,
    ChainInputSlotAdmissionReturn, ChainOperation, ChainOperationAdmissionReturn, ChainOutputSlot,
    ChainOutputSlotAdmissionReturn, ChainPqAdmittedVerifierForm, ChainPqPricedHashCardForm,
    ChainPqRecipientArchiveEnvelopeForm, EVM_BLOCK_HASH_BYTES, MAX_ALIAS_NAMESPACE_BYTES,
    MAX_SCOPE_ALLOWED_CONTRACTS, MAX_SCOPE_ALLOWED_NAMESPACES, MIN_ALIAS_NAMESPACE_BYTES,
    MIN_POA_VALIDATOR_OPERATOR_COUNT, MIN_QUORUM_ENDPOINT_COUNT, NonArchiveChainOperation,
    PricedSettlementTier, PricedSettlementTierAdmissionReturn, PureLatticePqVerifierForm,
    REQUIRED_QUORUM_AGREEMENT_COUNT, ValidatedBasePricingPolicySet,
};
pub use self::interface_capabilities::{
    BaseServiceCapabilities, BaseServiceCapabilitiesConstructorParams,
    BaseServiceCapabilitiesTryNewReturn, BoundedChainPqMaxContractCodeBytes,
    BoundedChainPqMaxContractCodeBytesConstructorParams,
    BoundedChainPqMaxContractCodeBytesTryNewReturn, BoundedChainPqTxMaxBytes,
    BoundedChainPqTxMaxBytesConstructorParams, BoundedChainPqTxMaxBytesTryNewReturn,
    BoundedCtJmtProofCeilingBytes, BoundedCtJmtProofCeilingBytesConstructorParams,
    BoundedCtJmtProofCeilingBytesTryNewReturn, BoundedPoaValidatorCount,
    BoundedPoaValidatorCountConstructorParams, BoundedPoaValidatorCountTryNewReturn,
    BoundedQuorumEndpointCount, BoundedQuorumEndpointCountConstructorParams,
    BoundedQuorumEndpointCountTryNewReturn, ChainPqBFreezeContinuitySummary,
    ChainPqServiceCapabilities, ChainPqServiceCapabilitiesConstructorParams,
    ChainPqServiceCapabilitiesTryNewReturn, ChainServiceCapabilities, DistinctBaseContractPair,
    DistinctBaseContractPairConstructorParams, DistinctBaseContractPairTryNewReturn,
    DistinctChainPqContractPair, DistinctChainPqContractPairConstructorParams,
    DistinctChainPqContractPairTryNewReturn, ImportedHardBFreezeSnapshot,
    ImportedHardBFreezeSnapshotConstructorParams, ImportedHardBFreezeSnapshotTryNewReturn,
    NonZeroEvmDigest32, NonZeroEvmDigest32ConstructorParams, NonZeroEvmDigest32TryNewReturn,
    ValidatedBaseServiceCapabilitiesParams, ValidatedChainPqServiceCapabilitiesParams,
    ValidatedChainPqVerifierPolicy, ValidatedImportedHardBFreezeSnapshotParams,
};
pub use self::interface_error::ChainDeclarationError;
#[cfg(any(test, feature = "test-support"))]
pub use self::interface_error::{
    BaseRecipientArchiveEnvelopeFormStrategy, BaseServiceCapabilitiesStrategy,
    BaseUnpricedHashCardFormStrategy, ChainAccessScopeStrategy, ChainCrashRepetitionPolicyStrategy,
    ChainCrossSlotRelationStrategy, ChainDeclarationDomainStrategy, ChainEffectPostureStrategy,
    ChainFinalityModeStrategy, ChainInputFormsStrategy, ChainInputSlotStrategy,
    ChainMemberDeclarationStrategy, ChainOperationStrategy, ChainOutputFormsStrategy,
    ChainOutputSlotStrategy, ChainPqAdmittedVerifierFormStrategy,
    ChainPqBFreezeContinuitySummaryStrategy, ChainPqPricedHashCardFormStrategy,
    ChainPqRecipientArchiveEnvelopeFormStrategy, ChainPqServiceCapabilitiesStrategy,
    ChainServiceCapabilitiesStrategy, ChainStagePlanParamsStrategy,
    ImportedHardBFreezeSnapshotStrategy, NonArchiveChainOperationStrategy,
    PricedSettlementTierStrategy, PureLatticePqVerifierFormStrategy,
    ResourceEstimationInputFormStrategy, ValidatedBasePricingPolicySetStrategy,
};
pub use self::interface_forms_and_tables::{
    CurrentSettlementReferenceInputForms, CurrentSettlementReferenceOutputForms,
    EstimateFeeAndResourcesInputForms, EstimateFeeAndResourcesOutputForms,
    EvaluateAuthorizationBatchInputForms, EvaluateAuthorizationBatchOutputForms,
    EvaluateAuthorizationInputForms, EvaluateAuthorizationOutputForms,
    InspectReferenceTierInputForms, InspectReferenceTierOutputForms,
    ReadAccountAndEnvelopeKeysInputForms, ReadAccountAndEnvelopeKeysOutputForms,
    ReadAssetSupplyAndParameterSetsInputForms, ReadAssetSupplyAndParameterSetsOutputForms,
    ReadDeploymentAndLocatorsInputForms, ReadDeploymentAndLocatorsOutputForms,
    ReadEntitlementTransitionsAndLocksInputForms, ReadEntitlementTransitionsAndLocksOutputForms,
    ReadGrantRequestsBatchInputForms, ReadGrantRequestsBatchOutputForms,
    ReadServiceDeclarationInputForms, ReadServiceDeclarationOutputForms,
    RecoverArchiveEnvelopeInputForms, RecoverArchiveEnvelopeOutputForms,
    ResourceEstimationInputForm, VerifyStateAndEventProofsInputForms,
    VerifyStateAndEventProofsOutputForms,
};
pub use self::interface_member_and_plan::{
    ChainDeclarationFingerprintReturn, ChainDeclaredEffect, ChainMemberDeclaration,
    ChainMemberDeclarationConstructorParams, ChainMemberDeclarationTryNewReturn,
    ValidatedBaseScopeAndCapabilitiesParams, ValidatedChainMemberBinding,
    ValidatedChainMemberDeclarationParams, ValidatedChainPqScopeAndCapabilitiesParams,
    VerifiedBaseScopeAndCapabilities, VerifiedBaseScopeAndCapabilitiesConstructorParams,
    VerifiedBaseScopeAndCapabilitiesTryNewReturn, VerifiedChainPqScopeAndCapabilities,
    VerifiedChainPqScopeAndCapabilitiesConstructorParams,
    VerifiedChainPqScopeAndCapabilitiesTryNewReturn,
};
pub use self::interface_scope::{
    BaseChainAccessScope, ChainAccessScope, ChainAccessScopeChainNarrowing,
    ChainAccessScopeConstructorParams, ChainAccessScopeTryNewReturn, ChainContractTargetScope,
    ChainNamespaceTargetScope, ChainPqChainAccessScope, ValidatedChainAccessScopeParams,
    ValidatedChainContractBinding, ValidatedOperationsAndNamespaces,
    VerifiedAliasNamespaceAllowlist, VerifiedAliasNamespaceAllowlistConstructorParams,
    VerifiedAliasNamespaceAllowlistTryNewReturn, VerifiedBaseContractAllowlist,
    VerifiedBaseContractAllowlistConstructorParams, VerifiedBaseContractAllowlistTryNewReturn,
    VerifiedChainPqContractAllowlist, VerifiedChainPqContractAllowlistConstructorParams,
    VerifiedChainPqContractAllowlistTryNewReturn,
};
pub use self::interface_slot_tables::{
    ChainInputForms, ChainOperationSlotDeclaration, ChainOutputForms, ChainOutputSlotInheritance,
};
pub use self::interface_stage_plan::{
    ChainStagePlanParams, ChainStagePlanParamsConstructorParams, ChainStagePlanParamsTryNewReturn,
    ValidatedBaseOperationScopeParams, ValidatedBaseStagePricingAndHashCard,
    ValidatedChainPqOperationScopeParams, ValidatedChainPqStagePricingAndHashCard,
    ValidatedChainStagePlanBinding, ValidatedChainStagePlanParams, ValidatedOperationIncludedScope,
    ValidatedStageSettlementTierPolicy, VerifiedBaseOperationScope,
    VerifiedBaseOperationScopeConstructorParams, VerifiedBaseOperationScopeTryNewReturn,
    VerifiedChainPqOperationScope, VerifiedChainPqOperationScopeConstructorParams,
    VerifiedChainPqOperationScopeTryNewReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    BaseChainAccessScopeOverrides, ChainAccessScopeConstructorParamsOverrides,
    ChainAccessScopeOverrides, ChainPqChainAccessScopeOverrides,
    ValidatedChainAccessScopeParamsOverrides,
    VerifiedAliasNamespaceAllowlistConstructorParamsOverrides,
    VerifiedAliasNamespaceAllowlistOverrides,
    VerifiedBaseContractAllowlistConstructorParamsOverrides,
    VerifiedBaseContractAllowlistOverrides,
    VerifiedChainPqContractAllowlistConstructorParamsOverrides,
    VerifiedChainPqContractAllowlistOverrides, build_base_chain_access_scope,
    build_chain_access_scope, build_chain_access_scope_constructor_params,
    build_chain_pq_chain_access_scope, build_validated_chain_access_scope_params,
    build_verified_alias_namespace_allowlist,
    build_verified_alias_namespace_allowlist_constructor_params,
    build_verified_base_contract_allowlist,
    build_verified_base_contract_allowlist_constructor_params,
    build_verified_chain_pq_contract_allowlist,
    build_verified_chain_pq_contract_allowlist_constructor_params,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_capabilities::{
    BaseServiceCapabilitiesConstructorParamsOverrides, BaseServiceCapabilitiesOverrides,
    BoundedChainPqMaxContractCodeBytesConstructorParamsOverrides,
    BoundedChainPqMaxContractCodeBytesOverrides,
    BoundedChainPqTxMaxBytesConstructorParamsOverrides, BoundedChainPqTxMaxBytesOverrides,
    BoundedCtJmtProofCeilingBytesConstructorParamsOverrides,
    BoundedCtJmtProofCeilingBytesOverrides, BoundedPoaValidatorCountConstructorParamsOverrides,
    BoundedPoaValidatorCountOverrides, BoundedQuorumEndpointCountConstructorParamsOverrides,
    BoundedQuorumEndpointCountOverrides, DistinctBaseContractPairConstructorParamsOverrides,
    DistinctBaseContractPairOverrides, DistinctChainPqContractPairConstructorParamsOverrides,
    DistinctChainPqContractPairOverrides, NonZeroEvmDigest32ConstructorParamsOverrides,
    NonZeroEvmDigest32Overrides, ValidatedBaseServiceCapabilitiesParamsOverrides,
    build_base_service_capabilities, build_base_service_capabilities_constructor_params,
    build_bounded_chain_pq_max_contract_code_bytes,
    build_bounded_chain_pq_max_contract_code_bytes_constructor_params,
    build_bounded_chain_pq_tx_max_bytes, build_bounded_chain_pq_tx_max_bytes_constructor_params,
    build_bounded_ct_jmt_proof_ceiling_bytes,
    build_bounded_ct_jmt_proof_ceiling_bytes_constructor_params, build_bounded_poa_validator_count,
    build_bounded_poa_validator_count_constructor_params, build_bounded_quorum_endpoint_count,
    build_bounded_quorum_endpoint_count_constructor_params, build_distinct_base_contract_pair,
    build_distinct_base_contract_pair_constructor_params, build_distinct_chain_pq_contract_pair,
    build_distinct_chain_pq_contract_pair_constructor_params, build_non_zero_evm_digest32,
    build_non_zero_evm_digest32_constructor_params,
    build_validated_base_service_capabilities_params,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_forms::{
    CurrentSettlementReferenceInputFormsOverrides, CurrentSettlementReferenceOutputFormsOverrides,
    EvaluateAuthorizationBatchInputFormsOverrides, EvaluateAuthorizationBatchOutputFormsOverrides,
    EvaluateAuthorizationInputFormsOverrides, EvaluateAuthorizationOutputFormsOverrides,
    InspectReferenceTierInputFormsOverrides, InspectReferenceTierOutputFormsOverrides,
    ReadDeploymentAndLocatorsInputFormsOverrides, ReadDeploymentAndLocatorsOutputFormsOverrides,
    ReadServiceDeclarationInputFormsOverrides, ReadServiceDeclarationOutputFormsOverrides,
    build_current_settlement_reference_input_forms,
    build_current_settlement_reference_output_forms,
    build_evaluate_authorization_batch_input_forms,
    build_evaluate_authorization_batch_output_forms, build_evaluate_authorization_input_forms,
    build_evaluate_authorization_output_forms, build_inspect_reference_tier_input_forms,
    build_inspect_reference_tier_output_forms, build_read_deployment_and_locators_input_forms,
    build_read_deployment_and_locators_output_forms, build_read_service_declaration_input_forms,
    build_read_service_declaration_output_forms,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_forms_assets::{
    ReadAssetSupplyAndParameterSetsInputFormsOverrides,
    ReadAssetSupplyAndParameterSetsOutputFormsOverrides,
    ReadEntitlementTransitionsAndLocksInputFormsOverrides,
    ReadEntitlementTransitionsAndLocksOutputFormsOverrides,
    build_read_asset_supply_and_parameter_sets_input_forms,
    build_read_asset_supply_and_parameter_sets_output_forms,
    build_read_entitlement_transitions_and_locks_input_forms,
    build_read_entitlement_transitions_and_locks_output_forms,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_forms_tail::{
    ChainOperationSlotDeclarationOverrides, ChainOutputSlotInheritanceOverrides,
    EstimateFeeAndResourcesInputFormsOverrides, EstimateFeeAndResourcesOutputFormsOverrides,
    ReadAccountAndEnvelopeKeysInputFormsOverrides, ReadAccountAndEnvelopeKeysOutputFormsOverrides,
    ReadGrantRequestsBatchInputFormsOverrides, ReadGrantRequestsBatchOutputFormsOverrides,
    RecoverArchiveEnvelopeInputFormsOverrides, RecoverArchiveEnvelopeOutputFormsOverrides,
    VerifyStateAndEventProofsInputFormsOverrides, VerifyStateAndEventProofsOutputFormsOverrides,
    build_chain_operation_slot_declaration, build_chain_output_slot_inheritance,
    build_estimate_fee_and_resources_input_forms, build_estimate_fee_and_resources_output_forms,
    build_read_account_and_envelope_keys_input_forms,
    build_read_account_and_envelope_keys_output_forms, build_read_grant_requests_batch_input_forms,
    build_read_grant_requests_batch_output_forms, build_recover_archive_envelope_input_forms,
    build_recover_archive_envelope_output_forms, build_verify_state_and_event_proofs_input_forms,
    build_verify_state_and_event_proofs_output_forms,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_member_and_plan::{
    ChainMemberDeclarationConstructorParamsOverrides, ChainMemberDeclarationOverrides,
    ValidatedBaseScopeAndCapabilitiesParamsOverrides,
    ValidatedChainMemberDeclarationParamsOverrides,
    ValidatedChainPqScopeAndCapabilitiesParamsOverrides,
    VerifiedBaseScopeAndCapabilitiesConstructorParamsOverrides,
    VerifiedBaseScopeAndCapabilitiesOverrides,
    VerifiedChainPqScopeAndCapabilitiesConstructorParamsOverrides,
    VerifiedChainPqScopeAndCapabilitiesOverrides, build_chain_member_declaration,
    build_chain_member_declaration_constructor_params,
    build_validated_base_scope_and_capabilities_params,
    build_validated_chain_member_declaration_params,
    build_validated_chain_pq_scope_and_capabilities_params,
    build_verified_base_scope_and_capabilities,
    build_verified_base_scope_and_capabilities_constructor_params,
    build_verified_chain_pq_scope_and_capabilities,
    build_verified_chain_pq_scope_and_capabilities_constructor_params,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_pq_capabilities::{
    ChainPqServiceCapabilitiesConstructorParamsOverrides, ChainPqServiceCapabilitiesOverrides,
    ImportedHardBFreezeSnapshotConstructorParamsOverrides, ImportedHardBFreezeSnapshotOverrides,
    ValidatedChainPqServiceCapabilitiesParamsOverrides,
    ValidatedImportedHardBFreezeSnapshotParamsOverrides, build_chain_pq_service_capabilities,
    build_chain_pq_service_capabilities_constructor_params, build_imported_hard_b_freeze_snapshot,
    build_imported_hard_b_freeze_snapshot_constructor_params,
    build_validated_chain_pq_service_capabilities_params,
    build_validated_imported_hard_b_freeze_snapshot_params,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest::{
    arb_base_recipient_archive_envelope_form, arb_base_service_capabilities,
    arb_base_unpriced_hash_card_form, arb_chain_access_scope, arb_chain_crash_repetition_policy,
    arb_chain_cross_slot_relation, arb_chain_declaration_domain, arb_chain_effect_posture,
    arb_chain_finality_mode, arb_chain_input_slot, arb_chain_operation, arb_chain_output_slot,
    arb_chain_pq_admitted_verifier_form, arb_chain_pq_b_freeze_continuity_summary,
    arb_chain_pq_priced_hash_card_form, arb_chain_pq_recipient_archive_envelope_form,
    arb_chain_pq_service_capabilities, arb_chain_service_capabilities,
    arb_imported_hard_b_freeze_snapshot, arb_non_archive_chain_operation,
    arb_priced_settlement_tier, arb_pure_lattice_pq_verifier_form,
    arb_validated_base_pricing_policy_set,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest_forms::{arb_chain_input_forms, arb_chain_output_forms};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest_member_and_plan::{
    arb_chain_member_declaration, arb_chain_stage_plan_params, arb_resource_estimation_input_form,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_stage_plan::{
    ChainStagePlanParamsConstructorParamsOverrides, ChainStagePlanParamsOverrides,
    ValidatedBaseOperationScopeParamsOverrides, ValidatedChainPqOperationScopeParamsOverrides,
    ValidatedChainStagePlanParamsOverrides, VerifiedBaseOperationScopeConstructorParamsOverrides,
    VerifiedBaseOperationScopeOverrides, VerifiedChainPqOperationScopeConstructorParamsOverrides,
    VerifiedChainPqOperationScopeOverrides, build_chain_stage_plan_params,
    build_chain_stage_plan_params_constructor_params, build_validated_base_operation_scope_params,
    build_validated_chain_pq_operation_scope_params, build_validated_chain_stage_plan_params,
    build_verified_base_operation_scope, build_verified_base_operation_scope_constructor_params,
    build_verified_chain_pq_operation_scope,
    build_verified_chain_pq_operation_scope_constructor_params,
};
