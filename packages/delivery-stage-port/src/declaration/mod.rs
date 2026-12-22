//! Closed `DeliveryStageIdentifier` member identifier (`settlement_delivery`), mint (`CD-01`), resale and asset-scope grant (`CD-02`, `CD-05`, `CD-08` entitlement refusal), archive `E_n` (`CD-04`), and claim-lineage (`CD-06`) delivery forms, and `compensable`, `terminal`, and `resumable` static member finality declarations (zero `port_substitute`; `CD-01` to `CD-06`, `CD-08`, `LC-05`, `LC-11`).
//!
//! Cross-references [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This leaf family-port folder owns the static member identifier, closed delivery-operation form descriptors, finality-mode and crash-repetition declarations, named input and output slot identifiers, cross-slot relations, output-inheritance descriptors, inner-family role declarations, and validated static member declaration record consumed by `delivery-stage-port` sibling folders, write-path delivery concretes, and pre-fold DAG composition.
//! Because `delivery-stage-port` is an in-process application stage family whose outside-service boundaries live behind inner ports rather than a direct OS or network boundary of its own, the package declares zero `port_substitute` folder.
//! Every form descriptor is computable strictly from member declarations and plan parameters with zero runtime payload values and zero leaked concrete or algebraic types.
//!
//! Requirements:
//! - `CD-01`
//! - `CD-02`
//! - `CD-03`
//! - `CD-04`
//! - `CD-05`
//! - `CD-06`
//! - `CD-08`
//! - `LC-05`
//! - `LC-11`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across any closed enum's variants, and zero production `Default` implementations):
//! - Bound constants:
//!   - `MAX_DECLARED_DELIVERY_FORMS: usize = 128` — upper bound on the finite closed `BTreeSet<DeliveryStageFormDescriptor>` admitted by a static `DeliveryStageMemberDeclaration`, enclosing all valid `Base` EVM and `Chain_PQ` mint, resale, asset-scope grant, archive pickup, and claim-lineage form combinations while preventing unbounded heap allocation during declaration intake.
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `pub const ALL: [Self; N]` in strictly ascending `Ord` and `wire_code` order, total canonical lowercase snake-case `pub const fn name(self) -> &'static str`, boundary text admission `pub fn try_from_name(name: &str) -> <Type>AdmissionReturn` (delegated by `TryFrom<&str>`), distinct nonzero `pub const fn wire_code(self) -> u8` (starting at `1_u8` with `0_u8` reserved and refused so zero-initialized memory and cleared buffers never alias a valid variant), and boundary wire-code admission `pub fn try_from_wire_code(wire_code: u8) -> <Type>AdmissionReturn` (delegated by `TryFrom<u8>`), returning `Result<Self, DeliveryStageDeclarationError>` via its named `*AdmissionReturn` alias:
//!   - `DeliveryStageDeclarationDomain` (`DeliveryStageDeclarationDomainAdmissionReturn`; `Domain`, `MemberIdentifier`, `OperationKind`, `ClaimLineageMode`, `ArchiveRecoveryChannel`, `FinalityMode`, `CrashRepetitionBehavior`, `RefusalCapability`, `InputSlot`, `OutputSlot`, `SlotRelation`, `InnerFamilyRole`, spellings `"domain"`, `"member_identifier"`, `"operation_kind"`, `"claim_lineage_mode"`, `"archive_recovery_channel"`, `"finality_mode"`, `"crash_repetition_behavior"`, `"refusal_capability"`, `"input_slot"`, `"output_slot"`, `"slot_relation"`, `"inner_family_role"`, wire codes `1_u8..=12_u8`) typing unknown-spelling and unknown-wire-code refusals without holding closed-set names as text.
//!   - `DeliveryStageIdentifier` (`DeliveryStageIdentifierAdmissionReturn`; `SettlementDelivery`, spelling `"settlement_delivery"`, wire code `1_u8`) identifying the selectable write-path delivery-stage family member (`CD-01` to `CD-06`, `CD-08`, `LC-05`, `LC-11`).
//!   - `DeliveryStageOperationKind` (`DeliveryStageOperationKindAdmissionReturn`; `Mint`, `ResaleTransfer`, `AssetScopeGrant`, `ArchiveEnvelopePickup`, `ClaimLineage`, spellings `"mint"`, `"resale_transfer"`, `"asset_scope_grant"`, `"archive_envelope_pickup"`, `"claim_lineage"`, wire codes `1_u8..=5_u8`):
//!     - Exposes `pub const fn delivery_purpose(self) -> Option<DeliveryPurpose>` (`Mint` -> `Some(DeliveryPurpose::Mint)`, `ResaleTransfer` -> `Some(DeliveryPurpose::Resale)`, `AssetScopeGrant` -> `Some(DeliveryPurpose::Grant)`, `ArchiveEnvelopePickup` and `ClaimLineage` -> `None`) over [`protocol_products::delivery_statements`].
//!     - Exposes `pub const fn requires_asset_identity_scope(self) -> bool` (`true` solely for `AssetScopeGrant` per `CD-05` and `CD-08`) and `pub const fn mutates_entitlement_ownership(self) -> bool` (`true` for `Mint`, `ResaleTransfer`, and `AssetScopeGrant`; `false` for `ArchiveEnvelopePickup` and `ClaimLineage`, whose `VoluntaryReplacement` mode projects ownership mutation on `ClaimLineageMode`).
//!   - `ClaimLineageMode` (`ClaimLineageModeAdmissionReturn`; `SidecarAddition`, `IssuanceSecretHandover`, `VoluntaryReplacement`, `ParameterSetRetirement`, spellings `"sidecar_addition"`, `"issuance_secret_handover"`, `"voluntary_replacement"`, `"parameter_set_retirement"`, wire codes `1_u8..=4_u8`), exposing `pub const fn delivery_purpose(self) -> Option<DeliveryPurpose>` (`Some(DeliveryPurpose::Replacement)` solely for `VoluntaryReplacement`), `pub const fn requires_delivery_proof(self) -> bool` (`true` solely for `VoluntaryReplacement`), `pub const fn requires_zero_live_entitlements(self) -> bool` (`true` solely for `ParameterSetRetirement`), `pub const fn mutates_entitlement_ownership(self) -> bool` (`true` solely for `VoluntaryReplacement`), and `pub const fn preserves_ciphertext_without_reencryption(self) -> bool` (`true` across all variants per `CD-06`).
//!   - `ArchiveRecoveryChannel` (`ArchiveRecoveryChannelAdmissionReturn`; `BaseCalldataLogs`, `ChainPqEnvelopeRoot`, spellings `"base_calldata_logs"`, `"chain_pq_envelope_root"`, wire codes `1_u8`, `2_u8`), exposing `pub const fn chain_forms(self) -> SuiteChainFormsIdentifier` (`Evm` vs `ChainPq` from [`protocol_products::compatibility_suite`]), `pub const fn principal_form(self) -> PrincipalIdFormDescriptor` (`EvmBytes20` vs `ProtocolBytes64` from [`protocol_products::deployment_identity`]), and `pub const fn entitlement_form(self) -> EntitlementIdFormDescriptor` (`EvmUint256` vs `ProtocolBytes64` from [`protocol_products::deployment_identity`]) (`CD-04`).
//!   - `DeliveryStageFinalityMode` (`DeliveryStageFinalityModeAdmissionReturn`; `Compensable`, `Terminal`, `Resumable`, spellings `"compensable"`, `"terminal"`, `"resumable"`, wire codes `1_u8..=3_u8`), exposing `pub const fn requires_finalizer_and_compensation(self) -> bool` (`true` solely for `Compensable`), `pub const fn permits_post_effect_refusal(self) -> bool` (`true` solely for `Compensable`), and `pub const fn must_stand_downstream_of_other_refusal_stages(self) -> bool` (`true` for `Terminal` and `Resumable`, `false` for `Compensable`) (`LC-05`, `LC-11`).
//!   - `DeliveryStageCrashRepetitionBehavior` (`DeliveryStageCrashRepetitionBehaviorAdmissionReturn`; `IdempotentUnderStageKey`, `ReconcileLapsedLease`, `SingleShotAtomicSettlement`, spellings `"idempotent_under_stage_key"`, `"reconcile_lapsed_lease"`, `"single_shot_atomic_settlement"`, wire codes `1_u8..=3_u8`).
//!   - `DeliveryStageRefusalCapability` (`DeliveryStageRefusalCapabilityAdmissionReturn`; `NeverAfterAdmission`, `PreEffectOnly`, `MayFollowOwnEffect`, spellings `"never_after_admission"`, `"pre_effect_only"`, `"may_follow_own_effect"`, wire codes `1_u8..=3_u8`), exposing `pub const fn can_raise_post_admission_refusal(self) -> bool` (`false` for `NeverAfterAdmission`, `true` for `PreEffectOnly` and `MayFollowOwnEffect`) and `pub const fn can_follow_own_effect(self) -> bool` (`true` solely for `MayFollowOwnEffect`).
//!   - `DeliveryStageInputSlot` (`DeliveryStageInputSlotAdmissionReturn`; `DeploymentHashCard`, `ParameterSet`, `IssuanceSecret`, `HolderCredential`, `ReissueWitness`, `RecipientEnvelopeKey`, `AuthorEnvelopeKey`, `PreviousEnvelope`, `WrapCoins`, `DeliveryStatement`, `SignedIntent`, `PaymentAsset`, `ClaimVoucher`, `TargetInterval`, `SidecarMerkleRoot`, spellings `"deployment_hash_card"` through `"sidecar_merkle_root"`, wire codes `1_u8..=15_u8`):
//!     - Exposes `pub const fn is_single_use(self) -> bool` (`true` for `IssuanceSecret`, `HolderCredential`, `ReissueWitness`, `WrapCoins`, `SignedIntent`, and `ClaimVoucher`; `false` otherwise).
//!     - Exposes `pub const fn expected_secret_custody_class(self) -> Option<SecretCustodyClass>` (`Some(SecretCustodyClass::CustodyProtected)` for `IssuanceSecret`, `Some(SecretCustodyClass::MemoryOnly)` for `HolderCredential`, `ReissueWitness`, and `WrapCoins`, `None` for public slots) and `pub const fn expected_secret_material_kind(self) -> Option<SecretMaterialKind>` (`Some(SecretMaterialKind::IssuanceSecret)` for `IssuanceSecret`, `Some(SecretMaterialKind::DecryptedCredential)` for `HolderCredential`, `Some(SecretMaterialKind::ProtocolWitness)` for `ReissueWitness` and `WrapCoins`, `None` otherwise) over [`boundary_wrappers::secret_wrapper`].
//!   - `DeliveryStageOutputSlot` (`DeliveryStageOutputSlotAdmissionReturn`; `DeliveredEnvelope`, `DeliveryStatement`, `DeliveryProof`, `SettledInterval`, `SettledPaymentAsset`, `ClaimSidecarRoot`, `HandedOverIssuanceSecret`, `RetiredParameterSet`, spellings `"delivered_envelope"` through `"retired_parameter_set"`, wire codes `1_u8..=8_u8`), exposing `pub const fn outcome_custody_mode(self) -> OutputSlotCustodyMode` (`OutputSlotCustodyMode::EncryptedSingleUseClaimOnce` for `HandedOverIssuanceSecret` and `OutputSlotCustodyMode::PublicMultiUse` for all other variants) over [`boundary_wrappers::idempotency_primitives`] and `pub const fn is_single_use_output(self) -> bool` delegating to `OutputSlotCustodyMode::is_single_use`.
//!   - `DeliveryStageSlotRelation` (`DeliveryStageSlotRelationAdmissionReturn`; `ParameterSetMatchesHashCardSuite`, `WrapCoinsMatchesEnvelopeAndScope`, `StatementBindsVerifierAndPurpose`, `ChainedEnvelopeMatchesAuthorKey`, `GrantRequiresAssetIdentityScope`, `SignedIntentBindsChainAndReplayMode`, `PaymentAssetMatchesPricedLock`, `DeliveryOnlyOwnershipTransition`, `ArchiveChannelMatchesChainForms`, `ClaimVoucherMatchesClaimLineageSet`, spellings `"parameter_set_matches_hash_card_suite"` through `"claim_voucher_matches_claim_lineage_set"`, wire codes `1_u8..=10_u8`).
//!   - `DeliveryStageInnerFamilyRole` (`DeliveryStageInnerFamilyRoleAdmissionReturn`; `CredentialKem`, `RecipientEnvelope`, `DeliveryProof`, `LedgerChain`, `PaymentSettlement`, `IntentSubmission`, `EnvelopeCustody`, `IdempotencyCustody`, spellings `"credential_kem"`, `"recipient_envelope"`, `"delivery_proof"`, `"ledger_chain"`, `"payment_settlement"`, `"intent_submission"`, `"envelope_custody"`, `"idempotency_custody"`, wire codes `1_u8..=8_u8`).
//!   - `DeliveryStageOutputInheritance` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub output_slot: DeliveryStageOutputSlot, pub source_input_slot: DeliveryStageInputSlot, pub relation: DeliveryStageSlotRelation }`) declaring which named input slot and cross-slot relation each emitted output slot inherits properties from.
//! - Closed operation form descriptors (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; private fields constructed exclusively via `try_new` from their named `*ConstructorParams` struct returning their named `*TryNewReturn` alias `Result<Self, DeliveryStageDeclarationError>`):
//!   - `MintDeliveryForm` (`MintDeliveryFormConstructorParams { pub statement_form: DeliveryStatementFormDescriptor, pub chain_forms: SuiteChainFormsIdentifier, pub signed_intent_form: SignedIntentFormDescriptor, pub hash_card_form: DeploymentHashCardFormDescriptor, pub minimum_settlement_tier: SettlementTierIdentifier, pub is_priced: bool }`, `MintDeliveryFormTryNewReturn`; `CD-01`, `CD-03`, `LC-11`):
//!     - Validates `statement_form.admits_purpose(DeliveryPurpose::Mint)`, `chain_forms.admits_capability_choice(statement_form.capability_choice())`, `signed_intent_form.principal_form() == chain_forms.principal_form()`, hash-card compatibility (`FirstFinderEscrowPublic` requires `IdentityScope::Asset` and `!is_priced`; `ExplicitPublisherConfidential` requires `SuiteChainFormsIdentifier::ChainPq` and `statement_form.capability_choice().uses_lattice_algebra()`), and `minimum_settlement_tier.validate_for_deployment_pricing(is_priced)`.
//!     - Exposes `statement_form`, `proof_form` (`statement_form.expected_proof_form()`), `verifier_form`, `statement_version`, `credential_form`, `identity_scope`, `parameter_set_form`, `issuance_secret_form`, `reissue_witness_form` (`WitnessOrigin::MintIssuance`), `envelope_form`, `wrap_coins_form`, `interval_form` (`IntervalIndexFormDescriptor::GenesisZero`), `chain_forms`, `signed_intent_form`, `hash_card_form`, `minimum_settlement_tier`, `is_priced`, `pq_anchor_form` (`PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor`), `replay_keying_mode` (`ReplayKeyingModeIdentifier::IntentCounter`), and `single_use_commit_mode` (`SingleUseCommitMode::DurableStoreCustody`).
//!   - `ResaleTransferForm` (`ResaleTransferFormConstructorParams { pub statement_form: DeliveryStatementFormDescriptor, pub chain_forms: SuiteChainFormsIdentifier, pub signed_intent_form: SignedIntentFormDescriptor, pub payment_asset_form: PaymentAssetIdFormDescriptor, pub minimum_settlement_tier: SettlementTierIdentifier, pub is_priced: bool }`, `ResaleTransferFormTryNewReturn`; `CD-02`, `CD-03`, `LC-05`, `LC-11`):
//!     - Validates `statement_form.admits_purpose(DeliveryPurpose::Resale)`, `chain_forms.admits_capability_choice(statement_form.capability_choice())`, `signed_intent_form.principal_form() == chain_forms.principal_form()`, `payment_asset_form.asset_kind().is_some()` whenever `is_priced` (`Caip19Native` or `Caip19ContractAsset` per `LC-05`), and `minimum_settlement_tier.validate_for_deployment_pricing(is_priced)`.
//!     - Exposes `statement_form`, `proof_form`, `verifier_form`, `statement_version`, `credential_form`, `identity_scope`, `parameter_set_form`, `credential_product_form`, `reissue_witness_form` (`WitnessOrigin::TransferReissue`), `envelope_form`, `wrap_coins_form`, `chains_previous_envelope` (`statement_form.chains_previous_envelope()`, `false` for unchained `Lnp22Ve` and `true` for `ChainedSchnorr` and `AlternativeDConjunctive`), `interval_form` (`IntervalIndexFormDescriptor::PostGenesisPositive`), `chain_forms`, `signed_intent_form`, `payment_asset_form`, `minimum_settlement_tier`, `is_priced`, `pq_anchor_form` (`InitialMlDsa87Anchor`), `replay_keying_mode` (`IntentCounter`), and `single_use_commit_mode` (`DurableStoreCustody`).
//!   - `AssetScopeGrantForm` (`AssetScopeGrantFormConstructorParams { pub statement_form: DeliveryStatementFormDescriptor, pub chain_forms: SuiteChainFormsIdentifier, pub signed_intent_form: SignedIntentFormDescriptor, pub hash_card_form: DeploymentHashCardFormDescriptor, pub minimum_settlement_tier: SettlementTierIdentifier }`, `AssetScopeGrantFormTryNewReturn`; `CD-03`, `CD-05`, `CD-08`, `LC-11`):
//!     - Refuses `statement_form.identity_scope() != IdentityScope::Asset` ahead of purpose checks with `HolderAssistedGrantRefusedForEntitlementScope { statement_form, credential_form, identity_scope }` (`CD-08`), then validates `statement_form.admits_purpose(DeliveryPurpose::Grant)`, `chain_forms.admits_capability_choice(statement_form.capability_choice())`, `signed_intent_form.principal_form() == chain_forms.principal_form()`, and confidential hash-card `ChainPq` + lattice compatibility.
//!     - Exposes `statement_form`, `proof_form`, `verifier_form`, `statement_version`, `credential_form`, `identity_scope` (`IdentityScope::Asset`), `single_use_scope` (`SingleUseScope::AssetScope` from [`boundary_wrappers::single_use_wrapper`]), `parameter_set_form`, `credential_product_form`, `reissue_witness_form` (`WitnessOrigin::TransferReissue`), `envelope_form`, `wrap_coins_form`, `chains_previous_envelope`, `interval_form` (`IntervalIndexFormDescriptor::GenesisZero`), `chain_forms`, `signed_intent_form`, `hash_card_form`, `minimum_settlement_tier`, `single_use_commit_mode` (`SingleUseCommitMode::HolderAssistedGrantEmission`), and `requires_first_finder_presence` (`false` per `CD-05`).
//!   - `ArchiveEnvelopePickupForm` (`ArchiveEnvelopePickupFormConstructorParams { pub recovery_channel: ArchiveRecoveryChannel, pub envelope_form: EnvelopeProductFormDescriptor, pub interval_form: IntervalIndexFormDescriptor, pub minimum_settlement_tier: SettlementTierIdentifier }`, `ArchiveEnvelopePickupFormTryNewReturn`; `CD-04`):
//!     - Validates `envelope_form.credential_form()` is `Some(credential_form)` (refusing `Q17g` pairwise device-sync forms `MlKem1024PairwiseSecretSync` and `MlKem1024P384PairwiseSecretSync`) and `recovery_channel.chain_forms().admits_capability_choice(credential_form.capability_choice())`.
//!     - Exposes `recovery_channel`, `chain_forms`, `principal_form`, `entitlement_form`, `envelope_form`, `credential_form`, `identity_scope`, `envelope_algebra`, `interval_form`, `minimum_settlement_tier`, and `requires_recipient_envelope_secret` (`false` per `CD-04`).
//!   - `ClaimLineageForm` (`ClaimLineageFormConstructorParams { pub lineage_mode: ClaimLineageMode, pub chain_forms: SuiteChainFormsIdentifier, pub claim_voucher_form: ClaimVoucherFormDescriptor, pub signed_intent_form: SignedIntentFormDescriptor, pub source_parameter_set_form: ParameterSetFormDescriptor, pub claimant_parameter_set_form: ParameterSetFormDescriptor, pub sidecar_commitment_scheme: CommitmentSchemeId, pub replacement_statement_form: Option<DeliveryStatementFormDescriptor> }`, `ClaimLineageFormTryNewReturn`; `CD-03`, `CD-06`, `CD-08`, `LC-11`):
//!     - Validates `claim_voucher_form.principal_form() == chain_forms.principal_form()`, `signed_intent_form.principal_form() == chain_forms.principal_form()`, `chain_forms.admits_capability_choice` on both `source_parameter_set_form` and `claimant_parameter_set_form`, `sidecar_commitment_scheme == CommitmentSchemeId::CtMerkle512_4kV1` when `chain_forms == SuiteChainFormsIdentifier::ChainPq` over [`protocol_products::merkle_commitment`], `source_parameter_set_form.identity_scope() == IdentityScope::Asset` when `lineage_mode == ClaimLineageMode::IssuanceSecretHandover`, and `replacement_statement_form` presence (`Some(stmt)` admitting `DeliveryPurpose::Replacement` with `stmt.credential_form() == claimant_parameter_set_form.credential_form()`, which implies `chain_forms` compatibility via `claimant_parameter_set_form`, for `VoluntaryReplacement`; `None` for all other modes).
//!     - Exposes `lineage_mode`, `chain_forms`, `claim_voucher_form`, `signed_intent_form`, `source_parameter_set_form`, `claimant_parameter_set_form`, `sidecar_commitment_scheme`, `replacement_statement_form`, `replacement_proof_form`, `replay_keying_mode` (`ReplayKeyingModeIdentifier::VoucherIdentifier`), `preserves_ciphertext_without_reencryption` (`true`), `requires_zero_live_entitlements`, and `requires_first_finder_presence` (`true` solely for optional `IssuanceSecretHandover`, `false` for `SidecarAddition`, `VoluntaryReplacement`, and `ParameterSetRetirement`).
//!   - Unified closed form sum `DeliveryStageFormDescriptor` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `Mint(MintDeliveryForm)`, `ResaleTransfer(ResaleTransferForm)`, `AssetScopeGrant(AssetScopeGrantForm)`, `ArchiveEnvelopePickup(ArchiveEnvelopePickupForm)`, `ClaimLineage(ClaimLineageForm)`):
//!     - Exposes `operation_kind(&self) -> DeliveryStageOperationKind`, `chain_forms(&self) -> SuiteChainFormsIdentifier`, `delivery_purpose(&self) -> Option<DeliveryPurpose>`, `identity_scope(&self) -> Option<IdentityScope>` (`Some(form.identity_scope())` on `Mint`, `ResaleTransfer`, `AssetScopeGrant`, and `ArchiveEnvelopePickup`, and `form.replacement_statement_form().map(DeliveryStatementFormDescriptor::identity_scope)` on `ClaimLineage` so non-replacement modes spanning distinct source and claimant scopes return `None`), `statement_form(&self) -> Option<DeliveryStatementFormDescriptor>`, `verifier_form(&self) -> Option<VerifierForm>`, `requires_delivery_only_ownership_transition(&self) -> bool`, and `requires_previous_envelope_chain(&self) -> bool`.
//! - Static finality and member declarations:
//!   - `DeliveryStageFinalityDeclaration` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; private fields constructed exclusively via `DeliveryStageFinalityDeclaration::try_new(params: DeliveryStageFinalityDeclarationConstructorParams) -> DeliveryStageFinalityDeclarationTryNewReturn` over `{ pub finality_mode: DeliveryStageFinalityMode, pub crash_repetition: DeliveryStageCrashRepetitionBehavior, pub refusal_capability: DeliveryStageRefusalCapability, pub declares_idempotent_finalizer: bool, pub declares_idempotent_compensation: bool, pub execution_scope_kind: ExecutionIdempotencyScopeKind, pub outcome_record_version: SettlementOutcomeRecordVersion }` using [`boundary_wrappers::idempotency_primitives`]):
//!     - Enforces: `Compensable` requires both `declares_idempotent_finalizer` and `declares_idempotent_compensation` and refuses `SingleShotAtomicSettlement`; `Terminal` and `Resumable` forbid both flags and refuse `DeliveryStageRefusalCapability::MayFollowOwnEffect`; `Terminal` refuses `IdempotentUnderStageKey`; `Resumable` refuses `SingleShotAtomicSettlement`; and `execution_scope_kind` admits `StageExecution` or `InnerFamilyCall` while refusing child hook scopes `SagaCompensation` and `SagaFinalizer`.
//!     - Exposes `finality_mode`, `crash_repetition`, `refusal_capability`, `declares_idempotent_finalizer`, `declares_idempotent_compensation`, `execution_scope_kind`, `outcome_record_version`, and `marks_effect_provisional_until_finalized`.
//!   - `DeliveryStageMemberDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`; private fields constructed exclusively via `DeliveryStageMemberDeclaration::try_new(params: DeliveryStageMemberDeclarationConstructorParams) -> DeliveryStageMemberDeclarationTryNewReturn` over `{ pub member_id: DeliveryStageIdentifier, pub accepted_forms: BTreeSet<DeliveryStageFormDescriptor>, pub accepted_input_slots: BTreeMap<DeliveryStageOperationKind, BTreeSet<DeliveryStageInputSlot>>, pub emitted_output_slots: BTreeMap<DeliveryStageOperationKind, BTreeSet<DeliveryStageOutputSlot>>, pub slot_relations: BTreeSet<DeliveryStageSlotRelation>, pub output_inheritances: BTreeSet<DeliveryStageOutputInheritance>, pub finality_by_operation: BTreeMap<DeliveryStageOperationKind, DeliveryStageFinalityDeclaration>, pub inner_family_roles: BTreeSet<DeliveryStageInnerFamilyRole>, pub admitted_release_forms: BTreeSet<ReleaseCompatibilitySetFormDescriptor> }`):
//!     - Enforces `1..=MAX_DECLARED_DELIVERY_FORMS` accepted forms, exact operation-kind key-set agreement across `accepted_forms`, `accepted_input_slots`, `emitted_output_slots`, and `finality_by_operation`, and exact per-operation mandatory input and output slots (forbidding `IssuanceSecret` on `ResaleTransfer` and `AssetScopeGrant` per `CD-02` and `CD-05`, and requiring the exact slot sets stated in `BRANCH-MEMBER-DECL-MISSING-REQUIRED-INPUT-SLOT` and `BRANCH-MEMBER-DECL-MISSING-REQUIRED-OUTPUT-SLOT`).
//!     - Enforces the exact form-mandated `slot_relations` (`BRANCH-MEMBER-DECL-MISSING-REQUIRED-RELATION`), non-empty `output_inheritances` whose `relation` lies in `slot_relations` and whose `(source_input_slot, output_slot)` pair coexists in at least one declared operation's `(accepted_input_slots, emitted_output_slots)`, per-operation finality rules (`Mint`, `ResaleTransfer`, and `AssetScopeGrant` admit `Compensable` or `Terminal` and refuse `Resumable`; `ArchiveEnvelopePickup` admits `Resumable` alone; `ClaimLineage` admits `Compensable`, `Terminal`, or `Resumable`), exact form-mandated `inner_family_roles` (`BRANCH-MEMBER-DECL-MISSING-INNER-FAMILY-ROLE`), and `ReleaseCompatibilitySetFormDescriptor::DualStage` coverage whenever any classical `SuiteChainFormsIdentifier::Evm` form is declared.
//!     - Exposes `member_id`, `accepted_forms`, `accepted_input_slots`, `emitted_output_slots`, `slot_relations`, `output_inheritances`, `finality_by_operation`, `inner_family_roles`, `admitted_release_forms`, `accepts_form(&self, form: DeliveryStageFormDescriptor) -> bool`, `finality_for_operation(&self, operation_kind: DeliveryStageOperationKind) -> Option<DeliveryStageFinalityDeclaration>`, and `single_use_input_slots_for_operation(&self, operation_kind: DeliveryStageOperationKind) -> BTreeSet<DeliveryStageInputSlot>`.
//! - Uniquely owned secret-free thread-safe error `DeliveryStageDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes, delegating `std::error::Error::source` to `Some(error)` solely on `DeploymentIdentity(error)` and `None` on all direct variants):
//!   - Upstream and identifier boundary variants: `DeploymentIdentity(DeploymentIdentityError)`, `UnknownIdentifierName { domain: DeliveryStageDeclarationDomain, unrecognized_name: String }`, and `UnknownWireCode { domain: DeliveryStageDeclarationDomain, wire_code: u8 }`.
//!   - Operation form-descriptor variants: `PurposeDisallowedForStatementForm { operation_kind: DeliveryStageOperationKind, expected_purpose: DeliveryPurpose, statement_form: DeliveryStatementFormDescriptor }`, `HolderAssistedGrantRefusedForEntitlementScope { statement_form: DeliveryStatementFormDescriptor, credential_form: CredentialForm, identity_scope: IdentityScope }`, `IncompatibleChainFormsForCapability { chain_forms: SuiteChainFormsIdentifier, capability_choice: AlgebraicCapabilityChoice }`, `SignedIntentFormMismatch { chain_forms: SuiteChainFormsIdentifier, expected_principal_form: PrincipalIdFormDescriptor, signed_intent_form: SignedIntentFormDescriptor }`, `IncompatibleHashCardForm { hash_card_form: DeploymentHashCardFormDescriptor, identity_scope: IdentityScope, chain_forms: SuiteChainFormsIdentifier, is_priced: bool }`, and `PricedSettlementRequiresCaip19PaymentAsset { payment_asset_form: PaymentAssetIdFormDescriptor }`.
//!   - Archive and claim-lineage form variants: `PairwiseEnvelopeFormDisallowedForArchive { envelope_form: EnvelopeProductFormDescriptor }`, `ClaimVoucherFormMismatch { chain_forms: SuiteChainFormsIdentifier, expected_principal_form: PrincipalIdFormDescriptor, claim_voucher_form: ClaimVoucherFormDescriptor }`, `DisallowedCommitmentSchemeForChainForms { chain_forms: SuiteChainFormsIdentifier, commitment_scheme: CommitmentSchemeId }`, `ReplacementStatementFormMissing`, `ReplacementStatementFormUnexpected { lineage_mode: ClaimLineageMode, statement_form: DeliveryStatementFormDescriptor }`, `ReplacementStatementCredentialMismatch { claimant_parameter_set_form: ParameterSetFormDescriptor, statement_credential_form: CredentialForm }`, and `EscrowHandoverRequiresAssetScope { source_parameter_set_form: ParameterSetFormDescriptor, actual_scope: IdentityScope }`.
//!   - Finality declaration variants: `CompensableFinalityRequiresFinalizerAndCompensation`, `NonCompensableFinalityForbidsCompensationOrFinalizer { finality_mode: DeliveryStageFinalityMode }`, `PostEffectRefusalRequiresCompensableFinality { finality_mode: DeliveryStageFinalityMode }`, `IncompatibleCrashRepetitionForFinality { finality_mode: DeliveryStageFinalityMode, crash_repetition: DeliveryStageCrashRepetitionBehavior }`, and `InvalidPrimaryExecutionScope { scope_kind: ExecutionIdempotencyScopeKind }`.
//!   - Static member declaration variants: `AcceptedFormsCountOutOfBounds { actual_count: usize, max_count: usize }`, `OperationKindMapMismatch { operation_kind: DeliveryStageOperationKind }`, `MissingRequiredInputSlot { operation_kind: DeliveryStageOperationKind, slot: DeliveryStageInputSlot }`, `ForbiddenIssuanceSecretInputSlot { operation_kind: DeliveryStageOperationKind }`, `MissingRequiredOutputSlot { operation_kind: DeliveryStageOperationKind, slot: DeliveryStageOutputSlot }`, `MissingRequiredSlotRelation { relation: DeliveryStageSlotRelation }`, `EmptyOutputInheritances`, `DanglingOutputInheritance { inheritance: DeliveryStageOutputInheritance }`, `DisallowedFinalityModeForOperation { operation_kind: DeliveryStageOperationKind, finality_mode: DeliveryStageFinalityMode }`, `MissingRequiredInnerFamilyRole { role: DeliveryStageInnerFamilyRole }`, `EmptyAdmittedReleaseForms`, and `ClassicalFormRequiresDualStageRelease { form: DeliveryStageFormDescriptor }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for `DeliveryStageOutputInheritance`, all seven `*ConstructorParams` structs, and all seven constructed form/declaration structs (`build_delivery_stage_output_inheritance`, `build_mint_delivery_form_constructor_params`, `build_mint_delivery_form`, `build_resale_transfer_form_constructor_params`, `build_resale_transfer_form`, `build_asset_scope_grant_form_constructor_params`, `build_asset_scope_grant_form`, `build_archive_envelope_pickup_form_constructor_params`, `build_archive_envelope_pickup_form`, `build_claim_lineage_form_constructor_params`, `build_claim_lineage_form`, `build_delivery_stage_finality_declaration_constructor_params`, `build_delivery_stage_finality_declaration`, `build_delivery_stage_member_declaration_constructor_params`, and `build_delivery_stage_member_declaration`), with zero builders on closed enums.
//!
//! Branches (closed-set canonical `Ord`, `ALL`, and `wire_code` ordering across owned closed-set enums and form descriptors):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on every parameterless closed identifier (`DeliveryStageDeclarationDomain` through `DeliveryStageInnerFamilyRole`) is inspected across adjacent pairs and `BTreeSet` insertion, and `DeliveryStageOutputInheritance`, `DeliveryStageFormDescriptor`, and `DeliveryStageFinalityDeclaration` instances are compared across distinct variants and single-field differences.
//!   Decision: derived `Ord` ranks every parameterless closed set in strictly ascending `ALL` and `wire_code` order (`1_u8..=N_u8`) and orders parameterized closed descriptors deterministically by variant then fields in declared order.
//!   Dependency: `Ord::cmp` and each identifier's `wire_code`.
//!   Outcome: `ALL`, `BTreeSet` iteration order, and ascending `wire_code` agree identically, and parameterized descriptors order deterministically.
//!
//! Branches (`name`, `try_from_name`, and `TryFrom<&str>` across owned closed identifiers):
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any closed variant of an owned identifier (`DeliveryStageDeclarationDomain`, `DeliveryStageIdentifier`, `DeliveryStageOperationKind`, `ClaimLineageMode`, `ArchiveRecoveryChannel`, `DeliveryStageFinalityMode`, `DeliveryStageCrashRepetitionBehavior`, `DeliveryStageRefusalCapability`, `DeliveryStageInputSlot`, `DeliveryStageOutputSlot`, `DeliveryStageSlotRelation`, `DeliveryStageInnerFamilyRole`) is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling (including `DeliveryStageIdentifier::SettlementDelivery` -> `"settlement_delivery"`).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static spelling.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one declared spelling in the target identifier's `ALL` slice.
//!   Decision: total spelling comparison locates the unique variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no declared spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without a match.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`wire_code`, `try_from_wire_code`, and `TryFrom<u8>` across owned closed identifiers):
//! - `BRANCH-IDENTIFIER-WIRE-CODE`: Condition: any closed variant of an owned identifier is queried via `wire_code(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct nonzero `u8` wire code (`1_u8..=N_u8`, with `0_u8` reserved against zero-initialized memory).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct nonzero `u8` wire code.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` equals the declared nonzero `u8` wire code of a variant in the target identifier's `ALL` slice.
//!   Decision: exhaustive `match` maps `wire_code` to its owning variant.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` is `0_u8` or exceeds the target identifier's declared range.
//!   Decision: boundary admission fails closed on unrecognized wire code.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`DeliveryStageOperationKind` projections: `delivery_purpose`, `requires_asset_identity_scope`, `mutates_entitlement_ownership`):
//! - `BRANCH-OPERATION-KIND-PROJECTIONS`: Condition: any closed `DeliveryStageOperationKind` variant is queried for its `DeliveryPurpose`, asset-scope mandate, or ownership-mutation property.
//!   Decision: exhaustive `match` maps `Mint` to `Some(DeliveryPurpose::Mint)` + `mutates_entitlement_ownership = true`, `ResaleTransfer` to `Some(DeliveryPurpose::Resale)` + `mutates_entitlement_ownership = true`, `AssetScopeGrant` to `Some(DeliveryPurpose::Grant)` + `requires_asset_identity_scope = true` + `mutates_entitlement_ownership = true`, and `ArchiveEnvelopePickup` and `ClaimLineage` to `None` + `false` (leaving replacement ownership mutation to `ClaimLineageMode`).
//!   Dependency: none.
//!   Outcome: returns the exact `Option<DeliveryPurpose>` or `bool`.
//!
//! Branches (`ClaimLineageMode` projections: `delivery_purpose`, `requires_delivery_proof`, `requires_zero_live_entitlements`, `mutates_entitlement_ownership`, `preserves_ciphertext_without_reencryption`):
//! - `BRANCH-CLAIM-LINEAGE-MODE-PROJECTIONS`: Condition: any closed `ClaimLineageMode` variant (`SidecarAddition`, `IssuanceSecretHandover`, `VoluntaryReplacement`, `ParameterSetRetirement`) is queried for its delivery purpose, proof requirement, retirement zero-entitlement requirement, ownership mutation, or zero-re-encryption invariant (`CD-06`).
//!   Decision: exhaustive `match` maps `VoluntaryReplacement` to `Some(DeliveryPurpose::Replacement)` + `requires_delivery_proof = true` + `mutates_entitlement_ownership = true`, `ParameterSetRetirement` to `requires_zero_live_entitlements = true`, and all four variants to `preserves_ciphertext_without_reencryption = true`.
//!   Dependency: none.
//!   Outcome: returns the exact `Option<DeliveryPurpose>` or `bool`.
//!
//! Branches (`ArchiveRecoveryChannel` projections: `chain_forms`, `principal_form`, `entitlement_form`):
//! - `BRANCH-ARCHIVE-CHANNEL-PROJECTIONS`: Condition: `ArchiveRecoveryChannel::BaseCalldataLogs` or `ArchiveRecoveryChannel::ChainPqEnvelopeRoot` is queried for chain-forms and identifier widths (`CD-04`).
//!   Decision: exhaustive `match` maps `BaseCalldataLogs` to `(SuiteChainFormsIdentifier::Evm, PrincipalIdFormDescriptor::EvmBytes20, EntitlementIdFormDescriptor::EvmUint256)` and `ChainPqEnvelopeRoot` to `(SuiteChainFormsIdentifier::ChainPq, PrincipalIdFormDescriptor::ProtocolBytes64, EntitlementIdFormDescriptor::ProtocolBytes64)`.
//!   Dependency: `SuiteChainFormsIdentifier::principal_form` and `SuiteChainFormsIdentifier::entitlement_form`.
//!   Outcome: returns the exact `SuiteChainFormsIdentifier`, `PrincipalIdFormDescriptor`, or `EntitlementIdFormDescriptor`.
//!
//! Branches (`DeliveryStageFinalityMode` and `DeliveryStageRefusalCapability` projections):
//! - `BRANCH-FINALITY-AND-REFUSAL-PROJECTIONS`: Condition: any `DeliveryStageFinalityMode` (`Compensable`, `Terminal`, `Resumable`) or `DeliveryStageRefusalCapability` (`NeverAfterAdmission`, `PreEffectOnly`, `MayFollowOwnEffect`) variant is queried for finalizer/compensation requirement, post-effect refusal admission, downstream placement requirement, or post-admission refusal capability.
//!   Decision: exhaustive `match` admits finalizer/compensation and post-effect refusal solely on `Compensable`, requires downstream placement on `Terminal` and `Resumable`, and distinguishes `NeverAfterAdmission`, `PreEffectOnly`, and `MayFollowOwnEffect`.
//!   Dependency: none.
//!   Outcome: returns the exact `bool`.
//!
//! Branches (`DeliveryStageInputSlot` and `DeliveryStageOutputSlot` custody and single-use projections):
//! - `BRANCH-SLOT-CUSTODY-PROJECTIONS`: Condition: any `DeliveryStageInputSlot` or `DeliveryStageOutputSlot` variant is queried for single-use classification, `SecretCustodyClass`, `SecretMaterialKind`, or `OutputSlotCustodyMode`.
//!   Decision: exhaustive `match` classifies `IssuanceSecret`, `HolderCredential`, `ReissueWitness`, `WrapCoins`, `SignedIntent`, and `ClaimVoucher` as single-use inputs, maps `IssuanceSecret` to `CustodyProtected`/`IssuanceSecret`, maps `HolderCredential`, `ReissueWitness`, and `WrapCoins` to `MemoryOnly` (`DecryptedCredential`/`ProtocolWitness`), maps public slots to `None`, and maps `HandedOverIssuanceSecret` to `OutputSlotCustodyMode::EncryptedSingleUseClaimOnce` versus `PublicMultiUse` on all other output slots.
//!   Dependency: `OutputSlotCustodyMode::is_single_use`.
//!   Outcome: returns the exact `bool`, `Option<SecretCustodyClass>`, `Option<SecretMaterialKind>`, or `OutputSlotCustodyMode`.
//!
//! Branches (`MintDeliveryForm::try_new` and projections):
//! - `BRANCH-MINT-FORM-PURPOSE-DISALLOWED`: Condition: `!params.statement_form.admits_purpose(DeliveryPurpose::Mint)`.
//!   Decision: rejects transfer-only statement forms that cannot author interval-zero mint deliveries (`CD-01`, `CD-03`).
//!   Dependency: `DeliveryStatementFormDescriptor::admits_purpose`.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::PurposeDisallowedForStatementForm { operation_kind: DeliveryStageOperationKind::Mint, expected_purpose: DeliveryPurpose::Mint, statement_form: params.statement_form })`.
//! - `BRANCH-MINT-FORM-INCOMPATIBLE-CHAIN-FORMS`: Condition: mint purpose is admitted and `!params.chain_forms.admits_capability_choice(params.statement_form.capability_choice())`.
//!   Decision: rejects classical pairing suites on `ChainPq`.
//!   Dependency: `SuiteChainFormsIdentifier::admits_capability_choice` and `DeliveryStatementFormDescriptor::capability_choice`.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::IncompatibleChainFormsForCapability { chain_forms: params.chain_forms, capability_choice: params.statement_form.capability_choice() })`.
//! - `BRANCH-MINT-FORM-SIGNED-INTENT-MISMATCH`: Condition: chain capability is admitted and `params.signed_intent_form.principal_form() != params.chain_forms.principal_form()`.
//!   Decision: rejects cross-chain signed-intent forms (`EvmEip712` vs `PqNativeMlDsa87`).
//!   Dependency: `SignedIntentFormDescriptor::principal_form` and `SuiteChainFormsIdentifier::principal_form`.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::SignedIntentFormMismatch { chain_forms: params.chain_forms, expected_principal_form: params.chain_forms.principal_form(), signed_intent_form: params.signed_intent_form })`.
//! - `BRANCH-MINT-FORM-INCOMPATIBLE-HASH-CARD`: Condition: signed-intent width matches, and either `params.hash_card_form == DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic` with `params.statement_form.identity_scope() != IdentityScope::Asset || params.is_priced`, or `params.hash_card_form == DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential` with `params.chain_forms != SuiteChainFormsIdentifier::ChainPq || !params.statement_form.capability_choice().uses_lattice_algebra()`.
//!   Decision: refuses escrow hash cards under entitlement scope or pricing, and refuses confidential hash cards outside post-quantum lattice `ChainPq` suites.
//!   Dependency: `DeliveryStatementFormDescriptor::identity_scope` and `AlgebraicCapabilityChoice::uses_lattice_algebra`.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::IncompatibleHashCardForm { hash_card_form: params.hash_card_form, identity_scope: params.statement_form.identity_scope(), chain_forms: params.chain_forms, is_priced: params.is_priced })`.
//! - `BRANCH-MINT-FORM-SETTLEMENT-TIER-REFUSED`: Condition: hash card is compatible and `params.minimum_settlement_tier.validate_for_deployment_pricing(params.is_priced)` returns `Err(err)` (for example `Included` on a priced deployment).
//!   Decision: propagates the upstream settlement-tier pricing refusal intact (`LC-05`).
//!   Dependency: `SettlementTierIdentifier::validate_for_deployment_pricing`.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::DeploymentIdentity(err))`.
//! - `BRANCH-MINT-FORM-VALID`: Condition: all mint purpose, chain-forms, signed-intent, hash-card, and settlement-tier invariants hold.
//!   Decision: constructs validated `MintDeliveryForm` projecting `GenesisZero` interval, `WitnessOrigin::MintIssuance`, `InitialMlDsa87Anchor`, `IntentCounter`, and `SingleUseCommitMode::DurableStoreCustody` (`CD-01`, `CD-03`, `LC-11`).
//!   Dependency: `DeliveryStatementFormDescriptor::expected_proof_form`, `ParameterSetFormDescriptor::from_credential_form`, `IssuanceSecretFormDescriptor::from_credential_form`, `ReissueWitnessFormDescriptor::resolve`, and `WrapCoinsFormDescriptor::from_envelope_form`.
//!   Outcome: returns `Ok(MintDeliveryForm)` whose accessors return exact plan-derived forms.
//!
//! Branches (`ResaleTransferForm::try_new` and projections):
//! - `BRANCH-RESALE-FORM-PURPOSE-DISALLOWED`: Condition: `!params.statement_form.admits_purpose(DeliveryPurpose::Resale)`.
//!   Decision: rejects mint-only statement forms that cannot author `reissue` resale deliveries (`CD-02`, `CD-03`).
//!   Dependency: `DeliveryStatementFormDescriptor::admits_purpose`.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::PurposeDisallowedForStatementForm { operation_kind: DeliveryStageOperationKind::ResaleTransfer, expected_purpose: DeliveryPurpose::Resale, statement_form: params.statement_form })`.
//! - `BRANCH-RESALE-FORM-INCOMPATIBLE-CHAIN-FORMS`: Condition: resale purpose is admitted and `!params.chain_forms.admits_capability_choice(params.statement_form.capability_choice())`.
//!   Decision: rejects classical pairing suites on `ChainPq`.
//!   Dependency: `SuiteChainFormsIdentifier::admits_capability_choice`.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::IncompatibleChainFormsForCapability { chain_forms: params.chain_forms, capability_choice: params.statement_form.capability_choice() })`.
//! - `BRANCH-RESALE-FORM-SIGNED-INTENT-MISMATCH`: Condition: chain capability is admitted and `params.signed_intent_form.principal_form() != params.chain_forms.principal_form()`.
//!   Decision: rejects cross-chain signed-intent forms.
//!   Dependency: `SignedIntentFormDescriptor::principal_form` and `SuiteChainFormsIdentifier::principal_form`.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::SignedIntentFormMismatch { chain_forms: params.chain_forms, expected_principal_form: params.chain_forms.principal_form(), signed_intent_form: params.signed_intent_form })`.
//! - `BRANCH-RESALE-FORM-PRICED-PAYMENT-ASSET-REFUSED`: Condition: signed-intent width matches, `params.is_priced` is `true`, and `params.payment_asset_form.asset_kind().is_none()` (`PaymentAssetIdFormDescriptor::Digest`).
//!   Decision: enforces `CAIP-19` `Caip19Native` or `Caip19ContractAsset` payment-asset binding on priced resale settlements (`LC-05`).
//!   Dependency: `PaymentAssetIdFormDescriptor::asset_kind`.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::PricedSettlementRequiresCaip19PaymentAsset { payment_asset_form: params.payment_asset_form })`.
//! - `BRANCH-RESALE-FORM-SETTLEMENT-TIER-REFUSED`: Condition: payment-asset binding is valid and `params.minimum_settlement_tier.validate_for_deployment_pricing(params.is_priced)` returns `Err(err)`.
//!   Decision: propagates the upstream settlement-tier pricing refusal intact (`LC-05`).
//!   Dependency: `SettlementTierIdentifier::validate_for_deployment_pricing`.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::DeploymentIdentity(err))`.
//! - `BRANCH-RESALE-FORM-VALID`: Condition: all resale purpose, chain-forms, signed-intent, `CAIP-19` payment-asset, and settlement-tier invariants hold.
//!   Decision: constructs validated `ResaleTransferForm` projecting `PostGenesisPositive` interval, `WitnessOrigin::TransferReissue`, `chains_previous_envelope` (`false` for 1-step unchained `Lnp22Ve`, `true` for `ChainedSchnorr` and `AlternativeDConjunctive`), `InitialMlDsa87Anchor`, and `IntentCounter` (`CD-02`, `CD-03`, `LC-05`, `LC-11`).
//!   Dependency: `DeliveryStatementFormDescriptor::chains_previous_envelope`, `DeliveryStatementFormDescriptor::expected_proof_form`, `CredentialProductFormDescriptor::from_credential_form`, and `ReissueWitnessFormDescriptor::resolve`.
//!   Outcome: returns `Ok(ResaleTransferForm)` whose accessors return exact plan-derived forms.
//!
//! Branches (`AssetScopeGrantForm::try_new` and projections):
//! - `BRANCH-GRANT-FORM-ENTITLEMENT-SCOPE-REFUSED`: Condition: `params.statement_form.identity_scope() != IdentityScope::Asset` (`IdentityScope::Entitlement`).
//!   Decision: refuses holder-assisted grant authorship under entitlement-scope suites ahead of all other checks, preserving typed `statement_form`, `credential_form`, and `identity_scope` identifiers (`CD-08`).
//!   Dependency: `DeliveryStatementFormDescriptor::identity_scope` and `DeliveryStatementFormDescriptor::credential_form`.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::HolderAssistedGrantRefusedForEntitlementScope { statement_form: params.statement_form, credential_form: params.statement_form.credential_form(), identity_scope: params.statement_form.identity_scope() })`.
//! - `BRANCH-GRANT-FORM-PURPOSE-DISALLOWED`: Condition: `IdentityScope::Asset` holds and `!params.statement_form.admits_purpose(DeliveryPurpose::Grant)`.
//!   Decision: rejects mint-only chained Schnorr statement forms that cannot carry holder-reissued grants (`CD-05`).
//!   Dependency: `DeliveryStatementFormDescriptor::admits_purpose`.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::PurposeDisallowedForStatementForm { operation_kind: DeliveryStageOperationKind::AssetScopeGrant, expected_purpose: DeliveryPurpose::Grant, statement_form: params.statement_form })`.
//! - `BRANCH-GRANT-FORM-INCOMPATIBLE-CHAIN-FORMS`: Condition: grant purpose is admitted and `!params.chain_forms.admits_capability_choice(params.statement_form.capability_choice())`.
//!   Decision: rejects classical pairing suites on `ChainPq`.
//!   Dependency: `SuiteChainFormsIdentifier::admits_capability_choice`.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::IncompatibleChainFormsForCapability { chain_forms: params.chain_forms, capability_choice: params.statement_form.capability_choice() })`.
//! - `BRANCH-GRANT-FORM-SIGNED-INTENT-MISMATCH`: Condition: chain capability is admitted and `params.signed_intent_form.principal_form() != params.chain_forms.principal_form()`.
//!   Decision: rejects cross-chain signed-intent forms.
//!   Dependency: `SignedIntentFormDescriptor::principal_form` and `SuiteChainFormsIdentifier::principal_form`.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::SignedIntentFormMismatch { chain_forms: params.chain_forms, expected_principal_form: params.chain_forms.principal_form(), signed_intent_form: params.signed_intent_form })`.
//! - `BRANCH-GRANT-FORM-INCOMPATIBLE-HASH-CARD`: Condition: signed-intent width matches and `params.hash_card_form == DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential` while `params.chain_forms != SuiteChainFormsIdentifier::ChainPq || !params.statement_form.capability_choice().uses_lattice_algebra()`.
//!   Decision: rejects confidential hash cards outside post-quantum lattice `ChainPq` suites.
//!   Dependency: `AlgebraicCapabilityChoice::uses_lattice_algebra`.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::IncompatibleHashCardForm { hash_card_form: params.hash_card_form, identity_scope: IdentityScope::Asset, chain_forms: params.chain_forms, is_priced: false })`.
//! - `BRANCH-GRANT-FORM-VALID`: Condition: asset scope, grant purpose, chain-forms, signed-intent, and hash-card invariants all hold.
//!   Decision: constructs validated `AssetScopeGrantForm` projecting `IdentityScope::Asset`, `SingleUseScope::AssetScope`, `GenesisZero` interval, `SingleUseCommitMode::HolderAssistedGrantEmission`, and `requires_first_finder_presence() == false` (`CD-03`, `CD-05`, `CD-08`, `LC-11`).
//!   Dependency: `DeliveryStatementFormDescriptor::expected_proof_form`, `DeliveryStatementFormDescriptor::chains_previous_envelope`, and `ReissueWitnessFormDescriptor::resolve`.
//!   Outcome: returns `Ok(AssetScopeGrantForm)` whose accessors return exact plan-derived forms.
//!
//! Branches (`ArchiveEnvelopePickupForm::try_new` and projections):
//! - `BRANCH-ARCHIVE-FORM-PAIRWISE-ENVELOPE-REFUSED`: Condition: `params.envelope_form.credential_form().is_none()` (`MlKem1024PairwiseSecretSync` or `MlKem1024P384PairwiseSecretSync`).
//!   Decision: refuses `Q17g` pairwise device-sync envelope forms on chain archive credential-envelope pickup (`CD-04`).
//!   Dependency: `EnvelopeProductFormDescriptor::credential_form`.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::PairwiseEnvelopeFormDisallowedForArchive { envelope_form: params.envelope_form })`.
//! - `BRANCH-ARCHIVE-FORM-INCOMPATIBLE-CHAIN-FORMS`: Condition: recipient delivery envelope form yields `Some(credential_form)` and `!params.recovery_channel.chain_forms().admits_capability_choice(credential_form.capability_choice())`.
//!   Decision: rejects classical pairing envelopes on `ChainPqEnvelopeRoot`.
//!   Dependency: `ArchiveRecoveryChannel::chain_forms` and `SuiteChainFormsIdentifier::admits_capability_choice`.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::IncompatibleChainFormsForCapability { chain_forms: params.recovery_channel.chain_forms(), capability_choice: credential_form.capability_choice() })`.
//! - `BRANCH-ARCHIVE-FORM-VALID`: Condition: `envelope_form` is a recipient delivery envelope compatible with `params.recovery_channel.chain_forms()`.
//!   Decision: constructs validated `ArchiveEnvelopePickupForm` projecting channel principal/entitlement widths, `credential_form`, `identity_scope`, `envelope_algebra`, and `requires_recipient_envelope_secret() == false` (`CD-04`).
//!   Dependency: `ArchiveRecoveryChannel::principal_form`, `ArchiveRecoveryChannel::entitlement_form`, and `EnvelopeProductFormDescriptor::envelope_algebra`.
//!   Outcome: returns `Ok(ArchiveEnvelopePickupForm)`.
//!
//! Branches (`ClaimLineageForm::try_new` and projections):
//! - `BRANCH-CLAIM-LINEAGE-VOUCHER-MISMATCH`: Condition: `params.claim_voucher_form.principal_form() != params.chain_forms.principal_form()`.
//!   Decision: rejects cross-chain `CT-CLAIM-VOUCHER-V1` voucher forms (`CD-06`).
//!   Dependency: `ClaimVoucherFormDescriptor::principal_form` and `SuiteChainFormsIdentifier::principal_form`.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::ClaimVoucherFormMismatch { chain_forms: params.chain_forms, expected_principal_form: params.chain_forms.principal_form(), claim_voucher_form: params.claim_voucher_form })`.
//! - `BRANCH-CLAIM-LINEAGE-SIGNED-INTENT-MISMATCH`: Condition: voucher width matches and `params.signed_intent_form.principal_form() != params.chain_forms.principal_form()`.
//!   Decision: rejects cross-chain signed-intent forms (`CD-06`).
//!   Dependency: `SignedIntentFormDescriptor::principal_form` and `SuiteChainFormsIdentifier::principal_form`.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::SignedIntentFormMismatch { chain_forms: params.chain_forms, expected_principal_form: params.chain_forms.principal_form(), signed_intent_form: params.signed_intent_form })`.
//! - `BRANCH-CLAIM-LINEAGE-INCOMPATIBLE-PARAMETER-SETS`: Condition: voucher and intent widths match and `!params.chain_forms.admits_capability_choice(params.source_parameter_set_form.capability_choice())` or `!params.chain_forms.admits_capability_choice(params.claimant_parameter_set_form.capability_choice())`.
//!   Decision: rejects source or claimant parameter-set forms whose algebraic capability is disallowed on `params.chain_forms`.
//!   Dependency: `SuiteChainFormsIdentifier::admits_capability_choice`.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::IncompatibleChainFormsForCapability { chain_forms: params.chain_forms, capability_choice })` for the offending parameter set.
//! - `BRANCH-CLAIM-LINEAGE-DISALLOWED-COMMITMENT-SCHEME`: Condition: parameter sets are chain-compatible, `params.chain_forms == SuiteChainFormsIdentifier::ChainPq`, and `params.sidecar_commitment_scheme != CommitmentSchemeId::CtMerkle512_4kV1`.
//!   Decision: enforces universal `CT-MERKLE-512-4K-V1` sidecar commitments on `ChainPq` (`CD-06`).
//!   Dependency: none.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::DisallowedCommitmentSchemeForChainForms { chain_forms: params.chain_forms, commitment_scheme: params.sidecar_commitment_scheme })`.
//! - `BRANCH-CLAIM-LINEAGE-HANDOVER-SCOPE-REFUSED`: Condition: `params.lineage_mode == ClaimLineageMode::IssuanceSecretHandover` and `params.source_parameter_set_form.identity_scope() != IdentityScope::Asset`.
//!   Decision: refuses escrow issuance-secret handover from a non-asset-scope source parameter set (`CD-06`, `CD-08`).
//!   Dependency: `ParameterSetFormDescriptor::identity_scope`.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::EscrowHandoverRequiresAssetScope { source_parameter_set_form: params.source_parameter_set_form, actual_scope: params.source_parameter_set_form.identity_scope() })`.
//! - `BRANCH-CLAIM-LINEAGE-REPLACEMENT-STATEMENT-MISSING`: Condition: `params.lineage_mode == ClaimLineageMode::VoluntaryReplacement` and `params.replacement_statement_form.is_none()`.
//!   Decision: requires a delivery statement form for superseding voluntary credential replacement (`CD-06`, `CD-03`, `LC-11`).
//!   Dependency: none.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::ReplacementStatementFormMissing)`.
//! - `BRANCH-CLAIM-LINEAGE-REPLACEMENT-STATEMENT-UNEXPECTED`: Condition: `params.lineage_mode != ClaimLineageMode::VoluntaryReplacement` and `params.replacement_statement_form` is `Some(statement_form)`.
//!   Decision: refuses an extraneous replacement delivery statement on non-replacement claim-lineage modes (`CD-06`).
//!   Dependency: none.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::ReplacementStatementFormUnexpected { lineage_mode: params.lineage_mode, statement_form })`.
//! - `BRANCH-CLAIM-LINEAGE-REPLACEMENT-STATEMENT-INVALID`: Condition: `params.lineage_mode == ClaimLineageMode::VoluntaryReplacement` and `Some(stmt)` fails `!stmt.admits_purpose(DeliveryPurpose::Replacement)` or `stmt.credential_form() != params.claimant_parameter_set_form.credential_form()`.
//!   Decision: refuses replacement statements that disallow `DeliveryPurpose::Replacement` or disagree with `claimant_parameter_set_form` (`CD-03`, `CD-06`); once `stmt.credential_form()` matches `claimant_parameter_set_form.credential_form()`, `chain_forms` compatibility already holds via `BRANCH-CLAIM-LINEAGE-INCOMPATIBLE-PARAMETER-SETS`.
//!   Dependency: `DeliveryStatementFormDescriptor::admits_purpose` and `DeliveryStatementFormDescriptor::credential_form`.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::PurposeDisallowedForStatementForm { operation_kind: DeliveryStageOperationKind::ClaimLineage, expected_purpose: DeliveryPurpose::Replacement, statement_form: stmt })` or `Err(DeliveryStageDeclarationError::ReplacementStatementCredentialMismatch { claimant_parameter_set_form: params.claimant_parameter_set_form, statement_credential_form: stmt.credential_form() })`.
//! - `BRANCH-CLAIM-LINEAGE-FORM-VALID`: Condition: all voucher, intent, parameter-set, commitment-scheme, handover-scope, and replacement-statement invariants hold.
//!   Decision: constructs validated `ClaimLineageForm` projecting `ReplayKeyingModeIdentifier::VoucherIdentifier`, `preserves_ciphertext_without_reencryption() == true`, optional `replacement_proof_form`, `requires_zero_live_entitlements`, and `requires_first_finder_presence` (`CD-03`, `CD-06`, `LC-11`).
//!   Dependency: `DeliveryStatementFormDescriptor::expected_proof_form` and `ClaimLineageMode::requires_zero_live_entitlements`.
//!   Outcome: returns `Ok(ClaimLineageForm)`.
//!
//! Branches (`DeliveryStageFormDescriptor` unified projections):
//! - `BRANCH-UNIFIED-FORM-PROJECTIONS`: Condition: any closed `DeliveryStageFormDescriptor` variant (`Mint`, `ResaleTransfer`, `AssetScopeGrant`, `ArchiveEnvelopePickup`, `ClaimLineage`) is queried for `operation_kind`, `chain_forms`, `delivery_purpose`, `identity_scope`, `statement_form`, `verifier_form`, `requires_delivery_only_ownership_transition`, or `requires_previous_envelope_chain`.
//!   Decision: exhaustive `match` delegates to the wrapped operation form descriptor, projecting `identity_scope` as `Some(form.identity_scope())` on `Mint`, `ResaleTransfer`, `AssetScopeGrant`, and `ArchiveEnvelopePickup` and `form.replacement_statement_form().map(DeliveryStatementFormDescriptor::identity_scope)` on `ClaimLineage`, asserting `requires_delivery_only_ownership_transition == true` on `Mint`, `ResaleTransfer`, `AssetScopeGrant`, and `ClaimLineage(VoluntaryReplacement)` (`LC-11`), and `requires_previous_envelope_chain` from `statement_form.map_or(false, DeliveryStatementFormDescriptor::chains_previous_envelope)` (`CD-02`).
//!   Dependency: inner operation form accessors and `DeliveryStatementFormDescriptor::identity_scope`.
//!   Outcome: returns the exact projected identifier, `Option`, or `bool`.
//!
//! Branches (`DeliveryStageFinalityDeclaration::try_new` and accessors):
//! - `BRANCH-FINALITY-COMPENSABLE-MISSING-HOOKS`: Condition: `params.finality_mode == DeliveryStageFinalityMode::Compensable` and `!params.declares_idempotent_finalizer || !params.declares_idempotent_compensation`.
//!   Decision: enforces that every `Compensable` irreversible stage declares both an idempotent finalizer and an idempotent compensation (`LC-05`, `LC-11`).
//!   Dependency: none.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::CompensableFinalityRequiresFinalizerAndCompensation)`.
//! - `BRANCH-FINALITY-NON-COMPENSABLE-WITH-HOOKS`: Condition: `params.finality_mode` is `Terminal` or `Resumable` and `params.declares_idempotent_finalizer || params.declares_idempotent_compensation`.
//!   Decision: forbids compensation or finalizer hook declarations on non-compensable `Terminal` and `Resumable` modes.
//!   Dependency: none.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::NonCompensableFinalityForbidsCompensationOrFinalizer { finality_mode: params.finality_mode })`.
//! - `BRANCH-FINALITY-POST-EFFECT-REFUSAL-NON-COMPENSABLE`: Condition: `params.finality_mode` is `Terminal` or `Resumable` and `params.refusal_capability == DeliveryStageRefusalCapability::MayFollowOwnEffect`.
//!   Decision: enforces saga finality ordering forbidding post-effect refusal on any non-compensable stage (`LC-05`, `LC-11`).
//!   Dependency: none.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::PostEffectRefusalRequiresCompensableFinality { finality_mode: params.finality_mode })`.
//! - `BRANCH-FINALITY-INCOMPATIBLE-CRASH-REPETITION`: Condition: `params.finality_mode == DeliveryStageFinalityMode::Terminal` with `params.crash_repetition == DeliveryStageCrashRepetitionBehavior::IdempotentUnderStageKey`, or `params.finality_mode` is `Compensable` or `Resumable` with `params.crash_repetition == DeliveryStageCrashRepetitionBehavior::SingleShotAtomicSettlement`.
//!   Decision: refuses crash-repetition modes that contradict the declared finality mode.
//!   Dependency: none.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::IncompatibleCrashRepetitionForFinality { finality_mode: params.finality_mode, crash_repetition: params.crash_repetition })`.
//! - `BRANCH-FINALITY-INVALID-PRIMARY-EXECUTION-SCOPE`: Condition: `params.execution_scope_kind` is `ExecutionIdempotencyScopeKind::SagaCompensation` or `ExecutionIdempotencyScopeKind::SagaFinalizer`.
//!   Decision: restricts primary stage execution declarations to `StageExecution` or `InnerFamilyCall` over [`boundary_wrappers::idempotency_primitives`].
//!   Dependency: none.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::InvalidPrimaryExecutionScope { scope_kind: params.execution_scope_kind })`.
//! - `BRANCH-FINALITY-DECLARATION-VALID`: Condition: all finality-mode, hook, refusal-capability, crash-repetition, and primary execution-scope invariants hold.
//!   Decision: constructs validated `DeliveryStageFinalityDeclaration` projecting `marks_effect_provisional_until_finalized() == (finality_mode == Compensable)`.
//!   Dependency: none.
//!   Outcome: returns `Ok(DeliveryStageFinalityDeclaration)`.
//!
//! Branches (`DeliveryStageMemberDeclaration::try_new` and query methods):
//! - `BRANCH-MEMBER-DECL-FORMS-OUT-OF-BOUNDS`: Condition: `params.accepted_forms.is_empty()` or `params.accepted_forms.len() > MAX_DECLARED_DELIVERY_FORMS`.
//!   Decision: rejects empty or oversized static form sets ahead of slot and finality validation.
//!   Dependency: none.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::AcceptedFormsCountOutOfBounds { actual_count: params.accepted_forms.len(), max_count: MAX_DECLARED_DELIVERY_FORMS })`.
//! - `BRANCH-MEMBER-DECL-OPERATION-MAP-MISMATCH`: Condition: the set of `DeliveryStageOperationKind` keys in `params.accepted_input_slots`, `params.emitted_output_slots`, or `params.finality_by_operation` disagrees with the operation kinds present in `params.accepted_forms`.
//!   Decision: requires exact operation-kind key-set agreement across all per-operation declaration maps.
//!   Dependency: `DeliveryStageFormDescriptor::operation_kind`.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::OperationKindMapMismatch { operation_kind })` for the offending operation kind.
//! - `BRANCH-MEMBER-DECL-FORBIDDEN-ISSUANCE-SECRET`: Condition: `accepted_input_slots` for `ResaleTransfer` (`CD-02`) or `AssetScopeGrant` (`CD-05`) contains `DeliveryStageInputSlot::IssuanceSecret`.
//!   Decision: enforces that resale and holder-assisted grant operate via `reissue` without the issuance secret.
//!   Dependency: none.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::ForbiddenIssuanceSecretInputSlot { operation_kind })`.
//! - `BRANCH-MEMBER-DECL-MISSING-REQUIRED-INPUT-SLOT`: Condition: an operation kind's `accepted_input_slots` omits a slot mandated by its declared forms:
//!   `Mint` requires `DeploymentHashCard`, `ParameterSet`, `IssuanceSecret`, `ReissueWitness`, `RecipientEnvelopeKey`, `WrapCoins`, `DeliveryStatement`, `SignedIntent`, plus `PaymentAsset` when any `Mint` form has `is_priced() == true`;
//!   `ResaleTransfer` requires `ParameterSet`, `HolderCredential`, `ReissueWitness`, `RecipientEnvelopeKey`, `WrapCoins`, `DeliveryStatement`, `SignedIntent`, `TargetInterval`, plus `AuthorEnvelopeKey` and `PreviousEnvelope` when any `ResaleTransfer` form has `chains_previous_envelope() == true` and `PaymentAsset` when any `ResaleTransfer` form has `is_priced() == true`;
//!   `AssetScopeGrant` requires `DeploymentHashCard`, `ParameterSet`, `HolderCredential`, `ReissueWitness`, `RecipientEnvelopeKey`, `WrapCoins`, `DeliveryStatement`, `SignedIntent`, plus `AuthorEnvelopeKey` and `PreviousEnvelope` when any `AssetScopeGrant` form has `chains_previous_envelope() == true`;
//!   `ArchiveEnvelopePickup` requires `ParameterSet` and `TargetInterval`;
//!   `ClaimLineage` requires `ParameterSet`, `ClaimVoucher`, and `SignedIntent`, plus `DeploymentHashCard` and `SidecarMerkleRoot` when any `SidecarAddition` form is present, `IssuanceSecret`, `RecipientEnvelopeKey`, and `WrapCoins` when any `IssuanceSecretHandover` form is present, and `IssuanceSecret`, `ReissueWitness`, `RecipientEnvelopeKey`, `WrapCoins`, `DeliveryStatement`, and `TargetInterval` when any `VoluntaryReplacement` form is present.
//!   Decision: rejects incomplete input-slot declarations before plan admission (`CD-01`, `CD-02`, `CD-04`, `CD-05`, `CD-06`, `LC-05`).
//!   Dependency: `DeliveryStageFormDescriptor::requires_previous_envelope_chain`.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::MissingRequiredInputSlot { operation_kind, slot })`.
//! - `BRANCH-MEMBER-DECL-MISSING-REQUIRED-OUTPUT-SLOT`: Condition: an operation kind's `emitted_output_slots` omits a slot mandated by its declared forms:
//!   `Mint` requires `DeliveredEnvelope`, `DeliveryStatement`, `DeliveryProof`, `SettledInterval`, plus `SettledPaymentAsset` when any `Mint` form has `is_priced() == true`;
//!   `ResaleTransfer` requires `DeliveredEnvelope`, `DeliveryStatement`, `DeliveryProof`, `SettledInterval`, plus `SettledPaymentAsset` when any `ResaleTransfer` form has `is_priced() == true`;
//!   `AssetScopeGrant` requires `DeliveredEnvelope`, `DeliveryStatement`, `DeliveryProof`, and `SettledInterval`;
//!   `ArchiveEnvelopePickup` requires `DeliveredEnvelope` and `SettledInterval`;
//!   `ClaimLineage` requires `ClaimSidecarRoot` when any `SidecarAddition` form is present, `HandedOverIssuanceSecret` when any `IssuanceSecretHandover` form is present, `DeliveredEnvelope`, `DeliveryStatement`, `DeliveryProof`, and `SettledInterval` when any `VoluntaryReplacement` form is present, and `RetiredParameterSet` when any `ParameterSetRetirement` form is present.
//!   Decision: rejects incomplete output-slot declarations (`CD-01`, `CD-02`, `CD-04`, `CD-05`, `CD-06`, `LC-05`, `LC-11`).
//!   Dependency: none.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::MissingRequiredOutputSlot { operation_kind, slot })`.
//! - `BRANCH-MEMBER-DECL-MISSING-REQUIRED-RELATION`: Condition: `params.slot_relations` omits a cross-slot relation mandated by `params.accepted_forms`:
//!   `ParameterSetMatchesHashCardSuite` when any `Mint`, `AssetScopeGrant`, or `ClaimLineage(SidecarAddition)` form is declared;
//!   `WrapCoinsMatchesEnvelopeAndScope` when any `Mint`, `ResaleTransfer`, `AssetScopeGrant`, or `ClaimLineage(IssuanceSecretHandover | VoluntaryReplacement)` form is declared;
//!   `StatementBindsVerifierAndPurpose` when any form with `statement_form().is_some()` is declared (`CD-03`);
//!   `ChainedEnvelopeMatchesAuthorKey` when any form with `requires_previous_envelope_chain() == true` is declared (`CD-02`);
//!   `GrantRequiresAssetIdentityScope` when any `AssetScopeGrant` form is declared (`CD-08`);
//!   `SignedIntentBindsChainAndReplayMode` when any `Mint`, `ResaleTransfer`, `AssetScopeGrant`, or `ClaimLineage` form is declared (`LC-05`);
//!   `PaymentAssetMatchesPricedLock` when any `Mint` or `ResaleTransfer` form with `is_priced() == true` is declared (`LC-05`);
//!   `DeliveryOnlyOwnershipTransition` when any form with `requires_delivery_only_ownership_transition() == true` is declared (`LC-11`);
//!   `ArchiveChannelMatchesChainForms` when any `ArchiveEnvelopePickup` form is declared (`CD-04`); and
//!   `ClaimVoucherMatchesClaimLineageSet` when any `ClaimLineage` form is declared (`CD-06`).
//!   Decision: refuses declarations omitting required cross-slot provenance or safety relations.
//!   Dependency: `DeliveryStageFormDescriptor::statement_form`, `DeliveryStageFormDescriptor::requires_previous_envelope_chain`, and `DeliveryStageFormDescriptor::requires_delivery_only_ownership_transition`.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::MissingRequiredSlotRelation { relation })`.
//! - `BRANCH-MEMBER-DECL-OUTPUT-INHERITANCE-INVALID`: Condition: `params.output_inheritances.is_empty()` or any entry names a `relation` absent from `params.slot_relations` or a `(source_input_slot, output_slot)` pair not simultaneously present in any declared operation's `(accepted_input_slots, emitted_output_slots)`.
//!   Decision: enforces non-empty, per-operation self-consistent output-property inheritance declarations.
//!   Dependency: none.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::EmptyOutputInheritances)` or `Err(DeliveryStageDeclarationError::DanglingOutputInheritance { inheritance })`.
//! - `BRANCH-MEMBER-DECL-DISALLOWED-FINALITY-FOR-OPERATION`: Condition: `finality_by_operation` assigns `Resumable` to ownership-mutating `Mint`, `ResaleTransfer`, or `AssetScopeGrant` (`LC-05`, `LC-11`), or assigns `Compensable` or `Terminal` to `ArchiveEnvelopePickup` (`CD-04`).
//!   Decision: enforces per-operation finality invariants matching atomic settlement versus resumable archive pickup.
//!   Dependency: `DeliveryStageFinalityDeclaration::finality_mode`.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::DisallowedFinalityModeForOperation { operation_kind, finality_mode })`.
//! - `BRANCH-MEMBER-DECL-MISSING-INNER-FAMILY-ROLE`: Condition: `params.inner_family_roles` omits `IdempotencyCustody`, `LedgerChain`, or any form-mandated inner family role:
//!   `CredentialKem` when any `Mint`, `ResaleTransfer`, `AssetScopeGrant`, or `ClaimLineage(VoluntaryReplacement)` form is declared;
//!   `RecipientEnvelope` when any `Mint`, `ResaleTransfer`, `AssetScopeGrant`, or `ClaimLineage(IssuanceSecretHandover | VoluntaryReplacement)` form is declared;
//!   `DeliveryProof` when any form with `statement_form().is_some()` is declared;
//!   `IntentSubmission` when any `Mint`, `ResaleTransfer`, `AssetScopeGrant`, or `ClaimLineage` form is declared;
//!   `PaymentSettlement` when any `Mint` or `ResaleTransfer` form with `is_priced() == true` is declared; and
//!   `EnvelopeCustody` when any `Mint`, `ArchiveEnvelopePickup`, `ClaimLineage(IssuanceSecretHandover | VoluntaryReplacement)`, or `requires_previous_envelope_chain() == true` form is declared.
//!   Decision: refuses declarations missing required inner family roles ahead of declaration-graph cycle check and DAG fold.
//!   Dependency: `DeliveryStageFormDescriptor::statement_form` and `DeliveryStageFormDescriptor::requires_previous_envelope_chain`.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::MissingRequiredInnerFamilyRole { role })`.
//! - `BRANCH-MEMBER-DECL-RELEASE-FORMS-INVALID`: Condition: `params.admitted_release_forms.is_empty()`, or `params.accepted_forms` contains a `SuiteChainFormsIdentifier::Evm` form while `params.admitted_release_forms` omits `ReleaseCompatibilitySetFormDescriptor::DualStage`.
//!   Decision: rejects empty release-form sets and refuses classical `Base` forms under `PostQuantumOnly` release declarations.
//!   Dependency: `DeliveryStageFormDescriptor::chain_forms`.
//!   Outcome: returns `Err(DeliveryStageDeclarationError::EmptyAdmittedReleaseForms)` or `Err(DeliveryStageDeclarationError::ClassicalFormRequiresDualStageRelease { form })`.
//! - `BRANCH-MEMBER-DECL-VALID-AND-QUERIES`: Condition: all static member declaration invariants hold; callers query `accepts_form`, `finality_for_operation`, and `single_use_input_slots_for_operation`.
//!   Decision: constructs validated `DeliveryStageMemberDeclaration`, evaluates set/map membership deterministically, and filters `accepted_input_slots` through `DeliveryStageInputSlot::is_single_use`.
//!   Dependency: `DeliveryStageInputSlot::is_single_use`.
//!   Outcome: returns `Ok(DeliveryStageMemberDeclaration)`, exact `bool`, `Option<DeliveryStageFinalityDeclaration>`, and ordered `BTreeSet<DeliveryStageInputSlot>`.
//!
//! Branches (`DeliveryStageDeclarationError::fmt` for `Display` and `DeliveryStageDeclarationError::source` for `std::error::Error`):
//! - `BRANCH-ERROR-DISPLAY-AND-SOURCE`: Condition: any `DeliveryStageDeclarationError` variant is formatted via `Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats secret-free diagnostic text using closed identifier spellings and form metadata, delegating `source()` to `Some(error)` solely on `DeploymentIdentity(error)` and `None` on all direct variants.
//!   Dependency: `<Identifier>::name` and `DeploymentIdentityError::fmt`.
//!   Outcome: writes secret-free `Display` output and returns `Some(error)` or `None`.

mod declarations;
mod error_fmt;
mod forms;
mod forms_archive_and_lineage;
mod forms_grant;
mod identifiers;
mod identifiers_slots;
mod interface;
mod interface_error;
mod interface_forms;
mod member_validation;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_declarations;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_declarations;
#[cfg(test)]
mod test_finality;
#[cfg(test)]
mod test_forms_archive_and_lineage;
#[cfg(test)]
mod test_forms_claim_lineage;
#[cfg(test)]
mod test_forms_delivery;
#[cfg(test)]
mod test_forms_grant;
#[cfg(test)]
mod test_forms_resale;
#[cfg(test)]
mod test_member_policies;
#[cfg(test)]
mod test_projections_and_error;

pub use self::interface::{
    ArchiveEnvelopePickupForm, ArchiveEnvelopePickupFormConstructorParams,
    ArchiveEnvelopePickupFormTryNewReturn, ArchiveRecoveryChannel,
    ArchiveRecoveryChannelAdmissionReturn, AssetScopeGrantForm,
    AssetScopeGrantFormConstructorParams, AssetScopeGrantFormTryNewReturn, ClaimLineageForm,
    ClaimLineageFormConstructorParams, ClaimLineageFormTryNewReturn, ClaimLineageMode,
    ClaimLineageModeAdmissionReturn, DeliveryStageCrashRepetitionBehavior,
    DeliveryStageCrashRepetitionBehaviorAdmissionReturn, DeliveryStageDeclarationDomain,
    DeliveryStageDeclarationDomainAdmissionReturn, DeliveryStageDeclarationError,
    DeliveryStageFinalityDeclaration, DeliveryStageFinalityDeclarationConstructorParams,
    DeliveryStageFinalityDeclarationTryNewReturn, DeliveryStageFinalityMode,
    DeliveryStageFinalityModeAdmissionReturn, DeliveryStageFormDescriptor, DeliveryStageIdentifier,
    DeliveryStageIdentifierAdmissionReturn, DeliveryStageInnerFamilyRole,
    DeliveryStageInnerFamilyRoleAdmissionReturn, DeliveryStageInputSlot,
    DeliveryStageInputSlotAdmissionReturn, DeliveryStageMemberDeclaration,
    DeliveryStageMemberDeclarationConstructorParams, DeliveryStageMemberDeclarationTryNewReturn,
    DeliveryStageOperationKind, DeliveryStageOperationKindAdmissionReturn,
    DeliveryStageOutputInheritance, DeliveryStageOutputSlot,
    DeliveryStageOutputSlotAdmissionReturn, DeliveryStageRefusalCapability,
    DeliveryStageRefusalCapabilityAdmissionReturn, DeliveryStageSlotRelation,
    DeliveryStageSlotRelationAdmissionReturn, MAX_DECLARED_DELIVERY_FORMS, MintDeliveryForm,
    MintDeliveryFormConstructorParams, MintDeliveryFormTryNewReturn, ResaleTransferForm,
    ResaleTransferFormConstructorParams, ResaleTransferFormTryNewReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    ArchiveEnvelopePickupFormConstructorParamsOverrides, ArchiveEnvelopePickupFormOverrides,
    AssetScopeGrantFormConstructorParamsOverrides, AssetScopeGrantFormOverrides,
    ClaimLineageFormConstructorParamsOverrides, ClaimLineageFormOverrides,
    DeliveryStageFinalityDeclarationConstructorParamsOverrides,
    DeliveryStageFinalityDeclarationOverrides,
    DeliveryStageMemberDeclarationConstructorParamsOverrides,
    DeliveryStageMemberDeclarationOverrides, DeliveryStageOutputInheritanceOverrides,
    MintDeliveryFormConstructorParamsOverrides, MintDeliveryFormOverrides,
    ResaleTransferFormConstructorParamsOverrides, ResaleTransferFormOverrides,
    build_archive_envelope_pickup_form, build_archive_envelope_pickup_form_constructor_params,
    build_asset_scope_grant_form, build_asset_scope_grant_form_constructor_params,
    build_claim_lineage_form, build_claim_lineage_form_constructor_params,
    build_delivery_stage_finality_declaration,
    build_delivery_stage_finality_declaration_constructor_params,
    build_delivery_stage_member_declaration,
    build_delivery_stage_member_declaration_constructor_params,
    build_delivery_stage_output_inheritance, build_mint_delivery_form,
    build_mint_delivery_form_constructor_params, build_resale_transfer_form,
    build_resale_transfer_form_constructor_params,
};
