//! Read-only effect metadata ([`ChainDeclaredEffect`]), scope-and-capability relational witnesses, and [`ChainMemberDeclaration`] for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::InputFingerprint;
use chain_forms_port::declaration::ChainFormsIdentifier;
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, DeploymentIdFormDescriptor, PaymentAssetIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor;
use protocol_products::intent_and_voucher_forms::{ChainPqCaip2ChainId, Eip155Caip2ChainId};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;

use crate::ledger_views::{ChainIdentifier, PqStarkVerifierPosture, PqUtilityPrecompilePosture};

use super::interface::{
    BaseRecipientArchiveEnvelopeForm, ChainCrashRepetitionPolicy, ChainFinalityMode,
    ChainPqRecipientArchiveEnvelopeForm, ValidatedBasePricingPolicySet,
};
use super::interface_capabilities::{
    BaseServiceCapabilities, BoundedChainPqMaxContractCodeBytes, BoundedChainPqTxMaxBytes,
    BoundedCtJmtProofCeilingBytes, BoundedPoaValidatorCount, BoundedQuorumEndpointCount,
    ChainPqBFreezeContinuitySummary, ChainPqServiceCapabilities, ChainServiceCapabilities,
    DistinctBaseContractPair, DistinctChainPqContractPair, ValidatedChainPqVerifierPolicy,
};
use super::interface_error::ChainDeclarationError;
use super::interface_scope::{
    BaseChainAccessScope, ChainAccessScope, ChainPqChainAccessScope,
    ValidatedOperationsAndNamespaces, VerifiedBaseContractAllowlist,
    VerifiedChainPqContractAllowlist,
};
use super::interface_slot_tables::ChainOperationSlotDeclaration;

/// Closed declared effect posture and finality metadata for [`ChainMemberDeclaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainDeclaredEffect {
    /// Read-only external ledger view performing zero irreversible mutations (`performs_irreversible_effect == false`).
    ReadOnlyExternalView,
    /// Irreversible mutation arm retained solely so [`ChainMemberDeclaration::try_new`] refuses misconfigured effect claims fail-closed.
    IrreversibleMutation {
        /// Declared saga finality classification.
        finality_mode: ChainFinalityMode,
        /// Whether a refusal can follow the member's own irreversible effect.
        refusal_can_follow_own_effect: bool,
    },
}

/// Constructor parameters for [`VerifiedBaseScopeAndCapabilities::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedBaseScopeAndCapabilitiesConstructorParams {
    /// Narrowed `Base` holder access scope.
    pub access_scope: BaseChainAccessScope,
    /// Validated `Base` pre-fold service capabilities.
    pub service_capabilities: BaseServiceCapabilities,
}

/// Validated parameters consumed by infallible [`VerifiedBaseScopeAndCapabilities::from_validated`] sharing one [`Eip155Caip2ChainId`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedBaseScopeAndCapabilitiesParams {
    /// Shared `CAIP-2` `eip155:<chain_id>` identifier bound into both access scope and service capabilities.
    pub caip2_chain_id: Eip155Caip2ChainId,
    /// Optional explicit `20`-byte contract allowlist (`None` selects `RegistryBoundDefaultsOnly`).
    pub allowlisted_contracts: Option<VerifiedBaseContractAllowlist>,
    /// Validated operation and alias-namespace authority bundle.
    pub operations_and_namespaces: ValidatedOperationsAndNamespaces,
    /// Distinct non-zero `20`-byte `(registry_contract, adapter_registry_contract)` pair.
    pub contracts: DistinctBaseContractPair,
    /// Non-empty `Base` `$0.00` public / project-dogfood pricing policy set.
    pub pricing_policy_set: ValidatedBasePricingPolicySet,
    /// Primary mandatory `LI-01` content-terms form descriptor.
    pub primary_content_terms_form: ContentTermsFormDescriptor,
    /// Additional admitted `LI-01` content-terms form descriptors.
    pub additional_content_terms_forms: BTreeSet<ContentTermsFormDescriptor>,
    /// Primary admitted delivery-proof verifier form.
    pub primary_verifier_form: VerifierForm,
    /// Additional admitted delivery-proof verifier forms.
    pub additional_verifier_forms: BTreeSet<VerifierForm>,
    /// Primary admitted `CAIP-19` / `bytes64` payment-asset form.
    pub primary_payment_asset_form: PaymentAssetIdFormDescriptor,
    /// Additional admitted `CAIP-19` / `bytes64` payment-asset forms.
    pub additional_payment_asset_forms: BTreeSet<PaymentAssetIdFormDescriptor>,
    /// Declared TLS 1.3 peer-authentication profile form.
    pub tls_profile_form: TlsProfileDescriptorFormDescriptor,
    /// Validated `>= 3` quorum endpoint count.
    pub quorum_endpoint_count: BoundedQuorumEndpointCount,
}

/// Two-arm boundary constructor return type for [`VerifiedBaseScopeAndCapabilities::try_new`].
pub type VerifiedBaseScopeAndCapabilitiesTryNewReturn =
    Result<VerifiedBaseScopeAndCapabilities, ChainDeclarationError>;

/// Relational witness proving `BaseChainAccessScope` and `BaseServiceCapabilities` share identical `CAIP-2` `eip155:<chain_id>` identity.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedBaseScopeAndCapabilities {
    pub(super) access_scope: BaseChainAccessScope,
    pub(super) service_capabilities: BaseServiceCapabilities,
}

/// Constructor parameters for [`VerifiedChainPqScopeAndCapabilities::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedChainPqScopeAndCapabilitiesConstructorParams {
    /// Narrowed `Chain_PQ` holder access scope.
    pub access_scope: ChainPqChainAccessScope,
    /// Validated `Chain_PQ` pre-fold service capabilities.
    pub service_capabilities: ChainPqServiceCapabilities,
}

/// Validated parameters consumed by infallible [`VerifiedChainPqScopeAndCapabilities::from_validated`] sharing one [`ChainPqCaip2ChainId`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedChainPqScopeAndCapabilitiesParams {
    /// Shared `CAIP-2` `chainpq:<chain_id>` identifier bound into both access scope and service capabilities.
    pub caip2_chain_id: ChainPqCaip2ChainId,
    /// Optional explicit `64`-byte contract allowlist (`None` selects `RegistryBoundDefaultsOnly`).
    pub allowlisted_contracts: Option<VerifiedChainPqContractAllowlist>,
    /// Validated operation and alias-namespace authority bundle.
    pub operations_and_namespaces: ValidatedOperationsAndNamespaces,
    /// Distinct non-zero `64`-byte `(registry_contract, adapter_registry_contract)` pair.
    pub contracts: DistinctChainPqContractPair,
    /// Mode-coupled `Chain_PQ` pairing-precompile and verifier-form policy.
    pub verifier_policy: ValidatedChainPqVerifierPolicy,
    /// `QRVM` utility precompile posture.
    pub utility_precompile_posture: PqUtilityPrecompilePosture,
    /// Hash-based `FRI` STARK verifier seam posture.
    pub stark_verifier_posture: PqStarkVerifierPosture,
    /// Validated `< 4 KiB` (`1..=4_095` B) `CT-JMT-512` `ct_getProof` ceiling.
    pub ct_jmt_512_proof_ceiling_bytes: BoundedCtJmtProofCeilingBytes,
    /// Validated `>= 1.5 MiB` `txMaxSize` ceiling.
    pub tx_max_size_bytes: BoundedChainPqTxMaxBytes,
    /// Validated `>= 64 KiB` `QRVM` `MaxCodeSize` ceiling.
    pub max_contract_code_bytes: BoundedChainPqMaxContractCodeBytes,
    /// Validated `>= 21` independent PoA validator-operator count.
    pub poa_validator_operator_count: BoundedPoaValidatorCount,
    /// `B_freeze` continuity posture and optional hard-snapshot anchor summary.
    pub b_freeze_continuity: ChainPqBFreezeContinuitySummary,
    /// Primary mandatory `LI-01` content-terms form descriptor.
    pub primary_content_terms_form: ContentTermsFormDescriptor,
    /// Additional admitted `LI-01` content-terms form descriptors.
    pub additional_content_terms_forms: BTreeSet<ContentTermsFormDescriptor>,
    /// Primary admitted `CAIP-19` / `bytes64` payment-asset form.
    pub primary_payment_asset_form: PaymentAssetIdFormDescriptor,
    /// Additional admitted `CAIP-19` / `bytes64` payment-asset forms.
    pub additional_payment_asset_forms: BTreeSet<PaymentAssetIdFormDescriptor>,
    /// Declared TLS 1.3 peer-authentication profile form.
    pub tls_profile_form: TlsProfileDescriptorFormDescriptor,
    /// Validated `>= 3` quorum endpoint count.
    pub quorum_endpoint_count: BoundedQuorumEndpointCount,
}

/// Two-arm boundary constructor return type for [`VerifiedChainPqScopeAndCapabilities::try_new`].
pub type VerifiedChainPqScopeAndCapabilitiesTryNewReturn =
    Result<VerifiedChainPqScopeAndCapabilities, ChainDeclarationError>;

/// Relational witness proving `ChainPqChainAccessScope` and `ChainPqServiceCapabilities` share identical `CAIP-2` `chainpq:<chain_id>` identity.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedChainPqScopeAndCapabilities {
    pub(super) access_scope: ChainPqChainAccessScope,
    pub(super) service_capabilities: ChainPqServiceCapabilities,
}

/// Chain-matched member binding consumed by infallible [`ChainMemberDeclaration::from_validated`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValidatedChainMemberBinding {
    /// Stage-1 `Base` member binding pairing [`VerifiedBaseScopeAndCapabilities`] with recipient-delivery archive envelope forms.
    Base {
        /// Validated `CAIP-2`-matched `Base` access scope and service capabilities.
        scope_and_capabilities: VerifiedBaseScopeAndCapabilities,
        /// Primary admitted recipient-delivery archive `E_n` envelope form.
        primary_archive_envelope_form: BaseRecipientArchiveEnvelopeForm,
        /// Additional admitted recipient-delivery archive `E_n` envelope forms.
        additional_archive_envelope_forms: BTreeSet<BaseRecipientArchiveEnvelopeForm>,
    },
    /// Stage-2 `Chain_PQ` member binding pairing [`VerifiedChainPqScopeAndCapabilities`] with post-quantum recipient-delivery archive envelope forms.
    ChainPq {
        /// Validated `CAIP-2`-matched `Chain_PQ` access scope and service capabilities.
        scope_and_capabilities: VerifiedChainPqScopeAndCapabilities,
        /// Primary admitted post-quantum/conjunctive recipient-delivery archive `E_n` envelope form.
        primary_archive_envelope_form: ChainPqRecipientArchiveEnvelopeForm,
        /// Additional admitted post-quantum/conjunctive recipient-delivery archive `E_n` envelope forms.
        additional_archive_envelope_forms: BTreeSet<ChainPqRecipientArchiveEnvelopeForm>,
    },
}

/// Validated parameters consumed by infallible [`ChainMemberDeclaration::from_validated`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedChainMemberDeclarationParams {
    /// Chain-matched scope, capabilities, and recipient-delivery archive envelope forms.
    pub member_binding: ValidatedChainMemberBinding,
    /// State-locked `deployment_id` allocation form descriptor (`FF-04`).
    pub deployment_id_allocation_form: DeploymentIdFormDescriptor,
}

/// Boundary constructor parameters for [`ChainMemberDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainMemberDeclarationConstructorParams {
    /// Target chain member (`Base` or `ChainPq`).
    pub identifier: ChainIdentifier,
    /// Holder-scoped least-authority access scope.
    pub access_scope: ChainAccessScope,
    /// Pre-fold service-read capability summary.
    pub service_capabilities: ChainServiceCapabilities,
    /// Expected `chain-forms-port` member (`Evm` on `Base`, `Pq` on `ChainPq`).
    pub expected_chain_forms: ChainFormsIdentifier,
    /// State-locked `deployment_id` allocation form descriptor (`FF-04`).
    pub deployment_id_allocation_form: DeploymentIdFormDescriptor,
    /// Non-empty recipient-delivery archive `E_n` envelope forms admitted on `identifier` (`LC-05`, `BS29`).
    pub admitted_archive_envelope_forms: BTreeSet<EnvelopeProductFormDescriptor>,
    /// Static thirteen-operation slot and relation declaration table (`&CHAIN_OPERATION_DECLARATIONS`).
    pub operation_declarations: &'static [ChainOperationSlotDeclaration],
    /// Declared effect posture (must equal [`ChainDeclaredEffect::ReadOnlyExternalView`]).
    pub declared_effect: ChainDeclaredEffect,
    /// Crash-repetition policy (must equal [`ChainCrashRepetitionPolicy::IdempotentReadOnlyQuery`]).
    pub crash_repetition_policy: ChainCrashRepetitionPolicy,
    /// Whether post-admission runtime `ValueRefusal` outcomes can occur (`true` required).
    pub can_raise_post_admission_refusal: bool,
}

/// Two-arm boundary constructor return type for [`ChainMemberDeclaration::try_new`].
pub type ChainMemberDeclarationTryNewReturn = Result<ChainMemberDeclaration, ChainDeclarationError>;

/// Two-arm `KMAC256` fingerprinting return type for [`ChainMemberDeclaration::fingerprint_declaration`].
pub type ChainDeclarationFingerprintReturn = Result<InputFingerprint, ChainDeclarationError>;

/// Pre-fold read-only `chain-port` member declaration binding least-authority scope, service capabilities, archive envelope forms, and thirteen-operation slot metadata.
///
/// # Examples
///
/// ```
/// // Covers: FF-04, LC-05, BRANCH-MEMBER-DECLARATION-TRY-NEW-INFALLIBLE-VALID-AND-ACCESSORS
/// // Contract: ChainMemberDeclaration::from_validated projects read-only effect posture, recipient-delivery archive envelope forms, PublicUnscoped DeploymentId single-use form, and borrow-only single-use inspection solely on EstimateFeeAndResources.
/// // Arrange: Base ValidatedChainMemberDeclarationParams constructed via VerifiedBaseScopeAndCapabilities::from_validated.
/// // Act: construct ChainMemberDeclaration via from_validated and inspect performs_irreversible_effect, admitted_archive_envelope_forms, deployment_id_single_use_form, and operation_declaration.
/// // Assert: performs_irreversible_effect is false, admitted_archive_envelope_forms equals {C12MpCat5AssetMlwe}, deployment_id_single_use_form carries PublicSingleUseMaterialKind::DeploymentId, and borrowed_single_use_inspection_slots holds ResourceEstimationTarget solely on EstimateFeeAndResources.
/// use std::collections::BTreeSet;
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor,
/// };
/// use chain_port::declaration::{
///     BaseRecipientArchiveEnvelopeForm, BoundedQuorumEndpointCount,
///     BoundedQuorumEndpointCountConstructorParams, ChainInputSlot, ChainMemberDeclaration,
///     ChainOperation, DistinctBaseContractPair, DistinctBaseContractPairConstructorParams,
///     NonArchiveChainOperation, ValidatedBasePricingPolicySet,
///     ValidatedBaseScopeAndCapabilitiesParams, ValidatedChainMemberBinding,
///     ValidatedChainMemberDeclarationParams, ValidatedOperationsAndNamespaces,
///     VerifiedBaseScopeAndCapabilities,
/// };
/// use protocol_products::delivery_statements::VerifierForm;
/// use protocol_products::deployment_identity::{
///     ContentTermsFormDescriptor, DeploymentIdFormDescriptor, EVM_PRINCIPAL_ID_BYTES,
///     EvmBytes20PrincipalView, PaymentAssetIdFormDescriptor, PrincipalId,
///     PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
/// };
/// use protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor;
/// use protocol_products::intent_and_voucher_forms::{
///     Eip155Caip2ChainId, Eip155Caip2ChainIdConstructorParams,
/// };
/// use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
///
/// // Arrange
/// let caip2 = Eip155Caip2ChainId::try_new(Eip155Caip2ChainIdConstructorParams { chain_id: 8_453 })?;
/// let reg = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: [0x11_u8; EVM_PRINCIPAL_ID_BYTES] }),
/// })?;
/// let adapter = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: [0x22_u8; EVM_PRINCIPAL_ID_BYTES] }),
/// })?;
/// let scope_and_capabilities = VerifiedBaseScopeAndCapabilities::from_validated(
///     ValidatedBaseScopeAndCapabilitiesParams {
///         caip2_chain_id: caip2,
///         allowlisted_contracts: None,
///         operations_and_namespaces: ValidatedOperationsAndNamespaces::NoNamespacesArchiveDisallowed {
///             primary_operation: NonArchiveChainOperation::EvaluateAuthorization,
///             additional_operations: BTreeSet::new(),
///         },
///         contracts: DistinctBaseContractPair::try_new(DistinctBaseContractPairConstructorParams {
///             registry_contract: reg,
///             adapter_registry_contract: adapter,
///         })?,
///         pricing_policy_set: ValidatedBasePricingPolicySet::ZeroPricePublicOnly,
///         primary_content_terms_form: ContentTermsFormDescriptor::RightsHolder,
///         additional_content_terms_forms: BTreeSet::new(),
///         primary_verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
///         additional_verifier_forms: BTreeSet::new(),
///         primary_payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
///         additional_payment_asset_forms: BTreeSet::new(),
///         tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///         quorum_endpoint_count: BoundedQuorumEndpointCount::try_new(
///             BoundedQuorumEndpointCountConstructorParams { endpoint_count: 3 },
///         )?,
///     },
/// );
///
/// // Act
/// let decl = ChainMemberDeclaration::from_validated(ValidatedChainMemberDeclarationParams {
///     member_binding: ValidatedChainMemberBinding::Base {
///         scope_and_capabilities,
///         primary_archive_envelope_form: BaseRecipientArchiveEnvelopeForm::C12MpCat5AssetMlwe,
///         additional_archive_envelope_forms: BTreeSet::new(),
///     },
///     deployment_id_allocation_form: DeploymentIdFormDescriptor::CanonicalBytes64,
/// });
/// let single_use_form = decl.deployment_id_single_use_form();
/// let auth_decl = decl.operation_declaration(ChainOperation::EvaluateAuthorization);
/// let est_decl = decl.operation_declaration(ChainOperation::EstimateFeeAndResources);
///
/// // Assert
/// assert!(!decl.performs_irreversible_effect());
/// assert_eq!(decl.finality_mode(), None);
/// assert!(!decl.refusal_can_follow_own_effect());
/// assert_eq!(
///     decl.admitted_archive_envelope_forms(),
///     &BTreeSet::from([EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe])
/// );
/// assert_eq!(
///     single_use_form,
///     SingleUseFormDescriptor::PublicUnscoped {
///         material_kind: PublicSingleUseMaterialKind::DeploymentId,
///         declared_byte_length: 65,
///     }
/// );
/// assert!(auth_decl.borrowed_single_use_inspection_slots.is_empty());
/// assert_eq!(
///     est_decl.borrowed_single_use_inspection_slots,
///     &[ChainInputSlot::ResourceEstimationTarget]
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainMemberDeclaration {
    pub(super) identifier: ChainIdentifier,
    pub(super) access_scope: ChainAccessScope,
    pub(super) service_capabilities: ChainServiceCapabilities,
    pub(super) expected_chain_forms: ChainFormsIdentifier,
    pub(super) deployment_id_allocation_form: DeploymentIdFormDescriptor,
    pub(super) admitted_archive_envelope_forms: BTreeSet<EnvelopeProductFormDescriptor>,
    pub(super) operation_declarations: &'static [ChainOperationSlotDeclaration],
    pub(super) declared_effect: ChainDeclaredEffect,
    pub(super) crash_repetition_policy: ChainCrashRepetitionPolicy,
    pub(super) can_raise_post_admission_refusal: bool,
}
