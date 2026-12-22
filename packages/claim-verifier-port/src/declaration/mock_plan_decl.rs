//! Reusable `test-support` builders for [`ClaimVerifierOperationalBounds`], [`ClaimVerifierPlanParams`], and [`ClaimVerifierMemberDeclaration`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace,
    ClaimProofClassIdentifier, ClaimVoucherFormDescriptor, build_caip2_chain_id,
};
use protocol_products::key_commitment::{SignatureSchemeId, TlsProfileDescriptorFormDescriptor};

use super::interface::{
    ClaimSetEstablishmentPolicy, ClaimVerifierCrashRepetitionMode, ClaimVerifierFinalityMode,
    ClaimVerifierIdentifier, ClaimVerifierOperationKind, ClaimVerifierSlotRelation,
    ClaimVerifierTransientFailureKind, ClaimVerifierVoucherVersion, MAX_COVERED_ESCROW_RECORDS,
    MAX_PROOF_MATERIAL_BYTES, MAX_RETRY_ATTEMPTS, MAX_UPSTREAM_PACKAGE_IDENTIFIER_BYTES,
    MAX_VERIFIER_KEYS_PER_QUERY, VerifierKeyFormDescriptor, VoucherReplayKeyingPolicy,
};
use super::interface_records::{
    ClaimVerifierMemberDeclaration, ClaimVerifierMemberDeclarationConstructorParams,
    ClaimVerifierOperationalBounds, ClaimVerifierOperationalBoundsConstructorParams,
    ClaimVerifierPlanParams, ClaimVerifierPlanParamsConstructorParams,
};
use super::mock::{
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_VOUCHER_TTL_SECONDS, default_proof_material_form,
};

/// Optional field overrides for [`build_claim_verifier_operational_bounds_constructor_params`] and [`build_claim_verifier_operational_bounds`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ClaimVerifierOperationalBoundsConstructorParamsOverrides {
    /// Optional replacement `max_call_deadline_millis`.
    pub max_call_deadline_millis: Option<u64>,
    /// Optional replacement `max_retry_attempts`.
    pub max_retry_attempts: Option<u8>,
    /// Optional replacement `retryable_failures`.
    pub retryable_failures: Option<BTreeSet<ClaimVerifierTransientFailureKind>>,
    /// Optional replacement `max_covered_escrow_records`.
    pub max_covered_escrow_records: Option<u32>,
    /// Optional replacement `max_verifier_keys_per_query`.
    pub max_verifier_keys_per_query: Option<u16>,
    /// Optional replacement `max_proof_material_bytes`.
    pub max_proof_material_bytes: Option<usize>,
    /// Optional replacement `max_upstream_target_bytes`.
    pub max_upstream_target_bytes: Option<usize>,
}

/// Builds valid [`ClaimVerifierOperationalBoundsConstructorParams`].
#[must_use]
pub fn build_claim_verifier_operational_bounds_constructor_params(
    overrides: ClaimVerifierOperationalBoundsConstructorParamsOverrides,
) -> ClaimVerifierOperationalBoundsConstructorParams {
    ClaimVerifierOperationalBoundsConstructorParams {
        max_call_deadline_millis: overrides
            .max_call_deadline_millis
            .unwrap_or(DEFAULT_CALL_DEADLINE_MILLIS),
        max_retry_attempts: overrides.max_retry_attempts.unwrap_or(MAX_RETRY_ATTEMPTS),
        retryable_failures: overrides
            .retryable_failures
            .unwrap_or_else(|| ClaimVerifierTransientFailureKind::ALL.into_iter().collect()),
        max_covered_escrow_records: overrides
            .max_covered_escrow_records
            .unwrap_or(MAX_COVERED_ESCROW_RECORDS),
        max_verifier_keys_per_query: overrides
            .max_verifier_keys_per_query
            .unwrap_or(MAX_VERIFIER_KEYS_PER_QUERY),
        max_proof_material_bytes: overrides
            .max_proof_material_bytes
            .unwrap_or(MAX_PROOF_MATERIAL_BYTES),
        max_upstream_target_bytes: overrides
            .max_upstream_target_bytes
            .unwrap_or(MAX_UPSTREAM_PACKAGE_IDENTIFIER_BYTES),
    }
}

/// Builds a real validated [`ClaimVerifierOperationalBounds`].
#[must_use]
pub fn build_claim_verifier_operational_bounds(
    overrides: ClaimVerifierOperationalBoundsConstructorParamsOverrides,
) -> ClaimVerifierOperationalBounds {
    ClaimVerifierOperationalBounds::try_new(
        build_claim_verifier_operational_bounds_constructor_params(overrides),
    )
    .expect("built ClaimVerifierOperationalBoundsConstructorParams satisfy declared bounds")
}

/// Optional field overrides for [`build_claim_verifier_plan_params_constructor_params`] and [`build_claim_verifier_plan_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ClaimVerifierPlanParamsConstructorParamsOverrides {
    /// Optional replacement [`ClaimVerifierIdentifier`].
    pub member_id: Option<ClaimVerifierIdentifier>,
    /// Optional replacement [`ClaimVerifierOperationKind`].
    pub operation_kind: Option<ClaimVerifierOperationKind>,
    /// Optional replacement [`Caip2ChainId`].
    pub caip2_chain_id: Option<Caip2ChainId>,
    /// Optional replacement [`ClaimVerifierVoucherVersion`].
    pub required_voucher_version: Option<ClaimVerifierVoucherVersion>,
    /// Optional replacement [`TlsProfileDescriptorFormDescriptor`].
    pub required_tls_profile_form: Option<TlsProfileDescriptorFormDescriptor>,
    /// Optional replacement `admitted_proof_classes`.
    pub admitted_proof_classes: Option<BTreeSet<ClaimProofClassIdentifier>>,
    /// Optional replacement `admitted_verifier_key_forms`.
    pub admitted_verifier_key_forms: Option<BTreeSet<VerifierKeyFormDescriptor>>,
    /// Optional replacement `allow_rotated_keys_for_verification`.
    pub allow_rotated_keys_for_verification: Option<bool>,
    /// Optional replacement `max_voucher_ttl_seconds`.
    pub max_voucher_ttl_seconds: Option<u64>,
    /// Optional replacement `call_deadline_millis`.
    pub call_deadline_millis: Option<u64>,
    /// Optional replacement `max_retry_attempts`.
    pub max_retry_attempts: Option<u8>,
}

/// Builds valid [`ClaimVerifierPlanParamsConstructorParams`].
#[must_use]
pub fn build_claim_verifier_plan_params_constructor_params(
    overrides: ClaimVerifierPlanParamsConstructorParamsOverrides,
) -> ClaimVerifierPlanParamsConstructorParams {
    ClaimVerifierPlanParamsConstructorParams {
        member_id: overrides
            .member_id
            .unwrap_or(ClaimVerifierIdentifier::Attestor),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(ClaimVerifierOperationKind::RequestVoucher),
        caip2_chain_id: overrides.caip2_chain_id.unwrap_or_else(|| {
            build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
                namespace: Some(Caip2ChainNamespace::Eip155),
                chain_id: Some(8_453),
            })
        }),
        required_voucher_version: overrides
            .required_voucher_version
            .unwrap_or(ClaimVerifierVoucherVersion::CtClaimVoucherV1),
        required_tls_profile_form: overrides
            .required_tls_profile_form
            .unwrap_or(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
        admitted_proof_classes: overrides
            .admitted_proof_classes
            .unwrap_or_else(|| ClaimProofClassIdentifier::ALL.into_iter().collect()),
        admitted_verifier_key_forms: overrides.admitted_verifier_key_forms.unwrap_or_else(|| {
            BTreeSet::from([
                VerifierKeyFormDescriptor::MlDsa87Primary,
                VerifierKeyFormDescriptor::BaseDualClassical,
            ])
        }),
        allow_rotated_keys_for_verification: overrides
            .allow_rotated_keys_for_verification
            .unwrap_or(true),
        max_voucher_ttl_seconds: overrides
            .max_voucher_ttl_seconds
            .unwrap_or(DEFAULT_VOUCHER_TTL_SECONDS),
        call_deadline_millis: overrides
            .call_deadline_millis
            .unwrap_or(DEFAULT_CALL_DEADLINE_MILLIS),
        max_retry_attempts: overrides.max_retry_attempts.unwrap_or(3),
    }
}

/// Builds a real validated [`ClaimVerifierPlanParams`].
#[must_use]
pub fn build_claim_verifier_plan_params(
    overrides: ClaimVerifierPlanParamsConstructorParamsOverrides,
) -> ClaimVerifierPlanParams {
    ClaimVerifierPlanParams::try_new(build_claim_verifier_plan_params_constructor_params(
        overrides,
    ))
    .expect("built ClaimVerifierPlanParamsConstructorParams satisfy plan invariants")
}

/// Optional field overrides for [`build_claim_verifier_member_declaration_constructor_params`] and [`build_claim_verifier_member_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ClaimVerifierMemberDeclarationConstructorParamsOverrides {
    /// Optional replacement [`ClaimVerifierIdentifier`].
    pub member_id: Option<ClaimVerifierIdentifier>,
    /// Optional replacement `supported_operations`.
    pub supported_operations: Option<BTreeSet<ClaimVerifierOperationKind>>,
    /// Optional replacement `accepted_voucher_versions`.
    pub accepted_voucher_versions: Option<BTreeSet<ClaimVerifierVoucherVersion>>,
    /// Optional replacement `accepted_voucher_forms`.
    pub accepted_voucher_forms: Option<BTreeSet<ClaimVoucherFormDescriptor>>,
    /// Optional replacement `accepted_proof_classes`.
    pub accepted_proof_classes: Option<BTreeSet<ClaimProofClassIdentifier>>,
    /// Optional replacement `accepted_caip2_namespaces`.
    pub accepted_caip2_namespaces: Option<BTreeSet<Caip2ChainNamespace>>,
    /// Optional replacement `accepted_principal_forms`.
    pub accepted_principal_forms: Option<BTreeSet<PrincipalIdFormDescriptor>>,
    /// Optional replacement `accepted_verifier_key_forms`.
    pub accepted_verifier_key_forms: Option<BTreeSet<VerifierKeyFormDescriptor>>,
    /// Optional replacement `accepted_tls_profile_forms`.
    pub accepted_tls_profile_forms: Option<BTreeSet<TlsProfileDescriptorFormDescriptor>>,
    /// Optional replacement `accepted_proof_material_forms`.
    pub accepted_proof_material_forms: Option<BTreeSet<SingleUseFormDescriptor>>,
    /// Optional replacement [`VoucherReplayKeyingPolicy`].
    pub replay_keying_policy: Option<VoucherReplayKeyingPolicy>,
    /// Optional replacement [`ClaimSetEstablishmentPolicy`].
    pub claim_set_policy: Option<ClaimSetEstablishmentPolicy>,
    /// Optional replacement `slot_relations`.
    pub slot_relations: Option<BTreeSet<ClaimVerifierSlotRelation>>,
    /// Optional replacement `required_signature_schemes`.
    pub required_signature_schemes: Option<BTreeSet<SignatureSchemeId>>,
    /// Optional replacement `uses_service_varying_verifier_keys`.
    pub uses_service_varying_verifier_keys: Option<bool>,
    /// Optional replacement `performs_irreversible_side_effect`.
    pub performs_irreversible_side_effect: Option<bool>,
    /// Optional replacement [`ClaimVerifierFinalityMode`].
    pub finality_mode: Option<ClaimVerifierFinalityMode>,
    /// Optional replacement [`ClaimVerifierCrashRepetitionMode`].
    pub crash_repetition_mode: Option<ClaimVerifierCrashRepetitionMode>,
    /// Optional replacement `can_raise_post_admission_refusal`.
    pub can_raise_post_admission_refusal: Option<bool>,
    /// Optional replacement `refusal_can_follow_own_effect`.
    pub refusal_can_follow_own_effect: Option<bool>,
    /// Optional replacement [`ClaimVerifierOperationalBounds`].
    pub operational_bounds: Option<ClaimVerifierOperationalBounds>,
}

/// Builds valid [`ClaimVerifierMemberDeclarationConstructorParams`].
#[must_use]
pub fn build_claim_verifier_member_declaration_constructor_params(
    overrides: ClaimVerifierMemberDeclarationConstructorParamsOverrides,
) -> ClaimVerifierMemberDeclarationConstructorParams {
    ClaimVerifierMemberDeclarationConstructorParams {
        member_id: overrides
            .member_id
            .unwrap_or(ClaimVerifierIdentifier::Attestor),
        supported_operations: overrides
            .supported_operations
            .unwrap_or_else(|| ClaimVerifierOperationKind::ALL.into_iter().collect()),
        accepted_voucher_versions: overrides
            .accepted_voucher_versions
            .unwrap_or_else(|| ClaimVerifierVoucherVersion::ALL.into_iter().collect()),
        accepted_voucher_forms: overrides
            .accepted_voucher_forms
            .unwrap_or_else(|| ClaimVoucherFormDescriptor::ALL.into_iter().collect()),
        accepted_proof_classes: overrides
            .accepted_proof_classes
            .unwrap_or_else(|| ClaimProofClassIdentifier::ALL.into_iter().collect()),
        accepted_caip2_namespaces: overrides
            .accepted_caip2_namespaces
            .unwrap_or_else(|| Caip2ChainNamespace::ALL.into_iter().collect()),
        accepted_principal_forms: overrides
            .accepted_principal_forms
            .unwrap_or_else(|| PrincipalIdFormDescriptor::ALL.into_iter().collect()),
        accepted_verifier_key_forms: overrides
            .accepted_verifier_key_forms
            .unwrap_or_else(|| VerifierKeyFormDescriptor::ALL.into_iter().collect()),
        accepted_tls_profile_forms: overrides.accepted_tls_profile_forms.unwrap_or_else(|| {
            TlsProfileDescriptorFormDescriptor::ALL
                .into_iter()
                .collect()
        }),
        accepted_proof_material_forms: overrides
            .accepted_proof_material_forms
            .unwrap_or_else(|| BTreeSet::from([default_proof_material_form()])),
        replay_keying_policy: overrides
            .replay_keying_policy
            .unwrap_or(VoucherReplayKeyingPolicy::ExplicitVoucherNonce),
        claim_set_policy: overrides
            .claim_set_policy
            .unwrap_or(ClaimSetEstablishmentPolicy::UpstreamMetadataAtVerification),
        slot_relations: overrides
            .slot_relations
            .unwrap_or_else(|| ClaimVerifierSlotRelation::ALL.into_iter().collect()),
        required_signature_schemes: overrides.required_signature_schemes.unwrap_or_else(|| {
            BTreeSet::from([SignatureSchemeId::MlDsa87, SignatureSchemeId::Ed25519])
        }),
        uses_service_varying_verifier_keys: overrides
            .uses_service_varying_verifier_keys
            .unwrap_or(true),
        performs_irreversible_side_effect: overrides
            .performs_irreversible_side_effect
            .unwrap_or(false),
        finality_mode: overrides
            .finality_mode
            .unwrap_or(ClaimVerifierFinalityMode::NonIrreversible),
        crash_repetition_mode: overrides
            .crash_repetition_mode
            .unwrap_or(ClaimVerifierCrashRepetitionMode::IdempotentWithoutCustody),
        can_raise_post_admission_refusal: overrides
            .can_raise_post_admission_refusal
            .unwrap_or(true),
        refusal_can_follow_own_effect: overrides.refusal_can_follow_own_effect.unwrap_or(false),
        operational_bounds: overrides.operational_bounds.unwrap_or_else(|| {
            build_claim_verifier_operational_bounds(
                ClaimVerifierOperationalBoundsConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Builds a real validated [`ClaimVerifierMemberDeclaration`].
#[must_use]
pub fn build_claim_verifier_member_declaration(
    overrides: ClaimVerifierMemberDeclarationConstructorParamsOverrides,
) -> ClaimVerifierMemberDeclaration {
    ClaimVerifierMemberDeclaration::try_new(
        build_claim_verifier_member_declaration_constructor_params(overrides),
    )
    .expect("built ClaimVerifierMemberDeclarationConstructorParams satisfy declaration invariants")
}
