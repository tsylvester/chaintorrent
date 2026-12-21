//! Closed-set `ALL`/`name` implementations, secret-free `Display`/`std::error::Error` for contract errors, and shared contract helpers for [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, IdempotencyScopeKind,
    MIN_ISSUED_AT_UNIX_MILLIS, STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParams,
};
use protocol_products::credential_forms::IssuanceSecretView;
use protocol_products::deployment_identity::ParameterSetDigest;
use protocol_products::envelope_and_pop_forms::EnvelopeView;

use crate::declaration::{
    CustodyBlobVersion, CustodyKdfProfile, CustodyMemberDeclaration, CustodyOperationEffectProfile,
    CustodyOperationKind, CustodyStagePlanParams, CustodyStagePlanParamsConstructorParams,
    CustodyUserPresenceMode, DeviceRole, WrappingKeyProtectionKind,
};
use crate::error::{
    CustodyUnconsumedInputs, CustodyUnconsumedInputsInfallibleParams, CustodyUnconsumedSlotSet,
};

use super::interface_contract::{
    CustodyConsumerCaseExpectation, CustodyConsumerContractCheck, CustodyConsumerContractError,
    CustodyProducerContractCheck, CustodyProducerContractError,
};

impl CustodyProducerContractCheck {
    /// All closed producer contract checks in strictly ascending `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::EmittedFormMatchesAcceptance,
        Self::BlobHeaderWireRoundTrip,
        Self::ProductWrapperReceiptDecode,
        Self::CustodyProtectedMaterialClass,
    ];

    /// Total canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::EmittedFormMatchesAcceptance => "emitted_form_matches_acceptance",
            Self::BlobHeaderWireRoundTrip => "blob_header_wire_round_trip",
            Self::ProductWrapperReceiptDecode => "product_wrapper_receipt_decode",
            Self::CustodyProtectedMaterialClass => "custody_protected_material_class",
        }
    }
}

impl CustodyConsumerContractCheck {
    /// All closed consumer contract checks in strictly ascending `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::AcceptedInputSucceeds,
        Self::UnacceptedDescriptorRefused,
        Self::BoundaryThresholdEnforced,
        Self::MalformedEncodingValueRefusal,
        Self::UnconsumedWrapperRecovery,
    ];

    /// Total canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AcceptedInputSucceeds => "accepted_input_succeeds",
            Self::UnacceptedDescriptorRefused => "unaccepted_descriptor_refused",
            Self::BoundaryThresholdEnforced => "boundary_threshold_enforced",
            Self::MalformedEncodingValueRefusal => "malformed_encoding_value_refusal",
            Self::UnconsumedWrapperRecovery => "unconsumed_wrapper_recovery",
        }
    }
}

impl CustodyConsumerCaseExpectation {
    /// All closed consumer case expectations in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::AcceptValid, Self::RefuseWithValueDisposition];

    /// Total canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AcceptValid => "accept_valid",
            Self::RefuseWithValueDisposition => "refuse_with_value_disposition",
        }
    }
}

impl Display for CustodyProducerContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SampleCountOutOfBounds {
                actual_count,
                min_count,
                max_count,
            } => write!(
                f,
                "custody producer contract sample_count={actual_count} outside [{min_count}, {max_count}]"
            ),
            Self::UnregisteredMember { identifier } => write!(
                f,
                "custody producer contract member={} is not registered",
                identifier.name()
            ),
            Self::Acceptance(refusal) => {
                write!(f, "custody producer contract acceptance refused: {refusal}")
            }
            Self::Call { summary, source } => write!(
                f,
                "custody producer contract check={} member={} op={} role={} case={} call failed: {source}",
                summary.check.name(),
                summary.identifier.name(),
                summary.operation_kind.name(),
                summary.device_role.name(),
                summary.case_index
            ),
            Self::OutputFormMismatch {
                summary,
                expected_form,
                actual_form,
            } => write!(
                f,
                "custody producer contract check={} member={} op={} role={} case={} output form mismatch: expected={expected_form:?} actual={actual_form:?}",
                summary.check.name(),
                summary.identifier.name(),
                summary.operation_kind.name(),
                summary.device_role.name(),
                summary.case_index
            ),
            Self::BlobHeaderCodec { summary, source } => write!(
                f,
                "custody producer contract check={} member={} op={} role={} case={} blob header codec failed: {source}",
                summary.check.name(),
                summary.identifier.name(),
                summary.operation_kind.name(),
                summary.device_role.name(),
                summary.case_index
            ),
            Self::DeploymentIdentityDecode { summary, source } => write!(
                f,
                "custody producer contract check={} member={} op={} role={} case={} deployment identity decode failed: {source}",
                summary.check.name(),
                summary.identifier.name(),
                summary.operation_kind.name(),
                summary.device_role.name(),
                summary.case_index
            ),
            Self::KeyCommitmentDecode { summary, source } => write!(
                f,
                "custody producer contract check={} member={} op={} role={} case={} key commitment decode failed: {source}",
                summary.check.name(),
                summary.identifier.name(),
                summary.operation_kind.name(),
                summary.device_role.name(),
                summary.case_index
            ),
            Self::CredentialFormsDecode { summary, source } => write!(
                f,
                "custody producer contract check={} member={} op={} role={} case={} credential forms decode failed: {source}",
                summary.check.name(),
                summary.identifier.name(),
                summary.operation_kind.name(),
                summary.device_role.name(),
                summary.case_index
            ),
            Self::EnvelopeFormsDecode { summary, source } => write!(
                f,
                "custody producer contract check={} member={} op={} role={} case={} envelope forms decode failed: {source}",
                summary.check.name(),
                summary.identifier.name(),
                summary.operation_kind.name(),
                summary.device_role.name(),
                summary.case_index
            ),
            Self::SecretCustodyViolation { summary, source } => write!(
                f,
                "custody producer contract check={} member={} op={} role={} case={} secret custody violation: {source}",
                summary.check.name(),
                summary.identifier.name(),
                summary.operation_kind.name(),
                summary.device_role.name(),
                summary.case_index
            ),
        }
    }
}

impl Error for CustodyProducerContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SampleCountOutOfBounds { .. }
            | Self::UnregisteredMember { .. }
            | Self::OutputFormMismatch { .. } => None,
            Self::Acceptance(err) => Some(err.as_ref()),
            Self::Call { source, .. } => Some(source),
            Self::BlobHeaderCodec { source, .. } => Some(source.as_ref()),
            Self::DeploymentIdentityDecode { source, .. } => Some(source.as_ref()),
            Self::KeyCommitmentDecode { source, .. } => Some(source.as_ref()),
            Self::CredentialFormsDecode { source, .. } => Some(source.as_ref()),
            Self::EnvelopeFormsDecode { source, .. } => Some(source.as_ref()),
            Self::SecretCustodyViolation { source, .. } => Some(source),
        }
    }
}

impl Display for CustodyConsumerContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SampleCountOutOfBounds {
                actual_count,
                min_count,
                max_count,
            } => write!(
                f,
                "custody consumer contract sample_count={actual_count} outside [{min_count}, {max_count}]"
            ),
            Self::UnregisteredMember { identifier } => write!(
                f,
                "custody consumer contract member={} is not registered",
                identifier.name()
            ),
            Self::AcceptedCaseFailed { summary, source } => write!(
                f,
                "custody consumer contract check={} member={} op={} role={} case={} accepted case failed: {source}",
                summary.check.name(),
                summary.identifier.name(),
                summary.operation_kind.name(),
                summary.device_role.name(),
                summary.case_index
            ),
            Self::RefusalCaseSucceeded {
                summary,
                unexpected_operation,
            } => write!(
                f,
                "custody consumer contract check={} member={} op={} role={} case={} expected refusal but succeeded with op={}",
                summary.check.name(),
                summary.identifier.name(),
                summary.operation_kind.name(),
                summary.device_role.name(),
                summary.case_index,
                unexpected_operation.name()
            ),
            Self::UnexpectedFailureDisposition {
                summary,
                actual_disposition,
                source,
            } => write!(
                f,
                "custody consumer contract check={} member={} op={} role={} case={} expected value_refusal but got disposition={}: {source}",
                summary.check.name(),
                summary.identifier.name(),
                summary.operation_kind.name(),
                summary.device_role.name(),
                summary.case_index,
                actual_disposition.name()
            ),
            Self::UnconsumedInputsMismatch {
                summary,
                expected_inputs,
                actual_inputs,
            } => write!(
                f,
                "custody consumer contract check={} member={} op={} role={} case={} unconsumed inputs mismatch: expected=({expected_inputs}) actual=({actual_inputs})",
                summary.check.name(),
                summary.identifier.name(),
                summary.operation_kind.name(),
                summary.device_role.name(),
                summary.case_index
            ),
        }
    }
}

impl Error for CustodyConsumerContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SampleCountOutOfBounds { .. }
            | Self::UnregisteredMember { .. }
            | Self::RefusalCaseSucceeded { .. }
            | Self::UnconsumedInputsMismatch { .. } => None,
            Self::AcceptedCaseFailed { source, .. }
            | Self::UnexpectedFailureDisposition { source, .. } => Some(source),
        }
    }
}

pub(super) fn checked_increment_u32(counter: &mut u32) {
    if let Some(next) = counter.checked_add(1_u32) {
        *counter = next;
    }
}

pub(super) fn empty_unconsumed() -> CustodyUnconsumedInputs {
    CustodyUnconsumedInputs::new(CustodyUnconsumedInputsInfallibleParams {
        slots: CustodyUnconsumedSlotSet::Empty,
    })
}

pub(super) fn deterministic_stage_key(
    seed: u64,
    step: u64,
    scope_kind: IdempotencyScopeKind,
) -> StageIdempotencyKey {
    let mut correlation_id = [0_u8; CORRELATION_ID_BYTE_LENGTH];
    let mut stage_identity_digest = [0_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH];
    let seed_bytes = seed.to_be_bytes();
    let step_bytes = step.to_be_bytes();
    for (idx, slot) in correlation_id.iter_mut().enumerate() {
        let s = seed_bytes[idx.rem_euclid(seed_bytes.len())];
        let t = step_bytes[idx.rem_euclid(step_bytes.len())];
        let mixed = s ^ t ^ u8::try_from(idx.rem_euclid(251)).unwrap_or(1_u8);
        *slot = if mixed == 0_u8 { 0xA5_u8 } else { mixed };
    }
    for (idx, slot) in stage_identity_digest.iter_mut().enumerate() {
        let s = seed_bytes[idx.rem_euclid(seed_bytes.len())];
        let t = step_bytes[idx.rem_euclid(step_bytes.len())];
        let mixed = s
            .wrapping_add(t)
            .wrapping_add(u8::try_from(idx.rem_euclid(251)).unwrap_or(1_u8));
        *slot = if mixed == 0_u8 { 0x5A_u8 } else { mixed };
    }
    let issued_at_unix_millis = MIN_ISSUED_AT_UNIX_MILLIS.saturating_add(step);
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id,
        stage_identity_digest,
        issued_at_unix_millis,
    })
    .unwrap_or_else(|_| {
        boundary_wrappers::idempotency_primitives::build_stage_idempotency_key(
            boundary_wrappers::idempotency_primitives::StageIdempotencyKeyConstructorParamsOverrides::default(),
        )
    })
}

pub(super) fn plan_params_for_declaration(
    declaration: &CustodyMemberDeclaration,
    operation_kind: CustodyOperationKind,
    device_role: DeviceRole,
) -> Option<CustodyStagePlanParams> {
    let expected_blob_version: CustodyBlobVersion = declaration.emitted_blob_version();
    let wrapping_key_protection: WrappingKeyProtectionKind = declaration
        .supported_wrapping_protections()
        .first()
        .copied()?;
    let kdf_profile: CustodyKdfProfile = declaration.supported_kdf_profiles().first().copied()?;
    let user_presence_mode: CustodyUserPresenceMode = declaration
        .supported_user_presence_modes()
        .first()
        .copied()?;
    let (execution_scope, has_wired_finalizer, has_wired_compensation, admits_crash_repetition) =
        match operation_kind.effect_profile() {
            CustodyOperationEffectProfile::ReadOnlyNoIrreversibleEffect => {
                (None, false, false, false)
            }
            CustodyOperationEffectProfile::IrreversibleCompensable { .. } => (
                Some(ExecutionIdempotencyScopeKind::StageExecution),
                true,
                true,
                declaration
                    .crash_repetition_behavior()
                    .requires_explicit_plan_repetition_admission(),
            ),
            CustodyOperationEffectProfile::IrreversibleResumable => (
                Some(ExecutionIdempotencyScopeKind::StageExecution),
                false,
                false,
                declaration
                    .crash_repetition_behavior()
                    .requires_explicit_plan_repetition_admission(),
            ),
        };
    CustodyStagePlanParams::try_new(CustodyStagePlanParamsConstructorParams {
        device_role,
        operation_kind,
        expected_blob_version,
        wrapping_key_protection,
        kdf_profile,
        user_presence_mode,
        execution_scope,
        has_wired_finalizer,
        has_wired_compensation,
        admits_crash_repetition,
    })
    .ok()
}

pub(super) fn extract_issuance_digest(view: &IssuanceSecretView) -> ParameterSetDigest {
    match view {
        IssuanceSecretView::C12MpCat5Asset(v) | IssuanceSecretView::C12MpCat3Asset(v) => {
            v.parameter_set_digest.clone()
        }
        IssuanceSecretView::BonehBoyenBls12_381Asset(v)
        | IssuanceSecretView::BonehBoyenBls12_381Entitlement(v)
        | IssuanceSecretView::BonehBoyenBn254Asset(v)
        | IssuanceSecretView::BonehBoyenBn254Entitlement(v) => v.parameter_set_digest.clone(),
        IssuanceSecretView::AlternativeDDualEntitlement(v) => v.parameter_set_digest.clone(),
    }
}

pub(super) fn extract_envelope_digest(view: &EnvelopeView) -> Option<ParameterSetDigest> {
    match view {
        EnvelopeView::C12MpCat5AssetMlwe(v) | EnvelopeView::C12MpCat3AssetMlwe(v) => {
            Some(v.parameter_set_digest.clone())
        }
        EnvelopeView::BonehBoyenBls12_381AssetElGamal(v)
        | EnvelopeView::BonehBoyenBls12_381EntitlementElGamal(v) => {
            Some(v.parameter_set_digest.clone())
        }
        EnvelopeView::BonehBoyenBn254AssetElGamal(v)
        | EnvelopeView::BonehBoyenBn254EntitlementElGamal(v) => {
            Some(v.parameter_set_digest.clone())
        }
        EnvelopeView::AlternativeDDualEntitlement(v) => Some(v.parameter_set_digest.clone()),
        EnvelopeView::MlKem1024PairwiseSecretSync(_)
        | EnvelopeView::MlKem1024P384PairwiseSecretSync(_) => None,
    }
}
