//! Closed-set check methods, secret-free error `Display`/`Error` implementations, and deterministic `ChaCha`-seeded `proptest` sample generators shared by producer and consumer contract runners in [`super`].

use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParams, MIN_ISSUED_AT_UNIX_MILLIS,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};
use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperConstructorParams};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use proptest::collection;
use proptest::prelude::{Strategy, any};
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::PrincipalId;

use crate::declaration::{
    CredentialStoreDeclaration, CredentialStoreOperationKind, CredentialStoreOperationPlanInput,
    CredentialStoreStagePlanParams, CredentialStoreStagePlanParamsConstructorParams,
    WRAPPING_KEY_SLOT_ID_BYTE_LENGTH, WrappingKeySlotId, WrappingKeySlotIdConstructorParams,
    WrappingKeyWidthClass,
};

use super::interface_contract::{
    CONTRACT_RUNNER_SEED_BYTE_LENGTH, CredentialStoreConsumerContractCheck,
    CredentialStoreConsumerContractError, CredentialStoreProducerContractCheck,
    CredentialStoreProducerContractError, PreSeededActiveSlotsMap,
};

impl CredentialStoreProducerContractCheck {
    /// All closed [`CredentialStoreProducerContractCheck`] variants in strictly ascending `Ord` and `tag` order.
    pub const ALL: [Self; 6] = [
        Self::AcceptanceAdmission,
        Self::CallExecution,
        Self::OutputSlotFormConformance,
        Self::ReceiptPrincipalRoundTrip,
        Self::ReceiptStageAttribution,
        Self::LoadedWrappingKeyCustodyAndRoundTrip,
    ];

    /// Returns the canonical lowercase snake-case spelling of this producer contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AcceptanceAdmission => "acceptance_admission",
            Self::CallExecution => "call_execution",
            Self::OutputSlotFormConformance => "output_slot_form_conformance",
            Self::ReceiptPrincipalRoundTrip => "receipt_principal_round_trip",
            Self::ReceiptStageAttribution => "receipt_stage_attribution",
            Self::LoadedWrappingKeyCustodyAndRoundTrip => {
                "loaded_wrapping_key_custody_and_round_trip"
            }
        }
    }

    /// Returns the distinct nonzero `u8` tag (`1_u8..=6_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::AcceptanceAdmission => 1_u8,
            Self::CallExecution => 2_u8,
            Self::OutputSlotFormConformance => 3_u8,
            Self::ReceiptPrincipalRoundTrip => 4_u8,
            Self::ReceiptStageAttribution => 5_u8,
            Self::LoadedWrappingKeyCustodyAndRoundTrip => 6_u8,
        }
    }
}

impl CredentialStoreConsumerContractCheck {
    /// All closed [`CredentialStoreConsumerContractCheck`] variants in strictly ascending `Ord` and `tag` order.
    pub const ALL: [Self; 7] = [
        Self::AcceptedInputAndResumeExecution,
        Self::UnacceptedPrincipalFormRefused,
        Self::UnacceptedWrappingKeyWidthRefused,
        Self::NonWrappingSingleUseMaterialRefused,
        Self::OutOfBoundsDescriptorAndScopeRefused,
        Self::MalformedAndMismatchedPrincipalRefused,
        Self::UnselectedIdentifierRefused,
    ];

    /// Returns the canonical lowercase snake-case spelling of this consumer contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AcceptedInputAndResumeExecution => "accepted_input_and_resume_execution",
            Self::UnacceptedPrincipalFormRefused => "unaccepted_principal_form_refused",
            Self::UnacceptedWrappingKeyWidthRefused => "unaccepted_wrapping_key_width_refused",
            Self::NonWrappingSingleUseMaterialRefused => "non_wrapping_single_use_material_refused",
            Self::OutOfBoundsDescriptorAndScopeRefused => {
                "out_of_bounds_descriptor_and_scope_refused"
            }
            Self::MalformedAndMismatchedPrincipalRefused => {
                "malformed_and_mismatched_principal_refused"
            }
            Self::UnselectedIdentifierRefused => "unselected_identifier_refused",
        }
    }

    /// Returns the distinct nonzero `u8` tag (`1_u8..=7_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::AcceptedInputAndResumeExecution => 1_u8,
            Self::UnacceptedPrincipalFormRefused => 2_u8,
            Self::UnacceptedWrappingKeyWidthRefused => 3_u8,
            Self::NonWrappingSingleUseMaterialRefused => 4_u8,
            Self::OutOfBoundsDescriptorAndScopeRefused => 5_u8,
            Self::MalformedAndMismatchedPrincipalRefused => 6_u8,
            Self::UnselectedIdentifierRefused => 7_u8,
        }
    }
}

impl Display for CredentialStoreProducerContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SampleCountOutOfBounds {
                sample_count_per_form,
                min_samples,
                max_samples,
            } => write!(
                f,
                "credential_store_port producer contract sample_count_per_form={sample_count_per_form} out of bounds [{min_samples}..={max_samples}]"
            ),
            Self::MissingPreSeededActiveSlotForReadOnlyLoad {
                identifier,
                wrapping_key_width,
            } => write!(
                f,
                "credential_store_port producer contract missing pre_seeded_active_slots entry: member={}, width={}",
                identifier.name(),
                wrapping_key_width.name()
            ),
            Self::Acceptance {
                check,
                operation_kind,
                source,
            } => write!(
                f,
                "credential_store_port producer contract failed: check={}, operation={}, acceptance_error={source}",
                check.name(),
                operation_kind.name()
            ),
            Self::Call {
                check,
                operation_kind,
                source,
            } => write!(
                f,
                "credential_store_port producer contract failed: check={}, operation={}, call_error={source}",
                check.name(),
                operation_kind.name()
            ),
            Self::PortValidation {
                check,
                operation_kind,
                source,
            } => write!(
                f,
                "credential_store_port producer contract failed: check={}, operation={}, port_validation_error={source}",
                check.name(),
                operation_kind.name()
            ),
            Self::PrincipalReceiptDecode {
                check,
                operation_kind,
                source,
            } => write!(
                f,
                "credential_store_port producer contract failed: check={}, operation={}, principal_decode_error={source}",
                check.name(),
                operation_kind.name()
            ),
            Self::SecretCustody {
                check,
                operation_kind,
                source,
            } => write!(
                f,
                "credential_store_port producer contract failed: check={}, operation={}, secret_custody_error={source}",
                check.name(),
                operation_kind.name()
            ),
            Self::ContractViolation {
                check,
                identifier,
                operation_kind,
                wrapping_key_width,
            } => write!(
                f,
                "credential_store_port producer contract violation: check={}, member={}, operation={}, width={}",
                check.name(),
                identifier.name(),
                operation_kind.name(),
                wrapping_key_width.name()
            ),
        }
    }
}

impl std::error::Error for CredentialStoreProducerContractError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Acceptance { source, .. } => Some(source),
            Self::Call { source, .. } => Some(source),
            Self::PortValidation { source, .. } => Some(source),
            Self::PrincipalReceiptDecode { source, .. } => Some(source),
            Self::SecretCustody { source, .. } => Some(source),
            Self::SampleCountOutOfBounds { .. }
            | Self::MissingPreSeededActiveSlotForReadOnlyLoad { .. }
            | Self::ContractViolation { .. } => None,
        }
    }
}

impl Display for CredentialStoreConsumerContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SampleCountOutOfBounds {
                sample_count_per_form,
                min_samples,
                max_samples,
            } => write!(
                f,
                "credential_store_port consumer contract sample_count_per_form={sample_count_per_form} out of bounds [{min_samples}..={max_samples}]"
            ),
            Self::MissingPreSeededActiveSlotForReadOnlyLoad {
                identifier,
                wrapping_key_width,
            } => write!(
                f,
                "credential_store_port consumer contract missing pre_seeded_active_slots entry: member={}, width={}",
                identifier.name(),
                wrapping_key_width.name()
            ),
            Self::Acceptance {
                check,
                operation_kind,
                source,
            } => write!(
                f,
                "credential_store_port consumer contract failed: check={}, operation={}, acceptance_error={source}",
                check.name(),
                operation_kind.name()
            ),
            Self::Call {
                check,
                operation_kind,
                source,
            } => write!(
                f,
                "credential_store_port consumer contract failed: check={}, operation={}, call_error={source}",
                check.name(),
                operation_kind.name()
            ),
            Self::PortValidation {
                check,
                operation_kind,
                source,
            } => write!(
                f,
                "credential_store_port consumer contract failed: check={}, operation={}, port_validation_error={source}",
                check.name(),
                operation_kind.name()
            ),
            Self::UnexpectedAcceptanceAdmission {
                check,
                identifier,
                operation_kind,
            } => write!(
                f,
                "credential_store_port consumer contract unexpected acceptance admission: check={}, member={}, operation={}",
                check.name(),
                identifier.name(),
                operation_kind.name()
            ),
            Self::UnexpectedCallSuccess {
                check,
                identifier,
                operation_kind,
            } => write!(
                f,
                "credential_store_port consumer contract unexpected call success: check={}, member={}, operation={}",
                check.name(),
                identifier.name(),
                operation_kind.name()
            ),
            Self::UnexpectedErrorDisposition {
                check,
                operation_kind,
                expected_disposition,
                actual_disposition,
            } => write!(
                f,
                "credential_store_port consumer contract unexpected disposition: check={}, operation={}, expected={}, actual={}",
                check.name(),
                operation_kind.name(),
                expected_disposition.name(),
                actual_disposition.name()
            ),
            Self::UnconsumedSingleUseInputNotRecovered {
                check,
                identifier,
                operation_kind,
            } => write!(
                f,
                "credential_store_port consumer contract failed to recover single-use input: check={}, member={}, operation={}",
                check.name(),
                identifier.name(),
                operation_kind.name()
            ),
        }
    }
}

impl std::error::Error for CredentialStoreConsumerContractError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Acceptance { source, .. } => Some(source),
            Self::Call { source, .. } => Some(source),
            Self::PortValidation { source, .. } => Some(source),
            Self::SampleCountOutOfBounds { .. }
            | Self::MissingPreSeededActiveSlotForReadOnlyLoad { .. }
            | Self::UnexpectedAcceptanceAdmission { .. }
            | Self::UnexpectedCallSuccess { .. }
            | Self::UnexpectedErrorDisposition { .. }
            | Self::UnconsumedSingleUseInputNotRecovered { .. } => None,
        }
    }
}

pub(super) fn is_read_only_load_declaration(declaration: &CredentialStoreDeclaration) -> bool {
    let ops = declaration.supported_operations();
    ops.contains(&CredentialStoreOperationKind::LoadWrappingKey)
        && (!ops.contains(&CredentialStoreOperationKind::StoreWrappingKey)
            || !ops.contains(&CredentialStoreOperationKind::FinalizeWrappingKey))
}

pub(super) fn missing_read_only_seed_width(
    declaration: &CredentialStoreDeclaration,
    pre_seeded_active_slots: &PreSeededActiveSlotsMap,
) -> Option<WrappingKeyWidthClass> {
    if !is_read_only_load_declaration(declaration) {
        return None;
    }
    declaration
        .accepted_wrapping_key_widths()
        .iter()
        .copied()
        .find(|width| !pre_seeded_active_slots.contains_key(width))
}

pub(super) const fn default_execution_scope_for_operation(
    operation_kind: CredentialStoreOperationKind,
) -> ExecutionIdempotencyScopeKind {
    match operation_kind {
        CredentialStoreOperationKind::StoreWrappingKey
        | CredentialStoreOperationKind::LoadWrappingKey
        | CredentialStoreOperationKind::RotateWrappingKey
        | CredentialStoreOperationKind::RetireWrappingKey => {
            ExecutionIdempotencyScopeKind::StageExecution
        }
        CredentialStoreOperationKind::FinalizeWrappingKey => {
            ExecutionIdempotencyScopeKind::SagaFinalizer
        }
        CredentialStoreOperationKind::CompensateWrappingKey => {
            ExecutionIdempotencyScopeKind::SagaCompensation
        }
    }
}

pub(super) fn make_cha_cha_runner(seed: &[u8; CONTRACT_RUNNER_SEED_BYTE_LENGTH]) -> TestRunner {
    TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    )
}

pub(super) fn next_deterministic_bytes(runner: &mut TestRunner, len: usize, tag: u8) -> Vec<u8> {
    let strat = collection::vec(any::<u8>(), len);
    let mut out = match strat.new_tree(runner) {
        Ok(tree) => tree.current(),
        Err(_) => vec![tag.max(1_u8); len],
    };
    if let Some(first) = out.first_mut()
        && *first == 0_u8
    {
        *first = tag.max(1_u8);
    }
    out
}

pub(super) fn next_slot_id(runner: &mut TestRunner, sequence: u32, lane: u8) -> WrappingKeySlotId {
    let raw = next_deterministic_bytes(runner, WRAPPING_KEY_SLOT_ID_BYTE_LENGTH, lane.max(1_u8));
    let mut bytes = [0_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH];
    for (dst, src) in bytes.iter_mut().zip(raw) {
        *dst = src;
    }
    let seq_bytes = sequence.to_be_bytes();
    bytes[0] = lane.max(1_u8);
    bytes[1] = seq_bytes[0];
    bytes[2] = seq_bytes[1];
    bytes[3] = seq_bytes[2];
    bytes[4] = seq_bytes[3];
    WrappingKeySlotId::try_new(WrappingKeySlotIdConstructorParams { bytes })
        .unwrap_or_else(|_| crate::declaration::build_wrapping_key_slot_id(Default::default()))
}

pub(super) fn next_execution_key(
    scope_kind: ExecutionIdempotencyScopeKind,
    sequence: u32,
    lane: u8,
) -> ExecutionStageIdempotencyKey {
    let mut correlation_id = [lane.max(1_u8); CORRELATION_ID_BYTE_LENGTH];
    let mut stage_identity_digest = [lane.max(1_u8); STAGE_IDENTITY_DIGEST_BYTE_LENGTH];
    let seq_bytes = sequence.to_be_bytes();
    correlation_id[0] = lane.max(1_u8);
    correlation_id[1] = seq_bytes[0];
    correlation_id[2] = seq_bytes[1];
    correlation_id[3] = seq_bytes[2];
    correlation_id[4] = seq_bytes[3];
    stage_identity_digest[0] = lane.max(1_u8);
    stage_identity_digest[1] = seq_bytes[0];
    stage_identity_digest[2] = seq_bytes[1];
    stage_identity_digest[3] = seq_bytes[2];
    stage_identity_digest[4] = seq_bytes[3];
    let issued_at_unix_millis = MIN_ISSUED_AT_UNIX_MILLIS.saturating_add(u64::from(sequence));
    ExecutionStageIdempotencyKey::try_new(ExecutionStageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id,
        stage_identity_digest,
        issued_at_unix_millis,
    })
    .unwrap_or_else(|_| {
        boundary_wrappers::idempotency_primitives::build_execution_stage_idempotency_key(
            Default::default(),
        )
    })
}

pub(super) fn next_wrapping_key_bytes(
    runner: &mut TestRunner,
    width: WrappingKeyWidthClass,
    sample_idx: u32,
    lane: u8,
) -> Vec<u8> {
    let len = width.declared_byte_length();
    match sample_idx {
        0 => {
            let mut out = vec![0x01_u8; len];
            if let Some(last) = out.last_mut() {
                *last = lane.max(1_u8);
            }
            out
        }
        1 => {
            let mut out = vec![0xFF_u8; len];
            if let Some(first) = out.first_mut() {
                *first = 0x80_u8 ^ lane;
            }
            out
        }
        _ => next_deterministic_bytes(runner, len, lane),
    }
}

pub(super) fn build_wrapping_key_single_use(
    width: WrappingKeyWidthClass,
    raw_bytes: &[u8],
) -> Option<SingleUseWrapper> {
    let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: width.secret_form_descriptor(),
        secret_bytes: raw_bytes.to_vec(),
    })
    .ok()?;
    SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: width.single_use_form_descriptor(),
        material: SingleUseMaterial::Secret(secret),
    })
    .ok()
}

pub(super) fn build_stage_plan(
    declaration: &CredentialStoreDeclaration,
    holder_principal: PrincipalId,
    execution_scope: ExecutionIdempotencyScopeKind,
    operation_input: CredentialStoreOperationPlanInput,
) -> Option<CredentialStoreStagePlanParams> {
    CredentialStoreStagePlanParams::try_new(CredentialStoreStagePlanParamsConstructorParams {
        holder_principal,
        execution_scope,
        operation_input,
        admits_crash_repetition: declaration
            .crash_repetition_policy()
            .requires_plan_crash_repetition_admission(),
    })
    .ok()
}
