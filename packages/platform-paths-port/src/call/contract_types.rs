//! `test-support` contract stage methods, violation `Display`/`Error`, metadata-only `Debug`, and shared contract-runner verification helpers for [`super`].

use std::error::Error;
use std::fmt;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParams,
};
use proptest::test_runner::{Config, FileFailurePersistence, RngAlgorithm, TestRng, TestRunner};

use crate::declaration::{
    HostArchitectureIdentifier, HostTargetFormDescriptor, HostTargetSpec,
    MIN_STORE_ROOT_PATH_BYTES, PathSyntaxKind, PlatformPathsIdentifier, PlatformPathsOutputForms,
    PrincipalPermissionScope,
};
use crate::error::{PlatformPathsDisposition, PlatformPathsError};
use crate::port::{
    DiscoveredPlatformPaths, DiscoveredPlatformPathsReceiptParams,
    persisted_platform_paths_product_regressions,
};

use super::interface_contract::{
    MAX_CONTRACT_CASES_PER_COMBINATION, MIN_CONTRACT_CASES_PER_COMBINATION,
    PlatformPathsContractCheckStage, PlatformPathsContractRunnerDeps,
    PlatformPathsContractRunnerParams, PlatformPathsContractRunnerPayload,
    PlatformPathsContractStageAdmissionReturn, PlatformPathsContractViolation,
};

impl PlatformPathsContractCheckStage {
    /// Complete ordered array of all seven closed [`PlatformPathsContractCheckStage`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 7] = [
        Self::RunnerParameterBounds,
        Self::PersistedRegressionReplay,
        Self::AcceptedInputCombination,
        Self::OutputConformanceAndDigest,
        Self::UnacceptedDescriptorRefusal,
        Self::UnselectedMemberAndBoundsRefusal,
        Self::MalformedEncodingValueRefusal,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this contract check stage.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RunnerParameterBounds => "runner_parameter_bounds",
            Self::PersistedRegressionReplay => "persisted_regression_replay",
            Self::AcceptedInputCombination => "accepted_input_combination",
            Self::OutputConformanceAndDigest => "output_conformance_and_digest",
            Self::UnacceptedDescriptorRefusal => "unaccepted_descriptor_refusal",
            Self::UnselectedMemberAndBoundsRefusal => "unselected_member_and_bounds_refusal",
            Self::MalformedEncodingValueRefusal => "malformed_encoding_value_refusal",
        }
    }

    /// Admits boundary text into [`PlatformPathsContractCheckStage`], refusing unrecognized spellings fail-closed.
    pub fn try_from_name(name: &str) -> PlatformPathsContractStageAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(PlatformPathsContractViolation::UnrecognizedContractStageName)
    }
}

impl TryFrom<&str> for PlatformPathsContractCheckStage {
    type Error = PlatformPathsContractViolation;

    fn try_from(value: &str) -> PlatformPathsContractStageAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl fmt::Debug for PlatformPathsContractRunnerDeps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlatformPathsContractRunnerDeps")
            .field("registered_member", &self.registered_member)
            .finish()
    }
}

impl fmt::Debug for PlatformPathsContractRunnerPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlatformPathsContractRunnerPayload")
            .field("base_execution_key", &self.base_execution_key)
            .field("digest_secret", &self.digest_secret)
            .field("digest_key_len", &self.digest_key.len())
            .finish()
    }
}

impl fmt::Display for PlatformPathsContractViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnrecognizedContractStageName => {
                f.write_str("unrecognized platform-paths contract check stage name")
            }
            Self::CasesPerCombinationOutOfBounds {
                cases_per_combination,
                min_allowed,
                max_allowed,
            } => write!(
                f,
                "platform-paths contract cases_per_combination {cases_per_combination} outside admitted bounds [{min_allowed}, {max_allowed}]"
            ),
            Self::EmptyDigestKey => f.write_str(
                "platform-paths contract runner requires a non-empty KMAC256 digest_key",
            ),
            Self::PersistedRegressionFailed {
                stage,
                product_error,
            } => write!(
                f,
                "platform-paths persisted regression failed at stage {}: {product_error}",
                stage.name()
            ),
            Self::UnexpectedAcceptanceFailure { refusal } => write!(
                f,
                "platform-paths accept_platform_paths unexpectedly refused declaration-derived combination: {refusal}"
            ),
            Self::SampleGenerationFailed { stage } => write!(
                f,
                "platform-paths contract seeded sample generation failed at stage {}",
                stage.name()
            ),
            Self::AcceptedCallRefused {
                stage,
                member,
                disposition,
            } => write!(
                f,
                "platform-paths member {} refused accepted call at stage {} with disposition {}",
                member.name(),
                stage.name(),
                disposition.name()
            ),
            Self::EmittedOutputFormsMismatch {
                member,
                expected_forms,
                actual_forms,
            } => write!(
                f,
                "platform-paths member {} emitted output_forms (principal={}, syntax={}, permission={}, max_bytes={}) disagreeing with expected (principal={}, syntax={}, permission={}, max_bytes={})",
                member.name(),
                actual_forms.holder_principal().name(),
                actual_forms.slot_spec().path_syntax().name(),
                actual_forms.slot_spec().permission_scope().name(),
                actual_forms.slot_spec().max_path_bytes(),
                expected_forms.holder_principal().name(),
                expected_forms.slot_spec().path_syntax().name(),
                expected_forms.slot_spec().permission_scope().name(),
                expected_forms.slot_spec().max_path_bytes(),
            ),
            Self::OutputReceiptConformanceFailed {
                member,
                product_error,
            } => write!(
                f,
                "platform-paths member {} emitted output failing decode_receipt: {product_error}",
                member.name()
            ),
            Self::DigestOrFingerprintFailed {
                stage,
                product_error,
            } => write!(
                f,
                "platform-paths digest or input fingerprint check failed at stage {}: {product_error}",
                stage.name()
            ),
            Self::ExpectedRefusalSucceeded { stage, member } => write!(
                f,
                "platform-paths member {} unexpectedly succeeded at stage {} where refusal was required",
                member.name(),
                stage.name()
            ),
            Self::WrongFailureDisposition {
                stage,
                expected_disposition,
                actual_disposition,
            } => write!(
                f,
                "platform-paths refusal at stage {} returned disposition {} instead of expected {}",
                stage.name(),
                actual_disposition.name(),
                expected_disposition.name()
            ),
            Self::MissingExpectedReceiptFormRefusal { expected_slot } => write!(
                f,
                "platform-paths outer input-slot refusal omitted ReceiptFormRefusal for slot {}",
                expected_slot.name()
            ),
            Self::MissingExpectedUnselectedIdentifier {
                expected_identifier,
            } => write!(
                f,
                "platform-paths unselected member call omitted UnselectedIdentifier for member {}",
                expected_identifier.name()
            ),
            Self::UnexpectedSingleUseRecoveryItems { stage, count } => write!(
                f,
                "platform-paths read-only refusal at stage {} carried {count} unexpected single-use recovery items",
                stage.name()
            ),
        }
    }
}

impl Error for PlatformPathsContractViolation {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::PersistedRegressionFailed { product_error, .. }
            | Self::OutputReceiptConformanceFailed { product_error, .. }
            | Self::DigestOrFingerprintFailed { product_error, .. } => Some(product_error),
            Self::UnexpectedAcceptanceFailure { refusal } => Some(refusal),
            Self::UnrecognizedContractStageName
            | Self::CasesPerCombinationOutOfBounds { .. }
            | Self::EmptyDigestKey
            | Self::SampleGenerationFailed { .. }
            | Self::AcceptedCallRefused { .. }
            | Self::EmittedOutputFormsMismatch { .. }
            | Self::ExpectedRefusalSucceeded { .. }
            | Self::WrongFailureDisposition { .. }
            | Self::MissingExpectedReceiptFormRefusal { .. }
            | Self::MissingExpectedUnselectedIdentifier { .. }
            | Self::UnexpectedSingleUseRecoveryItems { .. } => None,
        }
    }
}

pub(super) fn validate_runner_inputs(
    params: PlatformPathsContractRunnerParams,
    payload: &PlatformPathsContractRunnerPayload,
) -> Result<(), PlatformPathsContractViolation> {
    if params.cases_per_combination < MIN_CONTRACT_CASES_PER_COMBINATION
        || params.cases_per_combination > MAX_CONTRACT_CASES_PER_COMBINATION
    {
        return Err(
            PlatformPathsContractViolation::CasesPerCombinationOutOfBounds {
                cases_per_combination: params.cases_per_combination,
                min_allowed: MIN_CONTRACT_CASES_PER_COMBINATION,
                max_allowed: MAX_CONTRACT_CASES_PER_COMBINATION,
            },
        );
    }
    if payload.digest_key.is_empty() {
        return Err(PlatformPathsContractViolation::EmptyDigestKey);
    }
    Ok(())
}

pub(super) fn replay_persisted_regressions() -> Result<(), PlatformPathsContractViolation> {
    for case in persisted_platform_paths_product_regressions() {
        case.verify().map_err(|product_error| {
            PlatformPathsContractViolation::PersistedRegressionFailed {
                stage: PlatformPathsContractCheckStage::PersistedRegressionReplay,
                product_error,
            }
        })?;
    }
    Ok(())
}

pub(super) fn admitted_path_byte_limits(max_supported: u16) -> Vec<u16> {
    let mut limits = vec![MIN_STORE_ROOT_PATH_BYTES];
    if let Some(span) = max_supported.checked_sub(MIN_STORE_ROOT_PATH_BYTES)
        && span > 1_u16
        && let Some(half) = span.checked_div(2_u16)
        && let Some(mid) = MIN_STORE_ROOT_PATH_BYTES.checked_add(half)
        && mid > MIN_STORE_ROOT_PATH_BYTES
        && mid < max_supported
    {
        limits.push(mid);
    }
    if max_supported > MIN_STORE_ROOT_PATH_BYTES {
        limits.push(max_supported);
    }
    limits
}

pub(super) fn build_seeded_runner(seed: [u8; 32]) -> TestRunner {
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &seed);
    let config = Config {
        failure_persistence: Some(Box::new(FileFailurePersistence::Off)),
        ..Config::default()
    };
    TestRunner::new_with_rng(config, rng)
}

pub(super) const fn host_target_form(
    path_syntax: PathSyntaxKind,
    architecture: HostArchitectureIdentifier,
    permission_scope: PrincipalPermissionScope,
) -> HostTargetFormDescriptor {
    let spec = HostTargetSpec {
        architecture,
        permission_scope,
    };
    match path_syntax {
        PathSyntaxKind::PosixAbsolute => HostTargetFormDescriptor::PosixAbsolute(spec),
        PathSyntaxKind::WindowsAbsolute => HostTargetFormDescriptor::WindowsAbsolute(spec),
    }
}

pub(super) fn derive_execution_key_for_scope(
    base_key: ExecutionStageIdempotencyKey,
    scope_kind: ExecutionIdempotencyScopeKind,
    stage: PlatformPathsContractCheckStage,
) -> Result<ExecutionStageIdempotencyKey, PlatformPathsContractViolation> {
    ExecutionStageIdempotencyKey::try_new(ExecutionStageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id: *base_key.correlation_id(),
        stage_identity_digest: *base_key.stage_identity_digest(),
        issued_at_unix_millis: base_key.issued_at_unix_millis(),
    })
    .map_err(|_| PlatformPathsContractViolation::SampleGenerationFailed { stage })
}

pub(super) fn verify_emitted_output_conformance(
    member: PlatformPathsIdentifier,
    expected_output_forms: &PlatformPathsOutputForms,
    discovered: &DiscoveredPlatformPaths,
) -> Result<(), PlatformPathsContractViolation> {
    if discovered.output_forms() != expected_output_forms {
        return Err(PlatformPathsContractViolation::EmittedOutputFormsMismatch {
            member,
            expected_forms: expected_output_forms.clone(),
            actual_forms: discovered.output_forms().clone(),
        });
    }
    discovered
        .decode_receipt(DiscoveredPlatformPathsReceiptParams {
            expected_output_forms: expected_output_forms.clone(),
        })
        .map_err(|product_error| {
            PlatformPathsContractViolation::OutputReceiptConformanceFailed {
                member,
                product_error,
            }
        })?;
    Ok(())
}

pub(super) fn verify_value_refusal_and_empty_recovery(
    err: PlatformPathsError,
    stage: PlatformPathsContractCheckStage,
) -> Result<(), PlatformPathsContractViolation> {
    let actual_disposition = err.disposition();
    if actual_disposition != PlatformPathsDisposition::ValueRefusal {
        return Err(PlatformPathsContractViolation::WrongFailureDisposition {
            stage,
            expected_disposition: PlatformPathsDisposition::ValueRefusal,
            actual_disposition,
        });
    }
    let single_use_form_count = err.unconsumed_single_use_forms().len();
    if single_use_form_count > 0_usize {
        return Err(
            PlatformPathsContractViolation::UnexpectedSingleUseRecoveryItems {
                stage,
                count: single_use_form_count,
            },
        );
    }
    let secret_form_count = err.unconsumed_secret_forms().len();
    if secret_form_count > 0_usize {
        return Err(
            PlatformPathsContractViolation::UnexpectedSingleUseRecoveryItems {
                stage,
                count: secret_form_count,
            },
        );
    }
    let unconsumed_count = err.into_unconsumed_single_use_inputs().len();
    if unconsumed_count > 0_usize {
        return Err(
            PlatformPathsContractViolation::UnexpectedSingleUseRecoveryItems {
                stage,
                count: unconsumed_count,
            },
        );
    }
    Ok(())
}

pub(super) fn generate_strategy_samples<T, S: proptest::strategy::Strategy<Value = T>>(
    strategy: S,
    count: u16,
    runner: &mut TestRunner,
    stage: PlatformPathsContractCheckStage,
) -> Result<Vec<T>, PlatformPathsContractViolation> {
    let mut samples = Vec::with_capacity(usize::from(count));
    for _idx in 0_u16..count {
        let value = proptest::strategy::ValueTree::current(
            &strategy
                .new_tree(runner)
                .map_err(|_| PlatformPathsContractViolation::SampleGenerationFailed { stage })?,
        );
        samples.push(value);
    }
    Ok(samples)
}

pub(super) fn checked_increment(
    counter: usize,
    stage: PlatformPathsContractCheckStage,
) -> Result<usize, PlatformPathsContractViolation> {
    counter
        .checked_add(1_usize)
        .ok_or(PlatformPathsContractViolation::SampleGenerationFailed { stage })
}
