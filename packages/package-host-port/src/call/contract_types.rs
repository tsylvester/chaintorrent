//! Closed contract-check identifiers, secret-free `Debug`, `PackageHostContractViolation` `Display` / `Error::source`, and shared synchronous `proptest` sampling helpers for [`super`].

use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, MIN_ISSUED_AT_UNIX_MILLIS,
    StageIdempotencyKey, build_execution_stage_idempotency_key,
};
use proptest::prelude::{BoxedStrategy, Strategy};
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, FileFailurePersistence, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    AliasEvidencePolicy, PackageHostMemberDeclaration, PackageHostOperationKind,
    PackageHostStagePlanParams, PreParseRequestCeiling, UpstreamRegistryAvailability,
};

use super::interface::{
    MAX_CONTRACT_CASES_PER_FORM, MIN_CONTRACT_CASES_PER_FORM, PackageHostConsumerContractCheck,
    PackageHostContractRunnerDeps, PackageHostContractRunnerParams, PackageHostContractSeedCorpus,
    PackageHostContractViolation, PackageHostProducerContractCheck, PackageHostRegisteredMember,
};

impl PackageHostProducerContractCheck {
    /// Complete ordered array of all four producer contract checks in strictly ascending `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::PreRunCompositionAdmission,
        Self::AcceptedCallDispatch,
        Self::OutputReceiptConformance,
        Self::FingerprintAndPortabilitySemantics,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PreRunCompositionAdmission => "pre_run_composition_admission",
            Self::AcceptedCallDispatch => "accepted_call_dispatch",
            Self::OutputReceiptConformance => "output_receipt_conformance",
            Self::FingerprintAndPortabilitySemantics => "fingerprint_and_portability_semantics",
        }
    }
}

impl PackageHostConsumerContractCheck {
    /// Complete ordered array of all six consumer contract checks in strictly ascending `Ord` order.
    pub const ALL: [Self; 6] = [
        Self::PersistedRegressionReplay,
        Self::AcceptedFormsAndBounds,
        Self::UnacceptedDescriptorRefusal,
        Self::OutsideDeclaredBound,
        Self::MalformedOrCompetingValueDisposition,
        Self::SingleUsePreEffectRecovery,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PersistedRegressionReplay => "persisted_regression_replay",
            Self::AcceptedFormsAndBounds => "accepted_forms_and_bounds",
            Self::UnacceptedDescriptorRefusal => "unaccepted_descriptor_refusal",
            Self::OutsideDeclaredBound => "outside_declared_bound",
            Self::MalformedOrCompetingValueDisposition => {
                "malformed_or_competing_value_disposition"
            }
            Self::SingleUsePreEffectRecovery => "single_use_pre_effect_recovery",
        }
    }
}

impl Debug for PackageHostContractRunnerDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PackageHostContractRunnerDeps")
            .field("call_deps", &self.call_deps)
            .finish()
    }
}

impl Debug for PackageHostContractSeedCorpus {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PackageHostContractSeedCorpus")
            .field("loopback_request_count", &self.loopback_requests.len())
            .field("alias_query_policies", &self.alias_queries.len())
            .field(
                "competing_alias_query_policies",
                &self.competing_alias_queries.len(),
            )
            .field("packument_input_modes", &self.packument_inputs.len())
            .field(
                "dangling_online_packument_count",
                &self.dangling_online_packument_inputs.len(),
            )
            .field("base_execution_key", &self.base_execution_key)
            .field("observed_at_unix_millis", &self.observed_at_unix_millis)
            .field("fingerprint_secret", &self.fingerprint_secret)
            .field(
                "fingerprint_digest_key_len",
                &self.fingerprint_digest_key.len(),
            )
            .finish()
    }
}

impl Display for PackageHostContractViolation {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::CasesPerFormOutOfBounds {
                cases_per_form,
                min_allowed,
                max_allowed,
            } => write!(
                f,
                "contract runner cases_per_form {cases_per_form} outside allowed range {min_allowed}..={max_allowed}"
            ),
            Self::ZeroObservedTimestamp => write!(
                f,
                "contract seed corpus observed_at_unix_millis must be >= {MIN_ISSUED_AT_UNIX_MILLIS}"
            ),
            Self::EmptyFingerprintDigestKey => {
                write!(f, "contract seed corpus fingerprint_digest_key is empty")
            }
            Self::EmptyCorpusCoverage { operation_kind } => write!(
                f,
                "contract seed corpus lacks required coverage for operation '{}'",
                operation_kind.name()
            ),
            Self::UnregisteredTargetMember { identifier } => write!(
                f,
                "contract target member '{}' is not registered in call_deps",
                identifier.name()
            ),
            Self::SampleEncoding {
                operation_kind,
                source,
            } => write!(
                f,
                "failed encoding corpus sample for operation '{}': {source}",
                operation_kind.name()
            ),
            Self::DeclarationRejectedByAcceptance { refusal } => {
                write!(f, "member declaration rejected by acceptance: {refusal}")
            }
            Self::AcceptedCaseRefused {
                operation_kind,
                source,
            } => write!(
                f,
                "accepted case refused for operation '{}': {source}",
                operation_kind.name()
            ),
            Self::OutputFormMismatch {
                expected_slot,
                actual_slot,
            } => write!(
                f,
                "output slot mismatch: expected '{}', got '{}'",
                expected_slot.name(),
                actual_slot.name()
            ),
            Self::OutputConformance {
                operation_kind,
                source,
            } => write!(
                f,
                "output receipt conformance failed for operation '{}': {source}",
                operation_kind.name()
            ),
            Self::FingerprintCheck {
                operation_kind,
                source,
            } => write!(
                f,
                "product fingerprint verification failed for operation '{}': {source}",
                operation_kind.name()
            ),
            Self::PortabilityOrEvidenceSemantics {
                check,
                operation_kind,
            } => write!(
                f,
                "producer contract check '{}' failed semantics for operation '{}'",
                check.name(),
                operation_kind.name()
            ),
            Self::InvalidInputUnexpectedlyAdmitted {
                check,
                operation_kind,
            } => write!(
                f,
                "consumer contract check '{}' unexpectedly admitted invalid input for operation '{}'",
                check.name(),
                operation_kind.name()
            ),
            Self::WrongRefusalDisposition {
                check,
                expected,
                actual,
                source,
            } => write!(
                f,
                "consumer contract check '{}' expected disposition '{}', got '{}': {source}",
                check.name(),
                expected.name(),
                actual.name()
            ),
            Self::MissingCompetingRootsDetail { alias_key, source } => write!(
                f,
                "competing alias refusal for '{}' omitted CompetingAssetRoots detail: {source}",
                alias_key.opaque_key_string()
            ),
            Self::SingleUseRecoveryMismatch {
                expected_forms,
                actual_forms,
            } => write!(
                f,
                "single_use pre-effect move recovery mismatch: expected {expected_forms:?}, got {actual_forms:?}"
            ),
        }
    }
}

impl Error for PackageHostContractViolation {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SampleEncoding { source, .. } => Some(source),
            Self::DeclarationRejectedByAcceptance { refusal } => Some(refusal),
            Self::AcceptedCaseRefused { source, .. }
            | Self::OutputConformance { source, .. }
            | Self::FingerprintCheck { source, .. }
            | Self::WrongRefusalDisposition { source, .. }
            | Self::MissingCompetingRootsDetail { source, .. } => Some(source),
            Self::CasesPerFormOutOfBounds { .. }
            | Self::ZeroObservedTimestamp
            | Self::EmptyFingerprintDigestKey
            | Self::EmptyCorpusCoverage { .. }
            | Self::UnregisteredTargetMember { .. }
            | Self::OutputFormMismatch { .. }
            | Self::PortabilityOrEvidenceSemantics { .. }
            | Self::InvalidInputUnexpectedlyAdmitted { .. }
            | Self::SingleUseRecoveryMismatch { .. } => None,
        }
    }
}

pub(super) fn validate_runner_and_member<'a>(
    deps: &'a PackageHostContractRunnerDeps,
    params: PackageHostContractRunnerParams,
    corpus: &PackageHostContractSeedCorpus,
) -> Result<&'a PackageHostRegisteredMember, PackageHostContractViolation> {
    if !(MIN_CONTRACT_CASES_PER_FORM..=MAX_CONTRACT_CASES_PER_FORM).contains(&params.cases_per_form)
    {
        return Err(PackageHostContractViolation::CasesPerFormOutOfBounds {
            cases_per_form: params.cases_per_form,
            min_allowed: MIN_CONTRACT_CASES_PER_FORM,
            max_allowed: MAX_CONTRACT_CASES_PER_FORM,
        });
    }
    if corpus.observed_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
        return Err(PackageHostContractViolation::ZeroObservedTimestamp);
    }
    if corpus.fingerprint_digest_key.is_empty() {
        return Err(PackageHostContractViolation::EmptyFingerprintDigestKey);
    }
    deps.call_deps.get_member(params.identifier).ok_or(
        PackageHostContractViolation::UnregisteredTargetMember {
            identifier: params.identifier,
        },
    )
}

pub(super) fn execution_keys_for_run(
    base: &ExecutionStageIdempotencyKey,
) -> [StageIdempotencyKey; 2] {
    [
        ExecutionIdempotencyScopeKind::StageExecution,
        ExecutionIdempotencyScopeKind::InnerFamilyCall,
    ]
    .map(|scope_kind| {
        build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(scope_kind),
                correlation_id: Some(*base.correlation_id()),
                stage_identity_digest: Some(*base.stage_identity_digest()),
                issued_at_unix_millis: Some(base.issued_at_unix_millis()),
            },
        )
        .into_stage_idempotency_key()
    })
}

pub(super) fn plan_params_for(
    declaration: &PackageHostMemberDeclaration,
    operation_kind: PackageHostOperationKind,
    pre_parse_ceiling: PreParseRequestCeiling,
    evidence_policy: AliasEvidencePolicy,
    upstream_availability: UpstreamRegistryAvailability,
) -> PackageHostStagePlanParams {
    PackageHostStagePlanParams {
        operation_kind,
        namespace: declaration.namespace(),
        authority_scope: declaration.authority_scope(),
        pre_parse_ceiling,
        evidence_policy,
        metadata_store_policy: declaration.metadata_store_policy(),
        dist_tags_trust: declaration.dist_tags_trust(),
        upstream_availability,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    }
}

pub(super) fn derived_seed(base_seed: [u8; 32], salt: u8) -> [u8; 32] {
    let mut seed = base_seed;
    seed[0] ^= salt;
    seed[31] = seed[31].wrapping_add(salt);
    seed
}

/// Synchronously materializes `count` deterministic samples from `strategy`, dropping every `!Send` `proptest` runner and value-tree handle before returning.
pub(super) fn materialize_proptest_samples<T: Debug>(
    strategy: BoxedStrategy<T>,
    count: u16,
    seed: [u8; 32],
) -> Vec<T> {
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: u32::from(count),
            failure_persistence: Some(Box::new(FileFailurePersistence::Off)),
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
    );
    let mut samples = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        if let Ok(tree) = strategy.new_tree(&mut runner) {
            samples.push(tree.current());
        }
    }
    samples
}

/// Synchronously picks `count` deterministic indices in `0..len` (always starting with `0` when `len > 0`), dropping all `proptest` handles before returning.
pub(super) fn select_seeded_indices(len: usize, count: u16, seed: [u8; 32]) -> Vec<usize> {
    if len == 0 || count == 0 {
        return Vec::new();
    }
    let mut indices = Vec::with_capacity(usize::from(count));
    indices.push(0);
    let remaining = count.saturating_sub(1);
    if remaining > 0 {
        let sampled = materialize_proptest_samples((0_usize..len).boxed(), remaining, seed);
        indices.extend(sampled);
    }
    indices
}
