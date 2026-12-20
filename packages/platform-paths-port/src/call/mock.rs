//! Reusable `test-support` builders (`*Overrides` and `build_*`) and production-typed function mocks for [`super`].

use std::fmt;
use std::future::ready;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, build_execution_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{SecretWrapper, build_secret_wrapper};

use crate::declaration::{
    PlatformPathsIdentifier, PlatformPathsMemberDeclaration, PlatformPathsPlanParameters,
    build_platform_paths_member_declaration, build_platform_paths_plan_parameters,
};
use crate::port::{
    IPlatformPathsPort, PlatformPathsCallFuture, PlatformPathsInvocationEnvelope,
    build_discovered_platform_paths, build_platform_paths_discovery_input,
};

use super::interface::{
    EmptyPlatformPathsCallDepsParams, PlatformPathsCallDeps,
    PlatformPathsCallDepsConstructorParams, PlatformPathsCallParams, PlatformPathsCallPayload,
    PlatformPathsRegisteredMember, PlatformPathsRegisteredMemberMap,
    SinglePlatformPathsMemberDepsParams, ValidatedPlatformPathsRegisteredMemberParams,
};
use super::interface_contract::{
    DEFAULT_CONTRACT_CASES_PER_COMBINATION, PlatformPathsConsumerContractFuture,
    PlatformPathsConsumerContractReport, PlatformPathsContractRunnerDeps,
    PlatformPathsContractRunnerParams, PlatformPathsContractRunnerPayload,
    PlatformPathsProducerContractFuture, PlatformPathsProducerContractReport,
};

const DEFAULT_CONTRACT_RUNNER_SEED: [u8; 32] = [0x4B_u8; 32];
const DEFAULT_CONTRACT_DIGEST_KEY: &[u8] = b"chaintorrent-platform-paths-contract-key-v1";

/// Optional field overrides for [`build_empty_platform_paths_call_deps_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EmptyPlatformPathsCallDepsParamsOverrides {}

/// Builds a valid fieldless [`EmptyPlatformPathsCallDepsParams`].
#[must_use]
pub const fn build_empty_platform_paths_call_deps_params(
    overrides: EmptyPlatformPathsCallDepsParamsOverrides,
) -> EmptyPlatformPathsCallDepsParams {
    let EmptyPlatformPathsCallDepsParamsOverrides {} = overrides;
    EmptyPlatformPathsCallDepsParams {}
}

/// Optional field overrides for [`build_validated_platform_paths_registered_member_params`] and [`build_platform_paths_registered_member`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedPlatformPathsRegisteredMemberParamsOverrides {
    /// Optional replacement [`PlatformPathsMemberDeclaration`].
    pub declaration: Option<PlatformPathsMemberDeclaration>,
}

/// Builds valid [`ValidatedPlatformPathsRegisteredMemberParams`], taking handed `port` ahead of `overrides`.
#[must_use]
pub fn build_validated_platform_paths_registered_member_params(
    port: Arc<dyn IPlatformPathsPort>,
    overrides: ValidatedPlatformPathsRegisteredMemberParamsOverrides,
) -> ValidatedPlatformPathsRegisteredMemberParams {
    ValidatedPlatformPathsRegisteredMemberParams {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_platform_paths_member_declaration(Default::default())),
        port,
    }
}

/// Builds a validated [`PlatformPathsRegisteredMember`], taking handed `port` ahead of `overrides`.
#[must_use]
pub fn build_platform_paths_registered_member(
    port: Arc<dyn IPlatformPathsPort>,
    overrides: ValidatedPlatformPathsRegisteredMemberParamsOverrides,
) -> PlatformPathsRegisteredMember {
    PlatformPathsRegisteredMember::from_validated(
        build_validated_platform_paths_registered_member_params(port, overrides),
    )
}

/// Optional field overrides for [`build_single_platform_paths_member_deps_params`].
#[derive(Clone, Default)]
pub struct SinglePlatformPathsMemberDepsParamsOverrides {
    /// Optional replacement [`PlatformPathsRegisteredMember`].
    pub registered: Option<PlatformPathsRegisteredMember>,
}

impl fmt::Debug for SinglePlatformPathsMemberDepsParamsOverrides {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SinglePlatformPathsMemberDepsParamsOverrides")
            .field("registered", &self.registered)
            .finish()
    }
}

/// Builds valid [`SinglePlatformPathsMemberDepsParams`], taking handed `port` ahead of `overrides`.
#[must_use]
pub fn build_single_platform_paths_member_deps_params(
    port: Arc<dyn IPlatformPathsPort>,
    overrides: SinglePlatformPathsMemberDepsParamsOverrides,
) -> SinglePlatformPathsMemberDepsParams {
    SinglePlatformPathsMemberDepsParams {
        registered: overrides.registered.unwrap_or_else(|| {
            build_platform_paths_registered_member(
                port,
                ValidatedPlatformPathsRegisteredMemberParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_platform_paths_call_deps_constructor_params`] and [`build_platform_paths_call_deps`].
#[derive(Clone, Default)]
pub struct PlatformPathsCallDepsConstructorParamsOverrides {
    /// Optional replacement [`PlatformPathsRegisteredMemberMap`].
    pub members: Option<PlatformPathsRegisteredMemberMap>,
}

impl fmt::Debug for PlatformPathsCallDepsConstructorParamsOverrides {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlatformPathsCallDepsConstructorParamsOverrides")
            .field("members", &self.members)
            .finish()
    }
}

/// Builds valid [`PlatformPathsCallDepsConstructorParams`] defaulting `members` to an empty `BTreeMap`.
#[must_use]
pub fn build_platform_paths_call_deps_constructor_params(
    overrides: PlatformPathsCallDepsConstructorParamsOverrides,
) -> PlatformPathsCallDepsConstructorParams {
    PlatformPathsCallDepsConstructorParams {
        members: overrides.members.unwrap_or_default(),
    }
}

/// Builds a valid [`PlatformPathsCallDeps`] defaulting to an empty member map and inserting every provided member under its declared [`PlatformPathsIdentifier`].
#[must_use]
pub fn build_platform_paths_call_deps(
    overrides: PlatformPathsCallDepsConstructorParamsOverrides,
) -> PlatformPathsCallDeps {
    let members = overrides.members.unwrap_or_default();
    let mut deps = PlatformPathsCallDeps::from_empty(EmptyPlatformPathsCallDepsParams {});
    for (_key, registered) in members {
        deps = deps.with_registered_member(SinglePlatformPathsMemberDepsParams { registered });
    }
    deps
}

/// Optional field overrides for [`build_platform_paths_call_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsCallParamsOverrides {
    /// Optional replacement [`PlatformPathsIdentifier`].
    pub identifier: Option<PlatformPathsIdentifier>,
    /// Optional replacement [`PlatformPathsPlanParameters`].
    pub plan_parameters: Option<PlatformPathsPlanParameters>,
}

/// Builds valid [`PlatformPathsCallParams`] defaulting to `Linux` and default POSIX `X86_64` `HolderUserExclusive` `512`-byte plan parameters.
#[must_use]
pub fn build_platform_paths_call_params(
    overrides: PlatformPathsCallParamsOverrides,
) -> PlatformPathsCallParams {
    PlatformPathsCallParams {
        identifier: overrides
            .identifier
            .unwrap_or(PlatformPathsIdentifier::Linux),
        plan_parameters: overrides
            .plan_parameters
            .unwrap_or_else(|| build_platform_paths_plan_parameters(Default::default())),
    }
}

/// Optional field overrides for [`build_platform_paths_call_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsCallPayloadOverrides {
    /// Optional replacement [`ExecutionStageIdempotencyKey`].
    pub execution_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement [`PlatformPathsInvocationEnvelope`].
    pub envelope: Option<PlatformPathsInvocationEnvelope>,
}

/// Builds a valid [`PlatformPathsCallPayload`] composing mutually compatible defaults across [`crate::declaration`], [`crate::port`], [`boundary_wrappers::idempotency_primitives`], and [`protocol_products::deployment_identity`].
#[must_use]
pub fn build_platform_paths_call_payload(
    overrides: PlatformPathsCallPayloadOverrides,
) -> PlatformPathsCallPayload {
    PlatformPathsCallPayload {
        execution_key: overrides
            .execution_key
            .unwrap_or_else(|| build_execution_stage_idempotency_key(Default::default())),
        envelope: overrides.envelope.unwrap_or_else(|| {
            PlatformPathsInvocationEnvelope::Fresh(build_platform_paths_discovery_input(
                Default::default(),
            ))
        }),
    }
}

/// Production-typed standalone function mock satisfying [`super::PlatformPathsCallFn`] with identical signature and zero extra parameters or call-recording state.
pub fn mock_call_platform_paths<'a>(
    _deps: &'a PlatformPathsCallDeps,
    _params: PlatformPathsCallParams,
    _payload: PlatformPathsCallPayload,
) -> PlatformPathsCallFuture<'a> {
    Box::pin(ready(Ok(build_discovered_platform_paths(
        Default::default(),
    ))))
}

/// Optional field overrides for [`build_platform_paths_contract_runner_deps`].
#[derive(Clone, Default)]
pub struct PlatformPathsContractRunnerDepsOverrides {
    /// Optional replacement [`PlatformPathsRegisteredMember`].
    pub registered_member: Option<PlatformPathsRegisteredMember>,
}

impl fmt::Debug for PlatformPathsContractRunnerDepsOverrides {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlatformPathsContractRunnerDepsOverrides")
            .field("registered_member", &self.registered_member)
            .finish()
    }
}

/// Builds valid [`PlatformPathsContractRunnerDeps`], taking handed `port` ahead of `overrides`.
#[must_use]
pub fn build_platform_paths_contract_runner_deps(
    port: Arc<dyn IPlatformPathsPort>,
    overrides: PlatformPathsContractRunnerDepsOverrides,
) -> PlatformPathsContractRunnerDeps {
    PlatformPathsContractRunnerDeps {
        registered_member: overrides.registered_member.unwrap_or_else(|| {
            build_platform_paths_registered_member(
                port,
                ValidatedPlatformPathsRegisteredMemberParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_platform_paths_contract_runner_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsContractRunnerParamsOverrides {
    /// Optional replacement per-combination sample count.
    pub cases_per_combination: Option<u16>,
    /// Optional replacement deterministic `32`-byte ChaCha seed.
    pub deterministic_seed: Option<[u8; 32]>,
}

/// Builds valid [`PlatformPathsContractRunnerParams`] defaulting to [`DEFAULT_CONTRACT_CASES_PER_COMBINATION`] and a fixed deterministic seed.
#[must_use]
pub fn build_platform_paths_contract_runner_params(
    overrides: PlatformPathsContractRunnerParamsOverrides,
) -> PlatformPathsContractRunnerParams {
    PlatformPathsContractRunnerParams {
        cases_per_combination: overrides
            .cases_per_combination
            .unwrap_or(DEFAULT_CONTRACT_CASES_PER_COMBINATION),
        deterministic_seed: overrides
            .deterministic_seed
            .unwrap_or(DEFAULT_CONTRACT_RUNNER_SEED),
    }
}

/// Optional field overrides for [`build_platform_paths_contract_runner_payload`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PlatformPathsContractRunnerPayloadOverrides {
    /// Optional replacement base [`ExecutionStageIdempotencyKey`].
    pub base_execution_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement [`SecretWrapper`].
    pub digest_secret: Option<SecretWrapper>,
    /// Optional replacement non-empty `KMAC256` PRF key bytes.
    pub digest_key: Option<Vec<u8>>,
}

impl fmt::Debug for PlatformPathsContractRunnerPayloadOverrides {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlatformPathsContractRunnerPayloadOverrides")
            .field("base_execution_key", &self.base_execution_key)
            .field("digest_secret", &self.digest_secret)
            .field("digest_key_len", &self.digest_key.as_ref().map(Vec::len))
            .finish()
    }
}

/// Builds a valid [`PlatformPathsContractRunnerPayload`] with non-empty `digest_key` and default `SecretWrapper` and execution key.
#[must_use]
pub fn build_platform_paths_contract_runner_payload(
    overrides: PlatformPathsContractRunnerPayloadOverrides,
) -> PlatformPathsContractRunnerPayload {
    PlatformPathsContractRunnerPayload {
        base_execution_key: overrides
            .base_execution_key
            .unwrap_or_else(|| build_execution_stage_idempotency_key(Default::default())),
        digest_secret: overrides
            .digest_secret
            .unwrap_or_else(|| build_secret_wrapper(Default::default())),
        digest_key: overrides
            .digest_key
            .unwrap_or_else(|| DEFAULT_CONTRACT_DIGEST_KEY.to_vec()),
    }
}

/// Optional field overrides for [`build_platform_paths_producer_contract_report`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsProducerContractReportOverrides {
    /// Optional replacement [`PlatformPathsIdentifier`].
    pub member: Option<PlatformPathsIdentifier>,
    /// Optional replacement verified combinations count.
    pub verified_combinations: Option<usize>,
    /// Optional replacement verified samples count.
    pub verified_samples: Option<usize>,
}

/// Builds a valid [`PlatformPathsProducerContractReport`] with non-zero default counts.
#[must_use]
pub fn build_platform_paths_producer_contract_report(
    overrides: PlatformPathsProducerContractReportOverrides,
) -> PlatformPathsProducerContractReport {
    PlatformPathsProducerContractReport {
        member: overrides.member.unwrap_or(PlatformPathsIdentifier::Linux),
        verified_combinations: overrides.verified_combinations.unwrap_or(1_usize),
        verified_samples: overrides
            .verified_samples
            .unwrap_or(usize::from(DEFAULT_CONTRACT_CASES_PER_COMBINATION)),
    }
}

/// Optional field overrides for [`build_platform_paths_consumer_contract_report`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsConsumerContractReportOverrides {
    /// Optional replacement [`PlatformPathsIdentifier`].
    pub member: Option<PlatformPathsIdentifier>,
    /// Optional replacement accepted samples count.
    pub accepted_samples: Option<usize>,
    /// Optional replacement refused unaccepted descriptors count.
    pub refused_unaccepted_descriptors: Option<usize>,
    /// Optional replacement refused out-of-bounds cases count.
    pub refused_out_of_bounds_cases: Option<usize>,
    /// Optional replacement refused malformed encodings count.
    pub refused_malformed_encodings: Option<usize>,
}

/// Builds a valid [`PlatformPathsConsumerContractReport`] with non-zero default counts.
#[must_use]
pub fn build_platform_paths_consumer_contract_report(
    overrides: PlatformPathsConsumerContractReportOverrides,
) -> PlatformPathsConsumerContractReport {
    PlatformPathsConsumerContractReport {
        member: overrides.member.unwrap_or(PlatformPathsIdentifier::Linux),
        accepted_samples: overrides
            .accepted_samples
            .unwrap_or(usize::from(DEFAULT_CONTRACT_CASES_PER_COMBINATION)),
        refused_unaccepted_descriptors: overrides.refused_unaccepted_descriptors.unwrap_or(1_usize),
        refused_out_of_bounds_cases: overrides.refused_out_of_bounds_cases.unwrap_or(1_usize),
        refused_malformed_encodings: overrides.refused_malformed_encodings.unwrap_or(1_usize),
    }
}

/// Production-typed standalone function mock satisfying [`super::PlatformPathsProducerContractFn`] with identical signature and zero extra parameters or call-recording state.
pub fn mock_run_platform_paths_producer_contract<'a>(
    _deps: &'a PlatformPathsContractRunnerDeps,
    _params: PlatformPathsContractRunnerParams,
    _payload: PlatformPathsContractRunnerPayload,
) -> PlatformPathsProducerContractFuture<'a> {
    Box::pin(ready(Ok(build_platform_paths_producer_contract_report(
        Default::default(),
    ))))
}

/// Production-typed standalone function mock satisfying [`super::PlatformPathsConsumerContractFn`] with identical signature and zero extra parameters or call-recording state.
pub fn mock_run_platform_paths_consumer_contract<'a>(
    _deps: &'a PlatformPathsContractRunnerDeps,
    _params: PlatformPathsContractRunnerParams,
    _payload: PlatformPathsContractRunnerPayload,
) -> PlatformPathsConsumerContractFuture<'a> {
    Box::pin(ready(Ok(build_platform_paths_consumer_contract_report(
        Default::default(),
    ))))
}
