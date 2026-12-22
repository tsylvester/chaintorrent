//! Reusable `test-support` `*Overrides` structs, `build_*` builders, and standalone function mock for [`super`].

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};

use crate::declaration::{
    AliasResolutionRecordView, ClientEvidenceAliasProductConstructorParamsOverrides,
    ClientEvidenceAliasView, LoopbackOutboundResponseView,
    LoopbackRegistryProductConstructorParamsOverrides, LoopbackRegistryView, PackageAliasKey,
    PackageHostIdentifier, PackageHostMemberDeclaration,
    PackageHostMemberDeclarationConstructorParamsOverrides, PackageHostOperationKind,
    PackageHostStagePlanParams, PackageHostStagePlanParamsOverrides,
    PortablePackumentProductConstructorParamsOverrides, PortablePackumentView,
    ValidatedPackageAliasKeyParamsOverrides, build_assembled_packument_view,
    build_client_evidence_alias_product, build_loopback_registry_product, build_package_alias_key,
    build_package_host_member_declaration, build_package_host_stage_plan_params,
    build_portable_packument_product,
};
use crate::port::{PackageHostCallFuture, PackageHostInput, PackageHostOutput};

use super::interface::{
    EmptyPackageHostCallDepsParams, PackageHostCallDeps, PackageHostCallDepsConstructorParams,
    PackageHostCallDepsError, PackageHostCallDepsErrorConstructorParams, PackageHostCallParams,
    PackageHostCallPayload, PackageHostRegisteredMember, PackageHostRegisteredMemberMap,
    PackageHostSingleUseInputMap, SharedPackageHostPort, SinglePackageHostMemberDepsParams,
    ValidatedPackageHostRegisteredMemberParams,
};

pub use super::mock_contract::{
    PackageHostConsumerContractPayloadOverrides, PackageHostConsumerContractReportOverrides,
    PackageHostConsumerRegressionCaseOverrides, PackageHostContractRunnerDepsOverrides,
    PackageHostContractRunnerParamsOverrides, PackageHostContractSeedCorpusOverrides,
    PackageHostProducerContractPayloadOverrides, PackageHostProducerContractReportOverrides,
    build_package_host_consumer_contract_payload, build_package_host_consumer_contract_report,
    build_package_host_consumer_regression_case, build_package_host_contract_runner_deps,
    build_package_host_contract_runner_params, build_package_host_contract_seed_corpus,
    build_package_host_producer_contract_payload, build_package_host_producer_contract_report,
    mock_run_package_host_consumer_contract, mock_run_package_host_producer_contract,
};

const DEFAULT_OBSERVED_AT_UNIX_MILLIS: u64 = 1_700_000_001_000;

/// Optional field overrides for [`build_validated_package_host_registered_member_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidatedPackageHostRegisteredMemberParamsOverrides {
    /// Optional replacement validated member declaration.
    pub declaration: Option<PackageHostMemberDeclaration>,
}

/// Builds valid [`ValidatedPackageHostRegisteredMemberParams`] taking the handed `port` handle ahead of `overrides`.
#[must_use]
pub fn build_validated_package_host_registered_member_params(
    port: SharedPackageHostPort,
    overrides: ValidatedPackageHostRegisteredMemberParamsOverrides,
) -> ValidatedPackageHostRegisteredMemberParams {
    ValidatedPackageHostRegisteredMemberParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_package_host_member_declaration(
                PackageHostMemberDeclarationConstructorParamsOverrides::default(),
            )
        }),
        port,
    }
}

/// Optional field overrides for [`build_package_host_registered_member`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackageHostRegisteredMemberOverrides {
    /// Optional replacement validated member declaration.
    pub declaration: Option<PackageHostMemberDeclaration>,
}

/// Builds a valid [`PackageHostRegisteredMember`] taking the handed `port` handle ahead of `overrides`.
#[must_use]
pub fn build_package_host_registered_member(
    port: SharedPackageHostPort,
    overrides: PackageHostRegisteredMemberOverrides,
) -> PackageHostRegisteredMember {
    PackageHostRegisteredMember::from_validated(
        build_validated_package_host_registered_member_params(
            port,
            ValidatedPackageHostRegisteredMemberParamsOverrides {
                declaration: overrides.declaration,
            },
        ),
    )
}

/// Optional field overrides for [`build_single_package_host_member_deps_params`].
#[derive(Clone, Debug, Default)]
pub struct SinglePackageHostMemberDepsParamsOverrides {
    /// Optional replacement registered member.
    pub member: Option<PackageHostRegisteredMember>,
}

/// Builds valid [`SinglePackageHostMemberDepsParams`] taking the handed `port` handle ahead of `overrides`.
#[must_use]
pub fn build_single_package_host_member_deps_params(
    port: SharedPackageHostPort,
    overrides: SinglePackageHostMemberDepsParamsOverrides,
) -> SinglePackageHostMemberDepsParams {
    SinglePackageHostMemberDepsParams {
        member: overrides.member.unwrap_or_else(|| {
            build_package_host_registered_member(
                port,
                PackageHostRegisteredMemberOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_package_host_call_deps_error_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageHostCallDepsErrorConstructorParamsOverrides {
    /// Optional replacement map key identifier.
    pub map_key: Option<PackageHostIdentifier>,
    /// Optional replacement declared member identifier.
    pub declared_identifier: Option<PackageHostIdentifier>,
}

/// Builds valid [`PackageHostCallDepsErrorConstructorParams`].
#[must_use]
pub fn build_package_host_call_deps_error_constructor_params(
    overrides: PackageHostCallDepsErrorConstructorParamsOverrides,
) -> PackageHostCallDepsErrorConstructorParams {
    PackageHostCallDepsErrorConstructorParams {
        map_key: overrides.map_key.unwrap_or(PackageHostIdentifier::Npm),
        declared_identifier: overrides
            .declared_identifier
            .unwrap_or(PackageHostIdentifier::Npm),
    }
}

/// Optional field overrides for [`build_package_host_call_deps_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageHostCallDepsErrorOverrides {
    /// Optional replacement map key identifier.
    pub map_key: Option<PackageHostIdentifier>,
    /// Optional replacement declared member identifier.
    pub declared_identifier: Option<PackageHostIdentifier>,
}

/// Builds a valid [`PackageHostCallDepsError`].
#[must_use]
pub fn build_package_host_call_deps_error(
    overrides: PackageHostCallDepsErrorOverrides,
) -> PackageHostCallDepsError {
    PackageHostCallDepsError::new(build_package_host_call_deps_error_constructor_params(
        PackageHostCallDepsErrorConstructorParamsOverrides {
            map_key: overrides.map_key,
            declared_identifier: overrides.declared_identifier,
        },
    ))
}

/// Fieldless overrides struct for [`build_empty_package_host_call_deps_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EmptyPackageHostCallDepsParamsOverrides;

/// Builds valid [`EmptyPackageHostCallDepsParams`].
#[must_use]
pub const fn build_empty_package_host_call_deps_params(
    overrides: EmptyPackageHostCallDepsParamsOverrides,
) -> EmptyPackageHostCallDepsParams {
    let EmptyPackageHostCallDepsParamsOverrides = overrides;
    EmptyPackageHostCallDepsParams {}
}

/// Optional field overrides for [`build_package_host_call_deps_constructor_params`].
#[derive(Clone, Default)]
pub struct PackageHostCallDepsConstructorParamsOverrides {
    /// Optional replacement registered-member map (defaults to an empty `BTreeMap`).
    pub members: Option<PackageHostRegisteredMemberMap>,
}

/// Builds valid [`PackageHostCallDepsConstructorParams`].
#[must_use]
pub fn build_package_host_call_deps_constructor_params(
    overrides: PackageHostCallDepsConstructorParamsOverrides,
) -> PackageHostCallDepsConstructorParams {
    PackageHostCallDepsConstructorParams {
        members: overrides.members.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_package_host_call_deps`].
#[derive(Clone, Default)]
pub struct PackageHostCallDepsOverrides {
    /// Optional replacement registered-member map (defaults to an empty `BTreeMap`).
    pub members: Option<PackageHostRegisteredMemberMap>,
}

/// Builds a valid [`PackageHostCallDeps`] defaulting `members` to an empty `BTreeMap`.
#[must_use]
pub fn build_package_host_call_deps(
    overrides: PackageHostCallDepsOverrides,
) -> PackageHostCallDeps {
    let members = overrides.members.unwrap_or_default();
    members.into_values().fold(
        PackageHostCallDeps::from_empty(EmptyPackageHostCallDepsParams {}),
        |deps, member| deps.with_registered_member(SinglePackageHostMemberDepsParams { member }),
    )
}

/// Optional field overrides for [`build_package_host_call_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageHostCallParamsOverrides {
    /// Optional replacement member identifier.
    pub identifier: Option<PackageHostIdentifier>,
    /// Optional replacement stage plan parameters.
    pub plan_params: Option<PackageHostStagePlanParams>,
}

/// Builds valid [`PackageHostCallParams`].
#[must_use]
pub fn build_package_host_call_params(
    overrides: PackageHostCallParamsOverrides,
) -> PackageHostCallParams {
    PackageHostCallParams {
        identifier: overrides.identifier.unwrap_or(PackageHostIdentifier::Npm),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_package_host_stage_plan_params(PackageHostStagePlanParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_package_host_call_payload`].
#[derive(Debug, Default)]
pub struct PackageHostCallPayloadOverrides {
    /// Optional replacement stage idempotency key.
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement observation timestamp in Unix milliseconds.
    pub observed_at_unix_millis: Option<u64>,
    /// Optional replacement fresh boundary input product sum.
    pub input: Option<PackageHostInput>,
    /// Optional replacement single-use input map (defaults to empty `BTreeMap`).
    pub single_use_inputs: Option<PackageHostSingleUseInputMap>,
}

/// Builds a valid move-only [`PackageHostCallPayload`].
#[must_use]
pub fn build_package_host_call_payload(
    overrides: PackageHostCallPayloadOverrides,
) -> PackageHostCallPayload {
    PackageHostCallPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        observed_at_unix_millis: overrides
            .observed_at_unix_millis
            .unwrap_or(DEFAULT_OBSERVED_AT_UNIX_MILLIS),
        input: overrides
            .input
            .unwrap_or_else(|| PackageHostInput::ServeLoopbackRequest {
                loopback_request: build_loopback_registry_product(
                    LoopbackRegistryProductConstructorParamsOverrides::default(),
                ),
            }),
        single_use_inputs: overrides.single_use_inputs.unwrap_or_default(),
    }
}

/// Standalone function mock implementing [`super::CallPackageHostFn`] with identical signature, zero extra parameters, and zero call-recording state.
pub fn mock_call_package_host<'a>(
    _deps: &'a PackageHostCallDeps,
    params: PackageHostCallParams,
    _payload: PackageHostCallPayload,
) -> PackageHostCallFuture<'a> {
    let expected_forms = params.port_params().expected_output_forms();
    let output = match params.plan_params.operation_kind {
        PackageHostOperationKind::ServeLoopbackRequest => {
            PackageHostOutput::LoopbackRequestServed {
                loopback_response: build_loopback_registry_product(
                    LoopbackRegistryProductConstructorParamsOverrides {
                        form_descriptor: Some(expected_forms.loopback_response),
                        view: Some(LoopbackRegistryView::OutboundResponse(
                            LoopbackOutboundResponseView::ReadinessAck {
                                namespace: params.plan_params.namespace,
                                authority_scope: params.plan_params.authority_scope,
                            },
                        )),
                    },
                ),
            }
        }
        PackageHostOperationKind::ResolveClientEvidenceAlias => {
            let alias_key: PackageAliasKey =
                build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default());
            PackageHostOutput::ClientEvidenceAliasResolved {
                alias_resolution: build_client_evidence_alias_product(
                    ClientEvidenceAliasProductConstructorParamsOverrides {
                        form_descriptor: Some(expected_forms.alias_resolution),
                        view: Some(ClientEvidenceAliasView::ResolutionRecord(
                            AliasResolutionRecordView::AbsentFromLedger { alias_key },
                        )),
                    },
                ),
            }
        }
        PackageHostOperationKind::SynthesizePortablePackument => {
            PackageHostOutput::PortablePackumentSynthesized {
                assembled_packument: build_portable_packument_product(
                    PortablePackumentProductConstructorParamsOverrides {
                        form_descriptor: Some(expected_forms.assembled_packument),
                        view: Some(PortablePackumentView::AssembledPackument(
                            build_assembled_packument_view(Default::default()),
                        )),
                    },
                ),
            }
        }
    };
    Box::pin(async move { Ok(output) })
}
