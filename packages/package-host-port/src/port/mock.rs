//! Reusable `test-support` builders for [`super`] owned boundary structs.

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdConstructorParamsOverrides, DeploymentIdFormDescriptor,
    build_deployment_id,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512Root, CtMerkle512RootConstructorParamsOverrides,
    build_ct_merkle_512_root,
};

use crate::declaration::{
    LoopbackRegistryProductConstructorParamsOverrides, PackageHostInputFormBundle,
    PackageHostInputFormBundleOverrides, PackageHostInputSlot, PackageHostOutputFormBundle,
    PackageHostOutputFormBundleOverrides, PackageHostStagePlanParams,
    PackageHostStagePlanParamsOverrides, PackageNamespaceIdentifier,
    build_loopback_registry_product, build_package_host_input_form_bundle,
    build_package_host_output_form_bundle, build_package_host_stage_plan_params,
};

use super::interface::{
    AdmittedPackageHostInvocation, PackageHostInput, PackageHostPortFingerprintParams,
    PackageHostPortParams, PackageHostPortPayload, ValidatedPackageHostCommitmentPosture,
    VerifiedPackageHostAssetBinding,
};

const DEFAULT_FINGERPRINT_DIGEST_KEY: &[u8] = b"package-host-port-test-fingerprint-key-01";
const DEFAULT_FINGERPRINT_CONTEXT: &[u8] = b"package-host-port-test-context";

/// Optional field overrides for [`build_package_host_port_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackageHostPortParamsOverrides {
    /// Optional replacement fold-admitted stage plan parameters.
    pub plan_params: Option<PackageHostStagePlanParams>,
}

/// Builds a valid [`PackageHostPortParams`] instance.
#[must_use]
pub fn build_package_host_port_params(
    overrides: PackageHostPortParamsOverrides,
) -> PackageHostPortParams {
    PackageHostPortParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_package_host_stage_plan_params(PackageHostStagePlanParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_validated_package_host_commitment_posture`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ValidatedPackageHostCommitmentPostureOverrides {
    /// Optional replacement package namespace identifier.
    pub namespace: Option<PackageNamespaceIdentifier>,
    /// Optional replacement commitment scheme identifier.
    pub commitment_scheme: Option<CommitmentSchemeId>,
    /// Optional replacement deployment-ID form descriptor.
    pub deployment_id_form: Option<DeploymentIdFormDescriptor>,
}

/// Builds a valid [`ValidatedPackageHostCommitmentPosture`] instance.
#[must_use]
pub fn build_validated_package_host_commitment_posture(
    overrides: ValidatedPackageHostCommitmentPostureOverrides,
) -> ValidatedPackageHostCommitmentPosture {
    ValidatedPackageHostCommitmentPosture {
        namespace: overrides
            .namespace
            .unwrap_or(PackageNamespaceIdentifier::Npm),
        commitment_scheme: overrides
            .commitment_scheme
            .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1),
        deployment_id_form: overrides
            .deployment_id_form
            .unwrap_or(DeploymentIdFormDescriptor::CanonicalBytes64),
    }
}

/// Optional field overrides for [`build_package_host_port_fingerprint_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackageHostPortFingerprintParamsOverrides<'a> {
    /// Optional replacement `digest_key` byte slice.
    pub digest_key: Option<&'a [u8]>,
    /// Optional replacement `context` byte slice.
    pub context: Option<&'a [u8]>,
}

/// Builds a valid [`PackageHostPortFingerprintParams`] taking the handed `secret` borrow ahead of overrides.
#[must_use]
pub fn build_package_host_port_fingerprint_params<'a>(
    secret: Option<&'a SecretWrapper>,
    overrides: PackageHostPortFingerprintParamsOverrides<'a>,
) -> PackageHostPortFingerprintParams<'a> {
    PackageHostPortFingerprintParams {
        secret,
        digest_key: overrides
            .digest_key
            .unwrap_or(DEFAULT_FINGERPRINT_DIGEST_KEY),
        context: overrides.context.unwrap_or(DEFAULT_FINGERPRINT_CONTEXT),
    }
}

/// Optional field overrides for [`build_verified_package_host_asset_binding`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifiedPackageHostAssetBindingOverrides {
    /// Optional replacement Option C1 `CtMerkle512Root`.
    pub asset_root: Option<CtMerkle512Root>,
    /// Optional replacement canonical `DeploymentId`.
    pub deployment_id: Option<DeploymentId>,
}

/// Builds a valid [`VerifiedPackageHostAssetBinding`] instance.
#[must_use]
pub fn build_verified_package_host_asset_binding(
    overrides: VerifiedPackageHostAssetBindingOverrides,
) -> VerifiedPackageHostAssetBinding {
    VerifiedPackageHostAssetBinding {
        asset_root: overrides.asset_root.unwrap_or_else(|| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default())
        }),
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_package_host_port_payload`].
#[derive(Debug, Default)]
pub struct PackageHostPortPayloadOverrides {
    /// Optional replacement stage idempotency key (defaults to a valid execution-scoped key).
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement boundary input product sum (defaults to `ServeLoopbackRequest`).
    pub input: Option<PackageHostInput>,
    /// Optional replacement single-use input map (defaults to an empty `BTreeMap`).
    pub single_use_inputs: Option<BTreeMap<PackageHostInputSlot, SingleUseWrapper>>,
}

/// Builds a valid move-only [`PackageHostPortPayload`] instance.
#[must_use]
pub fn build_package_host_port_payload(
    overrides: PackageHostPortPayloadOverrides,
) -> PackageHostPortPayload {
    PackageHostPortPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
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

/// Optional field overrides for [`build_admitted_package_host_invocation`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdmittedPackageHostInvocationOverrides {
    /// Optional replacement narrowed execution-scoped idempotency key.
    pub execution_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement projected input-slot form descriptor bundle.
    pub input_forms: Option<PackageHostInputFormBundle>,
    /// Optional replacement expected output-slot form descriptor bundle.
    pub expected_output_forms: Option<PackageHostOutputFormBundle>,
    /// Optional replacement admitted boundary input sum.
    pub input: Option<PackageHostInput>,
}

/// Builds a valid [`AdmittedPackageHostInvocation`] instance.
#[must_use]
pub fn build_admitted_package_host_invocation(
    overrides: AdmittedPackageHostInvocationOverrides,
) -> AdmittedPackageHostInvocation {
    AdmittedPackageHostInvocation {
        execution_key: overrides.execution_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        input_forms: overrides.input_forms.unwrap_or_else(|| {
            build_package_host_input_form_bundle(PackageHostInputFormBundleOverrides::default())
        }),
        expected_output_forms: overrides.expected_output_forms.unwrap_or_else(|| {
            build_package_host_output_form_bundle(PackageHostOutputFormBundleOverrides::default())
        }),
        input: overrides
            .input
            .unwrap_or_else(|| PackageHostInput::ServeLoopbackRequest {
                loopback_request: build_loopback_registry_product(
                    LoopbackRegistryProductConstructorParamsOverrides::default(),
                ),
            }),
    }
}
