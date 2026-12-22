//! Reusable `test-support` `Option`-override builders and production-typed function mock for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    KeyedDigest, SecretFormDescriptor, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
use protocol_products::deployment_identity::{
    PrincipalId, PrincipalIdConstructorParamsOverrides, build_principal_id,
};
use protocol_products::merkle_commitment::{
    CtMerkle512Root, CtMerkle512RootConstructorParamsOverrides, MERKLE_ROOT_BYTE_LENGTH,
    build_ct_merkle_512_root,
};

use crate::call::{
    PublisherProofCallDeps, PublisherProofCallDepsOverrides, build_publisher_proof_call_deps,
};
use crate::declaration::{
    PublisherProofEvidenceConstructorParamsOverrides, PublisherProofEvidenceFormDescriptor,
    PublisherProofEvidenceProduct, PublisherProofIdentifier, PublisherProofMemberDeclaration,
    PublisherProofMemberDeclarationConstructorParamsOverrides, PublisherProofPlanParams,
    PublisherProofPlanParamsConstructorParamsOverrides, PublisherProofPurpose,
    SigstoreTransparencyPolicy, build_publisher_proof_evidence_product,
    build_publisher_proof_evidence_product_from_secret, build_publisher_proof_member_declaration,
    build_publisher_proof_plan_params,
};

use super::interface::{
    InMemoryPublisherProofPortSubstitute, PublisherProofClaimSetOverride,
    PublisherProofClaimSetOverrideParams, PublisherProofPackageKey,
    PublisherProofPortRefusalScenario, PublisherProofPrincipalAuthorityKey,
    PublisherProofRecordedInvocation, PublisherProofSubstituteConstructorParams,
    PublisherProofSubstituteInitialState, PublisherProofSubstituteOutcomeKind,
    PublisherProofSubstituteServiceMode, PublisherProofSubstituteSnapshot,
};
use super::interface_contract::{
    PublisherProofOuterEdgePortRegistry, PublisherProofPortContractDeps,
    PublisherProofPortContractFuture, PublisherProofPortContractParams,
    PublisherProofPortContractPayload, PublisherProofPortContractRefusalCase,
    PublisherProofPortContractSuccessReturn, PublisherProofPortContractValidCase,
    RunPublisherProofPortContractFn,
};

const DEFAULT_PACKAGE_NAMESPACE: &str = "npm";
const DEFAULT_PACKAGE_NAME: &str = "@chaintorrent/publisher-pkg";
const DEFAULT_CLAIM_SET_ROOT_BYTE: u8 = 0x51_u8;
const DEFAULT_ESCROW_COVERED_VERSIONS: u32 = 3_u32;

/// Optional field overrides for [`build_publisher_proof_package_key`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherProofPackageKeyOverrides {
    /// Optional replacement canonical lowercase package namespace.
    pub package_namespace: Option<String>,
    /// Optional replacement canonical package name.
    pub package_name: Option<String>,
}

/// Builds a valid [`PublisherProofPackageKey`].
#[must_use]
pub fn build_publisher_proof_package_key(
    overrides: PublisherProofPackageKeyOverrides,
) -> PublisherProofPackageKey {
    PublisherProofPackageKey {
        package_namespace: overrides
            .package_namespace
            .unwrap_or_else(|| DEFAULT_PACKAGE_NAMESPACE.to_owned()),
        package_name: overrides
            .package_name
            .unwrap_or_else(|| DEFAULT_PACKAGE_NAME.to_owned()),
    }
}

/// Optional field overrides for [`build_publisher_proof_principal_authority_key`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherProofPrincipalAuthorityKeyOverrides {
    /// Optional replacement target package key.
    pub package: Option<PublisherProofPackageKey>,
    /// Optional replacement claimant principal identifier.
    pub claimant_principal: Option<PrincipalId>,
}

/// Builds a valid [`PublisherProofPrincipalAuthorityKey`].
#[must_use]
pub fn build_publisher_proof_principal_authority_key(
    overrides: PublisherProofPrincipalAuthorityKeyOverrides,
) -> PublisherProofPrincipalAuthorityKey {
    PublisherProofPrincipalAuthorityKey {
        package: overrides.package.unwrap_or_else(|| {
            build_publisher_proof_package_key(PublisherProofPackageKeyOverrides::default())
        }),
        claimant_principal: overrides.claimant_principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_publisher_proof_claim_set_override`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherProofClaimSetOverrideOverrides {
    /// Optional replacement `CT-MERKLE-512-4K-V1` claim-set root.
    pub claim_set_root: Option<CtMerkle512Root>,
    /// Optional replacement escrow covered version count.
    pub escrow_covered_version_count: Option<u32>,
}

/// Builds a valid [`PublisherProofClaimSetOverride`].
#[must_use]
pub fn build_publisher_proof_claim_set_override(
    overrides: PublisherProofClaimSetOverrideOverrides,
) -> PublisherProofClaimSetOverride {
    PublisherProofClaimSetOverride {
        claim_set_root: overrides.claim_set_root.unwrap_or_else(|| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
                bytes: Some([DEFAULT_CLAIM_SET_ROOT_BYTE; MERKLE_ROOT_BYTE_LENGTH]),
            })
        }),
        escrow_covered_version_count: overrides
            .escrow_covered_version_count
            .unwrap_or(DEFAULT_ESCROW_COVERED_VERSIONS),
    }
}

/// Optional field overrides for [`build_publisher_proof_claim_set_override_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherProofClaimSetOverrideParamsOverrides {
    /// Optional replacement target package key.
    pub package: Option<PublisherProofPackageKey>,
    /// Optional replacement `CT-MERKLE-512-4K-V1` claim-set root.
    pub claim_set_root: Option<CtMerkle512Root>,
    /// Optional replacement escrow covered version count.
    pub escrow_covered_version_count: Option<u32>,
}

/// Builds valid [`PublisherProofClaimSetOverrideParams`].
#[must_use]
pub fn build_publisher_proof_claim_set_override_params(
    overrides: PublisherProofClaimSetOverrideParamsOverrides,
) -> PublisherProofClaimSetOverrideParams {
    PublisherProofClaimSetOverrideParams {
        package: overrides.package.unwrap_or_else(|| {
            build_publisher_proof_package_key(PublisherProofPackageKeyOverrides::default())
        }),
        claim_set_root: overrides.claim_set_root.unwrap_or_else(|| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
                bytes: Some([DEFAULT_CLAIM_SET_ROOT_BYTE; MERKLE_ROOT_BYTE_LENGTH]),
            })
        }),
        escrow_covered_version_count: overrides
            .escrow_covered_version_count
            .unwrap_or(DEFAULT_ESCROW_COVERED_VERSIONS),
    }
}

/// Optional field overrides for [`build_publisher_proof_substitute_initial_state`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PublisherProofSubstituteInitialStateOverrides {
    /// Optional replacement initial service mode.
    pub service_mode: Option<PublisherProofSubstituteServiceMode>,
    /// Optional replacement revoked OAuth token fingerprint set.
    pub revoked_oauth_token_digests: Option<BTreeSet<KeyedDigest>>,
    /// Optional replacement revoked repository URI set.
    pub revoked_repository_uris: Option<BTreeSet<String>>,
    /// Optional replacement revoked Sigstore bundle digest set.
    pub revoked_sigstore_bundle_digests: Option<BTreeSet<CtMerkle512Root>>,
    /// Optional replacement revoked package set.
    pub revoked_packages: Option<BTreeSet<PublisherProofPackageKey>>,
    /// Optional replacement revoked principal-authority binding set.
    pub revoked_principal_authorities: Option<BTreeSet<PublisherProofPrincipalAuthorityKey>>,
    /// Optional replacement revoked claimant principal set.
    pub revoked_principals: Option<BTreeSet<PrincipalId>>,
    /// Optional replacement upstream provenance-available package set.
    pub provenance_available_packages: Option<BTreeSet<PublisherProofPackageKey>>,
    /// Optional replacement per-package claim-set override map.
    pub package_claim_set_overrides:
        Option<BTreeMap<PublisherProofPackageKey, PublisherProofClaimSetOverride>>,
    /// Optional replacement fixed verification Unix timestamp override.
    pub fixed_verified_at_unix_seconds: Option<Option<u64>>,
    /// Optional replacement verdict validity window override.
    pub verdict_validity_window_seconds: Option<Option<u64>>,
}

/// Builds a healthy, empty [`PublisherProofSubstituteInitialState`].
#[must_use]
pub fn build_publisher_proof_substitute_initial_state(
    overrides: PublisherProofSubstituteInitialStateOverrides,
) -> PublisherProofSubstituteInitialState {
    PublisherProofSubstituteInitialState {
        service_mode: overrides
            .service_mode
            .unwrap_or(PublisherProofSubstituteServiceMode::Healthy),
        revoked_oauth_token_digests: overrides.revoked_oauth_token_digests.unwrap_or_default(),
        revoked_repository_uris: overrides.revoked_repository_uris.unwrap_or_default(),
        revoked_sigstore_bundle_digests: overrides
            .revoked_sigstore_bundle_digests
            .unwrap_or_default(),
        revoked_packages: overrides.revoked_packages.unwrap_or_default(),
        revoked_principal_authorities: overrides.revoked_principal_authorities.unwrap_or_default(),
        revoked_principals: overrides.revoked_principals.unwrap_or_default(),
        provenance_available_packages: overrides.provenance_available_packages.unwrap_or_default(),
        package_claim_set_overrides: overrides.package_claim_set_overrides.unwrap_or_default(),
        fixed_verified_at_unix_seconds: overrides.fixed_verified_at_unix_seconds.unwrap_or(None),
        verdict_validity_window_seconds: overrides.verdict_validity_window_seconds.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_publisher_proof_substitute_constructor_params`] and [`build_in_memory_publisher_proof_port_substitute`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PublisherProofSubstituteConstructorParamsOverrides {
    /// Optional replacement validated member declaration.
    pub declaration: Option<PublisherProofMemberDeclaration>,
    /// Optional replacement explicit initial substitute state.
    pub initial_state: Option<PublisherProofSubstituteInitialState>,
}

/// Builds valid [`PublisherProofSubstituteConstructorParams`].
#[must_use]
pub fn build_publisher_proof_substitute_constructor_params(
    overrides: PublisherProofSubstituteConstructorParamsOverrides,
) -> PublisherProofSubstituteConstructorParams {
    PublisherProofSubstituteConstructorParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_publisher_proof_member_declaration(
                PublisherProofMemberDeclarationConstructorParamsOverrides::default(),
            )
        }),
        initial_state: overrides.initial_state.unwrap_or_else(|| {
            build_publisher_proof_substitute_initial_state(
                PublisherProofSubstituteInitialStateOverrides::default(),
            )
        }),
    }
}

/// Builds a validated [`InMemoryPublisherProofPortSubstitute`] via [`InMemoryPublisherProofPortSubstitute::try_new`].
#[must_use]
pub fn build_in_memory_publisher_proof_port_substitute(
    overrides: PublisherProofSubstituteConstructorParamsOverrides,
) -> InMemoryPublisherProofPortSubstitute {
    InMemoryPublisherProofPortSubstitute::try_new(
        build_publisher_proof_substitute_constructor_params(overrides),
    )
    .expect("built PublisherProofSubstituteConstructorParams satisfy substitute invariants")
}

/// Optional field overrides for [`build_publisher_proof_recorded_invocation`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherProofRecordedInvocationOverrides {
    /// Optional replacement execution-scoped idempotency key.
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement closed evidence form descriptor.
    pub evidence_form: Option<PublisherProofEvidenceFormDescriptor>,
    /// Optional replacement verification purpose.
    pub proof_purpose: Option<PublisherProofPurpose>,
    /// Optional replacement deployment authority posture.
    pub authority_posture: Option<DeploymentAuthorityPosture>,
    /// Optional replacement invocation outcome classification.
    pub outcome_kind: Option<PublisherProofSubstituteOutcomeKind>,
}

/// Builds a valid [`PublisherProofRecordedInvocation`].
#[must_use]
pub fn build_publisher_proof_recorded_invocation(
    overrides: PublisherProofRecordedInvocationOverrides,
) -> PublisherProofRecordedInvocation {
    let proof_purpose = overrides
        .proof_purpose
        .unwrap_or(PublisherProofPurpose::ExplicitPublishing);
    let authority_posture = overrides
        .authority_posture
        .unwrap_or_else(|| proof_purpose.required_authority_posture());
    PublisherProofRecordedInvocation {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        evidence_form: overrides
            .evidence_form
            .unwrap_or(PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
            purpose: proof_purpose,
            principal_form:
                protocol_products::deployment_identity::PrincipalIdFormDescriptor::ProtocolBytes64,
            transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
        }),
        proof_purpose,
        authority_posture,
        outcome_kind: overrides
            .outcome_kind
            .unwrap_or(PublisherProofSubstituteOutcomeKind::Verified),
    }
}

/// Optional field overrides for [`build_publisher_proof_substitute_snapshot`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PublisherProofSubstituteSnapshotOverrides {
    /// Optional replacement member identifier.
    pub identifier: Option<PublisherProofIdentifier>,
    /// Optional replacement active service mode.
    pub service_mode: Option<PublisherProofSubstituteServiceMode>,
    /// Optional replacement revoked OAuth token fingerprints.
    pub revoked_oauth_token_digests: Option<BTreeSet<KeyedDigest>>,
    /// Optional replacement revoked repository URIs.
    pub revoked_repository_uris: Option<BTreeSet<String>>,
    /// Optional replacement revoked Sigstore bundle digests.
    pub revoked_sigstore_bundle_digests: Option<BTreeSet<CtMerkle512Root>>,
    /// Optional replacement revoked packages.
    pub revoked_packages: Option<BTreeSet<PublisherProofPackageKey>>,
    /// Optional replacement revoked principal authorities.
    pub revoked_principal_authorities: Option<BTreeSet<PublisherProofPrincipalAuthorityKey>>,
    /// Optional replacement revoked principals.
    pub revoked_principals: Option<BTreeSet<PrincipalId>>,
    /// Optional replacement provenance-available packages.
    pub provenance_available_packages: Option<BTreeSet<PublisherProofPackageKey>>,
    /// Optional replacement claim-set overrides.
    pub package_claim_set_overrides:
        Option<BTreeMap<PublisherProofPackageKey, PublisherProofClaimSetOverride>>,
    /// Optional replacement fixed verification timestamp override.
    pub fixed_verified_at_unix_seconds: Option<Option<u64>>,
    /// Optional replacement validity window override.
    pub verdict_validity_window_seconds: Option<Option<u64>>,
    /// Optional replacement recorded invocation history.
    pub recorded_invocations: Option<Vec<PublisherProofRecordedInvocation>>,
    /// Optional replacement total invocation counter.
    pub total_invocations: Option<u64>,
}

/// Builds a valid [`PublisherProofSubstituteSnapshot`].
#[must_use]
pub fn build_publisher_proof_substitute_snapshot(
    overrides: PublisherProofSubstituteSnapshotOverrides,
) -> PublisherProofSubstituteSnapshot {
    PublisherProofSubstituteSnapshot {
        identifier: overrides
            .identifier
            .unwrap_or(PublisherProofIdentifier::Provenance),
        service_mode: overrides
            .service_mode
            .unwrap_or(PublisherProofSubstituteServiceMode::Healthy),
        revoked_oauth_token_digests: overrides.revoked_oauth_token_digests.unwrap_or_default(),
        revoked_repository_uris: overrides.revoked_repository_uris.unwrap_or_default(),
        revoked_sigstore_bundle_digests: overrides
            .revoked_sigstore_bundle_digests
            .unwrap_or_default(),
        revoked_packages: overrides.revoked_packages.unwrap_or_default(),
        revoked_principal_authorities: overrides.revoked_principal_authorities.unwrap_or_default(),
        revoked_principals: overrides.revoked_principals.unwrap_or_default(),
        provenance_available_packages: overrides.provenance_available_packages.unwrap_or_default(),
        package_claim_set_overrides: overrides.package_claim_set_overrides.unwrap_or_default(),
        fixed_verified_at_unix_seconds: overrides.fixed_verified_at_unix_seconds.unwrap_or(None),
        verdict_validity_window_seconds: overrides.verdict_validity_window_seconds.unwrap_or(None),
        recorded_invocations: overrides.recorded_invocations.unwrap_or_default(),
        total_invocations: overrides.total_invocations.unwrap_or(0),
    }
}

/// Optional field overrides for [`build_publisher_proof_port_contract_deps`].
#[derive(Clone, Default)]
pub struct PublisherProofPortContractDepsOverrides {
    /// Optional replacement family call collaborator registry.
    pub call_deps: Option<PublisherProofCallDeps>,
    /// Optional replacement outer-edge refusal port registry.
    pub outer_edge_refusal_ports: Option<PublisherProofOuterEdgePortRegistry>,
}

impl std::fmt::Debug for PublisherProofPortContractDepsOverrides {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let port_keys: Option<Vec<_>> = self
            .outer_edge_refusal_ports
            .as_ref()
            .map(|ports| ports.keys().copied().collect());
        f.debug_struct("PublisherProofPortContractDepsOverrides")
            .field("call_deps", &self.call_deps)
            .field("outer_edge_refusal_ports", &port_keys)
            .finish()
    }
}

/// Builds [`PublisherProofPortContractDeps`] defaulting `call_deps` and `outer_edge_refusal_ports` to empty ordered registries.
#[must_use]
pub fn build_publisher_proof_port_contract_deps(
    overrides: PublisherProofPortContractDepsOverrides,
) -> PublisherProofPortContractDeps {
    PublisherProofPortContractDeps {
        call_deps: overrides.call_deps.unwrap_or_else(|| {
            build_publisher_proof_call_deps(PublisherProofCallDepsOverrides::default())
        }),
        outer_edge_refusal_ports: overrides.outer_edge_refusal_ports.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_publisher_proof_port_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherProofPortContractParamsOverrides {
    /// Optional replacement target [`PublisherProofIdentifier`].
    pub identifier: Option<PublisherProofIdentifier>,
}

/// Builds valid [`PublisherProofPortContractParams`].
#[must_use]
pub fn build_publisher_proof_port_contract_params(
    overrides: PublisherProofPortContractParamsOverrides,
) -> PublisherProofPortContractParams {
    PublisherProofPortContractParams {
        identifier: overrides
            .identifier
            .unwrap_or(PublisherProofIdentifier::Provenance),
    }
}

/// Optional field overrides for [`build_publisher_proof_port_contract_valid_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PublisherProofPortContractValidCaseOverrides {
    /// Optional replacement stage plan parameters.
    pub plan_params: Option<PublisherProofPlanParams>,
    /// Optional replacement valid evidence product.
    pub evidence: Option<PublisherProofEvidenceProduct>,
    /// Optional replacement minimum expected covered version count.
    pub expected_min_covered_versions: Option<u32>,
}

/// Builds a self-consistent [`PublisherProofPortContractValidCase`].
#[must_use]
pub fn build_publisher_proof_port_contract_valid_case(
    overrides: PublisherProofPortContractValidCaseOverrides,
) -> PublisherProofPortContractValidCase {
    let plan_params = overrides.plan_params.unwrap_or_else(|| {
        build_publisher_proof_plan_params(
            PublisherProofPlanParamsConstructorParamsOverrides::default(),
        )
    });
    let evidence = overrides.evidence.unwrap_or_else(|| {
        build_publisher_proof_evidence_product(PublisherProofEvidenceConstructorParamsOverrides {
            form_descriptor: Some(PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
                purpose: plan_params.proof_purpose(),
                principal_form: plan_params.principal_form(),
                transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
            }),
            view: None,
        })
    });
    PublisherProofPortContractValidCase {
        plan_params,
        evidence,
        expected_min_covered_versions: overrides.expected_min_covered_versions.unwrap_or(1),
    }
}

/// Optional field overrides for [`build_publisher_proof_port_contract_refusal_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PublisherProofPortContractRefusalCaseOverrides {
    /// Optional replacement refusal fixture category.
    pub scenario: Option<PublisherProofPortRefusalScenario>,
    /// Optional replacement stage plan parameters.
    pub plan_params: Option<PublisherProofPlanParams>,
    /// Optional replacement revoked, forged, or malformed evidence product.
    pub evidence: Option<PublisherProofEvidenceProduct>,
}

/// Builds a [`PublisherProofPortContractRefusalCase`] defaulting to `MalformedEncoding` with a corrupted frame.
#[must_use]
pub fn build_publisher_proof_port_contract_refusal_case(
    overrides: PublisherProofPortContractRefusalCaseOverrides,
) -> PublisherProofPortContractRefusalCase {
    let plan_params = overrides.plan_params.unwrap_or_else(|| {
        build_publisher_proof_plan_params(
            PublisherProofPlanParamsConstructorParamsOverrides::default(),
        )
    });
    let evidence = overrides.evidence.unwrap_or_else(|| {
        let form = PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
            purpose: plan_params.proof_purpose(),
            principal_form: plan_params.principal_form(),
            transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
        };
        let malformed_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
                declared_byte_length: 8,
            }),
            secret_bytes: Some(vec![0xFF_u8; 8]),
        });
        build_publisher_proof_evidence_product_from_secret(form, malformed_secret)
    });
    PublisherProofPortContractRefusalCase {
        scenario: overrides
            .scenario
            .unwrap_or(PublisherProofPortRefusalScenario::MalformedEncoding),
        plan_params,
        evidence,
    }
}

/// Optional field overrides for [`build_publisher_proof_port_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PublisherProofPortContractPayloadOverrides {
    /// Optional replacement execution-scoped idempotency key.
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement valid evidence case list.
    pub valid_cases: Option<Vec<PublisherProofPortContractValidCase>>,
    /// Optional replacement revoked or invalid refusal case list.
    pub revoked_or_invalid_cases: Option<Vec<PublisherProofPortContractRefusalCase>>,
}

/// Builds a valid non-empty [`PublisherProofPortContractPayload`].
#[must_use]
pub fn build_publisher_proof_port_contract_payload(
    overrides: PublisherProofPortContractPayloadOverrides,
) -> PublisherProofPortContractPayload {
    PublisherProofPortContractPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        valid_cases: overrides.valid_cases.unwrap_or_else(|| {
            vec![build_publisher_proof_port_contract_valid_case(
                PublisherProofPortContractValidCaseOverrides::default(),
            )]
        }),
        revoked_or_invalid_cases: overrides.revoked_or_invalid_cases.unwrap_or_else(|| {
            vec![build_publisher_proof_port_contract_refusal_case(
                PublisherProofPortContractRefusalCaseOverrides::default(),
            )]
        }),
    }
}

/// Optional field overrides for [`build_publisher_proof_port_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherProofPortContractSuccessReturnOverrides {
    /// Optional replacement verified target member identifier.
    pub identifier: Option<PublisherProofIdentifier>,
    /// Optional replacement verified valid case count.
    pub valid_cases_verified: Option<usize>,
    /// Optional replacement verified refusal case count.
    pub refusal_cases_verified: Option<usize>,
    /// Optional replacement verified outer-edge scenario count.
    pub outer_edge_scenarios_verified: Option<usize>,
}

/// Builds a valid [`PublisherProofPortContractSuccessReturn`].
#[must_use]
pub fn build_publisher_proof_port_contract_success_return(
    overrides: PublisherProofPortContractSuccessReturnOverrides,
) -> PublisherProofPortContractSuccessReturn {
    PublisherProofPortContractSuccessReturn {
        identifier: overrides
            .identifier
            .unwrap_or(PublisherProofIdentifier::Provenance),
        valid_cases_verified: overrides.valid_cases_verified.unwrap_or(1),
        refusal_cases_verified: overrides.refusal_cases_verified.unwrap_or(1),
        outer_edge_scenarios_verified: overrides.outer_edge_scenarios_verified.unwrap_or(3),
    }
}

/// Production-typed function mock matching [`RunPublisherProofPortContractFn`] identically with zero extra parameters.
pub fn mock_run_publisher_proof_port_contract<'a>(
    _deps: &'a PublisherProofPortContractDeps,
    params: PublisherProofPortContractParams,
    payload: PublisherProofPortContractPayload,
) -> PublisherProofPortContractFuture<'a> {
    let valid_cases_verified = payload.valid_cases.len();
    let refusal_cases_verified = payload.revoked_or_invalid_cases.len();
    Box::pin(async move {
        Ok(build_publisher_proof_port_contract_success_return(
            PublisherProofPortContractSuccessReturnOverrides {
                identifier: Some(params.identifier),
                valid_cases_verified: Some(valid_cases_verified),
                refusal_cases_verified: Some(refusal_cases_verified),
                outer_edge_scenarios_verified: Some(3),
            },
        ))
    })
}

const _: RunPublisherProofPortContractFn = mock_run_publisher_proof_port_contract;
