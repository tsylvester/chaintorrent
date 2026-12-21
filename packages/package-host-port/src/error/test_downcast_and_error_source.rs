//! Unit tests covering opaque member-source downcasting and `std::error::Error::source` chaining on [`PackageHostError`].

use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretWrapperError;
use protocol_products::deployment_identity::{DeploymentIdFormDescriptor, build_deployment_id};
use protocol_products::merkle_commitment::{CommitmentSchemeId, build_ct_merkle_512_root};

use crate::declaration::{
    AliasEvidencePolicy, PackageHostAuthorityScope, PackageHostDeclarationError,
    PackageHostIdentifier, PackageHostInputSlot, PackageNamespaceIdentifier,
    UpstreamRegistryAvailability, build_competing_asset_roots, build_package_alias_key,
    build_package_name, build_pre_parse_request_ceiling,
};

use super::interface::{
    PackageHostAuthorityViolation, PackageHostError, PackageHostSlot,
    PackumentSynthesisFailureReason, PreEffectPackageHostRefusalDetail,
    SamplePackageHostMemberError,
};
use super::mock::{
    PostCustodyMemberErrorParamsOverrides, PreEffectMemberErrorParamsOverrides,
    PreEffectRefusalErrorParamsOverrides, SamplePackageHostMemberErrorOverrides,
    build_package_host_error, build_post_custody_member_package_host_error,
    build_pre_effect_member_package_host_error, build_replayed_failure_package_host_error,
    build_sample_package_host_member_error,
};

/// Covers: XA-04@v2, PR-01, BRANCH-DOWNCAST-MEMBER-SOURCE-MATCH
/// Contract: downcast_member_source::<E> borrows Some(&E) when MemberSource wraps an exact member error of type E.
/// Arrange: a MemberSource PackageHostError wrapping SamplePackageHostMemberError.
/// Act: call downcast_member_source::<SamplePackageHostMemberError>().
/// Assert: returns Some borrowing the exact expected SamplePackageHostMemberError.
#[test]
fn downcast_member_source_returns_some_on_exact_type_match() {
    // Arrange
    let expected = build_sample_package_host_member_error(SamplePackageHostMemberErrorOverrides {
        label: Some("exact_downcast_label".to_owned()),
    });
    let err = build_pre_effect_member_package_host_error(PreEffectMemberErrorParamsOverrides {
        source: Some(Box::new(expected.clone())),
        ..Default::default()
    });

    // Act
    let recovered = err.downcast_member_source::<SamplePackageHostMemberError>();

    // Assert
    assert_eq!(recovered, Some(&expected));
} // downcast_member_source_returns_some_on_exact_type_match

/// Covers: XA-04@v2, BRANCH-DOWNCAST-MEMBER-SOURCE-MISMATCH-OR-REFUSAL
/// Contract: downcast_member_source::<E> returns None when MemberSource wraps a different error type or when the error carries RefusalDetail.
/// Arrange: a MemberSource PackageHostError wrapping SamplePackageHostMemberError and a RefusalDetail PackageHostError.
/// Act: downcast the member error to PackageHostDeclarationError and downcast the refusal error to SamplePackageHostMemberError.
/// Assert: both calls return None.
#[test]
fn downcast_member_source_returns_none_on_type_mismatch_or_refusal_detail() {
    // Arrange
    let member_err = build_pre_effect_member_package_host_error(Default::default());
    let refusal_err = build_package_host_error(Default::default());

    // Act
    let wrong_type = member_err.downcast_member_source::<PackageHostDeclarationError>();
    let on_refusal = refusal_err.downcast_member_source::<SamplePackageHostMemberError>();

    // Assert
    assert_eq!(wrong_type, None);
    assert_eq!(on_refusal, None);
} // downcast_member_source_returns_none_on_type_mismatch_or_refusal_detail

/// Covers: XA-04@v2, PR-01, BRANCH-ERROR-TRAIT-SOURCE-MEMBER
/// Contract: std::error::Error::source(&self) returns Some(&(dyn Error + 'static)) pointing to the intact member error on MemberSource.
/// Arrange: a MemberSource PackageHostError wrapping SamplePackageHostMemberError.
/// Act: call Error::source(&err) and downcast the returned trait object to SamplePackageHostMemberError.
/// Assert: Error::source returns Some and downcasts to the exact expected SamplePackageHostMemberError.
#[test]
fn error_trait_source_exposes_intact_member_error() {
    // Arrange
    let expected = build_sample_package_host_member_error(SamplePackageHostMemberErrorOverrides {
        label: Some("error_source_chain_member".to_owned()),
    });
    let err = build_post_custody_member_package_host_error(PostCustodyMemberErrorParamsOverrides {
        source: Some(Box::new(expected.clone())),
        ..Default::default()
    });

    // Act
    let trait_source = Error::source(&err);
    let downcast = trait_source.and_then(|s| s.downcast_ref::<SamplePackageHostMemberError>());

    // Assert
    assert!(trait_source.is_some());
    assert_eq!(downcast, Some(&expected));
} // error_trait_source_exposes_intact_member_error

/// Covers: XA-01, PR-01, BRANCH-ERROR-TRAIT-SOURCE-DECLARATION
/// Contract: std::error::Error::source(&self) borrows PackageHostDeclarationError on RefusalDetail(Declaration(_)) and preserves its nested source chain.
/// Arrange: a PackageHostError carrying Declaration(PackageHostDeclarationError::SecretWrapper(SecretWrapperError::EmptyDigestKey)).
/// Act: inspect Error::source(&err) and follow its nested Error::source() chain.
/// Assert: the first source downcasts to PackageHostDeclarationError::SecretWrapper and its inner source downcasts to SecretWrapperError::EmptyDigestKey.
#[test]
fn error_trait_source_preserves_declaration_error_and_nested_source_chain() {
    // Arrange
    let inner_secret_err = SecretWrapperError::EmptyDigestKey;
    let decl_err = PackageHostDeclarationError::SecretWrapper(inner_secret_err);
    let err = build_package_host_error(PreEffectRefusalErrorParamsOverrides {
        detail: Some(PreEffectPackageHostRefusalDetail::Declaration(
            decl_err.clone(),
        )),
        ..Default::default()
    });

    // Act
    let first_source = Error::source(&err);
    let downcast_decl = first_source.and_then(|s| s.downcast_ref::<PackageHostDeclarationError>());
    let nested_source = first_source.and_then(Error::source);
    let downcast_secret = nested_source.and_then(|s| s.downcast_ref::<SecretWrapperError>());

    // Assert
    assert_eq!(downcast_decl, Some(&decl_err));
    assert_eq!(downcast_secret, Some(&inner_secret_err));
} // error_trait_source_preserves_declaration_error_and_nested_source_chain

/// Covers: XA-01, XA-02, PR-02, PR-09, BRANCH-ERROR-TRAIT-SOURCE-NONE
/// Contract: std::error::Error::source(&self) returns None on every PackageHostRefusalDetail variant other than Declaration.
/// Arrange: all 12 non-Declaration pre-effect refusal details plus ReplayedFailure.
/// Act: evaluate Error::source(&err) on each constructed PackageHostError.
/// Assert: every non-Declaration refusal returns None from Error::source.
#[test]
fn error_trait_source_returns_none_for_non_declaration_refusals() {
    // Arrange
    let non_declaration_pre_details = [
        PreEffectPackageHostRefusalDetail::ReceiptFormRefusal {
            expected_slot: PackageHostSlot::Input(PackageHostInputSlot::LoopbackInboundRequest),
        },
        PreEffectPackageHostRefusalDetail::UnselectedIdentifier {
            identifier: PackageHostIdentifier::Npm,
        },
        PreEffectPackageHostRefusalDetail::LiveLeaseConflict,
        PreEffectPackageHostRefusalDetail::KeyPayloadMismatch,
        PreEffectPackageHostRefusalDetail::AlreadyClaimedSingleUseOutput,
        PreEffectPackageHostRefusalDetail::PreParseRequestSizeBounds {
            actual_bytes: 70_000,
            ceiling: build_pre_parse_request_ceiling(Default::default()),
        },
        PreEffectPackageHostRefusalDetail::LeastAuthorityViolation {
            scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
            violation: PackageHostAuthorityViolation::WriteVerbOnReadOnlyEndpoint,
        },
        PreEffectPackageHostRefusalDetail::UnsupportedCommitmentOrDeploymentForm {
            namespace: PackageNamespaceIdentifier::Npm,
            commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
        PreEffectPackageHostRefusalDetail::CompetingAliasRoots {
            alias_key: build_package_alias_key(Default::default()),
            evidence_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
            competing_roots: build_competing_asset_roots(Default::default()),
        },
        PreEffectPackageHostRefusalDetail::UnregisteredPackageAlias {
            alias_key: build_package_alias_key(Default::default()),
        },
        PreEffectPackageHostRefusalDetail::VerifiedTarballRootMismatch {
            alias_key: build_package_alias_key(Default::default()),
            expected_root: build_ct_merkle_512_root(Default::default()),
            deployment_id: build_deployment_id(Default::default()),
        },
        PreEffectPackageHostRefusalDetail::PackumentSynthesis {
            package_name: build_package_name(Default::default()),
            upstream_availability: UpstreamRegistryAvailability::Outage,
            reason: PackumentSynthesisFailureReason::NoDecryptableVersions,
        },
    ];
    let mut errors: Vec<PackageHostError> = non_declaration_pre_details
        .into_iter()
        .map(|detail| {
            build_package_host_error(PreEffectRefusalErrorParamsOverrides {
                detail: Some(detail),
                ..Default::default()
            })
        })
        .collect();
    errors.push(build_replayed_failure_package_host_error(Default::default()));

    // Act
    let has_any_source: Vec<bool> = errors
        .iter()
        .map(|err| Error::source(err).is_some())
        .collect();

    // Assert
    assert_eq!(has_any_source, vec![false; 13]);
} // error_trait_source_returns_none_for_non_declaration_refusals
