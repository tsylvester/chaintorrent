//! Unit tests covering all four `PackageHostError` constructor paths, cause inspection, opaque member downcasting, and `std::error::Error::source` chaining.

use std::collections::BTreeMap;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::build_observed_settlement_outcome;
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::{
    build_public_single_use_wrapper, build_single_use_wrapper,
};
use protocol_products::deployment_identity::{DeploymentIdFormDescriptor, build_deployment_id};
use protocol_products::merkle_commitment::{CommitmentSchemeId, build_ct_merkle_512_root};

use crate::declaration::{
    AliasEvidencePolicy, PackageHostAuthorityScope, PackageHostDeclarationError,
    PackageHostIdentifier, PackageHostInputSlot, PackageNamespaceIdentifier,
    UpstreamRegistryAvailability, build_competing_asset_roots, build_package_alias_key,
    build_package_name, build_pre_parse_request_ceiling,
};

use super::interface::{
    PackageHostAuthorityViolation, PackageHostDisposition, PackageHostError,
    PackageHostErrorCauseRef, PackageHostErrorConstructorParams, PackageHostRefusalDetail,
    PackageHostSlot, PackumentSynthesisFailureReason, PostCustodyPackageHostDisposition,
    PreEffectPackageHostDisposition, PreEffectPackageHostRefusalDetail,
    SamplePackageHostMemberError,
};
use super::mock::{
    PostCustodyMemberErrorParamsOverrides, PreEffectMemberErrorParamsOverrides,
    PreEffectRefusalErrorParamsOverrides, ReplayedFailureErrorParamsOverrides,
    SamplePackageHostMemberErrorOverrides, build_package_host_error,
    build_post_custody_member_error_params, build_post_custody_member_package_host_error,
    build_pre_effect_member_error_params, build_pre_effect_member_package_host_error,
    build_pre_effect_refusal_error_params, build_replayed_failure_error_params,
    build_replayed_failure_package_host_error, build_sample_package_host_member_error,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-04, PR-01, BRANCH-CONSTRUCT-PRE-EFFECT-MEMBER
/// Contract: from_pre_effect_member and new(PreEffectMember) widen PreEffectPackageHostDisposition, store the opaque member source under MemberSource, and move SingleUseWrapper inputs into private custody.
/// Arrange: ValueRefusal and PreEffectFailure pre-effect member params carrying SamplePackageHostMemberError and moved SingleUseWrapper inputs.
/// Act: construct errors via from_pre_effect_member and PackageHostError::new, verify thread safety, inspect outer equality, downcast member source, and extract single-use inputs.
/// Assert: PackageHostError is Send + Sync + 'static, direct and enum-dispatched constructors produce identical whole errors, downcast recovers exact member error, and moved single-use inputs match intact.
#[test]
fn construct_pre_effect_member_preserves_disposition_source_and_single_use_inputs() {
    // Arrange
    assert_send_sync_static::<PackageHostError>();
    assert_send_sync_static::<SamplePackageHostMemberError>();
    let expected_member =
        build_sample_package_host_member_error(SamplePackageHostMemberErrorOverrides {
            label: Some("npm_loopback_bind_refused".to_owned()),
        });
    let expected_inputs = BTreeMap::from([(
        PackageHostInputSlot::LoopbackInboundRequest,
        build_single_use_wrapper(Default::default()),
    )]);
    let direct_inputs = BTreeMap::from([(
        PackageHostInputSlot::LoopbackInboundRequest,
        build_single_use_wrapper(Default::default()),
    )]);
    let dispatched_inputs = BTreeMap::from([(
        PackageHostInputSlot::LoopbackInboundRequest,
        build_single_use_wrapper(Default::default()),
    )]);

    // Act
    let direct_val =
        build_pre_effect_member_package_host_error(PreEffectMemberErrorParamsOverrides {
            disposition: Some(PreEffectPackageHostDisposition::ValueRefusal),
            source: Some(Box::new(expected_member.clone())),
            unconsumed_single_use_inputs: Some(direct_inputs),
            ..Default::default()
        });
    let dispatched_val = PackageHostError::new(PackageHostErrorConstructorParams::PreEffectMember(
        build_pre_effect_member_error_params(PreEffectMemberErrorParamsOverrides {
            disposition: Some(PreEffectPackageHostDisposition::ValueRefusal),
            source: Some(Box::new(expected_member.clone())),
            unconsumed_single_use_inputs: Some(dispatched_inputs),
            ..Default::default()
        }),
    ));
    let pre_effect_err =
        build_pre_effect_member_package_host_error(PreEffectMemberErrorParamsOverrides {
            disposition: Some(PreEffectPackageHostDisposition::PreEffectFailure),
            ..Default::default()
        });

    // Assert
    assert_eq!(direct_val, dispatched_val);
    assert_eq!(
        direct_val.disposition(),
        PackageHostDisposition::ValueRefusal
    );
    assert_eq!(
        pre_effect_err.disposition(),
        PackageHostDisposition::PreEffectFailure
    );
    assert_eq!(
        direct_val.downcast_member_source::<SamplePackageHostMemberError>(),
        Some(&expected_member)
    );
    assert_eq!(
        direct_val.into_unconsumed_single_use_inputs(),
        expected_inputs
    );
} // construct_pre_effect_member_preserves_disposition_source_and_single_use_inputs

/// Covers: XA-04, PR-01, BRANCH-CONSTRUCT-POST-CUSTODY-MEMBER
/// Contract: from_post_custody_member and new(PostCustodyMember) widen PostCustodyPackageHostDisposition, store the opaque member source, and seal an empty single-use input map.
/// Arrange: SettledPostEffect and AmbiguousInFlight post-custody member params carrying distinct SamplePackageHostMemberError labels.
/// Act: construct errors via from_post_custody_member and PackageHostError::new.
/// Assert: both dispositions widen to SettledPostEffectFailure and AmbiguousInFlightFailure, direct and dispatched errors are equal, opaque sources downcast intact, and single-use inputs are empty.
#[test]
fn construct_post_custody_member_seals_empty_single_use_inputs() {
    // Arrange
    let settled_member =
        build_sample_package_host_member_error(SamplePackageHostMemberErrorOverrides {
            label: Some("settled_post_effect_member".to_owned()),
        });
    let ambiguous_member =
        build_sample_package_host_member_error(SamplePackageHostMemberErrorOverrides {
            label: Some("ambiguous_in_flight_member".to_owned()),
        });

    // Act
    let settled_direct =
        build_post_custody_member_package_host_error(PostCustodyMemberErrorParamsOverrides {
            source: Some(Box::new(settled_member.clone())),
            ..Default::default()
        });
    let settled_dispatched =
        PackageHostError::new(PackageHostErrorConstructorParams::PostCustodyMember(
            build_post_custody_member_error_params(PostCustodyMemberErrorParamsOverrides {
                source: Some(Box::new(settled_member.clone())),
                ..Default::default()
            }),
        ));
    let ambiguous =
        build_post_custody_member_package_host_error(PostCustodyMemberErrorParamsOverrides {
            disposition: Some(PostCustodyPackageHostDisposition::AmbiguousInFlight),
            source: Some(Box::new(ambiguous_member.clone())),
            ..Default::default()
        });

    // Assert
    assert_eq!(settled_direct, settled_dispatched);
    assert_eq!(
        settled_direct.disposition(),
        PackageHostDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        ambiguous.disposition(),
        PackageHostDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        settled_direct.downcast_member_source::<SamplePackageHostMemberError>(),
        Some(&settled_member)
    );
    assert_eq!(
        ambiguous.downcast_member_source::<SamplePackageHostMemberError>(),
        Some(&ambiguous_member)
    );
    assert!(!settled_direct.has_unconsumed_single_use_inputs());
    assert!(
        settled_direct
            .into_unconsumed_single_use_inputs()
            .is_empty()
    );
    assert!(ambiguous.into_unconsumed_single_use_inputs().is_empty());
} // construct_post_custody_member_seals_empty_single_use_inputs

/// Covers: XA-01, XA-02, PR-02, PR-09, BRANCH-CONSTRUCT-PRE-EFFECT-REFUSAL
/// Contract: from_pre_effect_refusal and new(PreEffectRefusal) derive the exact pre-effect disposition from detail, widen detail into PackageHostRefusalDetail, and move single-use inputs into private custody.
/// Arrange: CompetingAliasRoots (ValueRefusal) and LiveLeaseConflict (PreEffectFailure) refusal params with moved SingleUseWrapper inputs.
/// Act: construct errors via from_pre_effect_refusal and PackageHostError::new.
/// Assert: dispositions match ValueRefusal and PreEffectFailure respectively, direct and dispatched errors match, refusal_detail carries the widened detail, and moved single-use inputs are recovered intact.
#[test]
fn construct_pre_effect_refusal_derives_disposition_and_retains_single_use_inputs() {
    // Arrange
    let expected_inputs = BTreeMap::from([(
        PackageHostInputSlot::AliasLookupQuery,
        build_public_single_use_wrapper(Default::default()),
    )]);
    let lease_inputs = BTreeMap::from([(
        PackageHostInputSlot::AliasLookupQuery,
        build_public_single_use_wrapper(Default::default()),
    )]);
    let lease_inputs_dispatched = BTreeMap::from([(
        PackageHostInputSlot::AliasLookupQuery,
        build_public_single_use_wrapper(Default::default()),
    )]);

    // Act
    let competing_err = build_package_host_error(Default::default());
    let lease_direct = build_package_host_error(PreEffectRefusalErrorParamsOverrides {
        detail: Some(PreEffectPackageHostRefusalDetail::LiveLeaseConflict),
        unconsumed_single_use_inputs: Some(lease_inputs),
    });
    let lease_dispatched =
        PackageHostError::new(PackageHostErrorConstructorParams::PreEffectRefusal(
            build_pre_effect_refusal_error_params(PreEffectRefusalErrorParamsOverrides {
                detail: Some(PreEffectPackageHostRefusalDetail::LiveLeaseConflict),
                unconsumed_single_use_inputs: Some(lease_inputs_dispatched),
            }),
        ));

    // Assert
    assert_eq!(
        competing_err.disposition(),
        PackageHostDisposition::ValueRefusal
    );
    assert_eq!(lease_direct, lease_dispatched);
    assert_eq!(
        lease_direct.disposition(),
        PackageHostDisposition::PreEffectFailure
    );
    assert_eq!(
        lease_direct.refusal_detail(),
        Some(&PackageHostRefusalDetail::LiveLeaseConflict)
    );
    assert_eq!(
        lease_direct.into_unconsumed_single_use_inputs(),
        expected_inputs
    );
} // construct_pre_effect_refusal_derives_disposition_and_retains_single_use_inputs

/// Covers: XA-04, BRANCH-CONSTRUCT-REPLAYED-FAILURE
/// Contract: from_replayed_failure and new(ReplayedFailure) assign SettledPostEffectFailure, wrap ReplayedFailure { outcome }, and seal zero single-use inputs.
/// Arrange: built ObservedSettlementOutcome passed via ReplayedFailureErrorParams.
/// Act: construct errors via from_replayed_failure and PackageHostError::new.
/// Assert: direct and dispatched errors match, disposition is SettledPostEffectFailure, refusal_detail equals ReplayedFailure { outcome }, and single-use inputs are empty.
#[test]
fn construct_replayed_failure_assigns_settled_disposition_and_empty_inputs() {
    // Arrange
    let outcome = build_observed_settlement_outcome(Default::default());

    // Act
    let direct = build_replayed_failure_package_host_error(ReplayedFailureErrorParamsOverrides {
        outcome: Some(outcome.clone()),
    });
    let dispatched = PackageHostError::new(PackageHostErrorConstructorParams::ReplayedFailure(
        build_replayed_failure_error_params(ReplayedFailureErrorParamsOverrides {
            outcome: Some(outcome.clone()),
        }),
    ));

    // Assert
    assert_eq!(direct, dispatched);
    assert_eq!(
        direct.disposition(),
        PackageHostDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        direct.refusal_detail(),
        Some(&PackageHostRefusalDetail::ReplayedFailure { outcome })
    );
    assert!(!direct.has_unconsumed_single_use_inputs());
    assert!(direct.into_unconsumed_single_use_inputs().is_empty());
} // construct_replayed_failure_assigns_settled_disposition_and_empty_inputs

/// Covers: XA-04, PR-01, BRANCH-INSPECT-CAUSE-MEMBER-SOURCE
/// Contract: on a MemberSource error, disposition(), cause(), member_identifier(), refusal_detail(), and competing_roots() expose the member identifier and borrowed opaque source with None for refusal details and competing roots.
/// Arrange: a pre-effect MemberSource PackageHostError for PackageHostIdentifier::Npm.
/// Act: call disposition, cause, member_identifier, refusal_detail, and competing_roots.
/// Assert: cause is MemberSource { member: Npm, source } matching the member label, member_identifier is Some(Npm), and refusal_detail and competing_roots are None.
#[test]
fn inspect_member_source_exposes_member_and_borrowed_opaque_source() {
    // Arrange
    let member_err =
        build_sample_package_host_member_error(SamplePackageHostMemberErrorOverrides {
            label: Some("member_inspect_case".to_owned()),
        });
    let err = build_pre_effect_member_package_host_error(PreEffectMemberErrorParamsOverrides {
        source: Some(Box::new(member_err)),
        ..Default::default()
    });

    // Act
    let disp = err.disposition();
    let cause = err.cause();
    let member_id = err.member_identifier();
    let detail = err.refusal_detail();
    let competing = err.competing_roots();

    // Assert
    assert_eq!(disp, PackageHostDisposition::PreEffectFailure);
    assert_eq!(member_id, Some(PackageHostIdentifier::Npm));
    assert_eq!(detail, None);
    assert_eq!(competing, None);
    match cause {
        PackageHostErrorCauseRef::MemberSource { member, source } => {
            assert_eq!(member, PackageHostIdentifier::Npm);
            assert_eq!(source.to_string(), "member_inspect_case");
        }
        PackageHostErrorCauseRef::RefusalDetail(_) => {
            assert_eq!(err.member_identifier(), None);
        }
    }
} // inspect_member_source_exposes_member_and_borrowed_opaque_source

/// Covers: PR-02, BRANCH-INSPECT-CAUSE-COMPETING-ROOTS-REFUSAL
/// Contract: on a CompetingAliasRoots refusal, disposition is ValueRefusal, cause is RefusalDetail, member_identifier is None, refusal_detail is Some, and competing_roots returns Some(&CompetingAssetRoots).
/// Arrange: a PackageHostError holding PreEffectPackageHostRefusalDetail::CompetingAliasRoots with built CompetingAssetRoots.
/// Act: call disposition, cause, member_identifier, refusal_detail, and competing_roots.
/// Assert: disposition is ValueRefusal, member_identifier is None, refusal_detail matches CompetingAliasRoots, cause borrows the same detail, and competing_roots equals the expected root set.
#[test]
fn inspect_competing_roots_refusal_exposes_competing_asset_roots() {
    // Arrange
    let alias_key = build_package_alias_key(Default::default());
    let expected_roots = build_competing_asset_roots(Default::default());
    let detail = PreEffectPackageHostRefusalDetail::CompetingAliasRoots {
        alias_key: alias_key.clone(),
        evidence_policy: AliasEvidencePolicy::SignedStatementOnly,
        competing_roots: expected_roots.clone(),
    };
    let expected_wide = detail.clone().into_refusal_detail();
    let err = build_package_host_error(PreEffectRefusalErrorParamsOverrides {
        detail: Some(detail),
        ..Default::default()
    });

    // Act
    let disp = err.disposition();
    let cause = err.cause();
    let member_id = err.member_identifier();
    let detail_ref = err.refusal_detail();
    let roots_ref = err.competing_roots();

    // Assert
    assert_eq!(disp, PackageHostDisposition::ValueRefusal);
    assert_eq!(member_id, None);
    assert_eq!(detail_ref, Some(&expected_wide));
    assert_eq!(roots_ref, Some(&expected_roots));
    match cause {
        PackageHostErrorCauseRef::RefusalDetail(borrowed) => {
            assert_eq!(borrowed, &expected_wide);
        }
        PackageHostErrorCauseRef::MemberSource { .. } => {
            assert!(err.member_identifier().is_some());
        }
    }
} // inspect_competing_roots_refusal_exposes_competing_asset_roots

/// Covers: XA-01, XA-02, PR-09, BRANCH-INSPECT-CAUSE-NON-COMPETING-REFUSAL
/// Contract: on any non-CompetingAliasRoots RefusalDetail, cause borrows RefusalDetail while member_identifier and competing_roots return None.
/// Arrange: all 12 non-CompetingAliasRoots pre-effect refusal details plus ReplayedFailure.
/// Act: construct PackageHostError for each detail and inspect cause, member_identifier, refusal_detail, and competing_roots.
/// Assert: every non-competing refusal exposes Some(&detail) via cause and refusal_detail and returns None for member_identifier and competing_roots.
#[test]
fn inspect_non_competing_refusals_return_detail_without_member_or_competing_roots() {
    // Arrange
    let non_competing_pre_details = [
        PreEffectPackageHostRefusalDetail::ReceiptFormRefusal {
            expected_slot: PackageHostSlot::Input(PackageHostInputSlot::LoopbackInboundRequest),
        },
        PreEffectPackageHostRefusalDetail::UnselectedIdentifier {
            identifier: PackageHostIdentifier::Npm,
        },
        PreEffectPackageHostRefusalDetail::LiveLeaseConflict,
        PreEffectPackageHostRefusalDetail::KeyPayloadMismatch,
        PreEffectPackageHostRefusalDetail::AlreadyClaimedSingleUseOutput,
        PreEffectPackageHostRefusalDetail::Declaration(
            PackageHostDeclarationError::EmptyRawRequest,
        ),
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
    let outcome = build_observed_settlement_outcome(Default::default());

    // Act
    let mut errors_and_details: Vec<(PackageHostError, PackageHostRefusalDetail)> =
        non_competing_pre_details
            .into_iter()
            .map(|detail| {
                let wide = detail.clone().into_refusal_detail();
                let err = build_package_host_error(PreEffectRefusalErrorParamsOverrides {
                    detail: Some(detail),
                    ..Default::default()
                });
                (err, wide)
            })
            .collect();
    errors_and_details.push((
        build_replayed_failure_package_host_error(ReplayedFailureErrorParamsOverrides {
            outcome: Some(outcome.clone()),
        }),
        PackageHostRefusalDetail::ReplayedFailure { outcome },
    ));

    // Assert
    assert_eq!(errors_and_details.len(), 13);
    for (err, expected_detail) in errors_and_details {
        assert_eq!(err.member_identifier(), None);
        assert_eq!(err.refusal_detail(), Some(&expected_detail));
        assert_eq!(err.competing_roots(), None);
        match err.cause() {
            PackageHostErrorCauseRef::RefusalDetail(borrowed) => {
                assert_eq!(borrowed, &expected_detail);
            }
            PackageHostErrorCauseRef::MemberSource { .. } => {
                assert!(err.member_identifier().is_some());
            }
        }
    }
} // inspect_non_competing_refusals_return_detail_without_member_or_competing_roots

/// Covers: XA-04, PR-01, BRANCH-DOWNCAST-MEMBER-SOURCE-MATCH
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

/// Covers: XA-04, BRANCH-DOWNCAST-MEMBER-SOURCE-MISMATCH-OR-REFUSAL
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

/// Covers: XA-04, PR-01, BRANCH-ERROR-TRAIT-SOURCE-MEMBER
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
