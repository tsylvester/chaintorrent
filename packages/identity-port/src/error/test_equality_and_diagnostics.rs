//! Unit tests for [`IdentityError`] outer `PartialEq`/`Eq`, secret-safe `Display` and `Debug`, and `std::error::Error::source` chaining.

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_public_single_use_wrapper, build_single_use_wrapper,
};

use crate::declaration::{
    IdentityCapabilityLayer, IdentityDeclarationError, IdentityIdentifier, IdentityOperationKind,
    IdentitySlotIdentifier, IdentitySlotRelation,
};

use super::interface::{
    IdentityError, IdentityRecoverableDisposition, IdentityRecoverableRefusalDetail,
    IdentityRecoveryAction,
};
use super::mock::{
    IdentityRecoverableMemberSourceErrorParamsOverrides,
    IdentityRecoverableRefusalErrorParamsOverrides, IdentityReplayedFailureErrorParamsOverrides,
    StubIdentityMemberError, StubIdentityMemberErrorOverrides, build_identity_error,
    build_identity_member_source_error, build_identity_replayed_failure_error,
    build_stub_identity_member_error,
};

#[derive(Debug)]
struct NonPartialEqMemberError {
    detail: &'static str,
}

impl Display for NonPartialEqMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.detail)
    }
}

impl Error for NonPartialEqMemberError {}

/// Covers: XA-04, BRANCH-ERROR-EQ-OUTER-FIELD-OR-CAUSE-ARM-MISMATCH
/// Contract: IdentityError::eq returns false whenever disposition, operation, capability_layer, recovery_action, unconsumed_single_use_forms(), or cause arm (RefusalDetail vs MemberSource) differs.
/// Arrange: a baseline recoverable refusal IdentityError and six single-dimension variations differing in disposition, operation, capability_layer, recovery_action, unconsumed_single_use_forms, or cause arm.
/// Act: compare the baseline error against each variation via PartialEq::eq.
/// Assert: every variation compares unequal to the baseline in both argument orders.
#[test]
fn identity_error_eq_returns_false_on_outer_field_form_sequence_or_cause_arm_mismatch() {
    // Arrange
    let base = build_identity_error(IdentityRecoverableRefusalErrorParamsOverrides::default());
    let diff_disposition = build_identity_error(IdentityRecoverableRefusalErrorParamsOverrides {
        disposition: Some(IdentityRecoverableDisposition::PreEffectFailure),
        ..Default::default()
    });
    let diff_operation = build_identity_error(IdentityRecoverableRefusalErrorParamsOverrides {
        operation: Some(IdentityOperationKind::ConstructDidAnchor),
        ..Default::default()
    });
    let diff_layer = build_identity_error(IdentityRecoverableRefusalErrorParamsOverrides {
        capability_layer: Some(IdentityCapabilityLayer::AccountRecovery),
        ..Default::default()
    });
    let diff_action = build_identity_error(IdentityRecoverableRefusalErrorParamsOverrides {
        recovery_action: Some(IdentityRecoveryAction::ProveExplicitPublisherAuthority),
        ..Default::default()
    });
    let diff_forms = build_identity_error(IdentityRecoverableRefusalErrorParamsOverrides {
        unconsumed_single_use_inputs: Some(vec![build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides::default(),
        )]),
        ..Default::default()
    });
    let diff_cause_arm =
        build_identity_member_source_error(IdentityRecoverableMemberSourceErrorParamsOverrides {
            disposition: Some(IdentityRecoverableDisposition::ValueRefusal),
            operation: Some(IdentityOperationKind::BindPublisherAuthority),
            capability_layer: Some(IdentityCapabilityLayer::PrincipalAccount),
            recovery_action: Some(IdentityRecoveryAction::ProvideAcceptedSlotForm),
            ..Default::default()
        });

    // Act
    let comparisons: Vec<(bool, bool)> = [
        diff_disposition,
        diff_operation,
        diff_layer,
        diff_action,
        diff_forms,
        diff_cause_arm,
    ]
    .iter()
    .map(|other| (base == *other, *other == base))
    .collect();

    // Assert
    assert_eq!(comparisons, [(false, false); 6]);
} // identity_error_eq_returns_false_on_outer_field_form_sequence_or_cause_arm_mismatch

/// Covers: XA-04, BRANCH-ERROR-EQ-REFUSAL-DETAIL-MATCH
/// Contract: IdentityError::eq compares IdentityRefusalDetail when all outer fields and single-use form sequences match, returning true on matching details and false on differing details.
/// Arrange: two identical recoverable refusal errors and one error differing solely in IdentityRecoverableRefusalDetail.
/// Act: evaluate equality across the matching pair and the detail-mismatch pair.
/// Assert: matching errors are equal and the differing-detail error is unequal.
#[test]
fn identity_error_eq_compares_refusal_detail_when_outer_fields_match() {
    // Arrange
    let lhs = build_identity_error(IdentityRecoverableRefusalErrorParamsOverrides::default());
    let rhs_match = build_identity_error(IdentityRecoverableRefusalErrorParamsOverrides::default());
    let rhs_mismatch = build_identity_error(IdentityRecoverableRefusalErrorParamsOverrides {
        detail: Some(IdentityRecoverableRefusalDetail::KeyPayloadMismatch),
        ..Default::default()
    });

    // Act
    let equal_result = lhs == rhs_match;
    let unequal_result = lhs == rhs_mismatch;

    // Assert
    assert!(equal_result);
    assert!(!unequal_result);
} // identity_error_eq_compares_refusal_detail_when_outer_fields_match

/// Covers: XA-04, BRANCH-ERROR-EQ-OPAQUE-MEMBER-SOURCE-BOUNDARY
/// Contract: IdentityError::eq stops at the opaque member-source boundary when outer fields and single-use form sequences match, supporting member errors without PartialEq while callers downcast to assert concrete equality.
/// Arrange: two IdentityError values sharing identical outer fields and single-use form sequences, one carrying StubIdentityMemberError and the other carrying NonPartialEqMemberError.
/// Act: compare outer equality via == and recover each concrete error via downcast_member_source_ref.
/// Assert: outer equality returns true while downcasting recovers each distinct concrete member error cleanly.
#[test]
fn identity_error_eq_stops_at_opaque_member_source_boundary() {
    // Arrange
    let stub = build_stub_identity_member_error(StubIdentityMemberErrorOverrides {
        reason: Some("concrete-a".to_owned()),
    });
    let lhs =
        build_identity_member_source_error(IdentityRecoverableMemberSourceErrorParamsOverrides {
            member_source: Some(Box::new(stub.clone())),
            ..Default::default()
        });
    let rhs =
        build_identity_member_source_error(IdentityRecoverableMemberSourceErrorParamsOverrides {
            member_source: Some(Box::new(NonPartialEqMemberError {
                detail: "vendor-without-partial-eq",
            })),
            ..Default::default()
        });

    // Act
    let outer_equal = lhs == rhs;
    let recovered_lhs = lhs.downcast_member_source_ref::<StubIdentityMemberError>();
    let recovered_rhs = rhs.downcast_member_source_ref::<NonPartialEqMemberError>();

    // Assert
    assert!(outer_equal);
    assert_eq!(recovered_lhs, Some(&stub));
    assert!(recovered_rhs.is_some());
    assert_eq!(
        recovered_rhs.map(|err| err.detail),
        Some("vendor-without-partial-eq")
    );
} // identity_error_eq_stops_at_opaque_member_source_boundary

/// Covers: IW-01, IW-03, PC-01, PC-02, XA-04, S42, BRANCH-ERROR-DISPLAY-SECRET-SAFE, BRANCH-ERROR-DEBUG-SECRET-SAFE
/// Contract: Display and Debug on IdentityError render disposition, operation, capability_layer, recovery_action (name and guidance on Display), cause summary, and form-descriptor-only unconsumed_single_use_forms while never leaking raw secret bytes or suggesting insecure bypasses.
/// Arrange: a secret-backed SingleUseWrapper containing a distinctive 32-byte ASCII sentinel secret moved into both a refusal IdentityError and a member-source IdentityError.
/// Act: format both errors via Display (to_string) and Debug (format!("{:?}")).
/// Assert: neither Display nor Debug contains the sentinel secret bytes or bypass wording, refusal Display includes disposition/operation/capability_layer/recovery_action names, guidance, slot-relation cause, and asset-scoped form descriptor, member-source Display includes the member diagnostic, and refusal Debug includes the type name and all six structured field names.
#[test]
fn identity_error_display_and_debug_are_secret_safe_and_complete() {
    // Arrange
    let sentinel = b"RAW_SECRET_SENTINEL_NEVER_LEAK!!";
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: sentinel.len(),
    };
    let refusal_error = build_identity_error(IdentityRecoverableRefusalErrorParamsOverrides {
        disposition: Some(IdentityRecoverableDisposition::ValueRefusal),
        operation: Some(IdentityOperationKind::BindPublisherAuthority),
        capability_layer: Some(IdentityCapabilityLayer::RecipientEnvelopeKey),
        recovery_action: Some(IdentityRecoveryAction::SeparateCapabilityLayerKeys),
        detail: Some(IdentityRecoverableRefusalDetail::SlotRelationRefusal {
            violated_relation: IdentitySlotRelation::DistinctCapabilityLayersBound,
        }),
        unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::AssetScoped { secret_form }),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(sentinel.to_vec()),
                    },
                ))),
            },
        )]),
    });
    let member_error =
        build_identity_member_source_error(IdentityRecoverableMemberSourceErrorParamsOverrides {
            member_source: Some(Box::new(build_stub_identity_member_error(
                StubIdentityMemberErrorOverrides {
                    reason: Some("member-verification-refused".to_owned()),
                },
            ))),
            unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::AssetScoped { secret_form }),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(sentinel.to_vec()),
                        },
                    ))),
                },
            )]),
            ..Default::default()
        });

    // Act
    let refusal_display = refusal_error.to_string();
    let refusal_debug = format!("{refusal_error:?}");
    let member_display = member_error.to_string();
    let member_debug = format!("{member_error:?}");

    // Assert
    for rendered in [
        &refusal_display,
        &refusal_debug,
        &member_display,
        &member_debug,
    ] {
        assert!(!rendered.contains("RAW_SECRET_SENTINEL"));
        assert!(!rendered.to_ascii_lowercase().contains("bypass"));
    }
    assert!(refusal_display.contains("value_refusal"));
    assert!(refusal_display.contains("bind_publisher_authority"));
    assert!(refusal_display.contains("recipient_envelope_key"));
    assert!(refusal_display.contains("separate_capability_layer_keys"));
    assert!(
        refusal_display.contains(IdentityRecoveryAction::SeparateCapabilityLayerKeys.guidance())
    );
    assert!(refusal_display.contains("distinct_capability_layers_bound"));
    let expected_form_display = SingleUseFormDescriptor::AssetScoped { secret_form }.to_string();
    assert!(expected_form_display.contains("asset_scope"));
    assert!(refusal_display.contains(&expected_form_display));
    assert!(member_display.contains("member-verification-refused"));
    assert!(refusal_debug.contains("IdentityError"));
    assert!(refusal_debug.contains("disposition"));
    assert!(refusal_debug.contains("operation"));
    assert!(refusal_debug.contains("capability_layer"));
    assert!(refusal_debug.contains("recovery_action"));
    assert!(refusal_debug.contains("cause"));
    assert!(refusal_debug.contains("unconsumed_single_use_forms"));
} // identity_error_display_and_debug_are_secret_safe_and_complete

/// Covers: XA-04, BRANCH-ERROR-SOURCE-MEMBER-SOURCE
/// Contract: std::error::Error::source on an opaque MemberSource IdentityError returns Some(member_source) downcastable to the concrete member error.
/// Arrange: an IdentityError holding a StubIdentityMemberError via from_recoverable_member_source.
/// Act: call std::error::Error::source() and downcast_ref::<StubIdentityMemberError>().
/// Assert: source() returns Some and downcasts to the exact StubIdentityMemberError.
#[test]
fn identity_error_source_returns_opaque_member_source() {
    // Arrange
    let expected = build_stub_identity_member_error(StubIdentityMemberErrorOverrides {
        reason: Some("chained-member-error".to_owned()),
    });
    let error =
        build_identity_member_source_error(IdentityRecoverableMemberSourceErrorParamsOverrides {
            member_source: Some(Box::new(expected.clone())),
            ..Default::default()
        });

    // Act
    let source = error.source();
    let downcast = source.and_then(|err| err.downcast_ref::<StubIdentityMemberError>());

    // Assert
    assert!(source.is_some());
    assert_eq!(downcast, Some(&expected));
} // identity_error_source_returns_opaque_member_source

/// Covers: PC-02, XA-04, BRANCH-ERROR-SOURCE-DECLARATION-REFUSAL
/// Contract: std::error::Error::source on an IdentityRefusalDetail::Declaration IdentityError returns Some(declaration_error) matching the wrapped IdentityDeclarationError.
/// Arrange: an IdentityError carrying IdentityRecoverableRefusalDetail::Declaration(IdentityDeclarationError::ZeroAssetRoot).
/// Act: call std::error::Error::source() and downcast_ref::<IdentityDeclarationError>().
/// Assert: source() returns Some and downcasts to IdentityDeclarationError::ZeroAssetRoot.
#[test]
fn identity_error_source_chains_declaration_refusal_error() {
    // Arrange
    let error = build_identity_error(IdentityRecoverableRefusalErrorParamsOverrides {
        detail: Some(IdentityRecoverableRefusalDetail::Declaration(
            IdentityDeclarationError::ZeroAssetRoot,
        )),
        ..Default::default()
    });

    // Act
    let source = error.source();
    let downcast = source.and_then(|err| err.downcast_ref::<IdentityDeclarationError>());

    // Assert
    assert!(source.is_some());
    assert_eq!(downcast, Some(&IdentityDeclarationError::ZeroAssetRoot));
} // identity_error_source_chains_declaration_refusal_error

/// Covers: XA-04, BRANCH-ERROR-SOURCE-OTHER-REFUSAL
/// Contract: std::error::Error::source returns None for every IdentityRefusalDetail variant other than Declaration.
/// Arrange: seven IdentityError values covering ReceiptFormRefusal, UnselectedIdentifier, ReplayedFailure, LiveLeaseConflict, KeyPayloadMismatch, AlreadyClaimedSingleUseOutput, and SlotRelationRefusal.
/// Act: evaluate std::error::Error::source() on all seven errors.
/// Assert: every single one returns None.
#[test]
fn identity_error_source_returns_none_for_non_declaration_refusals() {
    // Arrange
    let non_declaration_recoverable = [
        IdentityRecoverableRefusalDetail::ReceiptFormRefusal {
            expected_slot: IdentitySlotIdentifier::Principal,
        },
        IdentityRecoverableRefusalDetail::UnselectedIdentifier {
            identifier: IdentityIdentifier::PublisherAuthority,
        },
        IdentityRecoverableRefusalDetail::LiveLeaseConflict,
        IdentityRecoverableRefusalDetail::KeyPayloadMismatch,
        IdentityRecoverableRefusalDetail::AlreadyClaimedSingleUseOutput,
        IdentityRecoverableRefusalDetail::SlotRelationRefusal {
            violated_relation: IdentitySlotRelation::ChainFormsMatchesPrincipalWidth,
        },
    ];
    let mut errors: Vec<IdentityError> = non_declaration_recoverable
        .into_iter()
        .map(|detail| {
            build_identity_error(IdentityRecoverableRefusalErrorParamsOverrides {
                detail: Some(detail),
                ..Default::default()
            })
        })
        .collect();
    errors.push(build_identity_replayed_failure_error(
        IdentityReplayedFailureErrorParamsOverrides::default(),
    ));

    // Act
    let sources: Vec<bool> = errors.iter().map(|err| err.source().is_some()).collect();

    // Assert
    assert_eq!(sources.len(), 7);
    assert!(sources.into_iter().all(|has_source| !has_source));
} // identity_error_source_returns_none_for_non_declaration_refusals
