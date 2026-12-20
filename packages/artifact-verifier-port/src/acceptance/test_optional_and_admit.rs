//! Unit tests for optional rotation-anchor and single-use ticket policy, bounds, and payload-kind refusals in [`super::admit_artifact_verifier_composition`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH, PublicSingleUseMaterialKind,
    SingleUseFormDescriptor, SingleUsePayloadKind,
};
use protocol_products::key_commitment::PqKeyCommitmentFormDescriptor;

use crate::declaration::{
    ArtifactVerifierDeclarationConstructorParamsOverrides, ArtifactVerifierIdentifier,
    ArtifactVerifierInputFormsOverrides, ArtifactVerifierPlanParamsConstructorParamsOverrides,
    RotationAnchorRequirement, SingleUseTicketRequirement, build_artifact_verifier_declaration,
    build_artifact_verifier_input_forms, build_artifact_verifier_plan_params,
};

use super::{
    ArtifactVerifierAcceptanceDepsOverrides, ArtifactVerifierAcceptanceParamsOverrides,
    ArtifactVerifierAcceptancePayloadOverrides,
    ArtifactVerifierCompositionRefusalConstructorParamsOverrides,
    ArtifactVerifierCompositionRefusalReason, admit_artifact_verifier_composition,
    build_artifact_verifier_acceptance_deps, build_artifact_verifier_acceptance_params,
    build_artifact_verifier_acceptance_payload, build_artifact_verifier_composition_refusal,
};

/// Covers: IC-05, XA-08, BRANCH-ROTATION-ANCHOR-POLICY-REFUSED
/// Contract: admit_artifact_verifier_composition refuses missing or weaker RotationAnchor forms violating plan_params.rotation_anchor_policy().
/// Arrange: table pairing RequireInitialOrRotatedMlDsa87 with None, and RequireRotationGuardedMlDsa87 with None and InitialMlDsa87Anchor.
/// Act: invoke admit_artifact_verifier_composition for each policy/form mismatch.
/// Assert: each call returns Err(RotationAnchorPolicyMismatch) carrying policy and actual_form.
#[test]
fn admit_refuses_rotation_anchor_policy_mismatch() {
    // Arrange
    let deps =
        build_artifact_verifier_acceptance_deps(ArtifactVerifierAcceptanceDepsOverrides::default());
    let cases = [
        (
            "require_initial_or_rotated_given_none",
            RotationAnchorRequirement::RequireInitialOrRotatedMlDsa87,
            None,
        ),
        (
            "require_rotation_guarded_given_none",
            RotationAnchorRequirement::RequireRotationGuardedMlDsa87,
            None,
        ),
        (
            "require_rotation_guarded_given_initial_anchor",
            RotationAnchorRequirement::RequireRotationGuardedMlDsa87,
            Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(case_name, policy, actual_form)| {
            let params = build_artifact_verifier_acceptance_params(
                ArtifactVerifierAcceptanceParamsOverrides {
                    plan_params: Some(build_artifact_verifier_plan_params(
                        ArtifactVerifierPlanParamsConstructorParamsOverrides {
                            rotation_anchor_policy: Some(policy),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            );
            let payload = build_artifact_verifier_acceptance_payload(
                ArtifactVerifierAcceptancePayloadOverrides {
                    input_forms: Some(build_artifact_verifier_input_forms(
                        ArtifactVerifierInputFormsOverrides {
                            rotation_anchor_form: Some(actual_form),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            );
            (
                case_name,
                policy,
                actual_form,
                admit_artifact_verifier_composition(&deps, params, payload),
            )
        })
        .collect();

    // Assert
    for (case_name, policy, actual_form, outcome) in results {
        assert_eq!(
            outcome,
            Err(build_artifact_verifier_composition_refusal(
                ArtifactVerifierCompositionRefusalConstructorParamsOverrides {
                    verifier: Some(ArtifactVerifierIdentifier::Sigstore),
                    reason: Some(
                        ArtifactVerifierCompositionRefusalReason::RotationAnchorPolicyMismatch {
                            policy,
                            actual_form,
                        },
                    ),
                },
            )),
            "{case_name}: BRANCH-ROTATION-ANCHOR-POLICY-REFUSED"
        );
    }
} // admit_refuses_rotation_anchor_policy_mismatch

/// Covers: IC-05, XA-08, BRANCH-UNACCEPTED-ROTATION-ANCHOR-FORM
/// Contract: admit_artifact_verifier_composition refuses a policy-admitted present RotationAnchor form excluded from declaration.accepted_rotation_anchor_forms().
/// Arrange: table covering NotRequired with empty declaration set and RequireRotationGuardedMlDsa87 with InitialMlDsa87Anchor-only declaration set.
/// Act: call admit_artifact_verifier_composition for each case.
/// Assert: each call returns Err(UnacceptedRotationAnchorForm) carrying anchor_form.
#[test]
fn admit_refuses_unaccepted_rotation_anchor_form() {
    // Arrange
    let deps =
        build_artifact_verifier_acceptance_deps(ArtifactVerifierAcceptanceDepsOverrides::default());
    let cases = [
        (
            "not_required_but_declaration_empty",
            RotationAnchorRequirement::NotRequired,
            BTreeSet::new(),
            PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        ),
        (
            "rotation_guarded_excluded_from_declaration",
            RotationAnchorRequirement::RequireRotationGuardedMlDsa87,
            BTreeSet::from([PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor]),
            PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(case_name, policy, accepted_anchors, anchor_form)| {
            let params = build_artifact_verifier_acceptance_params(
                ArtifactVerifierAcceptanceParamsOverrides {
                    declaration: Some(build_artifact_verifier_declaration(
                        ArtifactVerifierDeclarationConstructorParamsOverrides {
                            accepted_rotation_anchor_forms: Some(accepted_anchors),
                            ..Default::default()
                        },
                    )),
                    plan_params: Some(build_artifact_verifier_plan_params(
                        ArtifactVerifierPlanParamsConstructorParamsOverrides {
                            rotation_anchor_policy: Some(policy),
                            ..Default::default()
                        },
                    )),
                },
            );
            let payload = build_artifact_verifier_acceptance_payload(
                ArtifactVerifierAcceptancePayloadOverrides {
                    input_forms: Some(build_artifact_verifier_input_forms(
                        ArtifactVerifierInputFormsOverrides {
                            rotation_anchor_form: Some(Some(anchor_form)),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            );
            (
                case_name,
                anchor_form,
                admit_artifact_verifier_composition(&deps, params, payload),
            )
        })
        .collect();

    // Assert
    for (case_name, anchor_form, outcome) in results {
        assert_eq!(
            outcome,
            Err(build_artifact_verifier_composition_refusal(
                ArtifactVerifierCompositionRefusalConstructorParamsOverrides {
                    verifier: Some(ArtifactVerifierIdentifier::Sigstore),
                    reason: Some(
                        ArtifactVerifierCompositionRefusalReason::UnacceptedRotationAnchorForm {
                            anchor_form,
                        },
                    ),
                },
            )),
            "{case_name}: BRANCH-UNACCEPTED-ROTATION-ANCHOR-FORM"
        );
    }
} // admit_refuses_unaccepted_rotation_anchor_form

/// Covers: IC-05, SI-04, XA-08, BRANCH-SINGLE-USE-TICKET-POLICY-REFUSED
/// Contract: admit_artifact_verifier_composition refuses missing, scoped, or wrong-material SingleUseTicket forms violating plan_params.single_use_ticket_policy().
/// Arrange: table covering missing required nonce/secret, wrong public material, AssetScoped verification secret, and unscoped wrapping key under NotRequired.
/// Act: invoke admit_artifact_verifier_composition for each policy/form mismatch.
/// Assert: each call returns Err(SingleUseTicketPolicyMismatch) carrying policy and actual_form.
#[test]
fn admit_refuses_single_use_ticket_policy_mismatch() {
    // Arrange
    let deps =
        build_artifact_verifier_acceptance_deps(ArtifactVerifierAcceptanceDepsOverrides::default());
    let cases = [
        (
            "require_nonce_given_none",
            SingleUseTicketRequirement::RequirePresenceConfirmationNonce,
            None,
        ),
        (
            "require_nonce_given_signed_intent",
            SingleUseTicketRequirement::RequirePresenceConfirmationNonce,
            Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: 32,
            }),
        ),
        (
            "require_verification_secret_given_none",
            SingleUseTicketRequirement::RequireVerificationSecret,
            None,
        ),
        (
            "require_verification_secret_given_asset_scoped",
            SingleUseTicketRequirement::RequireVerificationSecret,
            Some(SingleUseFormDescriptor::AssetScoped {
                secret_form: SecretFormDescriptor::VerificationSecret {
                    declared_byte_length: 32,
                },
            }),
        ),
        (
            "not_required_given_unscoped_wrapping_key",
            SingleUseTicketRequirement::NotRequired,
            Some(SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::WrappingKey {
                    declared_byte_length: 32,
                },
            }),
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(case_name, policy, actual_form)| {
            let params = build_artifact_verifier_acceptance_params(
                ArtifactVerifierAcceptanceParamsOverrides {
                    plan_params: Some(build_artifact_verifier_plan_params(
                        ArtifactVerifierPlanParamsConstructorParamsOverrides {
                            single_use_ticket_policy: Some(policy),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            );
            let payload = build_artifact_verifier_acceptance_payload(
                ArtifactVerifierAcceptancePayloadOverrides {
                    input_forms: Some(build_artifact_verifier_input_forms(
                        ArtifactVerifierInputFormsOverrides {
                            single_use_ticket_form: Some(actual_form),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            );
            (
                case_name,
                policy,
                actual_form,
                admit_artifact_verifier_composition(&deps, params, payload),
            )
        })
        .collect();

    // Assert
    for (case_name, policy, actual_form, outcome) in results {
        assert_eq!(
            outcome,
            Err(build_artifact_verifier_composition_refusal(
                ArtifactVerifierCompositionRefusalConstructorParamsOverrides {
                    verifier: Some(ArtifactVerifierIdentifier::Sigstore),
                    reason: Some(
                        ArtifactVerifierCompositionRefusalReason::SingleUseTicketPolicyMismatch {
                            policy,
                            actual_form,
                        },
                    ),
                },
            )),
            "{case_name}: BRANCH-SINGLE-USE-TICKET-POLICY-REFUSED"
        );
    }
} // admit_refuses_single_use_ticket_policy_mismatch

/// Covers: IC-05, SI-04, BRANCH-SINGLE-USE-TICKET-BOUNDS-REFUSED
/// Contract: admit_artifact_verifier_composition refuses policy-admitted SingleUseFormDescriptor instances whose declared_byte_length falls outside MIN_SINGLE_USE_BYTE_LENGTH..=MAX_SINGLE_USE_BYTE_LENGTH.
/// Arrange: table of zero-byte and ceiling-plus-one public nonce and verification secret ticket descriptors.
/// Act: invoke admit_artifact_verifier_composition for each out-of-bounds descriptor.
/// Assert: each call returns Err(OutOfBoundsSingleUseTicketForm) carrying ticket_form, MIN_SINGLE_USE_BYTE_LENGTH, and MAX_SINGLE_USE_BYTE_LENGTH.
#[test]
fn admit_refuses_out_of_bounds_single_use_ticket_form() {
    // Arrange
    let deps =
        build_artifact_verifier_acceptance_deps(ArtifactVerifierAcceptanceDepsOverrides::default());
    let over_max = MAX_SINGLE_USE_BYTE_LENGTH.saturating_add(1);
    let cases = [
        (
            "public_nonce_zero_bytes",
            SingleUseTicketRequirement::RequirePresenceConfirmationNonce,
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: 0,
            },
        ),
        (
            "public_nonce_over_max_bytes",
            SingleUseTicketRequirement::RequirePresenceConfirmationNonce,
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: over_max,
            },
        ),
        (
            "verification_secret_zero_bytes",
            SingleUseTicketRequirement::RequireVerificationSecret,
            SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::VerificationSecret {
                    declared_byte_length: 0,
                },
            },
        ),
        (
            "verification_secret_over_max_bytes",
            SingleUseTicketRequirement::RequireVerificationSecret,
            SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::VerificationSecret {
                    declared_byte_length: over_max,
                },
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(case_name, policy, ticket_form)| {
            let params = build_artifact_verifier_acceptance_params(
                ArtifactVerifierAcceptanceParamsOverrides {
                    plan_params: Some(build_artifact_verifier_plan_params(
                        ArtifactVerifierPlanParamsConstructorParamsOverrides {
                            single_use_ticket_policy: Some(policy),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            );
            let payload = build_artifact_verifier_acceptance_payload(
                ArtifactVerifierAcceptancePayloadOverrides {
                    input_forms: Some(build_artifact_verifier_input_forms(
                        ArtifactVerifierInputFormsOverrides {
                            single_use_ticket_form: Some(Some(ticket_form)),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            );
            (
                case_name,
                ticket_form,
                admit_artifact_verifier_composition(&deps, params, payload),
            )
        })
        .collect();

    // Assert
    for (case_name, ticket_form, outcome) in results {
        assert_eq!(
            outcome,
            Err(build_artifact_verifier_composition_refusal(
                ArtifactVerifierCompositionRefusalConstructorParamsOverrides {
                    verifier: Some(ArtifactVerifierIdentifier::Sigstore),
                    reason: Some(
                        ArtifactVerifierCompositionRefusalReason::OutOfBoundsSingleUseTicketForm {
                            ticket_form,
                            min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
                            max_bytes: MAX_SINGLE_USE_BYTE_LENGTH,
                        },
                    ),
                },
            )),
            "{case_name}: BRANCH-SINGLE-USE-TICKET-BOUNDS-REFUSED"
        );
    }
} // admit_refuses_out_of_bounds_single_use_ticket_form

/// Covers: IC-05, BRANCH-UNACCEPTED-SINGLE-USE-PAYLOAD-KIND
/// Contract: admit_artifact_verifier_composition refuses a policy-and-bounds-valid SingleUseTicket whose payload_kind() is excluded from declaration.accepted_single_use_payload_kinds().
/// Arrange: table pairing public nonce against Secret-only declaration and verification secret against Public-only declaration.
/// Act: invoke admit_artifact_verifier_composition for both payload-kind exclusions.
/// Assert: each call returns Err(UnacceptedSingleUsePayloadKind) naming the refused payload_kind.
#[test]
fn admit_refuses_unaccepted_single_use_payload_kind() {
    // Arrange
    let deps =
        build_artifact_verifier_acceptance_deps(ArtifactVerifierAcceptanceDepsOverrides::default());
    let cases = [
        (
            "public_payload_kind_excluded",
            SingleUseTicketRequirement::RequirePresenceConfirmationNonce,
            BTreeSet::from([SingleUsePayloadKind::Secret]),
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: 32,
            },
            SingleUsePayloadKind::Public,
        ),
        (
            "secret_payload_kind_excluded",
            SingleUseTicketRequirement::RequireVerificationSecret,
            BTreeSet::from([SingleUsePayloadKind::Public]),
            SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::VerificationSecret {
                    declared_byte_length: 32,
                },
            },
            SingleUsePayloadKind::Secret,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(
            |(case_name, policy, accepted_kinds, ticket_form, expected_kind)| {
                let params = build_artifact_verifier_acceptance_params(
                    ArtifactVerifierAcceptanceParamsOverrides {
                        declaration: Some(build_artifact_verifier_declaration(
                            ArtifactVerifierDeclarationConstructorParamsOverrides {
                                accepted_single_use_payload_kinds: Some(accepted_kinds),
                                ..Default::default()
                            },
                        )),
                        plan_params: Some(build_artifact_verifier_plan_params(
                            ArtifactVerifierPlanParamsConstructorParamsOverrides {
                                single_use_ticket_policy: Some(policy),
                                ..Default::default()
                            },
                        )),
                    },
                );
                let payload = build_artifact_verifier_acceptance_payload(
                    ArtifactVerifierAcceptancePayloadOverrides {
                        input_forms: Some(build_artifact_verifier_input_forms(
                            ArtifactVerifierInputFormsOverrides {
                                single_use_ticket_form: Some(Some(ticket_form)),
                                ..Default::default()
                            },
                        )),
                        ..Default::default()
                    },
                );
                (
                    case_name,
                    expected_kind,
                    admit_artifact_verifier_composition(&deps, params, payload),
                )
            },
        )
        .collect();

    // Assert
    for (case_name, expected_kind, outcome) in results {
        assert_eq!(
            outcome,
            Err(build_artifact_verifier_composition_refusal(
                ArtifactVerifierCompositionRefusalConstructorParamsOverrides {
                    verifier: Some(ArtifactVerifierIdentifier::Sigstore),
                    reason: Some(
                        ArtifactVerifierCompositionRefusalReason::UnacceptedSingleUsePayloadKind {
                            payload_kind: expected_kind,
                        },
                    ),
                },
            )),
            "{case_name}: BRANCH-UNACCEPTED-SINGLE-USE-PAYLOAD-KIND"
        );
    }
} // admit_refuses_unaccepted_single_use_payload_kind
