//! Unit tests proving `CR-04` and `LC-08` declaration assembly, least-authority entropy-scope narrowing, closed inner-family spelling and ordering, inner-selection accessors, and secret-free error formatting and source preservation in [`super`].

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::error::Error;

use entropy_port::declaration::{
    EntropyDeclarationError, EntropyDrawBoundsConstructorParamsOverrides, EntropyIdentifier,
    MAX_ENTROPY_DRAW_BYTE_LENGTH, MIN_ENTROPY_DRAW_BYTE_LENGTH, build_entropy_draw_bounds,
};
use envelope_port::declaration::{
    EnvelopeDeclarationError, EnvelopeIdentifier, MAX_KEY_GENERATION_SEED_BYTES,
    MIN_KEY_GENERATION_SEED_BYTES,
};
use hashing_port::declaration::{
    HashingByteInputRole, HashingCustomizationMode, HashingIdentifier, HashingOperationKind,
    HashingSecurityTier,
};
use protocol_products::credential_forms::PAIRING_SCALAR_BYTES;
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use crate::settings::{
    ElgamalBls12_381ArkworksSettingsOverrides, build_elgamal_bls12_381_arkworks_settings,
};

use super::declare_member;
use super::interface::{
    DeclareMemberDeps, DeclareMemberFn, DeclareMemberParams, DeclareMemberPayload,
    DeclareMemberSuccessReturn, ELGAMAL_BLS12_381_MAX_ENTROPY_DRAW_BYTES,
    ELGAMAL_BLS12_381_MIN_ENTROPY_DRAW_BYTES, ElgamalBls12_381ArkworksDeclaration,
    ElgamalBls12_381ArkworksDeclarationError, ElgamalBls12_381EntropySelection,
    ElgamalBls12_381HashingSelection, ElgamalBls12_381InnerFamily, ElgamalBls12_381InnerSelections,
};
use super::mock::{
    DeclareMemberDepsOverrides, DeclareMemberParamsOverrides, DeclareMemberPayloadOverrides,
    DeclareMemberSuccessReturnOverrides, ElgamalBls12_381ArkworksDeclarationOverrides,
    ElgamalBls12_381EntropySelectionOverrides, ElgamalBls12_381HashingSelectionOverrides,
    ElgamalBls12_381InnerSelectionsOverrides, build_declare_member_deps,
    build_declare_member_params, build_declare_member_payload, build_declare_member_success_return,
    build_elgamal_bls12_381_arkworks_declaration, build_elgamal_bls12_381_entropy_selection,
    build_elgamal_bls12_381_hashing_selection, build_elgamal_bls12_381_inner_selections,
    mock_declare_member,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

const _: () = {
    assert!(ELGAMAL_BLS12_381_MIN_ENTROPY_DRAW_BYTES == 32);
    assert!(ELGAMAL_BLS12_381_MIN_ENTROPY_DRAW_BYTES == PAIRING_SCALAR_BYTES);
    assert!(ELGAMAL_BLS12_381_MIN_ENTROPY_DRAW_BYTES == MIN_KEY_GENERATION_SEED_BYTES);
    assert!(ELGAMAL_BLS12_381_MIN_ENTROPY_DRAW_BYTES >= MIN_ENTROPY_DRAW_BYTE_LENGTH);
    assert!(ELGAMAL_BLS12_381_MAX_ENTROPY_DRAW_BYTES == 64);
    assert!(ELGAMAL_BLS12_381_MAX_ENTROPY_DRAW_BYTES == BYTES64_IDENTIFIER_BYTES);
    assert!(ELGAMAL_BLS12_381_MAX_ENTROPY_DRAW_BYTES == MAX_KEY_GENERATION_SEED_BYTES);
    assert!(ELGAMAL_BLS12_381_MAX_ENTROPY_DRAW_BYTES <= MAX_ENTROPY_DRAW_BYTE_LENGTH);
};

/// Covers: CR-04, LC-08, BRANCH-DECLARE-MEMBER-SUCCESS
/// Contract: declare_member conforms to DeclareMemberFn and assembles identical ElgamalBls12_381ArkworksDeclaration values for exact [32, 64] and wider [1, 4096] member entropy draw bounds, matching mock_declare_member.
/// Arrange: fieldless DeclareMemberDeps, admitted ElgamalBls12_381ArkworksSettings payload, wider [1, 4096] and exact [32, 64] member EntropyDrawBounds, and DeclareMemberFn bindings to declare_member and mock_declare_member.
/// Act: invoke declare_member with wider bounds, invoke declare_member with exact [32, 64] bounds, and invoke mock_declare_member.
/// Assert: all three calls return Ok matching build_declare_member_success_return with holder scope narrowed to [32, 64] bytes and bound settings preserved.
#[test]
fn declare_member_succeeds_for_enclosing_and_exact_entropy_draw_bounds() {
    // Arrange
    let declare_fn: DeclareMemberFn = declare_member;
    let mock_fn: DeclareMemberFn = mock_declare_member;
    let deps = build_declare_member_deps(DeclareMemberDepsOverrides::default());
    let wide_params = build_declare_member_params(DeclareMemberParamsOverrides::default());
    let exact_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(ELGAMAL_BLS12_381_MIN_ENTROPY_DRAW_BYTES),
        max_draw_byte_length: Some(ELGAMAL_BLS12_381_MAX_ENTROPY_DRAW_BYTES),
    });
    let exact_params = build_declare_member_params(DeclareMemberParamsOverrides {
        entropy_member_draw_bounds: Some(exact_bounds),
    });
    let settings = build_elgamal_bls12_381_arkworks_settings(
        ElgamalBls12_381ArkworksSettingsOverrides::default(),
    );
    let payload = build_declare_member_payload(DeclareMemberPayloadOverrides {
        settings: Some(settings),
    });
    let expected = build_declare_member_success_return(DeclareMemberSuccessReturnOverrides {
        declaration: Some(build_elgamal_bls12_381_arkworks_declaration(
            ElgamalBls12_381ArkworksDeclarationOverrides {
                entropy_member_draw_bounds: Some(exact_bounds),
                settings: Some(settings),
            },
        )),
    });

    // Act
    let wide_result = declare_fn(&deps, wide_params, payload);
    let exact_result = declare_fn(&deps, exact_params, payload);
    let mock_result = mock_fn(&deps, wide_params, payload);

    // Assert
    assert_eq!(wide_result, Ok(expected.clone()));
    assert_eq!(exact_result, Ok(expected.clone()));
    assert_eq!(mock_result, Ok(expected.clone()));
    assert_eq!(expected.declaration.settings(), settings);
    assert_eq!(
        expected
            .declaration
            .inner_selections()
            .entropy()
            .required_draw_bounds(),
        exact_bounds
    );
} // declare_member_succeeds_for_enclosing_and_exact_entropy_draw_bounds

/// Covers: CR-04, BRANCH-DECLARE-MEMBER-REFUSE-ENTROPY-SCOPE
/// Contract: declare_member fails closed with ElgamalBls12_381ArkworksDeclarationError::EntropyScope(HandleScopeExceedsBounds) whenever member entropy draw bounds have min > 32 or max < 64.
/// Arrange: fieldless DeclareMemberDeps, admitted DeclareMemberPayload, required bounds [32, 64], and three invalid member draw intervals ([33, 64], [1, 63], and [40, 50]).
/// Act: invoke declare_member across all three non-enclosing member draw bounds.
/// Assert: each invocation returns the exact Err(EntropyScope(HandleScopeExceedsBounds { allowed_bounds, requested_bounds: [32, 64] })).
#[test]
fn declare_member_refuses_entropy_member_bounds_not_enclosing_required_interval() {
    // Arrange
    let deps = build_declare_member_deps(DeclareMemberDepsOverrides::default());
    let payload = build_declare_member_payload(DeclareMemberPayloadOverrides::default());
    let required_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(ELGAMAL_BLS12_381_MIN_ENTROPY_DRAW_BYTES),
        max_draw_byte_length: Some(ELGAMAL_BLS12_381_MAX_ENTROPY_DRAW_BYTES),
    });
    let invalid_intervals: [(usize, usize); 3] = [(33, 64), (1, 63), (40, 50)];

    // Act
    let outcomes: Vec<(
        super::interface::DeclareMemberReturn,
        ElgamalBls12_381ArkworksDeclarationError,
    )> = invalid_intervals
        .into_iter()
        .map(|(min_bytes, max_bytes)| {
            let member_bounds =
                build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
                    min_draw_byte_length: Some(min_bytes),
                    max_draw_byte_length: Some(max_bytes),
                });
            let params = build_declare_member_params(DeclareMemberParamsOverrides {
                entropy_member_draw_bounds: Some(member_bounds),
            });
            let actual = declare_member(&deps, params, payload);
            let expected = ElgamalBls12_381ArkworksDeclarationError::EntropyScope(
                EntropyDeclarationError::HandleScopeExceedsBounds {
                    allowed_bounds: member_bounds,
                    requested_bounds: required_bounds,
                },
            );
            (actual, expected)
        })
        .collect();

    // Assert
    for (actual, expected) in outcomes {
        assert_eq!(actual, Err(expected));
    }
} // declare_member_refuses_entropy_member_bounds_not_enclosing_required_interval

/// Covers: CR-04, BRANCH-INNER-FAMILY-SPELLING, BRANCH-CLOSED-SET-ORDER
/// Contract: ElgamalBls12_381InnerFamily::ALL enumerates {Entropy, Hashing} in strictly ascending derived Ord order with distinct canonical spellings, all owned declaration structs support deterministic Ord/BTreeSet ordering, and all owned types satisfy Send + Sync + 'static.
/// Arrange: ElgamalBls12_381InnerFamily::ALL, a reversed BTreeSet, two distinct DeclareMemberParams ordered by draw bounds, and built owned declaration structs.
/// Act: project canonical spellings, collect reversed ALL into BTreeSet, compare structs via Ord, and check Send + Sync + 'static bounds.
/// Assert: spellings equal ["entropy_port", "hashing_port"], Entropy < Hashing, BTreeSet iteration matches ALL, distinct DeclareMemberParams compare Less, and equal built structs compare Equal.
#[test]
fn inner_family_spellings_closed_set_ordering_and_thread_safety_hold() {
    // Arrange
    let all = ElgamalBls12_381InnerFamily::ALL;
    let deps = build_declare_member_deps(DeclareMemberDepsOverrides::default());
    let params_low = build_declare_member_params(DeclareMemberParamsOverrides {
        entropy_member_draw_bounds: Some(build_entropy_draw_bounds(
            EntropyDrawBoundsConstructorParamsOverrides {
                min_draw_byte_length: Some(1),
                max_draw_byte_length: Some(64),
            },
        )),
    });
    let params_high = build_declare_member_params(DeclareMemberParamsOverrides {
        entropy_member_draw_bounds: Some(build_entropy_draw_bounds(
            EntropyDrawBoundsConstructorParamsOverrides {
                min_draw_byte_length: Some(32),
                max_draw_byte_length: Some(64),
            },
        )),
    });
    let payload = build_declare_member_payload(DeclareMemberPayloadOverrides::default());
    let entropy = build_elgamal_bls12_381_entropy_selection(
        ElgamalBls12_381EntropySelectionOverrides::default(),
    );
    let hashing = build_elgamal_bls12_381_hashing_selection(
        ElgamalBls12_381HashingSelectionOverrides::default(),
    );
    let inner = build_elgamal_bls12_381_inner_selections(
        ElgamalBls12_381InnerSelectionsOverrides::default(),
    );
    let declaration = build_elgamal_bls12_381_arkworks_declaration(
        ElgamalBls12_381ArkworksDeclarationOverrides::default(),
    );
    let success =
        build_declare_member_success_return(DeclareMemberSuccessReturnOverrides::default());

    // Act
    assert_send_sync_static::<DeclareMemberDeps>();
    assert_send_sync_static::<DeclareMemberParams>();
    assert_send_sync_static::<DeclareMemberPayload>();
    assert_send_sync_static::<ElgamalBls12_381InnerFamily>();
    assert_send_sync_static::<ElgamalBls12_381EntropySelection>();
    assert_send_sync_static::<ElgamalBls12_381HashingSelection>();
    assert_send_sync_static::<ElgamalBls12_381InnerSelections>();
    assert_send_sync_static::<ElgamalBls12_381ArkworksDeclaration>();
    assert_send_sync_static::<DeclareMemberSuccessReturn>();
    assert_send_sync_static::<ElgamalBls12_381ArkworksDeclarationError>();
    let spellings = all.map(ElgamalBls12_381InnerFamily::name);
    let ordered_families: Vec<ElgamalBls12_381InnerFamily> = all
        .into_iter()
        .rev()
        .collect::<BTreeSet<ElgamalBls12_381InnerFamily>>()
        .into_iter()
        .collect();
    let params_cmp = params_low.cmp(&params_high);
    let unique_set_len = BTreeSet::from([success.clone(), success]).len();

    // Assert
    assert_eq!(spellings, ["entropy_port", "hashing_port"]);
    assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(ordered_families, all);
    assert_eq!(params_cmp, Ordering::Less);
    assert_eq!(deps.cmp(&deps), Ordering::Equal);
    assert_eq!(payload.cmp(&payload), Ordering::Equal);
    assert_eq!(entropy.cmp(&entropy), Ordering::Equal);
    assert_eq!(hashing.cmp(&hashing), Ordering::Equal);
    assert_eq!(inner.cmp(&inner), Ordering::Equal);
    assert_eq!(declaration.cmp(&declaration), Ordering::Equal);
    assert_eq!(unique_set_len, 1);
} // inner_family_spellings_closed_set_ordering_and_thread_safety_hold

/// Covers: CR-04, BRANCH-INNER-SELECTIONS-ACCESSORS
/// Contract: ElgamalBls12_381EntropySelection, ElgamalBls12_381HashingSelection, and ElgamalBls12_381InnerSelections expose fixed EntropyIdentifier::Os scoped to [32, 64] bytes, HashingIdentifier::CtMerkle with PostQuantumCategory5/DomainSeparated/DomainMessage/{DigestBytes64, ExpandXof}, families {Entropy, Hashing}, and uses_kdf_port() == false.
/// Arrange: built ElgamalBls12_381InnerSelections alongside standalone built entropy and hashing selections and expected [32, 64] EntropyDrawBounds.
/// Act: query every accessor on inner_selections, entropy selection, and hashing selection.
/// Assert: every accessor returns the exact fixed inner-family identifier, least-authority draw scope [32, 64], hashing security/customization/role/operations set, families set, and uses_kdf_port() == false.
#[test]
fn inner_selections_accessors_report_fixed_entropy_and_hashing_with_zero_kdf() {
    // Arrange
    let inner = build_elgamal_bls12_381_inner_selections(
        ElgamalBls12_381InnerSelectionsOverrides::default(),
    );
    let standalone_entropy = build_elgamal_bls12_381_entropy_selection(
        ElgamalBls12_381EntropySelectionOverrides::default(),
    );
    let standalone_hashing = build_elgamal_bls12_381_hashing_selection(
        ElgamalBls12_381HashingSelectionOverrides::default(),
    );
    let expected_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(ELGAMAL_BLS12_381_MIN_ENTROPY_DRAW_BYTES),
        max_draw_byte_length: Some(ELGAMAL_BLS12_381_MAX_ENTROPY_DRAW_BYTES),
    });

    // Act
    let families = inner.families();
    let entropy = inner.entropy();
    let hashing = inner.hashing();
    let uses_kdf = inner.uses_kdf_port();
    let entropy_id = entropy.identifier();
    let handle_scope = entropy.handle_scope();
    let required_bounds = entropy.required_draw_bounds();
    let hashing_id = hashing.identifier();
    let security_tier = hashing.security_tier();
    let customization_mode = hashing.customization_mode();
    let byte_input_role = hashing.byte_input_role();
    let operations = hashing.operations();

    // Assert
    assert_eq!(
        families,
        &BTreeSet::from([
            ElgamalBls12_381InnerFamily::Entropy,
            ElgamalBls12_381InnerFamily::Hashing,
        ])
    );
    assert!(!uses_kdf);
    assert_eq!(entropy, standalone_entropy);
    assert_eq!(hashing, &standalone_hashing);
    assert_eq!(entropy_id, EntropyIdentifier::Os);
    assert_eq!(handle_scope.allowed_draw_bounds(), expected_bounds);
    assert_eq!(required_bounds, expected_bounds);
    assert!(handle_scope.admits_draw_byte_length(ELGAMAL_BLS12_381_MIN_ENTROPY_DRAW_BYTES));
    assert!(handle_scope.admits_draw_byte_length(ELGAMAL_BLS12_381_MAX_ENTROPY_DRAW_BYTES));
    assert!(!handle_scope.admits_draw_byte_length(31));
    assert!(!handle_scope.admits_draw_byte_length(65));
    assert_eq!(hashing_id, HashingIdentifier::CtMerkle);
    assert_eq!(security_tier, HashingSecurityTier::PostQuantumCategory5);
    assert_eq!(
        customization_mode,
        HashingCustomizationMode::DomainSeparated
    );
    assert_eq!(byte_input_role, HashingByteInputRole::DomainMessage);
    assert_eq!(
        operations,
        &BTreeSet::from([
            HashingOperationKind::DigestBytes64,
            HashingOperationKind::ExpandXof,
        ])
    );
} // inner_selections_accessors_report_fixed_entropy_and_hashing_with_zero_kdf

/// Covers: CR-04, BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE
/// Contract: ElgamalBls12_381ArkworksDeclarationError::fmt writes EnvelopeIdentifier::ElgamalBls12_381Arkworks.name() alongside the wrapped upstream Display text (never Debug variant text), and Error::source preserves EntropyDeclarationError or EnvelopeDeclarationError for typed downcasting.
/// Arrange: an EntropyScope variant wrapping HandleScopeExceedsBounds and an EnvelopeDeclaration variant wrapping PostAdmissionRefusalMustBeDeclared.
/// Act: format both variants via Display and downcast Error::source() on both variants.
/// Assert: both Display strings include "elgamal_bls12_381_arkworks" and their upstream Display output without "ElgamalBls12_381Arkworks", and source() downcasts to the exact upstream errors.
#[test]
fn declaration_error_display_and_source_preserve_both_upstream_variants() {
    // Arrange
    let narrow_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(1),
        max_draw_byte_length: Some(32),
    });
    let required_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(ELGAMAL_BLS12_381_MIN_ENTROPY_DRAW_BYTES),
        max_draw_byte_length: Some(ELGAMAL_BLS12_381_MAX_ENTROPY_DRAW_BYTES),
    });
    let upstream_entropy = EntropyDeclarationError::HandleScopeExceedsBounds {
        allowed_bounds: narrow_bounds,
        requested_bounds: required_bounds,
    };
    let upstream_envelope = EnvelopeDeclarationError::PostAdmissionRefusalMustBeDeclared {
        identifier: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
    };
    let entropy_err = ElgamalBls12_381ArkworksDeclarationError::EntropyScope(upstream_entropy);
    let envelope_err =
        ElgamalBls12_381ArkworksDeclarationError::EnvelopeDeclaration(upstream_envelope.clone());

    // Act
    let entropy_display = entropy_err.to_string();
    let envelope_display = envelope_err.to_string();
    let entropy_source = entropy_err
        .source()
        .and_then(|err| err.downcast_ref::<EntropyDeclarationError>());
    let envelope_source = envelope_err
        .source()
        .and_then(|err| err.downcast_ref::<EnvelopeDeclarationError>());

    // Assert
    assert!(entropy_display.contains(EnvelopeIdentifier::ElgamalBls12_381Arkworks.name()));
    assert!(entropy_display.contains(&upstream_entropy.to_string()));
    assert!(!entropy_display.contains("ElgamalBls12_381Arkworks"));
    assert_eq!(entropy_source, Some(&upstream_entropy));
    assert!(envelope_display.contains(EnvelopeIdentifier::ElgamalBls12_381Arkworks.name()));
    assert!(envelope_display.contains(&upstream_envelope.to_string()));
    assert!(!envelope_display.contains("ElgamalBls12_381Arkworks"));
    assert_eq!(envelope_source, Some(&upstream_envelope));
} // declaration_error_display_and_source_preserve_both_upstream_variants
