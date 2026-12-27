//! Unit tests covering construction, narrowed entropy-scope refusal, missing inner collaborator refusal, projections, and secret-free `Debug` for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use chain_forms_port::call::{ChainFormsCallDepsOverrides, build_chain_forms_call_deps};
use entropy_port::call::{EntropyCallDepsOverrides, build_entropy_call_deps};
use entropy_port::declaration::{
    EntropyDrawBounds, EntropyDrawBoundsConstructorParams, EntropyIdentifier,
};
use entropy_port::port::IEntropyPort;
use entropy_port::port_substitute::{
    EntropyPortSubstituteConstructorParamsOverrides, EntropySubstituteInitialState,
    build_entropy_port_substitute,
};
use envelope_port::call::EnvelopeCallDeps;
use hashing_port::call::{HashingCallDepsOverrides, build_hashing_call_deps};
use hashing_port::declaration::{
    HashingIdentifier, HashingMemberDeclarationConstructorParamsOverrides,
    build_hashing_member_declaration,
};
use kem_port::call::{KemCallDepsOverrides, build_kem_call_deps};
use proof_port::declaration::{
    DeliveryProofCollaboratorRole, DeliveryProofIdentifier, DeliveryProofOperationKind,
};
use proof_port::port::{DeliveryProofExecutionContext, DeliveryProofPortBox};
use protocol_products::delivery_statements::VerifierForm;

use crate::declaration::{
    SchnorrBls12_381ArkworksDeclarationOverrides, build_schnorr_bls12_381_arkworks_declaration,
};
use crate::error::SchnorrBls12_381ArkworksError;

use super::{
    MINT_NONCE_LABELS, PROVER_MASKING_NONCE_DRAW_BYTES, SchnorrBls12_381ArkworksConcrete,
    SchnorrBls12_381ArkworksConcreteDeps, SchnorrBls12_381ArkworksConcreteDepsOverrides,
    SchnorrBls12_381ArkworksConcreteParams, SchnorrBls12_381ArkworksConcreteParamsOverrides,
    TRANSFER_NONCE_LABELS, build_schnorr_bls12_381_arkworks_concrete_deps,
    build_schnorr_bls12_381_arkworks_concrete_params,
};

pub(super) fn poll_ready<T>(mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> T {
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..256_u32 {
        if let Poll::Ready(value) = future.as_mut().poll(&mut cx) {
            return value;
        }
    }
    panic!("concrete future remained pending past 256 polls")
}

pub(super) fn default_exec_context(seed: u8) -> DeliveryProofExecutionContext {
    DeliveryProofExecutionContext {
        idempotency_key: build_stage_idempotency_key(
            StageIdempotencyKeyConstructorParamsOverrides {
                correlation_id: Some([seed; 32]),
                stage_identity_digest: Some([seed.wrapping_add(1); 64]),
                ..StageIdempotencyKeyConstructorParamsOverrides::default()
            },
        ),
        input_fingerprint: None,
    }
}

pub(super) fn deps_with_entropy_state(
    state: EntropySubstituteInitialState,
) -> SchnorrBls12_381ArkworksConcreteDeps {
    let decl = build_schnorr_bls12_381_arkworks_declaration(
        SchnorrBls12_381ArkworksDeclarationOverrides::default(),
    );
    let substitute: Arc<dyn IEntropyPort> = Arc::new(build_entropy_port_substitute(
        EntropyPortSubstituteConstructorParamsOverrides {
            handle_scope: Some(decl.inner_selections().entropy_handle_scope()),
            initial_state: Some(state),
            ..EntropyPortSubstituteConstructorParamsOverrides::default()
        },
    ));
    let mut members: BTreeMap<EntropyIdentifier, Arc<dyn IEntropyPort>> = BTreeMap::new();
    members.insert(EntropyIdentifier::Os, substitute);
    let entropy_call_deps = build_entropy_call_deps(members, EntropyCallDepsOverrides::default());
    build_schnorr_bls12_381_arkworks_concrete_deps(SchnorrBls12_381ArkworksConcreteDepsOverrides {
        entropy_call_deps: Some(entropy_call_deps),
        ..SchnorrBls12_381ArkworksConcreteDepsOverrides::default()
    })
}

/// Covers: CD-01, CD-02, CR-09, BRANCH-CONCRETE-TRY-NEW-ENTROPY-SCOPE-EXCLUDES-NONCE-WIDTH
/// Contract: SchnorrBls12_381ArkworksConcrete::try_new fails closed with MaskingEntropyWidth when entropy_handle_scope excludes 64 bytes (below min or above max).
/// Arrange: valid deps and two narrowed declarations whose entropy bounds [32, 48] and [96, 128] exclude 64 bytes.
/// Act: invoke SchnorrBls12_381ArkworksConcrete::try_new on both narrowed declarations.
/// Assert: both return Err(MaskingEntropyWidth) reporting expected 64 and the violating bound width (48 and 96).
#[test]
fn try_new_refuses_entropy_scope_excluding_nonce_width() {
    // Arrange
    let base_decl = build_schnorr_bls12_381_arkworks_declaration(
        SchnorrBls12_381ArkworksDeclarationOverrides::default(),
    );
    let max_too_low = base_decl
        .try_narrow_entropy_scope(
            EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
                min_draw_byte_length: 32,
                max_draw_byte_length: 48,
            })
            .expect("valid [32, 48] bounds"),
        )
        .expect("narrowing to [32, 48] succeeds");
    let min_too_high = base_decl
        .try_narrow_entropy_scope(
            EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
                min_draw_byte_length: 96,
                max_draw_byte_length: 128,
            })
            .expect("valid [96, 128] bounds"),
        )
        .expect("narrowing to [96, 128] succeeds");
    let deps = build_schnorr_bls12_381_arkworks_concrete_deps(
        SchnorrBls12_381ArkworksConcreteDepsOverrides::default(),
    );

    // Act
    let err_low = SchnorrBls12_381ArkworksConcrete::try_new(
        deps.clone(),
        SchnorrBls12_381ArkworksConcreteParams {
            declaration: max_too_low,
        },
    )
    .expect_err("max < 64 must fail closed");
    let err_high = SchnorrBls12_381ArkworksConcrete::try_new(
        deps,
        SchnorrBls12_381ArkworksConcreteParams {
            declaration: min_too_high,
        },
    )
    .expect_err("min > 64 must fail closed");

    // Assert
    assert_eq!(
        err_low,
        SchnorrBls12_381ArkworksError::MaskingEntropyWidth {
            operation: DeliveryProofOperationKind::ProveMint,
            expected_byte_length: PROVER_MASKING_NONCE_DRAW_BYTES,
            actual_byte_length: 48,
        }
    );
    assert_eq!(
        err_high,
        SchnorrBls12_381ArkworksError::MaskingEntropyWidth {
            operation: DeliveryProofOperationKind::ProveMint,
            expected_byte_length: PROVER_MASKING_NONCE_DRAW_BYTES,
            actual_byte_length: 96,
        }
    );
} // try_new_refuses_entropy_scope_excluding_nonce_width

/// Covers: CR-09, BRANCH-CONCRETE-TRY-NEW-MISSING-INNER-COLLABORATOR
/// Contract: SchnorrBls12_381ArkworksConcrete::try_new checks all five declared inner collaborators in deterministic DeliveryProofCollaboratorRole order and refuses any missing or mismatched registration.
/// Arrange: base valid deps and params plus five mutated deps each dropping one declared inner collaborator, plus a hashing member carrying a mismatched declaration identifier.
/// Act: call SchnorrBls12_381ArkworksConcrete::try_new on each of the six invalid deps configurations.
/// Assert: each returns Err(CollaboratorOutputMismatch { operation: Verify, role }) naming the exact missing DeliveryProofCollaboratorRole.
#[test]
fn try_new_refuses_each_missing_inner_collaborator_in_deterministic_order() {
    // Arrange
    let base_deps = build_schnorr_bls12_381_arkworks_concrete_deps(
        SchnorrBls12_381ArkworksConcreteDepsOverrides::default(),
    );
    let params = build_schnorr_bls12_381_arkworks_concrete_params(
        SchnorrBls12_381ArkworksConcreteParamsOverrides::default(),
    );
    let missing_entropy = SchnorrBls12_381ArkworksConcreteDeps {
        entropy_call_deps: build_entropy_call_deps(
            BTreeMap::new(),
            EntropyCallDepsOverrides::default(),
        ),
        ..base_deps.clone()
    };
    let missing_hashing = SchnorrBls12_381ArkworksConcreteDeps {
        hashing_call_deps: build_hashing_call_deps(HashingCallDepsOverrides::default()),
        ..base_deps.clone()
    };
    let mut mismatched_hashing = base_deps.clone();
    if let Some(member) = mismatched_hashing
        .hashing_call_deps
        .members
        .get_mut(&HashingIdentifier::CtMerkle)
    {
        member.declaration =
            build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
                identifier: Some(HashingIdentifier::Blake3Bao),
                ..HashingMemberDeclarationConstructorParamsOverrides::default()
            });
    }
    let missing_chain_forms = SchnorrBls12_381ArkworksConcreteDeps {
        chain_forms_call_deps: build_chain_forms_call_deps(
            BTreeMap::new(),
            ChainFormsCallDepsOverrides::default(),
        ),
        ..base_deps.clone()
    };
    let missing_kem = SchnorrBls12_381ArkworksConcreteDeps {
        kem_call_deps: build_kem_call_deps(KemCallDepsOverrides {
            members: Some(BTreeMap::new()),
        }),
        ..base_deps.clone()
    };
    let missing_envelope = SchnorrBls12_381ArkworksConcreteDeps {
        envelope_call_deps: EnvelopeCallDeps {
            members: BTreeMap::new(),
        },
        ..base_deps
    };

    // Act
    let r_entropy = SchnorrBls12_381ArkworksConcrete::try_new(missing_entropy, params.clone());
    let r_hashing = SchnorrBls12_381ArkworksConcrete::try_new(missing_hashing, params.clone());
    let r_hash_mismatch =
        SchnorrBls12_381ArkworksConcrete::try_new(mismatched_hashing, params.clone());
    let r_chain = SchnorrBls12_381ArkworksConcrete::try_new(missing_chain_forms, params.clone());
    let r_kem = SchnorrBls12_381ArkworksConcrete::try_new(missing_kem, params.clone());
    let r_envelope = SchnorrBls12_381ArkworksConcrete::try_new(missing_envelope, params);

    // Assert
    assert_eq!(
        r_entropy.expect_err("missing entropy must fail"),
        SchnorrBls12_381ArkworksError::CollaboratorOutputMismatch {
            operation: DeliveryProofOperationKind::Verify,
            role: DeliveryProofCollaboratorRole::ProverMaskingEntropy,
        }
    );
    assert_eq!(
        r_hashing.expect_err("missing hashing must fail"),
        SchnorrBls12_381ArkworksError::CollaboratorOutputMismatch {
            operation: DeliveryProofOperationKind::Verify,
            role: DeliveryProofCollaboratorRole::TranscriptDigestAndXof,
        }
    );
    assert_eq!(
        r_hash_mismatch.expect_err("mismatched hashing declaration must fail"),
        SchnorrBls12_381ArkworksError::CollaboratorOutputMismatch {
            operation: DeliveryProofOperationKind::Verify,
            role: DeliveryProofCollaboratorRole::TranscriptDigestAndXof,
        }
    );
    assert_eq!(
        r_chain.expect_err("missing chain-forms must fail"),
        SchnorrBls12_381ArkworksError::CollaboratorOutputMismatch {
            operation: DeliveryProofOperationKind::Verify,
            role: DeliveryProofCollaboratorRole::CanonicalChainForms,
        }
    );
    assert_eq!(
        r_kem.expect_err("missing kem must fail"),
        SchnorrBls12_381ArkworksError::CollaboratorOutputMismatch {
            operation: DeliveryProofOperationKind::Verify,
            role: DeliveryProofCollaboratorRole::CredentialKemSlot,
        }
    );
    assert_eq!(
        r_envelope.expect_err("missing envelope must fail"),
        SchnorrBls12_381ArkworksError::CollaboratorOutputMismatch {
            operation: DeliveryProofOperationKind::Verify,
            role: DeliveryProofCollaboratorRole::RecipientEnvelopeSlot,
        }
    );
} // try_new_refuses_each_missing_inner_collaborator_in_deterministic_order

/// Covers: CD-01, CD-02, CD-03, CD-08, CR-09, BRANCH-CONCRETE-TRY-NEW-VALID, BRANCH-CONCRETE-PROJECTIONS-AND-SECRET-FREE-DEBUG
/// Contract: SchnorrBls12_381ArkworksConcrete::try_new admits narrowed [64, 64] entropy bounds with all five collaborators, projects declaration/settings/inner_selections, renders secret-free Debug, and boxes into DeliveryProofPortBox.
/// Arrange: valid deps and a declaration narrowed to exact [64, 64] entropy draw bounds.
/// Act: construct SchnorrBls12_381ArkworksConcrete, inspect all getters and Debug outputs, check nonce label constants, and box via into_port_box().
/// Assert: getters match expected declaration/settings/inner_selections, Debug outputs contain struct names without arkworks internals, nonce labels are distinct, and into_port_box() succeeds.
#[test]
fn try_new_valid_narrowed_64_projections_and_secret_free_debug() {
    // Arrange
    let base_decl = build_schnorr_bls12_381_arkworks_declaration(
        SchnorrBls12_381ArkworksDeclarationOverrides::default(),
    );
    let exact_64 = base_decl
        .try_narrow_entropy_scope(
            EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
                min_draw_byte_length: PROVER_MASKING_NONCE_DRAW_BYTES,
                max_draw_byte_length: PROVER_MASKING_NONCE_DRAW_BYTES,
            })
            .expect("valid [64, 64] bounds"),
        )
        .expect("narrowing to [64, 64] succeeds");
    let deps = build_schnorr_bls12_381_arkworks_concrete_deps(
        SchnorrBls12_381ArkworksConcreteDepsOverrides::default(),
    );
    let params = SchnorrBls12_381ArkworksConcreteParams {
        declaration: exact_64.clone(),
    };

    // Act
    let deps_debug = format!("{deps:?}");
    let concrete = SchnorrBls12_381ArkworksConcrete::try_new(deps, params)
        .expect("exact [64, 64] scope with all collaborators constructs cleanly");
    let concrete_debug = format!("{concrete:?}");
    let projected_decl = concrete.declaration().clone();
    let projected_member = concrete.member_declaration().clone();
    let projected_settings = concrete.admitted_settings();
    let projected_inner = concrete.inner_selections();
    let _boxed: DeliveryProofPortBox = concrete.into_port_box();

    // Assert
    assert_eq!(PROVER_MASKING_NONCE_DRAW_BYTES, 64);
    assert_eq!(
        MINT_NONCE_LABELS,
        [
            b"alpha".as_slice(),
            b"r".as_slice(),
            b"rho".as_slice(),
            b"sigma".as_slice(),
        ]
    );
    assert_eq!(
        TRANSFER_NONCE_LABELS,
        [
            b"x_s".as_slice(),
            b"y_s".as_slice(),
            b"s".as_slice(),
            b"rho".as_slice(),
            b"sigma".as_slice(),
        ]
    );
    assert_eq!(projected_decl, exact_64);
    assert_eq!(projected_member, *exact_64.member_declaration());
    assert_eq!(projected_settings, exact_64.admitted_settings());
    assert_eq!(projected_inner, exact_64.inner_selections());
    assert_eq!(
        projected_member.identifier(),
        DeliveryProofIdentifier::SchnorrBls12_381Arkworks
    );
    assert_eq!(
        projected_decl.verifier_form(),
        VerifierForm::SchnorrG2Direct
    );
    assert!(deps_debug.contains("SchnorrBls12_381ArkworksConcreteDeps"));
    assert!(concrete_debug.contains("SchnorrBls12_381ArkworksConcrete"));
    assert!(!concrete_debug.contains("ark_bls12_381"));
} // try_new_valid_narrowed_64_projections_and_secret_free_debug
