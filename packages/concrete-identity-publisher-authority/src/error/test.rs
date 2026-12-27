//! Unit tests for closed error-classification identifiers, boundary admission refusals, cause classification, layout invariants, and test-support builders in [`super`] (`IW-01`, `IW-03`, `PC-01`, `XA-04`, `S42`).

use std::collections::BTreeSet;
use std::error::Error as StdError;
use std::fmt::Display;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use chain_forms_port::declaration::ChainFormsOperationKind;
use chain_forms_port::error::{ChainFormsErrorParamsOverrides, build_chain_forms_error};
use chain_port::declaration::ChainOperation;
use chain_port::error::{ChainErrorOverrides, build_chain_error};
use hashing_port::declaration::HashingOperationKind;
use hashing_port::error::{HashingErrorConstructorParamsOverrides, build_hashing_error};
use identity_port::acceptance::IdentityCompositionRefusal;
use identity_port::declaration::{
    IdentityCapabilityLayer, IdentityDeclarationError, IdentityIdentifier, IdentityOperationKind,
};
use identity_port::error::{IdentityRecoverableDisposition, IdentityRecoveryAction};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::key_commitment::DidDocumentAnchorFormDescriptor;
use signature_port::declaration::SignatureOperationKind;
use signature_port::error::{SignatureErrorConstructorParamsOverrides, build_signature_error};

use crate::declaration::PublisherAuthorityIdentityDeclarationError;

use super::{
    AuthorityBindingRejectionReason, DidAnchorRejectionReason, PublisherAuthorityErrorDomain,
    PublisherAuthorityErrorIdentifierRefusal, PublisherAuthorityFailureCategory,
    PublisherAuthorityIdentityCause, PublisherAuthorityIdentityError,
    PublisherAuthorityIdentityErrorOutcome, PublisherAuthorityIdentityErrorParamsOverrides,
    PublisherAuthorityIdentityErrorRecoverySplitOverrides, PublisherAuthorityInnerPortFamily,
    build_publisher_authority_identity_error, build_publisher_authority_identity_error_params,
    build_publisher_authority_identity_error_recovery_split,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn assert_identifier_contract<T>(
    all: &[T],
    expected_names: &[&str],
    domain: PublisherAuthorityErrorDomain,
    name_fn: fn(T) -> &'static str,
    wire_code_fn: fn(T) -> u8,
    from_name_fn: fn(&str) -> Result<T, PublisherAuthorityErrorIdentifierRefusal>,
    from_code_fn: fn(u8) -> Result<T, PublisherAuthorityErrorIdentifierRefusal>,
) where
    T: Copy
        + Ord
        + Display
        + std::fmt::Debug
        + TryFrom<&'static str, Error = PublisherAuthorityErrorIdentifierRefusal>
        + TryFrom<u8, Error = PublisherAuthorityErrorIdentifierRefusal>,
{
    assert_eq!(all.len(), expected_names.len());
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(wire_code_fn(pair[0]) < wire_code_fn(pair[1]));
    }
    let btree: Vec<T> = all
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    assert_eq!(btree.as_slice(), all);

    let mut seen_names = BTreeSet::new();
    let mut seen_codes = BTreeSet::new();
    for (idx, &variant) in all.iter().enumerate() {
        let name = name_fn(variant);
        let code = wire_code_fn(variant);
        assert_eq!(name, expected_names[idx]);
        assert_eq!(variant.to_string(), name);
        assert_ne!(code, 0_u8);
        assert!(seen_names.insert(name));
        assert!(seen_codes.insert(code));
        assert_eq!(from_name_fn(name), Ok(variant));
        assert_eq!(T::try_from(name), Ok(variant));
        assert_eq!(from_code_fn(code), Ok(variant));
        assert_eq!(T::try_from(code), Ok(variant));
    }

    for invalid_name in ["", "UNKNOWN", " domain", "domain "] {
        let expected_err = PublisherAuthorityErrorIdentifierRefusal::UnrecognizedName {
            domain,
            unrecognized_name: invalid_name.to_owned(),
        };
        assert_eq!(from_name_fn(invalid_name), Err(expected_err.clone()));
        assert_eq!(T::try_from(invalid_name), Err(expected_err));
    }

    let out_of_range = u8::try_from(all.len()).map_or(u8::MAX, |len| len.saturating_add(1));
    for invalid_code in [0_u8, out_of_range, u8::MAX] {
        let expected_err = PublisherAuthorityErrorIdentifierRefusal::InvalidWireCode {
            domain,
            wire_code: invalid_code,
        };
        assert_eq!(from_code_fn(invalid_code), Err(expected_err.clone()));
        assert_eq!(T::try_from(invalid_code), Err(expected_err));
    }
}

/// Covers: IW-01, IW-03, PC-01, XA-04, S42, BRANCH-IDENTITY-ERROR-IDENTIFIER-ORDER-SPELLING-AND-CODE, BRANCH-IDENTITY-ERROR-IDENTIFIER-ADMIT-KNOWN, BRANCH-IDENTITY-ERROR-IDENTIFIER-REFUSE-UNKNOWN
/// Contract: All five closed error-classification identifier enums expose strictly ascending ALL/Ord/wire_code sequences, canonical snake-case names matching Display, lossless known admission, and fail-closed unknown text/wire-code refusal.
/// Arrange: expected canonical spelling tables for all five closed identifier enums.
/// Act: evaluate ALL ordering, BTreeSet sorting, name(), wire_code(), Display, try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> across valid and invalid inputs.
/// Assert: every enum passes ordering, spelling, nonzero wire-code, round-trip admission, and typed refusal checks.
#[test]
fn all_closed_error_identifiers_enforce_ordering_spellings_wire_codes_and_admission() {
    // Arrange
    let domain_names = [
        "domain",
        "failure_category",
        "inner_port_family",
        "did_rejection",
        "binding_violation",
    ];
    let category_names = [
        "declaration_invariant",
        "composition_admission",
        "receipt_decode",
        "did_anchor_conflict",
        "capability_layer_reuse",
        "authority_verification",
        "inner_port_failure",
    ];
    let family_names = ["hashing", "signature", "transcript_forms", "chain_ledger"];
    let did_names = [
        "forbidden_private_key",
        "mixed_verification_methods",
        "akp_thumbprint_divergence",
        "jcs_digest_conflict",
        "principal_binding_mismatch",
        "envelope_key_discrepancy",
    ];
    let binding_names = [
        "unsupported_authority_posture",
        "pq_anchor_commitment_invalid",
        "recipient_pop_rejected",
        "handshake_policy_violation",
        "on_chain_authority_divergence",
    ];

    // Act
    assert_identifier_contract(
        &PublisherAuthorityErrorDomain::ALL,
        &domain_names,
        PublisherAuthorityErrorDomain::Domain,
        PublisherAuthorityErrorDomain::name,
        PublisherAuthorityErrorDomain::wire_code,
        PublisherAuthorityErrorDomain::try_from_name,
        PublisherAuthorityErrorDomain::try_from_wire_code,
    );
    assert_identifier_contract(
        &PublisherAuthorityFailureCategory::ALL,
        &category_names,
        PublisherAuthorityErrorDomain::FailureCategory,
        PublisherAuthorityFailureCategory::name,
        PublisherAuthorityFailureCategory::wire_code,
        PublisherAuthorityFailureCategory::try_from_name,
        PublisherAuthorityFailureCategory::try_from_wire_code,
    );
    assert_identifier_contract(
        &PublisherAuthorityInnerPortFamily::ALL,
        &family_names,
        PublisherAuthorityErrorDomain::InnerPortFamily,
        PublisherAuthorityInnerPortFamily::name,
        PublisherAuthorityInnerPortFamily::wire_code,
        PublisherAuthorityInnerPortFamily::try_from_name,
        PublisherAuthorityInnerPortFamily::try_from_wire_code,
    );
    assert_identifier_contract(
        &DidAnchorRejectionReason::ALL,
        &did_names,
        PublisherAuthorityErrorDomain::DidRejection,
        DidAnchorRejectionReason::name,
        DidAnchorRejectionReason::wire_code,
        DidAnchorRejectionReason::try_from_name,
        DidAnchorRejectionReason::try_from_wire_code,
    );
    assert_identifier_contract(
        &AuthorityBindingRejectionReason::ALL,
        &binding_names,
        PublisherAuthorityErrorDomain::BindingViolation,
        AuthorityBindingRejectionReason::name,
        AuthorityBindingRejectionReason::wire_code,
        AuthorityBindingRejectionReason::try_from_name,
        AuthorityBindingRejectionReason::try_from_wire_code,
    );

    // Assert
    assert_eq!(PublisherAuthorityErrorDomain::ALL.len(), 5);
    assert_eq!(PublisherAuthorityFailureCategory::ALL.len(), 7);
    assert_eq!(PublisherAuthorityInnerPortFamily::ALL.len(), 4);
    assert_eq!(DidAnchorRejectionReason::ALL.len(), 6);
    assert_eq!(AuthorityBindingRejectionReason::ALL.len(), 5);
}

/// Covers: XA-04, BRANCH-IDENTITY-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE, BRANCH-IDENTITY-ERROR-SOURCE-CHAIN
/// Contract: PublisherAuthorityErrorIdentifierRefusal renders secret-free Display text containing the domain name and returns None from std::error::Error::source.
/// Arrange: UnrecognizedName and InvalidWireCode refusal instances.
/// Act: format both refusals via Display and inspect std::error::Error::source().
/// Assert: Display includes canonical domain spellings and invalid tokens, and source() is None on both variants.
#[test]
fn identifier_refusal_display_and_source_chain() {
    // Arrange
    let name_refusal = PublisherAuthorityErrorIdentifierRefusal::UnrecognizedName {
        domain: PublisherAuthorityErrorDomain::DidRejection,
        unrecognized_name: "bad_reason".to_owned(),
    };
    let code_refusal = PublisherAuthorityErrorIdentifierRefusal::InvalidWireCode {
        domain: PublisherAuthorityErrorDomain::BindingViolation,
        wire_code: 0,
    };

    // Act
    let name_display = name_refusal.to_string();
    let code_display = code_refusal.to_string();
    let name_source = name_refusal.source();
    let code_source = code_refusal.source();

    // Assert
    assert!(name_display.contains("did_rejection"));
    assert!(name_display.contains("bad_reason"));
    assert!(code_display.contains("binding_violation"));
    assert!(code_display.contains('0'));
    assert!(name_source.is_none());
    assert!(code_source.is_none());
}

/// Covers: IW-01, IW-03, PC-01, S42, BRANCH-IDENTITY-CAUSE-CLASSIFICATION
/// Contract: PublisherAuthorityIdentityCause::category and inner_port_family map every one of the 10 closed cause variants to its exact PublisherAuthorityFailureCategory and Option<PublisherAuthorityInnerPortFamily>.
/// Arrange: all 10 PublisherAuthorityIdentityCause variants covering local and inner-port errors.
/// Act: evaluate category() and inner_port_family() on every variant.
/// Assert: all 10 (category, inner_port_family) pairs match the module contract exactly.
#[test]
fn cause_classification_maps_all_ten_variants_exhaustively() {
    // Arrange
    let cases = [
        (
            PublisherAuthorityIdentityCause::Declaration(
                PublisherAuthorityIdentityDeclarationError::UnexpectedMemberIdentifier {
                    expected: IdentityIdentifier::PublisherAuthority,
                    actual: IdentityIdentifier::Escrow,
                },
            ),
            PublisherAuthorityFailureCategory::DeclarationInvariant,
            None,
        ),
        (
            PublisherAuthorityIdentityCause::Composition(
                IdentityCompositionRefusal::LaunchStageHandshakeDisallowedOnChainPq,
            ),
            PublisherAuthorityFailureCategory::CompositionAdmission,
            None,
        ),
        (
            PublisherAuthorityIdentityCause::Receipt(IdentityDeclarationError::ZeroAssetRoot),
            PublisherAuthorityFailureCategory::ReceiptDecode,
            None,
        ),
        (
            PublisherAuthorityIdentityCause::DidAnchor {
                reason: DidAnchorRejectionReason::AkpThumbprintDivergence,
                did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
            },
            PublisherAuthorityFailureCategory::DidAnchorConflict,
            None,
        ),
        (
            PublisherAuthorityIdentityCause::CapabilityLayerReuse {
                first_layer: IdentityCapabilityLayer::ChainSigning,
                second_layer: IdentityCapabilityLayer::RecipientEnvelopeKey,
            },
            PublisherAuthorityFailureCategory::CapabilityLayerReuse,
            None,
        ),
        (
            PublisherAuthorityIdentityCause::AuthorityBinding {
                reason: AuthorityBindingRejectionReason::PqAnchorCommitmentInvalid,
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                envelope_public_key_form: Some(
                    EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                ),
                pop_statement_form: Some(PopStatementFormDescriptor::MlweCat5T1ShortKeyPop),
            },
            PublisherAuthorityFailureCategory::AuthorityVerification,
            None,
        ),
        (
            PublisherAuthorityIdentityCause::Hashing {
                operation: HashingOperationKind::CommitMerkle,
                source: Box::new(build_hashing_error(
                    HashingErrorConstructorParamsOverrides::default(),
                )),
            },
            PublisherAuthorityFailureCategory::InnerPortFailure,
            Some(PublisherAuthorityInnerPortFamily::Hashing),
        ),
        (
            PublisherAuthorityIdentityCause::Signature {
                operation: SignatureOperationKind::Verify,
                source: Box::new(build_signature_error(
                    SignatureErrorConstructorParamsOverrides::default(),
                )),
            },
            PublisherAuthorityFailureCategory::InnerPortFailure,
            Some(PublisherAuthorityInnerPortFamily::Signature),
        ),
        (
            PublisherAuthorityIdentityCause::ChainForms {
                operation: ChainFormsOperationKind::DerivePrincipal,
                source: Box::new(build_chain_forms_error(
                    ChainFormsErrorParamsOverrides::default(),
                )),
            },
            PublisherAuthorityFailureCategory::InnerPortFailure,
            Some(PublisherAuthorityInnerPortFamily::TranscriptForms),
        ),
        (
            PublisherAuthorityIdentityCause::Ledger {
                operation: ChainOperation::ReadAccountAndEnvelopeKeys,
                source: Box::new(build_chain_error(ChainErrorOverrides::default())),
            },
            PublisherAuthorityFailureCategory::InnerPortFailure,
            Some(PublisherAuthorityInnerPortFamily::ChainLedger),
        ),
    ];

    // Act
    let actual: Vec<(
        PublisherAuthorityFailureCategory,
        Option<PublisherAuthorityInnerPortFamily>,
    )> = cases
        .iter()
        .map(|(cause, _, _)| (cause.category(), cause.inner_port_family()))
        .collect();

    // Assert
    for (idx, (_, expected_category, expected_family)) in cases.iter().enumerate() {
        assert_eq!(actual[idx], (*expected_category, *expected_family));
    }
}

/// Covers: IW-01, PC-01, XA-04, BRANCH-IDENTITY-ERROR-NEW-RECOVERABLE
/// Contract: PublisherAuthorityIdentityError is pointer-sized, Send + Sync + 'static, and test-support builders produce valid overridden params, errors, and recovery splits.
/// Arrange: default and overridden test-support builder inputs with a StageIdempotencyKey and public SingleUseWrapper.
/// Act: check Send + Sync + 'static bounds, size_of::<PublisherAuthorityIdentityError>(), and construct values via build_publisher_authority_identity_error_params, build_publisher_authority_identity_error, and build_publisher_authority_identity_error_recovery_split.
/// Assert: size equals usize, all thread-safety bounds hold, and builder defaults/overrides populate exact expected fields.
#[test]
fn pointer_size_thread_safety_and_test_support_builders() {
    // Arrange
    assert_send_sync_static::<PublisherAuthorityErrorIdentifierRefusal>();
    assert_send_sync_static::<PublisherAuthorityIdentityCause>();
    assert_send_sync_static::<PublisherAuthorityIdentityErrorOutcome>();
    assert_send_sync_static::<PublisherAuthorityIdentityError>();
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let wrapper =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
    let wrapper_form = wrapper.form_descriptor();

    // Act
    let default_params = build_publisher_authority_identity_error_params(
        PublisherAuthorityIdentityErrorParamsOverrides::default(),
    );
    let custom_error =
        build_publisher_authority_identity_error(PublisherAuthorityIdentityErrorParamsOverrides {
            operation: Some(IdentityOperationKind::BindPublisherAuthority),
            capability_layer: Some(IdentityCapabilityLayer::ChainSigning),
            recovery_action: Some(IdentityRecoveryAction::ProveExplicitPublisherAuthority),
            stage_idempotency_key: Some(Some(stage_key)),
            cause: None,
            outcome: Some(PublisherAuthorityIdentityErrorOutcome::Recoverable {
                disposition: IdentityRecoverableDisposition::PreEffectFailure,
                unconsumed_single_use_inputs: vec![wrapper],
            }),
        });
    let split = build_publisher_authority_identity_error_recovery_split(
        PublisherAuthorityIdentityErrorRecoverySplitOverrides::default(),
    );

    // Assert
    assert_eq!(
        std::mem::size_of::<PublisherAuthorityIdentityError>(),
        std::mem::size_of::<usize>()
    );
    assert_eq!(
        default_params.operation,
        IdentityOperationKind::VerifyDidAnchor
    );
    assert_eq!(
        custom_error.operation(),
        IdentityOperationKind::BindPublisherAuthority
    );
    assert_eq!(
        custom_error.capability_layer(),
        IdentityCapabilityLayer::ChainSigning
    );
    assert_eq!(custom_error.stage_idempotency_key(), Some(&stage_key));
    assert_eq!(
        custom_error.unconsumed_single_use_forms(),
        vec![wrapper_form]
    );
    assert!(split.unconsumed_single_use_inputs.is_empty());
}
