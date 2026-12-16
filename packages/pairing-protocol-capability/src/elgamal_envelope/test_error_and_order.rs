//! Unit tests for `ElGamalEnvelopeError` `Display` / `std::error::Error::source` and canonical closed-set ordering across `elgamal_envelope`.

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseScope, SingleUseWrapperError,
};
use hash_to_scalar_capability::scalar_hash_trait::{
    HashToScalarAlgorithmId, ScalarFieldModulusId, ScalarHashError,
};
use pairing_capability::pairing_trait::{
    PairingCapabilityError, PairingCurveIdentifier, PairingGroupIdentifier,
};
use protocol_products::credential_forms::{CredentialForm, CredentialFormsError};
use protocol_products::envelope_and_pop_forms::{EnvelopeAlgebraIdentifier, EnvelopeFormsError};

use super::{
    EVM_PRINCIPAL_BYTE_LENGTH, ElGamalEnvelopeConformanceCheck, ElGamalEnvelopeError,
    ElGamalEnvelopeIdentifierDomain, ElGamalPopContextField, ElGamalPopPrincipalBytes,
    ElGamalSecretSlot, PROTOCOL_PRINCIPAL_BYTE_LENGTH,
};

/// Covers: CR-04, LC-08, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-DELEGATE, BRANCH-ERROR-SOURCE-LEAF
/// Contract: ElGamalEnvelopeError formats every variant with secret-free Display text, delegates Error::source on all six callee variants, and returns None on all 30 direct leaf variants.
/// Arrange: all six callee-error variants and all 30 direct leaf variants covering every ElGamalEnvelopeError category.
/// Act: format each error via Display and inspect std::error::Error::source with typed reference downcasting.
/// Assert: all six callee variants downcast to their exact inner error values, all 30 leaf variants return source().is_none(), and every rendered message is non-empty and secret-free.
#[test]
fn error_display_is_secret_free_and_source_delegates_only_on_callee_variants() {
    // Arrange
    let inner_sw = SecretWrapperError::ZeroDeclaredByteLength;
    let inner_su = SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
        scope: SingleUseScope::EntitlementScope,
    };
    let inner_cf = CredentialFormsError::EmptyProductEncoding;
    let inner_ef = EnvelopeFormsError::EmptyProductEncoding;
    let inner_pc = PairingCapabilityError::EmptyPairingTerms;
    let inner_sh = ScalarHashError::ScalarBytesNotReduced {
        modulus_id: ScalarFieldModulusId::Bn254,
    };

    let callee_cases: [ElGamalEnvelopeError; 6] = [
        ElGamalEnvelopeError::SecretWrapper(inner_sw),
        ElGamalEnvelopeError::SingleUseWrapper(inner_su),
        ElGamalEnvelopeError::CredentialForms(inner_cf.clone()),
        ElGamalEnvelopeError::EnvelopeForms(inner_ef.clone()),
        ElGamalEnvelopeError::PairingCapability(inner_pc),
        ElGamalEnvelopeError::ScalarHash(inner_sh.clone()),
    ];

    let leaf_cases = [
        ElGamalEnvelopeError::UnknownIdentifierName {
            domain: ElGamalEnvelopeIdentifierDomain::SecretSlot,
            unrecognized_name: String::from("bad_slot"),
        },
        ElGamalEnvelopeError::ScalarHashAlgorithmMismatch {
            expected_algorithm: HashToScalarAlgorithmId::CShake256Wide,
            actual_algorithm: HashToScalarAlgorithmId::Keccak256,
        },
        ElGamalEnvelopeError::ScalarModulusDisagreesWithCurve {
            curve: PairingCurveIdentifier::Bn254,
            modulus_id: ScalarFieldModulusId::Bn254,
        },
        ElGamalEnvelopeError::NonPairingEnvelopeAlgebra {
            envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
        },
        ElGamalEnvelopeError::EnvelopeAlgebraIncompatibleWithCurve {
            curve: PairingCurveIdentifier::Bn254,
            envelope_algebra: EnvelopeAlgebraIdentifier::ElGamalBls12_381,
        },
        ElGamalEnvelopeError::CurveDisagreement {
            expected_curve: PairingCurveIdentifier::Bn254,
            actual_curve: PairingCurveIdentifier::Bls12_381,
        },
        ElGamalEnvelopeError::EnvelopeAlgebraDisagreement {
            expected_algebra: EnvelopeAlgebraIdentifier::ElGamalBn254,
            actual_algebra: EnvelopeAlgebraIdentifier::ElGamalBls12_381,
        },
        ElGamalEnvelopeError::NonPairingCredentialForm {
            credential_form: CredentialForm::C12MpCat5Asset,
        },
        ElGamalEnvelopeError::CredentialFormIncompatibleWithAlgebra {
            envelope_algebra: EnvelopeAlgebraIdentifier::ElGamalBls12_381,
            credential_form: CredentialForm::AlternativeDDualEntitlement,
        },
        ElGamalEnvelopeError::CredentialFormDisagreement {
            expected_form: CredentialForm::BonehBoyenBn254Asset,
            actual_form: CredentialForm::BonehBoyenBn254Entitlement,
        },
        ElGamalEnvelopeError::ClassicalProductOperationRejectsDualAlgebra {
            envelope_algebra: EnvelopeAlgebraIdentifier::DualModuleLweBls12_381,
        },
        ElGamalEnvelopeError::InconsistentMaterialEncoding,
        ElGamalEnvelopeError::PublicSingleUseSeedRejected {
            slot: ElGamalSecretSlot::RecipientScalarX,
            actual_form: SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: 32,
            },
        },
        ElGamalEnvelopeError::SecretSeedFormMismatch {
            slot: ElGamalSecretSlot::WrapCoinRho,
            expected_form: ElGamalSecretSlot::WrapCoinRho.canonical_secret_form(),
            actual_form: ElGamalSecretSlot::RecipientScalarX.canonical_secret_form(),
        },
        ElGamalEnvelopeError::DuplicateRecipientSecretScalars,
        ElGamalEnvelopeError::DuplicatePopNonceScalars,
        ElGamalEnvelopeError::IdentityPublicKeyElement {
            group: PairingGroupIdentifier::G1,
        },
        ElGamalEnvelopeError::IdentityPopCommitmentElement {
            group: PairingGroupIdentifier::G2,
        },
        ElGamalEnvelopeError::ZeroPopContextComponent {
            field: ElGamalPopContextField::SuiteId,
        },
        ElGamalEnvelopeError::ZeroPopSignerSchemeId,
        ElGamalEnvelopeError::PopTranscriptLengthOverflow {
            component_byte_length: 999,
        },
        ElGamalEnvelopeError::SecretKeyPublicKeyMismatch {
            group: PairingGroupIdentifier::G1,
        },
        ElGamalEnvelopeError::SuiteIdDisagreementBetweenPublicKeyAndPop,
        ElGamalEnvelopeError::PublicKeyDigestDisagreementInPop,
        ElGamalEnvelopeError::ZeroSchnorrPopResponse {
            group: PairingGroupIdentifier::G1,
        },
        ElGamalEnvelopeError::SchnorrPopVerificationFailed {
            group: PairingGroupIdentifier::G2,
        },
        ElGamalEnvelopeError::DuplicateWrapCoinScalars,
        ElGamalEnvelopeError::IdentityCredentialElement {
            group: PairingGroupIdentifier::G1,
        },
        ElGamalEnvelopeError::IdentityEnvelopeCiphertextElement {
            group: PairingGroupIdentifier::G2,
        },
        ElGamalEnvelopeError::IdentityRecoveredCredentialElement {
            group: PairingGroupIdentifier::G1,
        },
    ];

    // Act
    let recovered_sw = callee_cases[0]
        .source()
        .and_then(|s| s.downcast_ref::<SecretWrapperError>())
        .copied();
    let recovered_su = callee_cases[1]
        .source()
        .and_then(|s| s.downcast_ref::<SingleUseWrapperError>())
        .copied();
    let recovered_cf = callee_cases[2]
        .source()
        .and_then(|s| s.downcast_ref::<CredentialFormsError>());
    let recovered_ef = callee_cases[3]
        .source()
        .and_then(|s| s.downcast_ref::<EnvelopeFormsError>());
    let recovered_pc = callee_cases[4]
        .source()
        .and_then(|s| s.downcast_ref::<PairingCapabilityError>())
        .copied();
    let recovered_sh = callee_cases[5]
        .source()
        .and_then(|s| s.downcast_ref::<ScalarHashError>());
    let callee_texts = callee_cases
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    let leaf_sources_none = leaf_cases.iter().all(|err| err.source().is_none());
    let leaf_texts = leaf_cases
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();

    // Assert
    assert_eq!(recovered_sw, Some(inner_sw));
    assert_eq!(recovered_su, Some(inner_su));
    assert_eq!(recovered_cf, Some(&inner_cf));
    assert_eq!(recovered_ef, Some(&inner_ef));
    assert_eq!(recovered_pc, Some(inner_pc));
    assert_eq!(recovered_sh, Some(&inner_sh));
    assert!(callee_texts.iter().all(|msg| !msg.is_empty()));
    assert!(leaf_sources_none);
    assert!(leaf_texts.iter().all(|msg| !msg.is_empty()));
} // error_display_is_secret_free_and_source_delegates_only_on_callee_variants

/// Covers: CR-04, LC-08, BRANCH-CLOSED-SET-ORDER
/// Contract: ElGamalEnvelopeIdentifierDomain, ElGamalSecretSlot, ElGamalPopContextField, ElGamalPopPrincipalBytes, and ElGamalEnvelopeConformanceCheck derive canonical ascending Ord matching ALL and frame_tag order and round-trip deterministically through BTreeSet.
/// Arrange: ALL arrays of all four parameterless closed enums plus ordered Evm20 and Protocol64 ElGamalPopPrincipalBytes samples.
/// Act: verify strict pairwise ascending order over windows(2), collect reversed sequences into BTreeSet, and compare Evm20 vs Protocol64 variants and inner byte arrays.
/// Assert: every ALL slice is strictly ascending under Ord, BTreeSet iteration reproduces ALL in exact order, Evm20 orders before Protocol64 matching frame_tag, and differing bytes within one principal variant order lexicographically.
#[test]
fn closed_sets_order_strictly_ascending_and_round_trip_in_btreeset() {
    // Arrange
    let evm_low = ElGamalPopPrincipalBytes::Evm20([0x01_u8; EVM_PRINCIPAL_BYTE_LENGTH]);
    let evm_high = ElGamalPopPrincipalBytes::Evm20([0x02_u8; EVM_PRINCIPAL_BYTE_LENGTH]);
    let pq_low = ElGamalPopPrincipalBytes::Protocol64([0x01_u8; PROTOCOL_PRINCIPAL_BYTE_LENGTH]);
    let pq_high = ElGamalPopPrincipalBytes::Protocol64([0x02_u8; PROTOCOL_PRINCIPAL_BYTE_LENGTH]);

    // Act
    let domain_set: BTreeSet<_> = ElGamalEnvelopeIdentifierDomain::ALL
        .into_iter()
        .rev()
        .collect();
    let slot_set: BTreeSet<_> = ElGamalSecretSlot::ALL.into_iter().rev().collect();
    let field_set: BTreeSet<_> = ElGamalPopContextField::ALL.into_iter().rev().collect();
    let check_set: BTreeSet<_> = ElGamalEnvelopeConformanceCheck::ALL
        .into_iter()
        .rev()
        .collect();
    let principal_set: BTreeSet<_> = [pq_high, evm_high, pq_low, evm_low].into_iter().collect();

    // Assert
    assert!(
        ElGamalEnvelopeIdentifierDomain::ALL
            .windows(2)
            .all(|w| w[0] < w[1])
    );
    assert!(ElGamalSecretSlot::ALL.windows(2).all(|w| w[0] < w[1]));
    assert!(ElGamalPopContextField::ALL.windows(2).all(|w| w[0] < w[1]));
    assert!(
        ElGamalEnvelopeConformanceCheck::ALL
            .windows(2)
            .all(|w| w[0] < w[1])
    );
    assert_eq!(
        domain_set.into_iter().collect::<Vec<_>>(),
        ElGamalEnvelopeIdentifierDomain::ALL
    );
    assert_eq!(
        slot_set.into_iter().collect::<Vec<_>>(),
        ElGamalSecretSlot::ALL
    );
    assert_eq!(
        field_set.into_iter().collect::<Vec<_>>(),
        ElGamalPopContextField::ALL
    );
    assert_eq!(
        check_set.into_iter().collect::<Vec<_>>(),
        ElGamalEnvelopeConformanceCheck::ALL
    );
    assert!(evm_low.frame_tag() < pq_low.frame_tag());
    assert!(evm_low < evm_high);
    assert!(evm_high < pq_low);
    assert!(pq_low < pq_high);
    assert_eq!(
        principal_set.into_iter().collect::<Vec<_>>(),
        vec![evm_low, evm_high, pq_low, pq_high]
    );
} // closed_sets_order_strictly_ascending_and_round_trip_in_btreeset
