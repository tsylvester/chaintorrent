//! Unit tests for [`SchnorrProverError`] formatting and `Error::source`, [`SchnorrClassicalProveError`] pre-commit move recovery and test equality, and [`SchnorrMintWitnessMaterial`] / [`SchnorrTransferWitnessMaterial`] `Debug` redaction and `Drop` zeroization.

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitParams,
    SingleUseFormDescriptor, SingleUseWrapperError,
};
use hash_to_scalar_capability::scalar_hash_trait::{
    MAX_SCALAR_HASH_PAYLOAD_BYTES, ScalarHashError,
};
use pairing_capability::pairing_trait::{
    PairingCapabilityError, PairingCurveIdentifier, PairingGroupIdentifier, SCALAR_CANONICAL_BYTES,
};
use protocol_products::credential_forms::{CredentialForm, CredentialFormsError};
use protocol_products::delivery_statements::{
    DeliveryPurpose, DeliveryStatementsError, VerifierForm,
};
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, DeploymentIdentityError};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeFormsError, WrapCoinsFormDescriptor, WrapCoinsProductConstructorParamsOverrides,
    build_wrap_coins_product,
};
use protocol_products::key_commitment::KeyCommitmentError;

use crate::elgamal_envelope::ElGamalEnvelopeError;

use super::mock_fixtures::wrap_secret_for_slot;
use super::mock_product_helpers::{encode_mint_witness_product, encode_wrap_coins_product};
use super::test_support_field_math::observed_zeroized_nonzero_scalars;
use super::test_support_models::SyntheticPairingBackend;
use super::{
    SchnorrClassicalProveErrorOverrides, SchnorrContextField, SchnorrIdentityScope,
    SchnorrMintEquationSlot, SchnorrMintWitnessMaterialOverrides, SchnorrProverError,
    SchnorrProverIdentifierDomain, SchnorrSecretSlot, SchnorrTransferEquationSlot,
    SchnorrTransferWitnessMaterialOverrides, SchnorrUnconsumedSingleUseInputsOverrides,
    build_schnorr_classical_prove_error, build_schnorr_mint_witness_material,
    build_schnorr_transfer_witness_material, build_schnorr_unconsumed_single_use_inputs,
};

/// Covers: CR-09, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-DELEGATE, BRANCH-ERROR-SOURCE-LEAF
/// Contract: SchnorrProverError formats every variant via Display without raw secret bytes, exposes Error::source() on all nine callee-error variants, and returns None on all direct leaf variants.
/// Arrange: all nine callee-error variants and representative direct leaf variants across identifier, context, cross-slot, hygiene, nonce, and equation categories.
/// Act: format every variant via Display and inspect std::error::Error::source() with typed reference downcasting.
/// Assert: all nine callee variants downcast intact to their exact inner error value, and all leaf variants return source() == None with non-empty secret-free Display text.
#[test]
fn schnorr_prover_error_formats_secret_free_display_and_delegates_or_terminates_source() {
    // Arrange
    let inner_su = SingleUseWrapperError::ZeroDeclaredByteLength;
    let inner_di = DeploymentIdentityError::EmptyProductEncoding;
    let inner_kc = KeyCommitmentError::EmptyProductEncoding;
    let inner_cf = CredentialFormsError::EmptyProductEncoding;
    let inner_ef = EnvelopeFormsError::EmptyProductEncoding;
    let inner_ds = DeliveryStatementsError::EmptyProductEncoding;
    let inner_pc = PairingCapabilityError::EmptyPairingTerms;
    let inner_sh = ScalarHashError::PayloadBytesExceedMax {
        max_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES,
        actual_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES + 1,
    };
    let inner_eg = ElGamalEnvelopeError::DuplicateWrapCoinScalars;

    let callee_cases = [
        SchnorrProverError::SingleUseWrapper(inner_su),
        SchnorrProverError::DeploymentIdentity(inner_di.clone()),
        SchnorrProverError::KeyCommitment(inner_kc.clone()),
        SchnorrProverError::CredentialForms(inner_cf.clone()),
        SchnorrProverError::EnvelopeForms(inner_ef.clone()),
        SchnorrProverError::DeliveryStatements(inner_ds.clone()),
        SchnorrProverError::PairingCapability(inner_pc),
        SchnorrProverError::ScalarHash(inner_sh.clone()),
        SchnorrProverError::ElGamalEnvelope(inner_eg.clone()),
    ];

    let leaf_cases = [
        SchnorrProverError::UnknownIdentifierName {
            domain: SchnorrProverIdentifierDomain::SecretSlot,
            unrecognized_name: String::from("bad"),
        },
        SchnorrProverError::NonPairingVerifierForm {
            verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
        },
        SchnorrProverError::VerifierFormIncompatibleWithCurve {
            curve: PairingCurveIdentifier::Bn254,
            verifier_form: VerifierForm::SchnorrG2Direct,
        },
        SchnorrProverError::AlternativeDRequiresEntitlementScope {
            verifier_form: VerifierForm::AlternativeDConjunctiveRegimeB,
            identity_scope: SchnorrIdentityScope::Asset,
        },
        SchnorrProverError::NonMlDsa87PqAnchorScheme {
            actual_scheme_wire_code: 99,
        },
        SchnorrProverError::ClassicalProofOperationRejectsConjunctiveForm {
            verifier_form: VerifierForm::AlternativeDConjunctiveRegimeA,
        },
        SchnorrProverError::HolderAssistedGrantRefusedForScope {
            identity_scope: SchnorrIdentityScope::Entitlement,
        },
        SchnorrProverError::RelationModeDisagreesWithPurpose {
            expected_chained_transfer: true,
            purpose: DeliveryPurpose::Mint,
        },
        SchnorrProverError::ZeroChainId,
        SchnorrProverError::ZeroSettlementExpiry,
        SchnorrProverError::ZeroContextComponent {
            field: SchnorrContextField::AssetRoot,
        },
        SchnorrProverError::PrincipalWidthDisagreement,
        SchnorrProverError::EntitlementWidthDisagreement,
        SchnorrProverError::IncompatiblePrincipalAndEntitlementWidths,
        SchnorrProverError::EntitlementTransitionViolation {
            purpose: DeliveryPurpose::Grant,
        },
        SchnorrProverError::IntervalTransitionViolation {
            purpose: DeliveryPurpose::Resale,
            old_interval: 3,
            new_interval: 5,
        },
        SchnorrProverError::SelfTransferPrincipalDisallowed {
            purpose: DeliveryPurpose::Resale,
        },
        SchnorrProverError::SharedT3ContextDigestPresenceMismatch {
            verifier_form: VerifierForm::SchnorrG2Direct,
        },
        SchnorrProverError::PreviousEnvelopeDigestPresenceMismatch {
            purpose: DeliveryPurpose::Mint,
        },
        SchnorrProverError::CurveDisagreement {
            expected_curve: PairingCurveIdentifier::Bls12_381,
            actual_curve: PairingCurveIdentifier::Bn254,
        },
        SchnorrProverError::VerifierFormDisagreement {
            expected_form: VerifierForm::SchnorrG2Direct,
            actual_form: VerifierForm::SchnorrBn254G2FirstMessage,
        },
        SchnorrProverError::IdentityScopeDisagreement {
            expected_scope: SchnorrIdentityScope::Asset,
            actual_scope: SchnorrIdentityScope::Entitlement,
        },
        SchnorrProverError::CredentialFormDisagreement {
            expected_form: CredentialForm::BonehBoyenBn254Asset,
            actual_form: CredentialForm::BonehBoyenBn254Entitlement,
        },
        SchnorrProverError::StatementContextDisagreesWithProduct,
        SchnorrProverError::ParameterSetDigestDisagreement,
        SchnorrProverError::SuiteIdDisagreement,
        SchnorrProverError::UnchangedChainedEnvelope,
        SchnorrProverError::ParameterSetGeneratorMismatch {
            group: PairingGroupIdentifier::G1,
        },
        SchnorrProverError::IdentityAnchorElement {
            group: PairingGroupIdentifier::G2,
        },
        SchnorrProverError::IdentityTargetPointIsIdentity,
        SchnorrProverError::IdentityPublicKeyElement {
            group: PairingGroupIdentifier::G1,
        },
        SchnorrProverError::IdentityEnvelopeElement {
            group: PairingGroupIdentifier::G2,
        },
        SchnorrProverError::IdentityComponentLengthOutOfBounds {
            min_bytes: 1,
            max_bytes: 512,
            actual_bytes: 600,
        },
        SchnorrProverError::InconsistentMaterialEncoding,
        SchnorrProverError::PublicSingleUseSeedRejected {
            slot: SchnorrSecretSlot::NonceAlpha,
            actual_form: SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: SCALAR_CANONICAL_BYTES,
            },
        },
        SchnorrProverError::SecretSeedFormMismatch {
            slot: SchnorrSecretSlot::NonceAlpha,
            expected_form: SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: SCALAR_CANONICAL_BYTES,
            },
            actual_form: SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: SCALAR_CANONICAL_BYTES,
            },
        },
        SchnorrProverError::ZeroWitnessScalar {
            slot: SchnorrSecretSlot::MintMasterAlpha,
        },
        SchnorrProverError::DuplicateAuthorSecretScalars,
        SchnorrProverError::DuplicateWrapCoinScalars,
        SchnorrProverError::DuplicateBlindingNonceScalars {
            first_slot: SchnorrSecretSlot::NonceAlpha,
            second_slot: SchnorrSecretSlot::NonceIssuanceR,
        },
        SchnorrProverError::DegenerateCredentialPoint {
            group: PairingGroupIdentifier::G1,
        },
        SchnorrProverError::InvalidCredentialPairingEquation,
        SchnorrProverError::MintWitnessEquationViolation {
            equation: SchnorrMintEquationSlot::CiphertextC2,
        },
        SchnorrProverError::TransferWitnessEquationViolation {
            equation: SchnorrTransferEquationSlot::ChainedCiphertextD2,
        },
        SchnorrProverError::IdentityFirstMessageCommitment {
            group: PairingGroupIdentifier::G1,
        },
        SchnorrProverError::TranscriptLengthOverflow {
            component_byte_length: 1024,
        },
        SchnorrProverError::ZeroSchnorrResponseScalar {
            slot: SchnorrSecretSlot::NonceWrapRho,
        },
    ];

    // Act
    let su_source = callee_cases[0]
        .source()
        .and_then(|s| s.downcast_ref::<SingleUseWrapperError>());
    let di_source = callee_cases[1]
        .source()
        .and_then(|s| s.downcast_ref::<DeploymentIdentityError>());
    let kc_source = callee_cases[2]
        .source()
        .and_then(|s| s.downcast_ref::<KeyCommitmentError>());
    let cf_source = callee_cases[3]
        .source()
        .and_then(|s| s.downcast_ref::<CredentialFormsError>());
    let ef_source = callee_cases[4]
        .source()
        .and_then(|s| s.downcast_ref::<EnvelopeFormsError>());
    let ds_source = callee_cases[5]
        .source()
        .and_then(|s| s.downcast_ref::<DeliveryStatementsError>());
    let pc_source = callee_cases[6]
        .source()
        .and_then(|s| s.downcast_ref::<PairingCapabilityError>());
    let sh_source = callee_cases[7]
        .source()
        .and_then(|s| s.downcast_ref::<ScalarHashError>());
    let eg_source = callee_cases[8]
        .source()
        .and_then(|s| s.downcast_ref::<ElGamalEnvelopeError>());
    let callee_texts: Vec<String> = callee_cases.iter().map(ToString::to_string).collect();
    let leaf_texts: Vec<String> = leaf_cases.iter().map(ToString::to_string).collect();

    // Assert
    assert_eq!(su_source, Some(&inner_su));
    assert_eq!(di_source, Some(&inner_di));
    assert_eq!(kc_source, Some(&inner_kc));
    assert_eq!(cf_source, Some(&inner_cf));
    assert_eq!(ef_source, Some(&inner_ef));
    assert_eq!(ds_source, Some(&inner_ds));
    assert_eq!(pc_source, Some(&inner_pc));
    assert_eq!(sh_source, Some(&inner_sh));
    assert_eq!(eg_source, Some(&inner_eg));
    for text in &callee_texts {
        assert!(!text.is_empty());
    }
    for (err, text) in leaf_cases.iter().zip(leaf_texts.iter()) {
        assert!(!text.is_empty());
        assert!(err.source().is_none());
    }
} // schnorr_prover_error_formats_secret_free_display_and_delegates_or_terminates_source

/// Covers: CD-01, CD-02, CR-09, BRANCH-RECOVERY-ERROR-DEBUG-DISPLAY-SOURCE-AND-EXTRACT, BRANCH-TEST-RECOVERY-ERROR-EQ
/// Contract: SchnorrClassicalProveError formats form-descriptor-only Debug and Display text without raw secret bytes, borrows reason() as Error::source(), implements constant-time test equality, and moves unconsumed single-use inputs out via into_unconsumed_inputs().
/// Arrange: two matching built SchnorrClassicalProveError instances, one differing in reason, and one with unconsumed_reissue_witness set to None.
/// Act: format via Debug and Display, inspect reason() and Error::source(), compare via PartialEq::eq, and extract unconsumed inputs via into_unconsumed_inputs() and commit them.
/// Assert: Debug and Display contain form descriptors without secret hex bytes, Error::source() downcasts to expected SchnorrProverError, equality distinguishes reason and witness presence, and extracted single-use products commit cleanly.
#[test]
fn recovery_error_redacts_diagnostics_exposes_source_compares_in_tests_and_recovers_single_use_inputs()
 {
    // Arrange
    let expected_reason = SchnorrProverError::ClassicalProofOperationRejectsConjunctiveForm {
        verifier_form: VerifierForm::AlternativeDConjunctiveRegimeB,
    };
    let digest = [0x41_u8; BYTES64_IDENTIFIER_BYTES];
    let alpha_marker = [0x1D_u8; SCALAR_CANONICAL_BYTES];
    let r_marker = [0x1E_u8; SCALAR_CANONICAL_BYTES];
    let rho_marker = [0x2A_u8; SCALAR_CANONICAL_BYTES];
    let sigma_marker = [0x2B_u8; SCALAR_CANONICAL_BYTES];
    let err_a = build_schnorr_classical_prove_error(SchnorrClassicalProveErrorOverrides {
        reason: None,
        unconsumed: Some(build_schnorr_unconsumed_single_use_inputs(
            SchnorrUnconsumedSingleUseInputsOverrides {
                unconsumed_reissue_witness: Some(Some(encode_mint_witness_product(
                    CredentialForm::BonehBoyenBn254Asset,
                    digest,
                    wrap_secret_for_slot(SchnorrSecretSlot::MintMasterAlpha, alpha_marker),
                    wrap_secret_for_slot(SchnorrSecretSlot::MintIssuanceR, r_marker),
                ))),
                unconsumed_wrap_coins: Some(encode_wrap_coins_product(
                    CredentialForm::BonehBoyenBn254Asset,
                    digest,
                    wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinRho, rho_marker),
                    wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinSigma, sigma_marker),
                )),
            },
        )),
    });
    let err_b = build_schnorr_classical_prove_error(SchnorrClassicalProveErrorOverrides {
        reason: None,
        unconsumed: Some(build_schnorr_unconsumed_single_use_inputs(
            SchnorrUnconsumedSingleUseInputsOverrides {
                unconsumed_reissue_witness: Some(Some(encode_mint_witness_product(
                    CredentialForm::BonehBoyenBn254Asset,
                    digest,
                    wrap_secret_for_slot(SchnorrSecretSlot::MintMasterAlpha, alpha_marker),
                    wrap_secret_for_slot(SchnorrSecretSlot::MintIssuanceR, r_marker),
                ))),
                unconsumed_wrap_coins: Some(encode_wrap_coins_product(
                    CredentialForm::BonehBoyenBn254Asset,
                    digest,
                    wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinRho, rho_marker),
                    wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinSigma, sigma_marker),
                )),
            },
        )),
    });
    let err_diff_reason =
        build_schnorr_classical_prove_error(SchnorrClassicalProveErrorOverrides {
            reason: Some(SchnorrProverError::DuplicateWrapCoinScalars),
            unconsumed: None,
        });
    let err_no_witness = build_schnorr_classical_prove_error(SchnorrClassicalProveErrorOverrides {
        reason: None,
        unconsumed: Some(build_schnorr_unconsumed_single_use_inputs(
            SchnorrUnconsumedSingleUseInputsOverrides {
                unconsumed_reissue_witness: Some(None),
                unconsumed_wrap_coins: Some(build_wrap_coins_product(
                    WrapCoinsProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal,
                        ),
                        view: None,
                    },
                )),
            },
        )),
    });
    let expected_witness = encode_mint_witness_product(
        CredentialForm::BonehBoyenBn254Asset,
        digest,
        wrap_secret_for_slot(SchnorrSecretSlot::MintMasterAlpha, alpha_marker),
        wrap_secret_for_slot(SchnorrSecretSlot::MintIssuanceR, r_marker),
    );
    let expected_coins = encode_wrap_coins_product(
        CredentialForm::BonehBoyenBn254Asset,
        digest,
        wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinRho, rho_marker),
        wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinSigma, sigma_marker),
    );

    // Act
    let dbg_text = format!("{err_a:?}");
    let disp_text = format!("{err_a}");
    let no_witness_disp = format!("{err_no_witness}");
    let source_downcast = err_a
        .source()
        .and_then(|s| s.downcast_ref::<SchnorrProverError>())
        .cloned();
    let eq_same = err_a == err_b;
    let eq_diff_reason = err_a == err_diff_reason;
    let eq_diff_witness = err_a == err_no_witness;
    let reason_clone = err_a.reason().clone();
    let extracted = err_a.into_unconsumed_inputs();

    // Assert
    assert!(dbg_text.contains("SchnorrClassicalProveError"));
    assert!(
        dbg_text.contains(&format!("{:?}", expected_witness.form_descriptor()))
            && dbg_text.contains(&format!("{:?}", expected_coins.form_descriptor()))
    );
    assert!(
        !dbg_text.contains("1d1d1d1d")
            && !dbg_text.contains("29, 29, 29")
            && !dbg_text.contains("2a2a2a2a")
            && !dbg_text.contains("42, 42, 42")
    );
    assert!(
        disp_text.contains(expected_witness.form_descriptor().name())
            && disp_text.contains(expected_coins.form_descriptor().name())
    );
    assert!(
        !disp_text.contains("1d1d1d1d")
            && !disp_text.contains("29, 29, 29")
            && !disp_text.contains("2a2a2a2a")
            && !disp_text.contains("42, 42, 42")
    );
    assert!(no_witness_disp.contains("none"));
    assert_eq!(reason_clone, expected_reason);
    assert_eq!(source_downcast, Some(expected_reason));
    assert!(eq_same);
    assert!(!eq_diff_reason);
    assert!(!eq_diff_witness);
    let recovered_witness = extracted
        .unconsumed_reissue_witness
        .expect("pre-commit error preserves unconsumed_reissue_witness");
    assert_eq!(recovered_witness, expected_witness);
    assert_eq!(extracted.unconsumed_wrap_coins, expected_coins);
    let witness_receipt = recovered_witness
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        })
        .expect("recovered ReissueWitnessProduct commits once");
    let coins_receipt = extracted
        .unconsumed_wrap_coins
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        })
        .expect("recovered WrapCoinsProduct commits once");
    assert_eq!(
        witness_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert_eq!(
        coins_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
} // recovery_error_redacts_diagnostics_exposes_source_compares_in_tests_and_recovers_single_use_inputs

/// Covers: CR-09, BRANCH-SECRET-WITNESS-DEBUG-REDACTED, BRANCH-SECRET-WITNESS-DROP-ZEROIZE
/// Contract: SchnorrMintWitnessMaterial and SchnorrTransferWitnessMaterial redact scalar limbs and raw secret bytes in Debug output and scrub all transient Scalar fields in place via Zeroize on Drop.
/// Arrange: SyntheticPairingBackend (BN254) with atomic nonzero-scalar zeroization counter, plus built SchnorrMintWitnessMaterial (4 nonzero scalars) and SchnorrTransferWitnessMaterial (5 nonzero scalars).
/// Act: format both witness structs via Debug, record observed_zeroized_nonzero_scalars() before drop, drop both structs explicitly, and read the counter after drop.
/// Assert: Debug output contains [REDACTED] and form descriptors without raw seed bytes, and dropping both structs zeroizes at least 9 nonzero Scalar values.
#[test]
fn secret_witness_materials_redact_debug_and_zeroize_scalars_on_drop() {
    // Arrange
    let pairing = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bn254);
    let mint_witness = build_schnorr_mint_witness_material(
        &pairing,
        SchnorrMintWitnessMaterialOverrides::default(),
    );
    let transfer_witness = build_schnorr_transfer_witness_material(
        &pairing,
        SchnorrTransferWitnessMaterialOverrides::default(),
    );

    // Act
    let mint_dbg = format!("{mint_witness:?}");
    let xfer_dbg = format!("{transfer_witness:?}");
    let before_drop = observed_zeroized_nonzero_scalars();
    drop(mint_witness);
    drop(transfer_witness);
    let after_drop = observed_zeroized_nonzero_scalars();

    // Assert
    assert!(mint_dbg.contains("REDACTED"));
    assert!(mint_dbg.contains("BonehBoyenBn254Asset"));
    assert!(!mint_dbg.contains("19,") && !mint_dbg.contains("0x13"));
    assert!(xfer_dbg.contains("REDACTED"));
    assert!(xfer_dbg.contains("BonehBoyenBn254Asset"));
    assert!(after_drop >= before_drop + 9);
} // secret_witness_materials_redact_debug_and_zeroize_scalars_on_drop
