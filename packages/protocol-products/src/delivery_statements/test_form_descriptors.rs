//! Unit tests for closed bounded [`DeliveryStatementFormDescriptor`], [`DeliveryProofFormDescriptor`], [`DeliveryStatementView`], and [`DeliveryProofView`] spellings, wire codes, boundary admissions, metadata projections, purpose gating, and form resolution.

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;

use crate::credential_forms::{CredentialForm, IdentityScope};
use crate::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
};

use super::mock::DEFAULT_SHARED_T3_DIGEST_BYTE;
use super::{
    DeliveryProofConstructorParamsOverrides, DeliveryProofFormDescriptor,
    DeliveryProofReceiptParamsOverrides, DeliveryPurpose,
    DeliveryStatementConstructorParamsOverrides, DeliveryStatementFormDescriptor,
    DeliveryStatementReceiptParamsOverrides, DeliveryStatementsDomain, DeliveryStatementsError,
    VerifierForm, build_delivery_proof_product, build_delivery_proof_receipt_params,
    build_delivery_statement_product, build_delivery_statement_receipt_params,
};

/// Covers: CD-01@v2, CD-02@v2, CR-09@v2, S32@v2, XA-01@v2, BRANCH-FORM-DESCRIPTOR-SPELLING-AND-PROJECTIONS@v2, BRANCH-FORM-DESCRIPTOR-PURPOSE-ADMITTED@v2, BRANCH-FORM-DESCRIPTOR-PURPOSE-REFUSED@v2, BRANCH-STATEMENT-FORM-RESOLVE-INCOMPATIBLE-CREDENTIAL@v2, BRANCH-STATEMENT-FORM-RESOLVE-GRANT-ENTITLEMENT-SCOPE-REFUSAL@v2, BRANCH-STATEMENT-FORM-RESOLVE-ADMITTED@v2, BRANCH-PROOF-FORM-RESOLVE-GRANT-CONJUNCTIVE-REFUSAL@v2, BRANCH-PROOF-FORM-RESOLVE-ADMITTED@v2, BRANCH-FORM-DESCRIPTOR-ADMIT-KNOWN@v2, BRANCH-FORM-DESCRIPTOR-REFUSE-UNKNOWN@v2
/// Contract: DeliveryStatementFormDescriptor (16 variants) and DeliveryProofFormDescriptor (12 variants) round-trip spellings and wire codes, refuse unknown or legacy unsplit inputs, project consistent metadata across descriptors and decoded views, enforce admits_purpose, and resolve valid combinations while refusing incompatible or cross-category credentials and IdentityScope::Entitlement holder-assisted grants.
/// Arrange: ALL variants of DeliveryStatementFormDescriptor and DeliveryProofFormDescriptor, built products decoded for all 16 statement forms and 12 proof forms, cross-algebra (SchnorrG2Direct, C12MpCat5Asset) and cross-category (Lnp22VeCat5RegimeB, C12MpCat3Asset) pairs, and IdentityScope::Entitlement Grant inputs.
/// Act: evaluate name, wire_code, try_from_name/TryFrom<&str>, try_from_wire_code/TryFrom<u8>, projections, admits_purpose, and resolve across statement and proof descriptors and decoded views.
/// Assert: all 16 statement and 12 proof spellings and wire codes round-trip, unknown/legacy names and codes fail with exact UnknownIdentifierName/UnknownU8WireCode errors, decoded view projections (including capability_choice) match descriptor projections, admits_purpose admits and refuses exact expected purposes, and resolve returns exact descriptors or IncompatibleCredentialFormForVerifier / HolderAssistedGrantRefusedForEntitlementScope errors.
#[test]
fn statement_and_proof_form_descriptors_and_views_project_metadata_admit_known_and_resolve_forms() {
    // Arrange
    let stmt_forms = DeliveryStatementFormDescriptor::ALL;
    let proof_forms = DeliveryProofFormDescriptor::ALL;
    let decoded_statements = stmt_forms.map(|form| {
        let product =
            build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            });
        product
            .decode_receipt(build_delivery_statement_receipt_params(
                DeliveryStatementReceiptParamsOverrides {
                    accepted_form: Some(form),
                },
            ))
            .expect("built statement decodes cleanly")
    });
    let decoded_proofs = proof_forms.map(|form| {
        let product = build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: None,
        });
        product
            .decode_receipt(build_delivery_proof_receipt_params(
                None,
                DeliveryProofReceiptParamsOverrides {
                    accepted_form: Some(form),
                },
            ))
            .expect("built proof decodes cleanly")
    });

    // Act
    let stmt_names: BTreeSet<&'static str> = stmt_forms
        .into_iter()
        .map(DeliveryStatementFormDescriptor::name)
        .collect();
    let stmt_codes = stmt_forms.map(DeliveryStatementFormDescriptor::wire_code);
    let proof_names: BTreeSet<&'static str> = proof_forms
        .into_iter()
        .map(DeliveryProofFormDescriptor::name)
        .collect();
    let proof_codes = proof_forms.map(DeliveryProofFormDescriptor::wire_code);

    let stmt_bad_name = DeliveryStatementFormDescriptor::try_from_name(
        "delivery_statement_unchained_lnp22_regime_b_asset",
    );
    let stmt_bad_code = DeliveryStatementFormDescriptor::try_from_wire_code(17);
    let proof_bad_name = DeliveryProofFormDescriptor::try_from("delivery_proof_lnp22_ve_regime_b");
    let proof_bad_code = DeliveryProofFormDescriptor::try_from(13_u8);
    let proof_zero_code = DeliveryProofFormDescriptor::try_from(0_u8);

    let incompatible_resolve = DeliveryStatementFormDescriptor::resolve(
        VerifierForm::SchnorrG2Direct,
        CredentialForm::C12MpCat5Asset,
        DeliveryPurpose::Mint,
    );
    let cross_cat_resolve = DeliveryStatementFormDescriptor::resolve(
        VerifierForm::Lnp22VeCat5RegimeB,
        CredentialForm::C12MpCat3Asset,
        DeliveryPurpose::Mint,
    );
    let entitlement_grant_stmt_resolve = DeliveryStatementFormDescriptor::resolve(
        VerifierForm::SchnorrBn254G2FirstMessage,
        CredentialForm::BonehBoyenBn254Entitlement,
        DeliveryPurpose::Grant,
    );
    let conjunctive_grant_proof_resolve = DeliveryProofFormDescriptor::resolve(
        VerifierForm::AlternativeDConjunctiveRegimeA,
        DeliveryPurpose::Grant,
    );

    // Assert
    assert_eq!(stmt_names.len(), 16);
    assert_eq!(
        stmt_codes,
        [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]
    );
    assert_eq!(proof_names.len(), 12);
    assert_eq!(proof_codes, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);

    for (idx, form) in stmt_forms.into_iter().enumerate() {
        assert!(form.name().starts_with("delivery_statement_"));
        assert_eq!(
            DeliveryStatementFormDescriptor::try_from_name(form.name()),
            Ok(form)
        );
        assert_eq!(
            DeliveryStatementFormDescriptor::try_from(form.name()),
            Ok(form)
        );
        assert_eq!(
            DeliveryStatementFormDescriptor::try_from_wire_code(form.wire_code()),
            Ok(form)
        );
        assert_eq!(
            DeliveryStatementFormDescriptor::try_from(form.wire_code()),
            Ok(form)
        );
        assert_eq!(
            form.statement_version(),
            form.verifier_form().statement_version()
        );
        assert_eq!(
            form.capability_choice(),
            form.credential_form().capability_choice()
        );
        assert_eq!(
            form.identity_scope(),
            form.credential_form().identity_scope()
        );
        assert_eq!(
            form.envelope_algebra(),
            form.verifier_form().envelope_algebra()
        );
        assert_eq!(
            form.recipient_public_key_form(),
            EnvelopePublicKeyFormDescriptor::from_algebra(form.envelope_algebra())
        );
        assert_eq!(
            form.envelope_form(),
            EnvelopeProductFormDescriptor::from_credential_form(form.credential_form())
        );

        let view = &decoded_statements[idx];
        assert_eq!(view.form_descriptor(), form);
        assert_eq!(view.statement_version(), form.statement_version());
        assert_eq!(view.verifier_form(), form.verifier_form());
        assert_eq!(view.credential_form(), form.credential_form());
        assert_eq!(view.capability_choice(), form.capability_choice());
        assert_eq!(view.identity_scope(), form.identity_scope());
        assert_eq!(view.purpose(), view.common().purpose);
        assert!(form.admits_purpose(view.purpose()));
        if form.carries_shared_t3_context_digest() {
            assert_eq!(
                view.shared_t3_context_digest(),
                Some([DEFAULT_SHARED_T3_DIGEST_BYTE; 64])
            );
        } else {
            assert_eq!(view.shared_t3_context_digest(), None);
        }

        for purpose in DeliveryPurpose::ALL {
            if form.admits_purpose(purpose) {
                assert_eq!(
                    DeliveryStatementFormDescriptor::resolve(
                        form.verifier_form(),
                        form.credential_form(),
                        purpose,
                    ),
                    Ok(form)
                );
                assert!(form.expected_proof_form().admits_purpose(purpose));
            }
        }
    }

    for (idx, form) in proof_forms.into_iter().enumerate() {
        assert!(form.name().starts_with("delivery_proof_"));
        assert_eq!(
            DeliveryProofFormDescriptor::try_from_name(form.name()),
            Ok(form)
        );
        assert_eq!(DeliveryProofFormDescriptor::try_from(form.name()), Ok(form));
        assert_eq!(
            DeliveryProofFormDescriptor::try_from_wire_code(form.wire_code()),
            Ok(form)
        );
        assert_eq!(
            DeliveryProofFormDescriptor::try_from(form.wire_code()),
            Ok(form)
        );
        assert_eq!(
            form.statement_version(),
            form.verifier_form().statement_version()
        );

        let view = &decoded_proofs[idx];
        assert_eq!(view.form_descriptor(), form);
        assert_eq!(view.statement_version(), form.statement_version());
        assert_eq!(view.verifier_form(), form.verifier_form());
        assert!(form.admits_purpose(view.purpose()));
        if form.carries_shared_t3_context_digest() {
            assert_eq!(
                view.shared_t3_context_digest(),
                Some([DEFAULT_SHARED_T3_DIGEST_BYTE; 64])
            );
        } else {
            assert_eq!(view.shared_t3_context_digest(), None);
        }

        for purpose in DeliveryPurpose::ALL {
            if form.admits_purpose(purpose) {
                assert_eq!(
                    DeliveryProofFormDescriptor::resolve(form.verifier_form(), purpose),
                    Ok(form)
                );
            }
        }
    }

    assert!(
        !DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint
            .admits_purpose(DeliveryPurpose::Resale)
    );
    assert!(
        !DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer
            .admits_purpose(DeliveryPurpose::Replacement)
    );
    assert!(
        !DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementTransfer
            .admits_purpose(DeliveryPurpose::Grant)
    );
    assert!(
        !DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBTransfer
            .admits_purpose(DeliveryPurpose::Grant)
    );
    assert!(
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset
            .admits_purpose(DeliveryPurpose::Grant)
    );
    assert!(
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeAAsset
            .admits_purpose(DeliveryPurpose::Grant)
    );
    assert!(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA.admits_purpose(DeliveryPurpose::Grant));
    assert!(DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB.admits_purpose(DeliveryPurpose::Grant));

    assert_eq!(
        stmt_bad_name,
        Err(DeliveryStatementsError::UnknownIdentifierName {
            domain: DeliveryStatementsDomain::DeliveryStatementForm,
            unrecognized_name: "delivery_statement_unchained_lnp22_regime_b_asset".to_owned(),
        })
    );
    assert_eq!(
        stmt_bad_code,
        Err(DeliveryStatementsError::UnknownU8WireCode {
            domain: DeliveryStatementsDomain::DeliveryStatementForm,
            wire_code: 17,
        })
    );
    assert_eq!(
        proof_bad_name,
        Err(DeliveryStatementsError::UnknownIdentifierName {
            domain: DeliveryStatementsDomain::DeliveryProofForm,
            unrecognized_name: "delivery_proof_lnp22_ve_regime_b".to_owned(),
        })
    );
    assert_eq!(
        proof_bad_code,
        Err(DeliveryStatementsError::UnknownU8WireCode {
            domain: DeliveryStatementsDomain::DeliveryProofForm,
            wire_code: 13,
        })
    );
    assert_eq!(
        proof_zero_code,
        Err(DeliveryStatementsError::UnknownU8WireCode {
            domain: DeliveryStatementsDomain::DeliveryProofForm,
            wire_code: 0,
        })
    );
    assert_eq!(
        incompatible_resolve,
        Err(
            DeliveryStatementsError::IncompatibleCredentialFormForVerifier {
                verifier_form: VerifierForm::SchnorrG2Direct,
                credential_form: CredentialForm::C12MpCat5Asset,
            }
        )
    );
    assert_eq!(
        cross_cat_resolve,
        Err(
            DeliveryStatementsError::IncompatibleCredentialFormForVerifier {
                verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
                credential_form: CredentialForm::C12MpCat3Asset,
            }
        )
    );
    assert_eq!(
        entitlement_grant_stmt_resolve,
        Err(
            DeliveryStatementsError::HolderAssistedGrantRefusedForEntitlementScope {
                credential_form: CredentialForm::BonehBoyenBn254Entitlement,
                identity_scope: IdentityScope::Entitlement,
            }
        )
    );
    assert_eq!(
        conjunctive_grant_proof_resolve,
        Err(
            DeliveryStatementsError::HolderAssistedGrantRefusedForEntitlementScope {
                credential_form: CredentialForm::AlternativeDDualEntitlement,
                identity_scope: IdentityScope::Entitlement,
            }
        )
    );
} // statement_and_proof_form_descriptors_and_views_project_metadata_admit_known_and_resolve_forms
