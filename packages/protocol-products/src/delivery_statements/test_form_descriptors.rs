//! Unit tests for closed bounded [`DeliveryStatementFormDescriptor`], [`DeliveryProofFormDescriptor`], [`DeliveryStatementView`], and [`DeliveryProofView`] spellings, wire codes, boundary admissions, metadata projections, purpose gating, and form resolution.

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::HashSet;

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

/// Covers: CD-01, CD-02, CR-09, S32, XA-01, BRANCH-FORM-DESCRIPTOR-SPELLING-AND-PROJECTIONS, BRANCH-FORM-DESCRIPTOR-PURPOSE-ADMITTED, BRANCH-FORM-DESCRIPTOR-PURPOSE-REFUSED, BRANCH-STATEMENT-FORM-RESOLVE-INCOMPATIBLE-CREDENTIAL, BRANCH-STATEMENT-FORM-RESOLVE-GRANT-ENTITLEMENT-SCOPE-REFUSAL, BRANCH-STATEMENT-FORM-RESOLVE-ADMITTED, BRANCH-PROOF-FORM-RESOLVE-GRANT-CONJUNCTIVE-REFUSAL, BRANCH-PROOF-FORM-RESOLVE-ADMITTED, BRANCH-FORM-DESCRIPTOR-ADMIT-KNOWN, BRANCH-FORM-DESCRIPTOR-REFUSE-UNKNOWN
/// Contract: DeliveryStatementFormDescriptor (14 variants) and DeliveryProofFormDescriptor (10 variants) round-trip spellings and wire codes, refuse unknown inputs, project consistent metadata across descriptors and decoded views, enforce admits_purpose, and resolve valid combinations while refusing incompatible credentials and EntitlementScope holder-assisted grants.
/// Arrange: ALL variants of DeliveryStatementFormDescriptor and DeliveryProofFormDescriptor, built products decoded for all 14 statement forms and 10 proof forms, incompatible (SchnorrG2Direct, C12MpAsset) pair, and EntitlementScope Grant inputs.
/// Act: evaluate name, wire_code, try_from_name/TryFrom<&str>, try_from_wire_code/TryFrom<u8>, projections, admits_purpose, and resolve across statement and proof descriptors and decoded views.
/// Assert: all 14 statement and 10 proof spellings and wire codes round-trip, unknown names/codes fail with exact UnknownIdentifierName/UnknownU8WireCode errors, decoded view projections match descriptor projections, admits_purpose admits and refuses exact expected purposes, and resolve returns exact descriptors or IncompatibleCredentialFormForVerifier / HolderAssistedGrantRefusedForEntitlementScope errors.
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
    let stmt_names: HashSet<&'static str> = stmt_forms
        .into_iter()
        .map(DeliveryStatementFormDescriptor::name)
        .collect();
    let stmt_codes = stmt_forms.map(DeliveryStatementFormDescriptor::wire_code);
    let proof_names: HashSet<&'static str> = proof_forms
        .into_iter()
        .map(DeliveryProofFormDescriptor::name)
        .collect();
    let proof_codes = proof_forms.map(DeliveryProofFormDescriptor::wire_code);

    let stmt_bad_name =
        DeliveryStatementFormDescriptor::try_from_name("delivery_statement_unknown");
    let stmt_bad_code = DeliveryStatementFormDescriptor::try_from_wire_code(15);
    let proof_bad_name = DeliveryProofFormDescriptor::try_from("delivery_proof_unknown");
    let proof_bad_code = DeliveryProofFormDescriptor::try_from(0_u8);

    let incompatible_resolve = DeliveryStatementFormDescriptor::resolve(
        VerifierForm::SchnorrG2Direct,
        CredentialForm::C12MpAsset,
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
    assert_eq!(stmt_names.len(), 14);
    assert_eq!(stmt_codes, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14]);
    assert_eq!(proof_names.len(), 10);
    assert_eq!(proof_codes, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);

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
        DeliveryStatementFormDescriptor::UnchainedLnp22RegimeBAsset
            .admits_purpose(DeliveryPurpose::Grant)
    );
    assert!(DeliveryProofFormDescriptor::Lnp22VeRegimeA.admits_purpose(DeliveryPurpose::Grant));

    assert_eq!(
        stmt_bad_name,
        Err(DeliveryStatementsError::UnknownIdentifierName {
            domain: DeliveryStatementsDomain::DeliveryStatementForm,
            unrecognized_name: "delivery_statement_unknown".to_owned(),
        })
    );
    assert_eq!(
        stmt_bad_code,
        Err(DeliveryStatementsError::UnknownU8WireCode {
            domain: DeliveryStatementsDomain::DeliveryStatementForm,
            wire_code: 15,
        })
    );
    assert_eq!(
        proof_bad_name,
        Err(DeliveryStatementsError::UnknownIdentifierName {
            domain: DeliveryStatementsDomain::DeliveryProofForm,
            unrecognized_name: "delivery_proof_unknown".to_owned(),
        })
    );
    assert_eq!(
        proof_bad_code,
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
                credential_form: CredentialForm::C12MpAsset,
            }
        )
    );
    assert_eq!(
        entitlement_grant_stmt_resolve,
        Err(
            DeliveryStatementsError::HolderAssistedGrantRefusedForEntitlementScope {
                credential_form: CredentialForm::BonehBoyenBn254Entitlement,
                identity_scope: IdentityScope::EntitlementScope,
            }
        )
    );
    assert_eq!(
        conjunctive_grant_proof_resolve,
        Err(
            DeliveryStatementsError::HolderAssistedGrantRefusedForEntitlementScope {
                credential_form: CredentialForm::AlternativeDDualEntitlement,
                identity_scope: IdentityScope::EntitlementScope,
            }
        )
    );
} // statement_and_proof_form_descriptors_and_views_project_metadata_admit_known_and_resolve_forms
