//! Unit tests proving `ISignaturePort` fail-closed pre-decode receipt refusal, `S40` excluded-commitment refusal, hedged inner `PreEffectFailure` propagation, opaque member-source downcasting, and move-only single-use signing-material recovery (`CR-03`).

use std::collections::BTreeSet;
use std::error::Error;

use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::SignatureSchemeId;

use crate::declaration::{
    SignatureIdentifier, SignatureInputSlot, SignatureMemberDeclarationParamsOverrides,
    SignatureMessageConstructorParamsOverrides, SignatureOperationKind,
    SignatureStagePlanParamsInputOverrides, SigningKeyConstructorParamsOverrides,
    SigningKeyFormDescriptor, SigningMaterialSlot, VerifyingKeyConstructorParamsOverrides,
    VerifyingKeyFormDescriptor, build_signature_member_declaration,
    build_signature_message_product, build_signature_stage_plan_params,
    build_single_use_signing_material, build_verifying_key_product,
};
use crate::error::{
    SignatureDisposition, SignatureErrorCause, SignatureErrorConstructorParamsOverrides,
    SignatureRefusalDetail, build_signature_error,
};

use super::test::{
    ContractCheckingSignaturePort, TestConcreteSignatureMemberError, TestEntropyFailureError,
    poll_ready,
};
use super::{
    ISignaturePort, SignatureSignInputOverrides, SignatureSignParamsOverrides,
    SignatureSignPayloadOverrides, SignatureVerifyInputOverrides, SignatureVerifyParamsOverrides,
    SignatureVerifyPayloadOverrides, build_signature_sign_input, build_signature_sign_params,
    build_signature_sign_payload, build_signature_verify_input, build_signature_verify_params,
    build_signature_verify_payload,
};

/// Covers: CR-03
/// Contract: ISignaturePort fails closed across pre-decode receipt refusal, S40 excluded component-commitment refusal, hedged inner entropy-port PreEffectFailure, and Verify cryptographic signature mismatch, matching whole outer SignatureError equality, reference-downcasting opaque and nested member errors, and recovering unconsumed SingleUseSigningMaterial by move on Sign refusals.
/// Arrange: Ed25519, MlDsa87 (with simulated entropy refusal and S40 disallowed commitment), and CompositeMlDsa87P384 ISignaturePort instances paired with unaccepted SigningKey forms, S40-excluded keys, and mismatched candidate signature bytes.
/// Act: invoke sign and verify through &dyn ISignaturePort, compare outer SignatureError values, downcast opaque member sources, and extract unconsumed SingleUseSigningMaterial.
/// Assert: each call returns Err matching the whole expected outer SignatureError, downcast_member_source and Error::source recover the exact typed member and nested entropy errors, and Sign refusals recover intact SingleUseSigningMaterial whereas Verify refusal carries None.
#[test]
fn isignature_port_fails_closed_with_whole_errors_opaque_downcast_and_single_use_recovery() {
    // Arrange
    let ed25519_port = ContractCheckingSignaturePort::new(
        build_signature_member_declaration(SignatureMemberDeclarationParamsOverrides {
            member_identifier: Some(SignatureIdentifier::Ed25519),
            scheme_id: Some(SignatureSchemeId::Ed25519),
            ..SignatureMemberDeclarationParamsOverrides::default()
        }),
        None,
    );
    let hedged_failing_port = ContractCheckingSignaturePort::new(
        build_signature_member_declaration(SignatureMemberDeclarationParamsOverrides::default()),
        Some(503),
    );
    let composite_port = ContractCheckingSignaturePort::new(
        build_signature_member_declaration(SignatureMemberDeclarationParamsOverrides {
            member_identifier: Some(SignatureIdentifier::CompositeMlDsa87P384),
            scheme_id: Some(SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512),
            ..SignatureMemberDeclarationParamsOverrides::default()
        }),
        None,
    );
    let ed25519_ref: &dyn ISignaturePort = &ed25519_port;
    let hedged_ref: &dyn ISignaturePort = &hedged_failing_port;
    let composite_ref: &dyn ISignaturePort = &composite_port;

    let wrong_form_payload = build_signature_sign_payload(SignatureSignPayloadOverrides {
        idempotency_key: None,
        input: Some(build_signature_sign_input(SignatureSignInputOverrides {
            signing_material: Some(SigningMaterialSlot::SingleUse(
                build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
                    form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87IdentitySeed),
                    view: None,
                }),
            )),
            message: Some(build_signature_message_product(
                SignatureMessageConstructorParamsOverrides::default(),
            )),
        })),
    });
    let hedged_payload = build_signature_sign_payload(SignatureSignPayloadOverrides {
        idempotency_key: None,
        input: Some(build_signature_sign_input(SignatureSignInputOverrides {
            signing_material: Some(SigningMaterialSlot::SingleUse(
                build_single_use_signing_material(SigningKeyConstructorParamsOverrides::default()),
            )),
            message: None,
        })),
    });
    let s40_sign_params = build_signature_sign_params(SignatureSignParamsOverrides {
        plan_params: Some(build_signature_stage_plan_params(
            SignatureStagePlanParamsInputOverrides {
                disallowed_component_commitments: Some(BTreeSet::from([
                    [0x31_u8; BYTES64_IDENTIFIER_BYTES]
                ])),
                ..SignatureStagePlanParamsInputOverrides::default()
            },
        )),
    });
    let s40_payload = build_signature_sign_payload(SignatureSignPayloadOverrides {
        idempotency_key: None,
        input: Some(build_signature_sign_input(SignatureSignInputOverrides {
            signing_material: Some(SigningMaterialSlot::SingleUse(
                build_single_use_signing_material(SigningKeyConstructorParamsOverrides::default()),
            )),
            message: None,
        })),
    });
    let mismatched_verify_payload =
        build_signature_verify_payload(SignatureVerifyPayloadOverrides {
            idempotency_key: None,
            input: Some(build_signature_verify_input(
                SignatureVerifyInputOverrides {
                    verifying_key: Some(build_verifying_key_product(
                        VerifyingKeyConstructorParamsOverrides {
                            form_descriptor: Some(VerifyingKeyFormDescriptor::CompositeMlDsa87P384),
                            view: None,
                        },
                    )),
                    message: None,
                    signature: None,
                },
            )),
        });

    // Act
    let wrong_form_err = poll_ready(ed25519_ref.sign(
        build_signature_sign_params(SignatureSignParamsOverrides::default()),
        wrong_form_payload,
    ))
    .expect_err("Ed25519 port must refuse MlDsa87 signing key ahead of decode");
    let mut hedged_err = poll_ready(hedged_ref.sign(
        build_signature_sign_params(SignatureSignParamsOverrides::default()),
        hedged_payload,
    ))
    .expect_err("hedged port must surface inner entropy PreEffectFailure");
    let s40_err = poll_ready(hedged_ref.sign(s40_sign_params, s40_payload))
        .expect_err("S40 excluded commitment must fail closed before inner entropy call");
    let verify_err = poll_ready(composite_ref.verify(
        build_signature_verify_params(SignatureVerifyParamsOverrides::default()),
        mismatched_verify_payload,
    ))
    .expect_err("composite verify must fail closed on invalid signature bytes");

    // Assert
    assert_eq!(
        wrong_form_err,
        build_signature_error(SignatureErrorConstructorParamsOverrides {
            disposition: Some(SignatureDisposition::ValueRefusal),
            member_identifier: Some(SignatureIdentifier::Ed25519),
            operation: Some(SignatureOperationKind::Sign),
            cause: Some(SignatureErrorCause::RefusalDetail(
                SignatureRefusalDetail::ReceiptFormRefusal {
                    expected_slot: SignatureInputSlot::SigningKey,
                },
            )),
            unconsumed_signing_material: Some(Some(build_single_use_signing_material(
                SigningKeyConstructorParamsOverrides::default(),
            ))),
            ..SignatureErrorConstructorParamsOverrides::default()
        })
    );
    assert_eq!(
        wrong_form_err.into_unconsumed_signing_material(),
        Some(build_single_use_signing_material(
            SigningKeyConstructorParamsOverrides::default(),
        ))
    );

    assert_eq!(
        hedged_err,
        build_signature_error(SignatureErrorConstructorParamsOverrides {
            disposition: Some(SignatureDisposition::PreEffectFailure),
            member_identifier: Some(SignatureIdentifier::MlDsa87),
            operation: Some(SignatureOperationKind::Sign),
            cause: Some(SignatureErrorCause::MemberSource(Box::new(
                TestConcreteSignatureMemberError::EntropyUnavailable(TestEntropyFailureError {
                    entropy_code: 503,
                }),
            ))),
            unconsumed_signing_material: Some(Some(build_single_use_signing_material(
                SigningKeyConstructorParamsOverrides::default(),
            ))),
            ..SignatureErrorConstructorParamsOverrides::default()
        })
    );
    assert_eq!(
        hedged_err.downcast_member_source::<TestConcreteSignatureMemberError>(),
        Some(&TestConcreteSignatureMemberError::EntropyUnavailable(
            TestEntropyFailureError { entropy_code: 503 }
        ))
    );
    assert_eq!(
        hedged_err
            .source()
            .and_then(Error::source)
            .and_then(|inner| inner.downcast_ref::<TestEntropyFailureError>()),
        Some(&TestEntropyFailureError { entropy_code: 503 })
    );
    assert_eq!(
        hedged_err.take_unconsumed_signing_material(),
        Some(build_single_use_signing_material(
            SigningKeyConstructorParamsOverrides::default(),
        ))
    );

    assert_eq!(
        s40_err,
        build_signature_error(SignatureErrorConstructorParamsOverrides {
            disposition: Some(SignatureDisposition::ValueRefusal),
            member_identifier: Some(SignatureIdentifier::MlDsa87),
            operation: Some(SignatureOperationKind::Sign),
            cause: Some(SignatureErrorCause::MemberSource(Box::new(
                TestConcreteSignatureMemberError::DisallowedComponentCommitment,
            ))),
            unconsumed_signing_material: Some(Some(build_single_use_signing_material(
                SigningKeyConstructorParamsOverrides::default(),
            ))),
            ..SignatureErrorConstructorParamsOverrides::default()
        })
    );
    assert_eq!(
        s40_err.downcast_member_source::<TestConcreteSignatureMemberError>(),
        Some(&TestConcreteSignatureMemberError::DisallowedComponentCommitment)
    );
    assert_eq!(
        s40_err.into_unconsumed_signing_material(),
        Some(build_single_use_signing_material(
            SigningKeyConstructorParamsOverrides::default(),
        ))
    );

    assert_eq!(
        verify_err,
        build_signature_error(SignatureErrorConstructorParamsOverrides {
            disposition: Some(SignatureDisposition::ValueRefusal),
            member_identifier: Some(SignatureIdentifier::CompositeMlDsa87P384),
            operation: Some(SignatureOperationKind::Verify),
            cause: Some(SignatureErrorCause::MemberSource(Box::new(
                TestConcreteSignatureMemberError::CryptographicSignatureMismatch {
                    scheme_id: SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
                },
            ))),
            unconsumed_signing_material: Some(None),
            ..SignatureErrorConstructorParamsOverrides::default()
        })
    );
    assert_eq!(
        verify_err.downcast_member_source::<TestConcreteSignatureMemberError>(),
        Some(
            &TestConcreteSignatureMemberError::CryptographicSignatureMismatch {
                scheme_id: SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
            }
        )
    );
    assert!(!verify_err.has_unconsumed_signing_material());
} // isignature_port_fails_closed_with_whole_errors_opaque_downcast_and_single_use_recovery
