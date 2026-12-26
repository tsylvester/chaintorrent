//! Unit tests for `Kmac256ValidatedInvocationForms::try_new` across per-slot validation, secondary-key presence, context-kind, Option H1 wrap-suite, piece-group counter-layout, and sidecar credential-form branches.

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use kdf_port::declaration::{
    KDF_OUTPUT_256_BYTES, KDF_OUTPUT_512_BYTES, KdfContextFormDescriptor, KdfContextKind,
    KdfDeclarationError, KdfDomainProfile, KdfKeyInputFormDescriptor, KdfKeyInputKind,
    KdfOperationMode, KdfOutputFormDescriptor, KdfOutputWidthDescriptor,
    KdfPlanParamsConstructorParamsOverrides, KdfSlotFormsOverrides, MAX_KDF_KEY_BYTES,
    MIN_KDF_KEY_BYTES, build_kdf_plan_params, build_kdf_slot_forms,
};
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor,
    SidecarWrapSuiteIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::piece_geometry::{CounterLayout, GroupIndexForm};

use super::{
    Kmac256DeclarationError, Kmac256ValidateInvocationFormsParamsOverrides,
    Kmac256ValidatedInvocationForms, build_kmac256_validate_invocation_forms_params,
};

/// Covers: CR-05@v2, CR-11, BRANCH-VALIDATE-INVOCATION-PRIMARY-OR-CONTEXT-FORM-INVALID
/// Contract: Kmac256ValidatedInvocationForms::try_new delegates per-slot validation of primary_key, DualPrfCombine secondary_key, and derivation_context to kdf-port and surfaces KdfDeclarationError intact via PortDeclaration.
/// Arrange: four cases covering public single-use primary key, undersized primary key, undersized DualPrfCombine secondary key, and non-dual DualKemCapsuleTranscript context.
/// Act: invoke Kmac256ValidatedInvocationForms::try_new on every invalid slot-form case.
/// Assert: each case returns Err(Kmac256DeclarationError::PortDeclaration(expected_port_error)) with full inner error fidelity.
#[test]
fn validate_invocation_forms_surfaces_invalid_primary_secondary_or_context_slot_forms() {
    // Arrange
    let dual_plan = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        operation_mode: Some(KdfOperationMode::DualPrfCombine),
        domain_profile: Some(KdfDomainProfile::Q17gHybridKem),
        output_width: Some(KdfOutputWidthDescriptor::Bits512),
        target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: KDF_OUTPUT_512_BYTES,
            },
        }),
        ..Default::default()
    });
    let cases = [
        (
            "public_single_use_primary_key",
            build_kmac256_validate_invocation_forms_params(
                Kmac256ValidateInvocationFormsParamsOverrides {
                    slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                        primary_key: Some(KdfKeyInputFormDescriptor::SingleUseSecret {
                            single_use_form: SingleUseFormDescriptor::PublicUnscoped {
                                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                                declared_byte_length: 32,
                            },
                        }),
                        ..Default::default()
                    })),
                    ..Default::default()
                },
            ),
            KdfDeclarationError::PublicSingleUseKeyMaterialForbidden {
                slot_kind: KdfKeyInputKind::SingleUseSecret,
            },
        ),
        (
            "undersized_primary_key",
            build_kmac256_validate_invocation_forms_params(
                Kmac256ValidateInvocationFormsParamsOverrides {
                    slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                        primary_key: Some(KdfKeyInputFormDescriptor::MultiUseSecret {
                            secret_form: SecretFormDescriptor::WrappingKey {
                                declared_byte_length: 8,
                            },
                        }),
                        ..Default::default()
                    })),
                    ..Default::default()
                },
            ),
            KdfDeclarationError::KeyLengthOutOfBounds {
                actual_bytes: 8,
                min_bytes: MIN_KDF_KEY_BYTES,
                max_bytes: MAX_KDF_KEY_BYTES,
            },
        ),
        (
            "undersized_dual_prf_secondary_key",
            build_kmac256_validate_invocation_forms_params(
                Kmac256ValidateInvocationFormsParamsOverrides {
                    plan_params: Some(dual_plan),
                    slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                        primary_key: Some(KdfKeyInputFormDescriptor::MultiUseSecret {
                            secret_form: SecretFormDescriptor::EphemeralPairingSecret {
                                declared_byte_length: KDF_OUTPUT_256_BYTES,
                            },
                        }),
                        secondary_key: Some(Some(KdfKeyInputFormDescriptor::MultiUseSecret {
                            secret_form: SecretFormDescriptor::EphemeralPairingSecret {
                                declared_byte_length: 12,
                            },
                        })),
                        derivation_context: Some(
                            KdfContextFormDescriptor::PairwiseSessionTranscript,
                        ),
                    })),
                },
            ),
            KdfDeclarationError::KeyLengthOutOfBounds {
                actual_bytes: 12,
                min_bytes: MIN_KDF_KEY_BYTES,
                max_bytes: MAX_KDF_KEY_BYTES,
            },
        ),
        (
            "invalid_dual_kem_capsule_context_form",
            build_kmac256_validate_invocation_forms_params(
                Kmac256ValidateInvocationFormsParamsOverrides {
                    slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                        derivation_context: Some(
                            KdfContextFormDescriptor::DualKemCapsuleTranscript {
                                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                                parameter_set_digest_form:
                                    ParameterSetDigestFormDescriptor::CanonicalBytes64,
                                group_index_form: GroupIndexForm::EvmAbi,
                                capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
                            },
                        ),
                        ..Default::default()
                    })),
                    ..Default::default()
                },
            ),
            KdfDeclarationError::InvalidDualKemCapsuleForm {
                actual_form: CapsuleFormDescriptor::C12MpCat5Asset,
            },
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(case_name, params, expected_port_err)| {
            (
                case_name,
                Kmac256ValidatedInvocationForms::try_new(params),
                expected_port_err,
            )
        })
        .collect();

    // Assert
    for (case_name, outcome, expected_port_err) in outcomes {
        assert_eq!(
            outcome,
            Err(Kmac256DeclarationError::PortDeclaration(expected_port_err)),
            "case {case_name}"
        );
    }
} // validate_invocation_forms_surfaces_invalid_primary_secondary_or_context_slot_forms

/// Covers: CR-05@v2, BRANCH-VALIDATE-INVOCATION-UNEXPECTED-SECONDARY-KEY
/// Contract: single-key DomainSeparatedDerivation profiles refuse a non-None secondary_key slot with UnexpectedSecondaryKeySlot.
/// Arrange: PublisherRoot single-key plan parameters paired with slot forms carrying Some(secondary_key_form).
/// Act: invoke Kmac256ValidatedInvocationForms::try_new.
/// Assert: returns Err(UnexpectedSecondaryKeySlot) naming PublisherRoot and the unexpected secondary_key_form.
#[test]
fn validate_invocation_forms_refuses_unexpected_secondary_key_on_single_key_mode() {
    // Arrange
    let secondary_key_form = KdfKeyInputFormDescriptor::MultiUseSecret {
        secret_form: SecretFormDescriptor::WrappingKey {
            declared_byte_length: KDF_OUTPUT_256_BYTES,
        },
    };
    let params = build_kmac256_validate_invocation_forms_params(
        Kmac256ValidateInvocationFormsParamsOverrides {
            slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                secondary_key: Some(Some(secondary_key_form)),
                ..Default::default()
            })),
            ..Default::default()
        },
    );

    // Act
    let outcome = Kmac256ValidatedInvocationForms::try_new(params);

    // Assert
    assert_eq!(
        outcome,
        Err(Kmac256DeclarationError::UnexpectedSecondaryKeySlot {
            domain_profile: KdfDomainProfile::PublisherRoot,
            secondary_key_form,
        })
    );
} // validate_invocation_forms_refuses_unexpected_secondary_key_on_single_key_mode

/// Covers: CR-11, BRANCH-VALIDATE-INVOCATION-MISSING-SECONDARY-KEY
/// Contract: DualPrfCombine profiles refuse secondary_key == None with MissingSecondaryKeySlot.
/// Arrange: Q17gHybridKem DualPrfCombine plan parameters paired with slot forms leaving secondary_key as None.
/// Act: invoke Kmac256ValidatedInvocationForms::try_new.
/// Assert: returns Err(MissingSecondaryKeySlot) naming KdfDomainProfile::Q17gHybridKem.
#[test]
fn validate_invocation_forms_refuses_missing_secondary_key_on_dual_prf_mode() {
    // Arrange
    let plan_params = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        operation_mode: Some(KdfOperationMode::DualPrfCombine),
        domain_profile: Some(KdfDomainProfile::Q17gHybridKem),
        output_width: Some(KdfOutputWidthDescriptor::Bits512),
        target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: KDF_OUTPUT_512_BYTES,
            },
        }),
        ..Default::default()
    });
    let slot_forms = build_kdf_slot_forms(KdfSlotFormsOverrides {
        primary_key: Some(KdfKeyInputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: KDF_OUTPUT_256_BYTES,
            },
        }),
        secondary_key: Some(None),
        derivation_context: Some(KdfContextFormDescriptor::PairwiseSessionTranscript),
    });
    let params = build_kmac256_validate_invocation_forms_params(
        Kmac256ValidateInvocationFormsParamsOverrides {
            plan_params: Some(plan_params),
            slot_forms: Some(slot_forms),
        },
    );

    // Act
    let outcome = Kmac256ValidatedInvocationForms::try_new(params);

    // Assert
    assert_eq!(
        outcome,
        Err(Kmac256DeclarationError::MissingSecondaryKeySlot {
            domain_profile: KdfDomainProfile::Q17gHybridKem,
        })
    );
} // validate_invocation_forms_refuses_missing_secondary_key_on_dual_prf_mode

/// Covers: CR-05@v2, CR-11, BRANCH-VALIDATE-INVOCATION-CONTEXT-KIND-MISMATCH
/// Contract: profiles declaring required_context_kind() == Some(expected) refuse derivation contexts of a different KdfContextKind with ContextKindMismatch.
/// Arrange: PairingKemHedgeSeed plan parameters (requiring PairwiseSessionTranscript) paired with BoundedPublicTranscript slot forms.
/// Act: invoke Kmac256ValidatedInvocationForms::try_new.
/// Assert: returns Err(ContextKindMismatch) naming PairingKemHedgeSeed, PairwiseSessionTranscript, and BoundedPublicTranscript.
#[test]
fn validate_invocation_forms_refuses_context_kind_mismatch() {
    // Arrange
    let plan_params = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        domain_profile: Some(KdfDomainProfile::PairingKemHedgeSeed),
        output_width: Some(KdfOutputWidthDescriptor::Bits256),
        target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: KDF_OUTPUT_256_BYTES,
            },
        }),
        ..Default::default()
    });
    let slot_forms = build_kdf_slot_forms(KdfSlotFormsOverrides {
        derivation_context: Some(KdfContextFormDescriptor::BoundedPublicTranscript),
        ..Default::default()
    });
    let params = build_kmac256_validate_invocation_forms_params(
        Kmac256ValidateInvocationFormsParamsOverrides {
            plan_params: Some(plan_params),
            slot_forms: Some(slot_forms),
        },
    );

    // Act
    let outcome = Kmac256ValidatedInvocationForms::try_new(params);

    // Assert
    assert_eq!(
        outcome,
        Err(Kmac256DeclarationError::ContextKindMismatch {
            domain_profile: KdfDomainProfile::PairingKemHedgeSeed,
            expected_context_kind: KdfContextKind::PairwiseSessionTranscript,
            actual_context_kind: KdfContextKind::BoundedPublicTranscript,
        })
    );
} // validate_invocation_forms_refuses_context_kind_mismatch

/// Covers: CR-05@v2, CR-11, BRANCH-VALIDATE-INVOCATION-CLASSICAL-WRAP-SUITE-REFUSED
/// Contract: Kmac256ValidatedInvocationForms::try_new refuses SidecarWrapSuiteIdentifier::Blake3KeyedClassical sidecar contexts with WrapSuiteMismatch even when paired with classical BonehBoyenBls12_381Asset.
/// Arrange: SidecarWrappingMask plan parameters paired with BonehBoyenBls12_381Asset primary encapsulated key and a SidecarParameterSetGroup context carrying Blake3KeyedClassical.
/// Act: invoke Kmac256ValidatedInvocationForms::try_new.
/// Assert: returns Err(WrapSuiteMismatch) expecting Kmac256OptionH1 and rejecting Blake3KeyedClassical.
#[test]
fn validate_invocation_forms_refuses_classical_blake3_sidecar_wrap_suite() {
    // Arrange
    let plan_params = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        domain_profile: Some(KdfDomainProfile::SidecarWrappingMask),
        output_width: Some(KdfOutputWidthDescriptor::Bits256),
        target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::WrappingKey {
                declared_byte_length: KDF_OUTPUT_256_BYTES,
            },
        }),
        ..Default::default()
    });
    let slot_forms = build_kdf_slot_forms(KdfSlotFormsOverrides {
        primary_key: Some(KdfKeyInputFormDescriptor::MultiUseEncapsulatedKey {
            encapsulated_key_form: EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset,
        }),
        derivation_context: Some(KdfContextFormDescriptor::SidecarParameterSetGroup {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            group_index_form: GroupIndexForm::EvmAbi,
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            credential_form: CredentialForm::BonehBoyenBls12_381Asset,
            wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
        }),
        ..Default::default()
    });
    let params = build_kmac256_validate_invocation_forms_params(
        Kmac256ValidateInvocationFormsParamsOverrides {
            plan_params: Some(plan_params),
            slot_forms: Some(slot_forms),
        },
    );

    // Act
    let outcome = Kmac256ValidatedInvocationForms::try_new(params);

    // Assert
    assert_eq!(
        outcome,
        Err(Kmac256DeclarationError::WrapSuiteMismatch {
            expected_wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
            actual_wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
        })
    );
} // validate_invocation_forms_refuses_classical_blake3_sidecar_wrap_suite

/// Covers: CR-05@v2, BRANCH-VALIDATE-INVOCATION-COUNTER-LAYOUT-MISMATCH
/// Contract: PublisherPieceGroupKey refuses invocation forms whose DeploymentPieceGroup context CounterLayout disagrees with the target PieceGroupKeyFormDescriptor CounterLayout.
/// Arrange: PublisherPieceGroupKey plan parameters targeting NinetySixIvThirtyTwo paired with a SixtyFourIvSixtyFour DeploymentPieceGroup context.
/// Act: invoke Kmac256ValidatedInvocationForms::try_new.
/// Assert: returns Err(CounterLayoutMismatch) carrying context_layout == SixtyFourIvSixtyFour and output_layout == NinetySixIvThirtyTwo.
#[test]
fn validate_invocation_forms_refuses_piece_group_counter_layout_mismatch() {
    // Arrange
    let plan_params = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        domain_profile: Some(KdfDomainProfile::PublisherPieceGroupKey),
        output_width: Some(KdfOutputWidthDescriptor::Bits256),
        target_output_form: Some(KdfOutputFormDescriptor::SingleUsePieceGroupKey {
            piece_group_key_form: PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo,
        }),
        ..Default::default()
    });
    let slot_forms = build_kdf_slot_forms(KdfSlotFormsOverrides {
        derivation_context: Some(KdfContextFormDescriptor::DeploymentPieceGroup {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            group_index_form: GroupIndexForm::FieldFrame,
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        }),
        ..Default::default()
    });
    let params = build_kmac256_validate_invocation_forms_params(
        Kmac256ValidateInvocationFormsParamsOverrides {
            plan_params: Some(plan_params),
            slot_forms: Some(slot_forms),
        },
    );

    // Act
    let outcome = Kmac256ValidatedInvocationForms::try_new(params);

    // Assert
    assert_eq!(
        outcome,
        Err(Kmac256DeclarationError::CounterLayoutMismatch {
            context_layout: CounterLayout::SixtyFourIvSixtyFour,
            output_layout: CounterLayout::NinetySixIvThirtyTwo,
        })
    );
} // validate_invocation_forms_refuses_piece_group_counter_layout_mismatch

/// Covers: CR-05@v2, CR-11, BRANCH-VALIDATE-INVOCATION-SIDECAR-CREDENTIAL-MISMATCH
/// Contract: SidecarWrappingMask refuses primary key forms whose credential_form() (None on SecretWrapper or Some(different)) disagrees with the SidecarParameterSetGroup context CredentialForm.
/// Arrange: SidecarWrappingMask plan parameters paired with (1) a raw SecretWrapper primary key (None credential_form) and (2) a C12MpCat3Asset encapsulated primary key against a C12MpCat5Asset Kmac256OptionH1 sidecar context.
/// Act: invoke Kmac256ValidatedInvocationForms::try_new on both mismatched cases.
/// Assert: both return Err(SidecarCredentialFormMismatch) carrying their respective primary_key_credential_form and context_credential_form.
#[test]
fn validate_invocation_forms_refuses_sidecar_credential_form_mismatch() {
    // Arrange
    let plan_params = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        domain_profile: Some(KdfDomainProfile::SidecarWrappingMask),
        output_width: Some(KdfOutputWidthDescriptor::Bits256),
        target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::WrappingKey {
                declared_byte_length: KDF_OUTPUT_256_BYTES,
            },
        }),
        ..Default::default()
    });
    let sidecar_context = KdfContextFormDescriptor::SidecarParameterSetGroup {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        group_index_form: GroupIndexForm::EvmAbi,
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        credential_form: CredentialForm::C12MpCat5Asset,
        wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
    };
    let secret_primary_params = build_kmac256_validate_invocation_forms_params(
        Kmac256ValidateInvocationFormsParamsOverrides {
            plan_params: Some(plan_params.clone()),
            slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                derivation_context: Some(sidecar_context),
                ..Default::default()
            })),
        },
    );
    let mismatched_encap_params = build_kmac256_validate_invocation_forms_params(
        Kmac256ValidateInvocationFormsParamsOverrides {
            plan_params: Some(plan_params),
            slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                primary_key: Some(KdfKeyInputFormDescriptor::MultiUseEncapsulatedKey {
                    encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat3Asset,
                }),
                derivation_context: Some(sidecar_context),
                ..Default::default()
            })),
        },
    );

    // Act
    let secret_refusal = Kmac256ValidatedInvocationForms::try_new(secret_primary_params);
    let encap_refusal = Kmac256ValidatedInvocationForms::try_new(mismatched_encap_params);

    // Assert
    assert_eq!(
        secret_refusal,
        Err(Kmac256DeclarationError::SidecarCredentialFormMismatch {
            primary_key_credential_form: None,
            context_credential_form: CredentialForm::C12MpCat5Asset,
        })
    );
    assert_eq!(
        encap_refusal,
        Err(Kmac256DeclarationError::SidecarCredentialFormMismatch {
            primary_key_credential_form: Some(CredentialForm::C12MpCat3Asset),
            context_credential_form: CredentialForm::C12MpCat5Asset,
        })
    );
} // validate_invocation_forms_refuses_sidecar_credential_form_mismatch
