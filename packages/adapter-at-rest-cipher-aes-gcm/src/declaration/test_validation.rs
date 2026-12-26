//! Unit tests for inner `entropy-port` and `clock-port` declaration narrowing, holder-scoped stage plan-parameter validation, and plaintext-for-context custody validation (`CR-07`, `IW-05`).

use std::collections::BTreeSet;
use std::error::Error;

use at_rest_cipher_port::declaration::{
    AtRestCipherDeclarationError, AtRestCipherOperation, AtRestCipherPlanParamsOverrides,
    AtRestContextFormDescriptor, AtRestCustodyPurpose, AtRestKeyBindingMode,
    AtRestPlaintextFormDescriptor, AtRestPlaintextTargetKind, DeviceCustodyRole,
    build_at_rest_cipher_plan_params,
};
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationOverrides, ClockIdentifier, ClockRequestForm,
    build_clock_declaration,
};
use entropy_port::declaration::{
    EntropyDeclarationConstructorParamsOverrides, EntropyDeclarationError, EntropyIdentifier,
    build_entropy_declaration,
};
use protocol_products::credential_forms::CredentialProductFormDescriptor;
use protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyFormDescriptor;

use crate::settings::{Aes256GcmAtRestSettingsOverrides, build_aes_256_gcm_at_rest_settings};

use super::{
    AES_256_GCM_MAX_ENTROPY_DRAW_BYTES, AES_256_GCM_MIN_ENTROPY_DRAW_BYTES,
    Aes256GcmAtRestDeclarationError, Aes256GcmPlaintextAdmissionParamsOverrides,
    DeclareAes256GcmAtRestCipherDepsOverrides, DeclareAes256GcmAtRestCipherParamsOverrides,
    DeclareAes256GcmAtRestCipherPayloadOverrides, build_aes_256_gcm_plaintext_admission_params,
    build_declare_aes_256_gcm_at_rest_cipher_deps, build_declare_aes_256_gcm_at_rest_cipher_params,
    build_declare_aes_256_gcm_at_rest_cipher_payload, declare_aes_256_gcm_at_rest_cipher,
};

/// Covers: CR-07@v3, BRANCH-INNER-ENTROPY-ADMIT-NARROWED, BRANCH-INNER-ENTROPY-REFUSE-INSUFFICIENT-BOUNDS
/// Contract: validate_inner_entropy_declaration and validate_entropy_declaration narrow enclosing Os entropy declarations to [12, 64] bytes and surface HandleScopeExceedsBounds intact when member bounds do not enclose [12, 64].
/// Arrange: an Aes256GcmAtRestDeclaration alongside wide [1, 4096], exact [12, 64], high-min [16, 64], and low-max [1, 32] EntropyDeclarations.
/// Act: invoke validate_inner_entropy_declaration and validate_entropy_declaration across all four entropy declarations.
/// Assert: enclosing declarations return Ok narrowed to [12, 64] preserving Os, while narrower declarations return Err(InnerEntropyDeclaration(HandleScopeExceedsBounds)) with matching Error::source downcast.
#[test]
fn validate_inner_entropy_declaration_narrows_enclosing_and_refuses_insufficient_bounds() {
    // Arrange
    let deps = build_declare_aes_256_gcm_at_rest_cipher_deps(
        DeclareAes256GcmAtRestCipherDepsOverrides::default(),
    );
    let params = build_declare_aes_256_gcm_at_rest_cipher_params(
        DeclareAes256GcmAtRestCipherParamsOverrides::default(),
    );
    let declaration = declare_aes_256_gcm_at_rest_cipher(
        &deps,
        params,
        build_declare_aes_256_gcm_at_rest_cipher_payload(
            DeclareAes256GcmAtRestCipherPayloadOverrides::default(),
        ),
    )
    .expect("default settings declare cleanly")
    .declaration;
    let wide = build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default());
    let exact = build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
        min_draw_byte_length: Some(AES_256_GCM_MIN_ENTROPY_DRAW_BYTES),
        max_draw_byte_length: Some(AES_256_GCM_MAX_ENTROPY_DRAW_BYTES),
        ..EntropyDeclarationConstructorParamsOverrides::default()
    });
    let too_high_min = build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
        min_draw_byte_length: Some(16),
        max_draw_byte_length: Some(64),
        ..EntropyDeclarationConstructorParamsOverrides::default()
    });
    let too_low_max = build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
        min_draw_byte_length: Some(1),
        max_draw_byte_length: Some(32),
        ..EntropyDeclarationConstructorParamsOverrides::default()
    });
    let required_bounds = declaration.inner_entropy_selection().required_draw_bounds();

    // Act
    let narrowed_wide = declaration
        .validate_inner_entropy_declaration(&wide)
        .expect("wide [1, 4096] encloses [12, 64]");
    let narrowed_exact = declaration
        .inner_entropy_selection()
        .validate_entropy_declaration(&exact)
        .expect("exact [12, 64] encloses [12, 64]");
    let err_high_min = declaration
        .validate_inner_entropy_declaration(&too_high_min)
        .expect_err("[16, 64] must be refused");
    let err_low_max = declaration
        .inner_entropy_selection()
        .validate_entropy_declaration(&too_low_max)
        .expect_err("[1, 32] must be refused");

    // Assert
    assert_eq!(narrowed_wide.identifier(), EntropyIdentifier::Os);
    assert_eq!(narrowed_wide.draw_bounds(), required_bounds);
    assert_eq!(narrowed_exact.identifier(), EntropyIdentifier::Os);
    assert_eq!(narrowed_exact.draw_bounds(), required_bounds);
    let expected_high_min_cause = EntropyDeclarationError::HandleScopeExceedsBounds {
        allowed_bounds: too_high_min.draw_bounds(),
        requested_bounds: required_bounds,
    };
    let expected_low_max_cause = EntropyDeclarationError::HandleScopeExceedsBounds {
        allowed_bounds: too_low_max.draw_bounds(),
        requested_bounds: required_bounds,
    };
    assert_eq!(
        err_high_min,
        Aes256GcmAtRestDeclarationError::InnerEntropyDeclaration(expected_high_min_cause)
    );
    assert_eq!(
        err_high_min
            .source()
            .and_then(|s| s.downcast_ref::<EntropyDeclarationError>()),
        Some(&expected_high_min_cause)
    );
    assert_eq!(
        err_low_max,
        Aes256GcmAtRestDeclarationError::InnerEntropyDeclaration(expected_low_max_cause)
    );
    assert_eq!(
        err_low_max
            .source()
            .and_then(|s| s.downcast_ref::<EntropyDeclarationError>()),
        Some(&expected_low_max_cause)
    );
} // validate_inner_entropy_declaration_narrows_enclosing_and_refuses_insufficient_bounds

/// Covers: CR-07@v3, BRANCH-INNER-CLOCK-ADMIT-NARROWED, BRANCH-INNER-CLOCK-REFUSE-INSUFFICIENT-SCOPE, BRANCH-INNER-CLOCK-REFUSE-MISSING-FORM
/// Contract: validate_inner_clock_declaration and validate_clock_declaration narrow monotonic-capable ClockDeclarations to MonotonicReadOnly and {MonotonicSample}, refuse insufficient authority scope ahead of form checks, and refuse missing MonotonicSample form.
/// Arrange: an Aes256GcmAtRestDeclaration alongside a full WallAndMonotonicReadAndWait ClockDeclaration, a WallClockReadOnly ClockDeclaration, and a WallAndMonotonicReadOnly ClockDeclaration accepting only WallClockSample.
/// Act: invoke validate_inner_clock_declaration and validate_clock_declaration across all three clock declarations.
/// Assert: the monotonic-capable declaration narrows to OsClock MonotonicReadOnly {MonotonicSample}, WallClockReadOnly returns InsufficientInnerClockAuthorityScope, and missing MonotonicSample returns UnsupportedInnerClockRequestForm.
#[test]
fn validate_inner_clock_declaration_narrows_and_refuses_scope_or_missing_form() {
    // Arrange
    let deps = build_declare_aes_256_gcm_at_rest_cipher_deps(
        DeclareAes256GcmAtRestCipherDepsOverrides::default(),
    );
    let params = build_declare_aes_256_gcm_at_rest_cipher_params(
        DeclareAes256GcmAtRestCipherParamsOverrides::default(),
    );
    let declaration = declare_aes_256_gcm_at_rest_cipher(
        &deps,
        params,
        build_declare_aes_256_gcm_at_rest_cipher_payload(
            DeclareAes256GcmAtRestCipherPayloadOverrides::default(),
        ),
    )
    .expect("default settings declare cleanly")
    .declaration;
    let wide_clock = build_clock_declaration(ClockDeclarationOverrides {
        granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
        ..ClockDeclarationOverrides::default()
    });
    let wall_only_clock = build_clock_declaration(ClockDeclarationOverrides {
        granted_authority_scope: Some(ClockAuthorityScope::WallClockReadOnly),
        accepted_request_forms: Some(BTreeSet::from([ClockRequestForm::WallClockSample])),
        ..ClockDeclarationOverrides::default()
    });
    let missing_monotonic_form = build_clock_declaration(ClockDeclarationOverrides {
        granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
        accepted_request_forms: Some(BTreeSet::from([ClockRequestForm::WallClockSample])),
        ..ClockDeclarationOverrides::default()
    });

    // Act
    let narrowed = declaration
        .validate_inner_clock_declaration(&wide_clock)
        .expect("monotonic-capable clock narrows cleanly");
    let narrowed_direct = declaration
        .inner_clock_selection()
        .validate_clock_declaration(&wide_clock)
        .expect("direct selection validation narrows identically");
    let err_scope = declaration.validate_inner_clock_declaration(&wall_only_clock);
    let err_form = declaration
        .inner_clock_selection()
        .validate_clock_declaration(&missing_monotonic_form);

    // Assert
    assert_eq!(narrowed, narrowed_direct);
    assert_eq!(narrowed.identifier(), ClockIdentifier::OsClock);
    assert_eq!(
        narrowed.granted_authority_scope(),
        ClockAuthorityScope::MonotonicReadOnly
    );
    assert_eq!(
        narrowed.accepted_request_forms(),
        &BTreeSet::from([ClockRequestForm::MonotonicSample])
    );
    assert!(narrowed.can_raise_post_admission_refusal_or_failure());
    assert_eq!(
        err_scope,
        Err(
            Aes256GcmAtRestDeclarationError::InsufficientInnerClockAuthorityScope {
                required_scope: ClockAuthorityScope::MonotonicReadOnly,
                granted_scope: ClockAuthorityScope::WallClockReadOnly,
            }
        )
    );
    assert_eq!(
        err_form,
        Err(
            Aes256GcmAtRestDeclarationError::UnsupportedInnerClockRequestForm {
                required_form: ClockRequestForm::MonotonicSample,
            }
        )
    );
} // validate_inner_clock_declaration_narrows_and_refuses_scope_or_missing_form

/// Covers: CR-07@v3, IW-05@v3, BRANCH-PLAN-PARAMS-REFUSE-PORT-INVARIANT, BRANCH-PLAN-PARAMS-REFUSE-HOLDER-SCOPE, BRANCH-PLAN-PARAMS-ADMITTED
/// Contract: validate_stage_plan_params validates port invariants ahead of holder scope, refuses excluded operation/purpose/device_role with exact local errors, and admits coherent plans matching the holder scope.
/// Arrange: a Reader-only HolderKeyring declaration narrowed to {Seal, Open} operations alongside invalid port plan params, excluded operation/purpose/role plans, and an admitted Reader Seal plan.
/// Act: invoke validate_stage_plan_params across all five stage plan candidates.
/// Assert: port invariant refusal returns PortDeclaration with downcast source, excluded operation/purpose/role return exact holder-scope variants, and the admitted plan returns Ok(plan_params).
#[test]
fn validate_stage_plan_params_checks_port_invariants_then_holder_scope() {
    // Arrange
    let deps = build_declare_aes_256_gcm_at_rest_cipher_deps(
        DeclareAes256GcmAtRestCipherDepsOverrides::default(),
    );
    let params = build_declare_aes_256_gcm_at_rest_cipher_params(
        DeclareAes256GcmAtRestCipherParamsOverrides::default(),
    );
    let settings = build_aes_256_gcm_at_rest_settings(Aes256GcmAtRestSettingsOverrides {
        allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::HolderKeyring])),
        allowed_device_roles: Some(BTreeSet::from([DeviceCustodyRole::Reader])),
        allowed_operations: Some(BTreeSet::from([
            AtRestCipherOperation::Seal,
            AtRestCipherOperation::Open,
        ])),
        ..Aes256GcmAtRestSettingsOverrides::default()
    });
    let declaration = declare_aes_256_gcm_at_rest_cipher(
        &deps,
        params,
        build_declare_aes_256_gcm_at_rest_cipher_payload(
            DeclareAes256GcmAtRestCipherPayloadOverrides {
                settings: Some(settings),
            },
        ),
    )
    .expect("reader keyring declaration succeeds")
    .declaration;

    let bad_port_plan = build_at_rest_cipher_plan_params(AtRestCipherPlanParamsOverrides {
        operation: Some(AtRestCipherOperation::Erase),
        purpose: Some(AtRestCustodyPurpose::HolderKeyring),
        key_binding_mode: Some(AtRestKeyBindingMode::PairwiseSessionDerived),
        device_role: Some(Some(DeviceCustodyRole::Root)),
        ..AtRestCipherPlanParamsOverrides::default()
    });
    let excluded_op_plan = build_at_rest_cipher_plan_params(AtRestCipherPlanParamsOverrides {
        operation: Some(AtRestCipherOperation::Erase),
        purpose: Some(AtRestCustodyPurpose::HolderKeyring),
        device_role: Some(Some(DeviceCustodyRole::Reader)),
        ..AtRestCipherPlanParamsOverrides::default()
    });
    let excluded_purpose_plan = build_at_rest_cipher_plan_params(AtRestCipherPlanParamsOverrides {
        operation: Some(AtRestCipherOperation::Seal),
        purpose: Some(AtRestCustodyPurpose::InFlightLease),
        device_role: Some(None),
        ..AtRestCipherPlanParamsOverrides::default()
    });
    let excluded_role_plan = build_at_rest_cipher_plan_params(AtRestCipherPlanParamsOverrides {
        operation: Some(AtRestCipherOperation::Seal),
        purpose: Some(AtRestCustodyPurpose::HolderKeyring),
        device_role: Some(Some(DeviceCustodyRole::Root)),
        ..AtRestCipherPlanParamsOverrides::default()
    });
    let admitted_plan = build_at_rest_cipher_plan_params(AtRestCipherPlanParamsOverrides {
        operation: Some(AtRestCipherOperation::Seal),
        purpose: Some(AtRestCustodyPurpose::HolderKeyring),
        device_role: Some(Some(DeviceCustodyRole::Reader)),
        ..AtRestCipherPlanParamsOverrides::default()
    });

    // Act
    let err_port = declaration
        .validate_stage_plan_params(bad_port_plan)
        .expect_err("port invariant violation must fail ahead of holder scope");
    let err_op = declaration.validate_stage_plan_params(excluded_op_plan);
    let err_purpose = declaration.validate_stage_plan_params(excluded_purpose_plan);
    let err_role = declaration.validate_stage_plan_params(excluded_role_plan);
    let ok_plan = declaration.validate_stage_plan_params(admitted_plan);

    // Assert
    let expected_port_cause = AtRestCipherDeclarationError::InvalidPlanKeyBindingForPurpose {
        purpose: AtRestCustodyPurpose::HolderKeyring,
        key_binding_mode: AtRestKeyBindingMode::PairwiseSessionDerived,
    };
    assert_eq!(
        err_port,
        Aes256GcmAtRestDeclarationError::PortDeclaration(expected_port_cause.clone())
    );
    assert_eq!(
        err_port
            .source()
            .and_then(|s| s.downcast_ref::<AtRestCipherDeclarationError>()),
        Some(&expected_port_cause)
    );
    assert_eq!(
        err_op,
        Err(
            Aes256GcmAtRestDeclarationError::OperationNotAdmittedByHolderScope {
                operation: AtRestCipherOperation::Erase,
            }
        )
    );
    assert_eq!(
        err_purpose,
        Err(
            Aes256GcmAtRestDeclarationError::PurposeNotAdmittedByHolderScope {
                purpose: AtRestCustodyPurpose::InFlightLease,
            }
        )
    );
    assert_eq!(
        err_role,
        Err(
            Aes256GcmAtRestDeclarationError::DeviceRoleNotAdmittedByHolderScope {
                role: DeviceCustodyRole::Root,
            }
        )
    );
    assert_eq!(ok_plan, Ok(admitted_plan));
} // validate_stage_plan_params_checks_port_invariants_then_holder_scope

/// Covers: CR-07@v3, IW-05@v3, BRANCH-PLAINTEXT-REFUSE-UNADMITTED-CONTEXT, BRANCH-PLAINTEXT-REFUSE-MEMORY-ONLY-OR-POLICY, BRANCH-PLAINTEXT-REFUSE-EXCEEDS-HOLDER-MAX-BYTES, BRANCH-PLAINTEXT-ADMITTED
/// Contract: validate_plaintext_for_context refuses unadmitted context forms first, delegates MemoryOnly and role/purpose policy enforcement to AtRestPlaintextFormDescriptor::validate_for_context_form, enforces the holder's narrowed max_plaintext_bytes ceiling, and admits conforming pairs.
/// Arrange: a Reader-only HolderKeyring declaration with max_plaintext_bytes = 512 and a PairwiseReaderSync declaration alongside unadmitted-context, MemoryOnly, pairwise-dk_pair, Root-confined-on-Reader, over-max-bytes, and exact-boundary valid plaintext admission inputs.
/// Act: invoke validate_plaintext_for_context across all seven cases.
/// Assert: unadmitted context returns ContextFormNotAdmittedByHolderScope, MemoryOnly/role/pairwise policy refusals return PortDeclaration with exact downcast sources, 513 bytes returns PlaintextExceedsHolderMaxBytes { 513, 512 }, and 512-byte Reader WrappingKey plus 64-byte Pairwise RecipientEnvelopeSecret return Ok.
#[test]
fn validate_plaintext_for_context_enforces_context_policy_and_holder_max_bytes() {
    // Arrange
    let deps = build_declare_aes_256_gcm_at_rest_cipher_deps(
        DeclareAes256GcmAtRestCipherDepsOverrides::default(),
    );
    let params = build_declare_aes_256_gcm_at_rest_cipher_params(
        DeclareAes256GcmAtRestCipherParamsOverrides::default(),
    );
    let reader_settings = build_aes_256_gcm_at_rest_settings(Aes256GcmAtRestSettingsOverrides {
        allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::HolderKeyring])),
        allowed_device_roles: Some(BTreeSet::from([DeviceCustodyRole::Reader])),
        max_plaintext_bytes: Some(512),
        ..Aes256GcmAtRestSettingsOverrides::default()
    });
    let reader_decl = declare_aes_256_gcm_at_rest_cipher(
        &deps,
        params,
        build_declare_aes_256_gcm_at_rest_cipher_payload(
            DeclareAes256GcmAtRestCipherPayloadOverrides {
                settings: Some(reader_settings),
            },
        ),
    )
    .expect("reader declaration succeeds")
    .declaration;

    let pairwise_settings = build_aes_256_gcm_at_rest_settings(Aes256GcmAtRestSettingsOverrides {
        allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::PairwiseReaderSync])),
        allowed_device_roles: Some(BTreeSet::from([DeviceCustodyRole::Reader])),
        max_managed_key_slots: Some(0),
        ..Aes256GcmAtRestSettingsOverrides::default()
    });
    let pairwise_decl = declare_aes_256_gcm_at_rest_cipher(
        &deps,
        params,
        build_declare_aes_256_gcm_at_rest_cipher_payload(
            DeclareAes256GcmAtRestCipherPayloadOverrides {
                settings: Some(pairwise_settings),
            },
        ),
    )
    .expect("pairwise declaration succeeds")
    .declaration;

    let memory_only_credential = AtRestPlaintextFormDescriptor::DecryptedCredential {
        credential_form: CredentialProductFormDescriptor::BonehBoyenBn254Asset,
        single_use: false,
    };
    let pairwise_dk_pair = AtRestPlaintextFormDescriptor::EnvelopeSecretKey {
        key_form: EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
    };
    let root_seed_on_reader = AtRestPlaintextFormDescriptor::SecretBuffer {
        secret_form: SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        },
    };
    let wrapping_key_513 = AtRestPlaintextFormDescriptor::SecretBuffer {
        secret_form: SecretFormDescriptor::WrappingKey {
            declared_byte_length: 513,
        },
    };
    let wrapping_key_512 = AtRestPlaintextFormDescriptor::SecretBuffer {
        secret_form: SecretFormDescriptor::WrappingKey {
            declared_byte_length: 512,
        },
    };
    let pairwise_envelope_64 = AtRestPlaintextFormDescriptor::SecretBuffer {
        secret_form: SecretFormDescriptor::RecipientEnvelopeSecret {
            declared_byte_length: 64,
        },
    };

    // Act
    let err_unadmitted_context = reader_decl.validate_plaintext_for_context(
        build_aes_256_gcm_plaintext_admission_params(Aes256GcmPlaintextAdmissionParamsOverrides {
            plaintext_form: Some(memory_only_credential),
            context_form: Some(AtRestContextFormDescriptor::HolderKeyringRootEvm),
        }),
    );
    let err_memory_only = reader_decl
        .validate_plaintext_for_context(build_aes_256_gcm_plaintext_admission_params(
            Aes256GcmPlaintextAdmissionParamsOverrides {
                plaintext_form: Some(memory_only_credential),
                context_form: Some(AtRestContextFormDescriptor::HolderKeyringReaderEvm),
            },
        ))
        .expect_err("always-MemoryOnly credential must be refused");
    let err_dk_pair = pairwise_decl
        .validate_plaintext_for_context(build_aes_256_gcm_plaintext_admission_params(
            Aes256GcmPlaintextAdmissionParamsOverrides {
                plaintext_form: Some(pairwise_dk_pair),
                context_form: Some(AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm),
            },
        ))
        .expect_err("Q17g pairwise dk_pair must be refused as MemoryOnly");
    let err_role_confined = reader_decl
        .validate_plaintext_for_context(build_aes_256_gcm_plaintext_admission_params(
            Aes256GcmPlaintextAdmissionParamsOverrides {
                plaintext_form: Some(root_seed_on_reader),
                context_form: Some(AtRestContextFormDescriptor::HolderKeyringReaderEvm),
            },
        ))
        .expect_err("Root-confined HolderSeed must be refused on Reader keyring");
    let err_exceeds_max = reader_decl.validate_plaintext_for_context(
        build_aes_256_gcm_plaintext_admission_params(Aes256GcmPlaintextAdmissionParamsOverrides {
            plaintext_form: Some(wrapping_key_513),
            context_form: Some(AtRestContextFormDescriptor::HolderKeyringReaderEvm),
        }),
    );
    let ok_exact_boundary = reader_decl.validate_plaintext_for_context(
        build_aes_256_gcm_plaintext_admission_params(Aes256GcmPlaintextAdmissionParamsOverrides {
            plaintext_form: Some(wrapping_key_512),
            context_form: Some(AtRestContextFormDescriptor::HolderKeyringReaderEvm),
        }),
    );
    let ok_pairwise = pairwise_decl.validate_plaintext_for_context(
        build_aes_256_gcm_plaintext_admission_params(Aes256GcmPlaintextAdmissionParamsOverrides {
            plaintext_form: Some(pairwise_envelope_64),
            context_form: Some(AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm),
        }),
    );

    // Assert
    assert_eq!(
        err_unadmitted_context,
        Err(
            Aes256GcmAtRestDeclarationError::ContextFormNotAdmittedByHolderScope {
                context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
            }
        )
    );
    let expected_memory_only_cause =
        AtRestCipherDeclarationError::MemoryOnlyPlaintextPersistenceRefused {
            target_kind: AtRestPlaintextTargetKind::DecryptedCredential,
            material_kind: Some(SecretMaterialKind::DecryptedCredential),
        };
    assert_eq!(
        err_memory_only,
        Aes256GcmAtRestDeclarationError::PortDeclaration(expected_memory_only_cause.clone())
    );
    assert_eq!(
        err_memory_only
            .source()
            .and_then(|s| s.downcast_ref::<AtRestCipherDeclarationError>()),
        Some(&expected_memory_only_cause)
    );
    let expected_dk_pair_cause =
        AtRestCipherDeclarationError::MemoryOnlyPlaintextPersistenceRefused {
            target_kind: AtRestPlaintextTargetKind::EnvelopeSecretKey,
            material_kind: Some(SecretMaterialKind::EphemeralPairingSecret),
        };
    assert_eq!(
        err_dk_pair,
        Aes256GcmAtRestDeclarationError::PortDeclaration(expected_dk_pair_cause.clone())
    );
    assert_eq!(
        err_dk_pair
            .source()
            .and_then(|s| s.downcast_ref::<AtRestCipherDeclarationError>()),
        Some(&expected_dk_pair_cause)
    );
    let expected_role_cause = AtRestCipherDeclarationError::SecretMaterialForbiddenForDeviceRole {
        device_role: DeviceCustodyRole::Reader,
        material_kind: SecretMaterialKind::HolderSeed,
    };
    assert_eq!(
        err_role_confined,
        Aes256GcmAtRestDeclarationError::PortDeclaration(expected_role_cause.clone())
    );
    assert_eq!(
        err_role_confined
            .source()
            .and_then(|s| s.downcast_ref::<AtRestCipherDeclarationError>()),
        Some(&expected_role_cause)
    );
    assert_eq!(
        err_exceeds_max,
        Err(
            Aes256GcmAtRestDeclarationError::PlaintextExceedsHolderMaxBytes {
                required_max_bytes: 513,
                holder_max_plaintext_bytes: 512,
            }
        )
    );
    assert_eq!(ok_exact_boundary, Ok(wrapping_key_512));
    assert_eq!(ok_pairwise, Ok(pairwise_envelope_64));
} // validate_plaintext_for_context_enforces_context_policy_and_holder_max_bytes
