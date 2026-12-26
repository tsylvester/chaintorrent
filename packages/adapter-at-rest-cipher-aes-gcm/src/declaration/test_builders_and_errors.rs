//! Unit tests for `test-support` builders, `mock_declare_aes_256_gcm_at_rest_cipher`, and `Aes256GcmAtRestDeclarationError` `Display` and `Error::source` (`CR-07`, `IW-05`).

use std::collections::BTreeSet;
use std::error::Error;

use at_rest_cipher_port::declaration::{
    AtRestCipherDeclarationError, AtRestCipherIdentifier, AtRestCipherOperation,
    AtRestContextFormDescriptor, AtRestCustodyPurpose, AtRestPlaintextFormDescriptor,
    DeviceCustodyRole,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationError, ClockIdentifier, ClockRequestForm,
};
use entropy_port::declaration::{EntropyDeclarationError, EntropyIdentifier};

use crate::settings::{Aes256GcmAtRestSettingsOverrides, build_aes_256_gcm_at_rest_settings};

use super::{
    AES_256_GCM_MAX_ENTROPY_DRAW_BYTES, AES_256_GCM_MIN_ENTROPY_DRAW_BYTES,
    Aes256GcmAtRestDeclarationError, Aes256GcmAtRestDeclarationOverrides,
    Aes256GcmInnerClockSelectionOverrides, Aes256GcmInnerEntropySelectionOverrides,
    Aes256GcmPlaintextAdmissionParamsOverrides, DeclareAes256GcmAtRestCipherDepsOverrides,
    DeclareAes256GcmAtRestCipherFn, DeclareAes256GcmAtRestCipherParamsOverrides,
    DeclareAes256GcmAtRestCipherPayloadOverrides,
    DeclareAes256GcmAtRestCipherSuccessReturnOverrides, build_aes_256_gcm_at_rest_declaration,
    build_aes_256_gcm_inner_clock_selection, build_aes_256_gcm_inner_entropy_selection,
    build_aes_256_gcm_plaintext_admission_params, build_declare_aes_256_gcm_at_rest_cipher_deps,
    build_declare_aes_256_gcm_at_rest_cipher_params,
    build_declare_aes_256_gcm_at_rest_cipher_payload,
    build_declare_aes_256_gcm_at_rest_cipher_success_return,
    mock_declare_aes_256_gcm_at_rest_cipher,
};

fn assert_error_is_send_sync_static<E: Error + Send + Sync + 'static>() {}

/// Covers: CR-07@v3, IW-05@v3, BRANCH-DECLARATION-ACCESSOR-PROJECTIONS
/// Contract: all test-support builders produce valid defaults and apply explicit overrides, and mock_declare_aes_256_gcm_at_rest_cipher satisfies DeclareAes256GcmAtRestCipherFn.
/// Arrange: default and overridden inputs for every owned builder plus DeclareAes256GcmAtRestCipherFn function pointer bound to mock_declare_aes_256_gcm_at_rest_cipher.
/// Act: invoke every builder with defaults and explicit overrides and call the function mock through the fn pointer.
/// Assert: defaults match canonical identifiers and bounds, overrides replace the targeted fields, and the function mock returns Ok with a valid declaration.
#[test]
fn builders_and_function_mock_produce_valid_defaults_and_honor_overrides() {
    // Arrange
    let mock_fn: DeclareAes256GcmAtRestCipherFn = mock_declare_aes_256_gcm_at_rest_cipher;
    let deps = build_declare_aes_256_gcm_at_rest_cipher_deps(
        DeclareAes256GcmAtRestCipherDepsOverrides::default(),
    );
    let params = build_declare_aes_256_gcm_at_rest_cipher_params(
        DeclareAes256GcmAtRestCipherParamsOverrides::default(),
    );
    let payload = build_declare_aes_256_gcm_at_rest_cipher_payload(
        DeclareAes256GcmAtRestCipherPayloadOverrides::default(),
    );
    let pairwise_settings = build_aes_256_gcm_at_rest_settings(Aes256GcmAtRestSettingsOverrides {
        allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::PairwiseReaderSync])),
        allowed_device_roles: Some(BTreeSet::from([DeviceCustodyRole::Reader])),
        max_managed_key_slots: Some(0),
        ..Aes256GcmAtRestSettingsOverrides::default()
    });

    // Act
    let admission_params =
        build_aes_256_gcm_plaintext_admission_params(Aes256GcmPlaintextAdmissionParamsOverrides {
            plaintext_form: Some(AtRestPlaintextFormDescriptor::SecretBuffer {
                secret_form: SecretFormDescriptor::WrappingKey {
                    declared_byte_length: 32,
                },
            }),
            context_form: Some(AtRestContextFormDescriptor::HolderKeyringReaderEvm),
        });
    let default_entropy = build_aes_256_gcm_inner_entropy_selection(
        Aes256GcmInnerEntropySelectionOverrides::default(),
    );
    let default_clock =
        build_aes_256_gcm_inner_clock_selection(Aes256GcmInnerClockSelectionOverrides::default());
    let pairwise_built_decl =
        build_aes_256_gcm_at_rest_declaration(Aes256GcmAtRestDeclarationOverrides {
            settings: Some(pairwise_settings.clone()),
            ..Aes256GcmAtRestDeclarationOverrides::default()
        });
    let built_return = build_declare_aes_256_gcm_at_rest_cipher_success_return(
        DeclareAes256GcmAtRestCipherSuccessReturnOverrides {
            declaration: Some(pairwise_built_decl.clone()),
        },
    );
    let mocked_return =
        mock_fn(&deps, params, payload).expect("function mock returns Ok default declaration");

    // Assert
    assert_eq!(
        admission_params.plaintext_form,
        AtRestPlaintextFormDescriptor::SecretBuffer {
            secret_form: SecretFormDescriptor::WrappingKey {
                declared_byte_length: 32,
            },
        }
    );
    assert_eq!(
        admission_params.context_form,
        AtRestContextFormDescriptor::HolderKeyringReaderEvm
    );
    assert_eq!(default_entropy.member_identifier(), EntropyIdentifier::Os);
    assert_eq!(
        default_entropy
            .required_draw_bounds()
            .min_draw_byte_length(),
        AES_256_GCM_MIN_ENTROPY_DRAW_BYTES
    );
    assert_eq!(
        default_entropy
            .required_draw_bounds()
            .max_draw_byte_length(),
        AES_256_GCM_MAX_ENTROPY_DRAW_BYTES
    );
    assert_eq!(
        default_entropy
            .required_handle_scope()
            .allowed_draw_bounds(),
        default_entropy.required_draw_bounds()
    );
    assert_eq!(default_entropy.required_request_forms().len(), 3);
    assert_eq!(default_clock.member_identifier(), ClockIdentifier::OsClock);
    assert_eq!(
        default_clock.required_authority_scope(),
        ClockAuthorityScope::MonotonicReadOnly
    );
    assert_eq!(pairwise_built_decl.settings(), &pairwise_settings);
    assert_eq!(
        pairwise_built_decl
            .inner_entropy_selection()
            .required_request_forms()
            .len(),
        2
    );
    assert_eq!(built_return.declaration, pairwise_built_decl);
    assert_eq!(
        mocked_return.declaration.member_identifier(),
        AtRestCipherIdentifier::Aes256Gcm
    );
} // builders_and_function_mock_produce_valid_defaults_and_honor_overrides

/// Covers: CR-07@v3, IW-05@v3, BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE
/// Contract: Aes256GcmAtRestDeclarationError is Send + Sync + 'static, renders secret-free closed identifier spellings and numeric bounds across all 10 variants via Display, returns Some(source) on PortDeclaration/InnerEntropyDeclaration/InnerClockDeclaration, and returns None on all 7 local variants.
/// Arrange: all 10 variants of Aes256GcmAtRestDeclarationError carrying concrete upstream causes and closed identifier/bound values.
/// Act: verify Send+Sync+'static, format each variant via Display, and inspect std::error::Error::source on every variant.
/// Assert: every upstream variant downcasts source() to its exact carried error, every local variant returns None from source(), and every Display string contains the expected closed spelling or numeric bound.
#[test]
fn declaration_error_display_and_source_cover_all_variants() {
    // Arrange
    assert_error_is_send_sync_static::<Aes256GcmAtRestDeclarationError>();
    let port_cause = AtRestCipherDeclarationError::EmptyAcceptedContextForms;
    let entropy_cause = EntropyDeclarationError::ZeroMinDrawByteLength;
    let clock_cause = ClockDeclarationError::EmptyAcceptedRequestForms;

    let port_err = Aes256GcmAtRestDeclarationError::PortDeclaration(port_cause.clone());
    let entropy_err = Aes256GcmAtRestDeclarationError::InnerEntropyDeclaration(entropy_cause);
    let clock_err = Aes256GcmAtRestDeclarationError::InnerClockDeclaration(clock_cause);
    let op_err = Aes256GcmAtRestDeclarationError::OperationNotAdmittedByHolderScope {
        operation: AtRestCipherOperation::Erase,
    };
    let purpose_err = Aes256GcmAtRestDeclarationError::PurposeNotAdmittedByHolderScope {
        purpose: AtRestCustodyPurpose::InFlightLease,
    };
    let role_err = Aes256GcmAtRestDeclarationError::DeviceRoleNotAdmittedByHolderScope {
        role: DeviceCustodyRole::Root,
    };
    let context_err = Aes256GcmAtRestDeclarationError::ContextFormNotAdmittedByHolderScope {
        context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
    };
    let max_bytes_err = Aes256GcmAtRestDeclarationError::PlaintextExceedsHolderMaxBytes {
        required_max_bytes: 2_048,
        holder_max_plaintext_bytes: 1_024,
    };
    let clock_scope_err = Aes256GcmAtRestDeclarationError::InsufficientInnerClockAuthorityScope {
        required_scope: ClockAuthorityScope::MonotonicReadOnly,
        granted_scope: ClockAuthorityScope::WallClockReadOnly,
    };
    let clock_form_err = Aes256GcmAtRestDeclarationError::UnsupportedInnerClockRequestForm {
        required_form: ClockRequestForm::MonotonicSample,
    };

    // Act
    let port_source = port_err
        .source()
        .and_then(|s| s.downcast_ref::<AtRestCipherDeclarationError>());
    let entropy_source = entropy_err
        .source()
        .and_then(|s| s.downcast_ref::<EntropyDeclarationError>());
    let clock_source = clock_err
        .source()
        .and_then(|s| s.downcast_ref::<ClockDeclarationError>());

    // Assert
    assert_eq!(port_source, Some(&port_cause));
    assert_eq!(entropy_source, Some(&entropy_cause));
    assert_eq!(clock_source, Some(&clock_cause));
    assert!(port_err.to_string().contains(&port_cause.to_string()));
    assert!(entropy_err.to_string().contains(&entropy_cause.to_string()));
    assert!(clock_err.to_string().contains(&clock_cause.to_string()));

    let local_cases: [(Aes256GcmAtRestDeclarationError, &[&str]); 7] = [
        (op_err, &[AtRestCipherOperation::Erase.name()]),
        (purpose_err, &[AtRestCustodyPurpose::InFlightLease.name()]),
        (role_err, &[DeviceCustodyRole::Root.name()]),
        (
            context_err,
            &[AtRestContextFormDescriptor::HolderKeyringRootEvm.name()],
        ),
        (max_bytes_err, &["2048", "1024"]),
        (
            clock_scope_err,
            &[
                ClockAuthorityScope::MonotonicReadOnly.name(),
                ClockAuthorityScope::WallClockReadOnly.name(),
            ],
        ),
        (
            clock_form_err,
            &[ClockRequestForm::MonotonicSample.operation_kind().name()],
        ),
    ];
    for (err, expected_substrings) in local_cases {
        assert!(err.source().is_none());
        let rendered = err.to_string();
        for needle in expected_substrings {
            assert!(
                rendered.contains(needle),
                "expected '{rendered}' to contain '{needle}'"
            );
        }
    }
} // declaration_error_display_and_source_cover_all_variants
