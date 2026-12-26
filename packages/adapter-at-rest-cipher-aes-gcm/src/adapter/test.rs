//! Unit tests for [`Aes256GcmAtRestCipherAdapter::try_new`], `declaration`, secret-free `Debug`, and [`Aes256GcmAtRestCipherAdapterConstructorError`] `Display` / `Error::source` (`CR-07`, `IW-05`).

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use at_rest_cipher_port::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherOperation, AtRestPlaintextFormDescriptor,
};
use at_rest_cipher_port::port::IAtRestCipherPort;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use clock_port::call::CallClockDeps;
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationOverrides, ClockIdentifier, ClockRequestForm,
    build_clock_declaration,
};
use clock_port::port_substitute::{
    ClockPortSubstituteConstructorParamsOverrides, build_clock_port_substitute,
};
use entropy_port::call::{EntropyCallDeps, EntropyMemberMap};
use entropy_port::declaration::{
    EntropyDeclarationConstructorParamsOverrides, EntropyDeclarationError, EntropyIdentifier,
    build_entropy_declaration,
};

use crate::declaration::{
    AES_256_GCM_REQUIRED_CLOCK_AUTHORITY_SCOPE, Aes256GcmAtRestDeclarationError,
    Aes256GcmAtRestDeclarationOverrides, build_aes_256_gcm_at_rest_declaration,
};

use super::test_fixtures::{
    TEST_START_UNIX_MILLIS, clock_deps_from_port, make_full_scope_declaration,
    make_root_keyring_context, make_seal_payload, make_secret_subject, root_keyring_seal_params,
    run_current_thread_async,
};
use super::{
    Aes256GcmAtRestCipherAdapter, Aes256GcmAtRestCipherAdapterConstructorError,
    Aes256GcmAtRestCipherAdapterConstructorParamsOverrides,
    build_aes_256_gcm_at_rest_cipher_adapter,
    build_aes_256_gcm_at_rest_cipher_adapter_constructor_params,
};

fn assert_adapter_is_send_sync_static<T: Send + Sync + 'static>() {}
fn assert_error_is_send_sync_static<E: Error + Send + Sync + 'static>() {}

/// Covers: CR-07@v3, IW-05@v3, BRANCH-ADAPTER-TRY-NEW-UNWIRED-ENTROPY
/// Contract: try_new refuses adapter construction with UnwiredEntropyMember when EntropyIdentifier::Os is absent from entropy_call_deps.members.
/// Arrange: valid constructor params whose entropy_call_deps holds an empty EntropyMemberMap.
/// Act: invoke Aes256GcmAtRestCipherAdapter::try_new.
/// Assert: returns Err(Aes256GcmAtRestCipherAdapterConstructorError::UnwiredEntropyMember { identifier: EntropyIdentifier::Os }).
#[test]
fn try_new_refuses_unwired_entropy_member() {
    // Arrange
    assert_adapter_is_send_sync_static::<Aes256GcmAtRestCipherAdapter>();
    assert_error_is_send_sync_static::<Aes256GcmAtRestCipherAdapterConstructorError>();
    let params = build_aes_256_gcm_at_rest_cipher_adapter_constructor_params(
        Aes256GcmAtRestCipherAdapterConstructorParamsOverrides {
            entropy_call_deps: Some(EntropyCallDeps {
                members: EntropyMemberMap::new(),
            }),
            ..Aes256GcmAtRestCipherAdapterConstructorParamsOverrides::default()
        },
    );

    // Act
    let result = Aes256GcmAtRestCipherAdapter::try_new(params);

    // Assert
    assert_eq!(
        result.expect_err("empty entropy map must refuse construction"),
        Aes256GcmAtRestCipherAdapterConstructorError::UnwiredEntropyMember {
            identifier: EntropyIdentifier::Os,
        }
    );
} // try_new_refuses_unwired_entropy_member

/// Covers: CR-07@v3, IW-05@v3, BRANCH-ADAPTER-TRY-NEW-ABSENT-CLOCK
/// Contract: try_new refuses adapter construction with AbsentClockBinding when EntropyIdentifier::Os is wired and ClockIdentifier::OsClock is absent from clock_call_deps.members.
/// Arrange: valid constructor params whose clock_call_deps holds an empty ClockPortMemberTable.
/// Act: invoke Aes256GcmAtRestCipherAdapter::try_new.
/// Assert: returns Err(Aes256GcmAtRestCipherAdapterConstructorError::AbsentClockBinding { identifier: ClockIdentifier::OsClock }).
#[test]
fn try_new_refuses_absent_clock_binding() {
    // Arrange
    let params = build_aes_256_gcm_at_rest_cipher_adapter_constructor_params(
        Aes256GcmAtRestCipherAdapterConstructorParamsOverrides {
            clock_call_deps: Some(CallClockDeps {
                members: BTreeMap::new(),
            }),
            ..Aes256GcmAtRestCipherAdapterConstructorParamsOverrides::default()
        },
    );

    // Act
    let result = Aes256GcmAtRestCipherAdapter::try_new(params);

    // Assert
    assert_eq!(
        result.expect_err("empty clock map must refuse construction"),
        Aes256GcmAtRestCipherAdapterConstructorError::AbsentClockBinding {
            identifier: ClockIdentifier::OsClock,
        }
    );
} // try_new_refuses_absent_clock_binding

/// Covers: CR-07@v3, IW-05@v3, BRANCH-ADAPTER-TRY-NEW-INNER-DECLARATION-REFUSED
/// Contract: try_new refuses adapter construction with DeclarationRefusal when either inner entropy bounds fail to enclose [12, 64] or the wired clock declaration lacks MonotonicReadOnly authority.
/// Arrange: constructor params with narrowed [16, 64] entropy declaration and separately with WallClockReadOnly clock declaration.
/// Act: invoke Aes256GcmAtRestCipherAdapter::try_new on both invalid inner declarations.
/// Assert: entropy refusal surfaces InnerEntropyDeclaration(HandleScopeExceedsBounds) and clock refusal surfaces InsufficientInnerClockAuthorityScope.
#[test]
fn try_new_refuses_invalid_inner_entropy_and_clock_declarations() {
    // Arrange
    let narrow_entropy = build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
        identifier: Some(EntropyIdentifier::Os),
        min_draw_byte_length: Some(16),
        max_draw_byte_length: Some(64),
        ..EntropyDeclarationConstructorParamsOverrides::default()
    });
    let declaration =
        build_aes_256_gcm_at_rest_declaration(Aes256GcmAtRestDeclarationOverrides::default());
    let expected_entropy_err = Aes256GcmAtRestCipherAdapterConstructorError::DeclarationRefusal(
        Aes256GcmAtRestDeclarationError::InnerEntropyDeclaration(
            EntropyDeclarationError::HandleScopeExceedsBounds {
                allowed_bounds: narrow_entropy.draw_bounds(),
                requested_bounds: declaration.inner_entropy_selection().required_draw_bounds(),
            },
        ),
    );
    let bad_entropy_params = build_aes_256_gcm_at_rest_cipher_adapter_constructor_params(
        Aes256GcmAtRestCipherAdapterConstructorParamsOverrides {
            declaration: Some(declaration.clone()),
            entropy_declaration: Some(narrow_entropy),
            ..Aes256GcmAtRestCipherAdapterConstructorParamsOverrides::default()
        },
    );

    let insufficient_clock_decl = build_clock_declaration(ClockDeclarationOverrides {
        identifier: Some(ClockIdentifier::OsClock),
        granted_authority_scope: Some(ClockAuthorityScope::WallClockReadOnly),
        accepted_request_forms: Some(BTreeSet::from([ClockRequestForm::WallClockSample])),
        can_raise_post_admission_refusal_or_failure: Some(true),
    });
    let insufficient_clock_sub =
        build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
            declaration: Some(insufficient_clock_decl.clone()),
            ..ClockPortSubstituteConstructorParamsOverrides::default()
        });
    let bad_clock_params = build_aes_256_gcm_at_rest_cipher_adapter_constructor_params(
        Aes256GcmAtRestCipherAdapterConstructorParamsOverrides {
            declaration: Some(declaration),
            clock_call_deps: Some(clock_deps_from_port(
                insufficient_clock_decl,
                Box::new(insufficient_clock_sub),
            )),
            ..Aes256GcmAtRestCipherAdapterConstructorParamsOverrides::default()
        },
    );

    // Act
    let entropy_res = Aes256GcmAtRestCipherAdapter::try_new(bad_entropy_params);
    let clock_res = Aes256GcmAtRestCipherAdapter::try_new(bad_clock_params);

    // Assert
    assert_eq!(
        entropy_res.expect_err("narrow entropy bounds must be refused"),
        expected_entropy_err
    );
    assert_eq!(
        clock_res.expect_err("insufficient clock authority must be refused"),
        Aes256GcmAtRestCipherAdapterConstructorError::DeclarationRefusal(
            Aes256GcmAtRestDeclarationError::InsufficientInnerClockAuthorityScope {
                required_scope: AES_256_GCM_REQUIRED_CLOCK_AUTHORITY_SCOPE,
                granted_scope: ClockAuthorityScope::WallClockReadOnly,
            }
        )
    );
} // try_new_refuses_invalid_inner_entropy_and_clock_declarations

/// Covers: CR-07@v3, IW-05@v3, BRANCH-ADAPTER-TRY-NEW-AND-DECLARATION-VALID, BRANCH-ADAPTER-DEBUG-SECRET-FREE
/// Contract: try_new constructs Aes256GcmAtRestCipherAdapter from valid inner entropy and clock declarations, declaration() borrows the exact admitted declaration, and Debug renders secret-free metadata and ledger counts after sealing sentinel secret bytes.
/// Arrange: default builder params with a valid adapter and a 32-byte HolderSeed containing ASCII sentinel bytes "SENTINEL_ROOT_SECRET_BYTES_12345".
/// Act: construct adapter via build_aes_256_gcm_at_rest_cipher_adapter, inspect declaration(), seal the sentinel secret, and format the adapter via Debug.
/// Assert: declaration() matches expected declaration, Debug reports member_identifier/max_managed_key_slots/active_managed_key_slots: 1/tracked_custody_records: 1, and Debug omits every sentinel secret substring.
#[test]
fn try_new_constructs_valid_adapter_and_debug_omits_secret_material() {
    // Arrange
    let declaration = make_full_scope_declaration(
        8,
        5_000,
        BTreeSet::from([
            AtRestCipherOperation::Seal,
            AtRestCipherOperation::Open,
            AtRestCipherOperation::Erase,
        ]),
    );
    let adapter = build_aes_256_gcm_at_rest_cipher_adapter(
        Aes256GcmAtRestCipherAdapterConstructorParamsOverrides {
            declaration: Some(declaration.clone()),
            ..Aes256GcmAtRestCipherAdapterConstructorParamsOverrides::default()
        },
    );
    let sentinel = *b"SENTINEL_ROOT_SECRET_BYTES_12345";
    let secret_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let subject = make_secret_subject(secret_form, sentinel.to_vec());
    let seal_params =
        root_keyring_seal_params(AtRestPlaintextFormDescriptor::SecretBuffer { secret_form });
    let seal_payload = make_seal_payload(
        TEST_START_UNIX_MILLIS,
        subject,
        make_root_keyring_context(0x41),
        None,
    );

    // Act
    let initial_debug = format!("{adapter:?}");
    let sealed = run_current_thread_async(adapter.invoke(seal_params, seal_payload))
        .expect("seal succeeds on valid adapter");
    let post_seal_debug = format!("{adapter:?}");

    // Assert
    assert_eq!(adapter.declaration(), &declaration);
    assert!(matches!(
        sealed,
        at_rest_cipher_port::port::AtRestCipherOutput::SealedCiphertext(_)
    ));
    assert!(initial_debug.contains("Aes256Gcm"));
    assert!(initial_debug.contains("active_managed_key_slots: 0"));
    assert!(initial_debug.contains("tracked_custody_records: 0"));
    assert!(post_seal_debug.contains("active_managed_key_slots: 1"));
    assert!(post_seal_debug.contains("tracked_custody_records: 1"));
    assert!(post_seal_debug.contains("max_managed_key_slots: 8"));
    assert!(!post_seal_debug.contains("SENTINEL_ROOT_SECRET_BYTES_12345"));
    assert!(!post_seal_debug.contains("83, 69, 78"));
} // try_new_constructs_valid_adapter_and_debug_omits_secret_material

/// Covers: CR-07@v3, IW-05@v3, BRANCH-CONSTRUCTOR-ERROR-DISPLAY-AND-SOURCE
/// Contract: Aes256GcmAtRestCipherAdapterConstructorError renders canonical identifier spellings or delegates to Aes256GcmAtRestDeclarationError in Display and returns Some(decl_err) from Error::source only on DeclarationRefusal.
/// Arrange: all three closed variants of Aes256GcmAtRestCipherAdapterConstructorError.
/// Act: format each variant via Display and query std::error::Error::source on each.
/// Assert: Display outputs contain canonical spellings ("seal", "os", "os_clock") and Error::source returns Some(Aes256GcmAtRestDeclarationError) solely for DeclarationRefusal and None for UnwiredEntropyMember and AbsentClockBinding.
#[test]
fn constructor_error_display_and_source_cover_all_variants() {
    // Arrange
    let inner = Aes256GcmAtRestDeclarationError::OperationNotAdmittedByHolderScope {
        operation: AtRestCipherOperation::Seal,
    };
    let decl_refusal =
        Aes256GcmAtRestCipherAdapterConstructorError::DeclarationRefusal(inner.clone());
    let unwired_entropy = Aes256GcmAtRestCipherAdapterConstructorError::UnwiredEntropyMember {
        identifier: EntropyIdentifier::Os,
    };
    let absent_clock = Aes256GcmAtRestCipherAdapterConstructorError::AbsentClockBinding {
        identifier: ClockIdentifier::OsClock,
    };

    // Act
    let decl_display = decl_refusal.to_string();
    let entropy_display = unwired_entropy.to_string();
    let clock_display = absent_clock.to_string();
    let decl_source = decl_refusal
        .source()
        .and_then(|src| src.downcast_ref::<Aes256GcmAtRestDeclarationError>());

    // Assert
    assert!(decl_display.contains("seal"));
    assert!(entropy_display.contains("os"));
    assert!(clock_display.contains("os_clock"));
    assert_eq!(decl_source, Some(&inner));
    assert!(unwired_entropy.source().is_none());
    assert!(absent_clock.source().is_none());
} // constructor_error_display_and_source_cover_all_variants
