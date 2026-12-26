//! Unit tests for `construct_blake3_bao_hashing`, `test-support` builders and mock, `ResumeByKey`
//! refusal, thread-safety/metadata-only `Debug` guarantees, and test helpers for [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use hashing_port::declaration::{
    HashingByteInputForm, HashingByteInputProduct, HashingByteInputProductConstructorParams,
    HashingByteInputRole, HashingByteInputView, HashingDeclarationError, HashingIdentifier,
    HashingOperationKind, HashingSecretInputForm, HashingSecretInputProduct,
    HashingSecretInputProductConstructorParams, HashingSecretInputView, HashingSecurityTier,
    HashingSingleUseInputForm, HashingSingleUseInputProduct,
    HashingSingleUseInputProductConstructorParams, HashingSingleUseInputView,
    HashingStagePlanParams,
};
use hashing_port::error::{HashingDisposition, HashingError, HashingRecoverableDisposition};
use hashing_port::port::{HashingInvocationEnvelope, HashingPortParams, HashingPortPayload};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleVerificationSecretForm,
    MerkleVerificationSecretProduct, MerkleVerificationSecretProductConstructorParams,
    MerkleVerificationSecretView, PlaintextRootDisclosureMode, VERIFICATION_SECRET_BYTE_LENGTH,
};

use crate::declaration::{
    BLAKE3_BAO_COMMITMENT_SCHEME_ID, BLAKE3_BAO_IDENTIFIER, BLAKE3_BAO_SECURITY_TIER,
};
use crate::error::{Blake3BaoError, Blake3BaoErrorConstructorParams, Blake3BaoErrorKind};
use crate::settings::{
    AdmitBlake3BaoSettingsDeps, AdmitBlake3BaoSettingsParams, admit_blake3_bao_settings,
};

use super::{
    ConstructBlake3BaoHashingDeps, ConstructBlake3BaoHashingDepsOverrides,
    ConstructBlake3BaoHashingFn, ConstructBlake3BaoHashingParams,
    ConstructBlake3BaoHashingParamsOverrides, ConstructBlake3BaoHashingPayload,
    ConstructBlake3BaoHashingPayloadOverrides, ConstructBlake3BaoHashingSuccessReturn,
    ConstructBlake3BaoHashingSuccessReturnOverrides, build_construct_blake3_bao_hashing_deps,
    build_construct_blake3_bao_hashing_params, build_construct_blake3_bao_hashing_payload,
    build_construct_blake3_bao_hashing_success_return, construct_blake3_bao_hashing,
    mock_construct_blake3_bao_hashing,
};

pub(super) fn test_idempotency_key() -> StageIdempotencyKey {
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind: IdempotencyScopeKind::StageExecution,
        correlation_id: [0x1A_u8; CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [0x2B_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis: 1_700_000_000_000,
    })
    .expect("valid test StageIdempotencyKey")
}

pub(super) fn build_test_member() -> hashing_port::call::HashingCallMember {
    build_construct_blake3_bao_hashing_success_return(
        ConstructBlake3BaoHashingSuccessReturnOverrides::default(),
    )
    .member
}

pub(super) fn make_byte_input(
    input_role: HashingByteInputRole,
    max_payload_bytes: u32,
    payload_bytes: Vec<u8>,
) -> HashingByteInputProduct {
    HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
        form: HashingByteInputForm {
            input_role,
            max_payload_bytes,
        },
        view: HashingByteInputView {
            input_role,
            payload_bytes,
        },
    })
    .expect("valid test HashingByteInputProduct")
}

pub(super) fn make_verification_secret(
    scheme_id: CommitmentSchemeId,
    codec_kind: MerkleCodecKind,
    key_bytes: Vec<u8>,
) -> MerkleVerificationSecretProduct {
    assert_eq!(key_bytes.len(), VERIFICATION_SECRET_BYTE_LENGTH);
    let wrapper = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: VERIFICATION_SECRET_BYTE_LENGTH,
        },
        secret_bytes: key_bytes,
    })
    .expect("valid 32-byte VerificationSecret");
    MerkleVerificationSecretProduct::try_new(MerkleVerificationSecretProductConstructorParams {
        form: MerkleVerificationSecretForm {
            scheme_id,
            codec_kind,
        },
        view: MerkleVerificationSecretView {
            scheme_id,
            verification_secret: wrapper,
        },
    })
    .expect("valid MerkleVerificationSecretProduct")
}

pub(super) fn make_secret_input(secret_bytes: Vec<u8>) -> HashingSecretInputProduct {
    let secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: secret_bytes.len(),
    };
    let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: secret_form,
        secret_bytes,
    })
    .expect("valid SecretWrapper");
    HashingSecretInputProduct::try_new(HashingSecretInputProductConstructorParams {
        form: HashingSecretInputForm { secret_form },
        view: HashingSecretInputView {
            secret_bytes: secret,
        },
    })
    .expect("valid HashingSecretInputProduct")
}

pub(super) fn make_secret_single_use_wrapper(secret_bytes: Vec<u8>) -> SingleUseWrapper {
    let secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: secret_bytes.len(),
    };
    let single_use_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: secret_form,
        secret_bytes,
    })
    .expect("valid secret for SingleUseWrapper");
    SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: single_use_form,
        material: SingleUseMaterial::Secret(secret),
    })
    .expect("valid secret SingleUseWrapper")
}

pub(super) fn make_secret_single_use_input(secret_bytes: Vec<u8>) -> HashingSingleUseInputProduct {
    let wrapper = make_secret_single_use_wrapper(secret_bytes);
    let single_use_form = wrapper.form_descriptor();
    HashingSingleUseInputProduct::try_new(HashingSingleUseInputProductConstructorParams {
        form: HashingSingleUseInputForm { single_use_form },
        view: HashingSingleUseInputView {
            single_use_input: wrapper,
        },
    })
    .expect("valid HashingSingleUseInputProduct")
}

pub(super) fn assert_member_value_refusal(
    err: HashingError,
    operation: HashingOperationKind,
    expected_kind: Blake3BaoErrorKind,
    expected_unconsumed: Vec<SingleUseWrapper>,
) -> Vec<SingleUseWrapper> {
    let expected_member = Blake3BaoError::new(Blake3BaoErrorConstructorParams {
        operation,
        disposition: HashingRecoverableDisposition::ValueRefusal,
        kind: expected_kind.clone(),
        unconsumed_single_use_inputs: Vec::new(),
    });
    let expected_outer = Blake3BaoError::new(Blake3BaoErrorConstructorParams {
        operation,
        disposition: HashingRecoverableDisposition::ValueRefusal,
        kind: expected_kind,
        unconsumed_single_use_inputs: expected_unconsumed,
    })
    .into_hashing_error();
    assert_eq!(err, expected_outer);
    assert_eq!(err.disposition(), HashingDisposition::ValueRefusal);
    assert_eq!(err.member_identifier(), Some(HashingIdentifier::Blake3Bao));
    assert_eq!(
        err.downcast_member_source::<Blake3BaoError>(),
        Some(&expected_member)
    );
    err.into_unconsumed_single_use_inputs()
}

pub(super) fn make_public_single_use_input(public_bytes: Vec<u8>) -> HashingSingleUseInputProduct {
    let single_use_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: public_bytes.len(),
    };
    let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: single_use_form,
        material: SingleUseMaterial::Public(public_bytes),
    })
    .expect("valid public SingleUseWrapper");
    HashingSingleUseInputProduct::try_new(HashingSingleUseInputProductConstructorParams {
        form: HashingSingleUseInputForm { single_use_form },
        view: HashingSingleUseInputView {
            single_use_input: wrapper,
        },
    })
    .expect("valid public HashingSingleUseInputProduct")
}

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-02@v2, CR-11, BRANCH-CONSTRUCT-BLAKE3-BAO-HASHING@v2
/// Contract: construct_blake3_bao_hashing assembles a Send + Sync + 'static HashingCallMember for Blake3Bao/Blake3Bao1k/Classical128 enforcing Option C1 exclusions, and matches ConstructBlake3BaoHashingFn.
/// Arrange: admitted Blake3BaoSettings from {} and fieldless deps/params.
/// Act: invoke construct_blake3_bao_hashing, clone, format metadata-only Debug, and check ConstructBlake3BaoHashingFn binding.
/// Assert: declaration matches Blake3Bao, Blake3Bao1k, Classical128, Option C1 exclusions, and Debug formats metadata cleanly.
#[test]
fn construct_blake3_bao_hashing_assembles_option_c1_member_and_traits() {
    assert_send_sync_static::<ConstructBlake3BaoHashingSuccessReturn>();

    // Arrange
    let constructor_fn: ConstructBlake3BaoHashingFn = construct_blake3_bao_hashing;
    let settings = admit_blake3_bao_settings(
        &AdmitBlake3BaoSettingsDeps {},
        AdmitBlake3BaoSettingsParams {},
        serde_json::json!({}),
    )
    .expect("empty object admitted")
    .settings;
    let deps = ConstructBlake3BaoHashingDeps {};
    let params = ConstructBlake3BaoHashingParams {};
    let payload = ConstructBlake3BaoHashingPayload { settings };

    // Act
    let success = constructor_fn(&deps, params, payload).expect("construction succeeds");
    let cloned = success.clone();
    let debug_text = format!("{cloned:?}");
    let decl = &success.member.declaration;

    // Assert
    assert_eq!(decl.identifier(), BLAKE3_BAO_IDENTIFIER);
    assert_eq!(decl.identifier(), HashingIdentifier::Blake3Bao);
    assert_eq!(decl.commitment_scheme_id(), BLAKE3_BAO_COMMITMENT_SCHEME_ID);
    assert_eq!(decl.commitment_scheme_id(), CommitmentSchemeId::Blake3Bao1k);
    assert_eq!(decl.security_tier(), BLAKE3_BAO_SECURITY_TIER);
    assert_eq!(decl.security_tier(), HashingSecurityTier::Classical128);
    assert!(
        !decl
            .accepted_object_roles()
            .contains(&MerkleObjectRole::ClaimSet)
    );
    assert!(
        !decl
            .accepted_disclosure_modes()
            .contains(&PlaintextRootDisclosureMode::Public)
    );
    assert!(
        !decl
            .accepted_byte_input_roles()
            .contains(&HashingByteInputRole::ClaimSetTranscript)
    );
    assert!(decl.inner_selections().is_empty());
    assert!(debug_text.contains("ConstructBlake3BaoHashingSuccessReturn"));
    assert!(debug_text.contains("HashingCallMember"));
    assert!(debug_text.contains("Blake3Bao"));
} // construct_blake3_bao_hashing_assembles_option_c1_member_and_traits

/// Covers: CR-02@v2, BRANCH-CONSTRUCT-BLAKE3-BAO-HASHING@v2
/// Contract: test-support builders and mock_construct_blake3_bao_hashing satisfy ConstructBlake3BaoHashingFn and support override replacement.
/// Arrange: default and override inputs for every test-support builder and mock_construct_blake3_bao_hashing.
/// Act: invoke every builder and mock_construct_blake3_bao_hashing.
/// Assert: returned structs match expected types and constructed HashingCallMember carries HashingIdentifier::Blake3Bao.
#[test]
fn test_support_builders_and_mock_conform_to_constructor_surface() {
    // Arrange
    let mock_fn: ConstructBlake3BaoHashingFn = mock_construct_blake3_bao_hashing;
    let deps =
        build_construct_blake3_bao_hashing_deps(ConstructBlake3BaoHashingDepsOverrides::default());
    let params = build_construct_blake3_bao_hashing_params(
        ConstructBlake3BaoHashingParamsOverrides::default(),
    );
    let payload = build_construct_blake3_bao_hashing_payload(
        ConstructBlake3BaoHashingPayloadOverrides::default(),
    );

    // Act
    let mocked = mock_fn(&deps, params, payload).expect("mock constructor succeeds");
    let replaced = build_construct_blake3_bao_hashing_success_return(
        ConstructBlake3BaoHashingSuccessReturnOverrides {
            member: Some(mocked.member.clone()),
        },
    );

    // Assert
    assert_eq!(deps, ConstructBlake3BaoHashingDeps {});
    assert_eq!(params, ConstructBlake3BaoHashingParams {});
    assert_eq!(
        mocked.member.declaration.identifier(),
        HashingIdentifier::Blake3Bao
    );
    assert_eq!(
        replaced.member.declaration.identifier(),
        HashingIdentifier::Blake3Bao
    );
} // test_support_builders_and_mock_conform_to_constructor_surface

/// Covers: CR-02@v2, BRANCH-INVOKE-RESUME-BY-KEY-REFUSED@v2
/// Contract: IHashingPort::invoke refuses HashingInvocationEnvelope::ResumeByKey ahead of decode or crypto work with ValueRefusal and Blake3BaoErrorKind::HashingDeclaration(ViewDoesNotMatchForm).
/// Arrange: constructed Blake3Bao HashingCallMember and ResumeByKey payloads across operations.
/// Act: invoke member.port.invoke with HashingInvocationEnvelope::ResumeByKey.
/// Assert: returns Err(HashingError) with ValueRefusal, Blake3Bao member_identifier, exact detached Blake3BaoError downcast, and empty single-use recovery.
#[test]
fn invoke_refuses_resume_by_key_with_typed_member_error() {
    // Arrange
    let member = build_test_member();
    let key = test_idempotency_key();
    let expected_member_err = Blake3BaoError::new(Blake3BaoErrorConstructorParams {
        operation: HashingOperationKind::AuditCustodyResponse,
        disposition: HashingRecoverableDisposition::ValueRefusal,
        kind: Blake3BaoErrorKind::HashingDeclaration(HashingDeclarationError::ViewDoesNotMatchForm),
        unconsumed_single_use_inputs: Vec::new(),
    });
    let expected_outer = Blake3BaoError::new(Blake3BaoErrorConstructorParams {
        operation: HashingOperationKind::AuditCustodyResponse,
        disposition: HashingRecoverableDisposition::ValueRefusal,
        kind: Blake3BaoErrorKind::HashingDeclaration(HashingDeclarationError::ViewDoesNotMatchForm),
        unconsumed_single_use_inputs: Vec::new(),
    })
    .into_hashing_error();

    // Act
    let err = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::AuditCustodyResponse,
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::ResumeByKey,
            },
        )
        .expect_err("ResumeByKey must be refused");

    // Assert
    assert_eq!(err, expected_outer);
    assert_eq!(err.disposition(), HashingDisposition::ValueRefusal);
    assert_eq!(err.member_identifier(), Some(HashingIdentifier::Blake3Bao));
    assert_eq!(
        err.downcast_member_source::<Blake3BaoError>(),
        Some(&expected_member_err)
    );
    assert!(err.into_unconsumed_single_use_inputs().is_empty());
} // invoke_refuses_resume_by_key_with_typed_member_error
