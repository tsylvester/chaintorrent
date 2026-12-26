//! Unit tests proving post-fold construction, accessors, secret-free `Debug`, and `ResumeByKey` refusal alongside
//! shared concrete test helpers for [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{StageIdempotencyKey, build_stage_idempotency_key};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use hashing_port::declaration::{
    HashingByteInputForm, HashingByteInputProduct, HashingByteInputProductConstructorParams,
    HashingByteInputRole, HashingByteInputView, HashingCustomizationMode, HashingDomainTag,
    HashingDomainTagConstructorParams, HashingIdentifier, HashingInput, HashingSecurityTier,
    HashingSingleUseInputForm, HashingSingleUseInputProduct,
    HashingSingleUseInputProductConstructorParams, HashingSingleUseInputView,
    HashingStagePlanParams,
};
use hashing_port::error::{
    HashingDisposition, HashingError, HashingErrorConstructorParams, HashingErrorOrigin,
    HashingRecoverableDisposition,
};
use hashing_port::port::{
    HashingInvocationEnvelope, HashingPortParams, HashingPortPayload, HashingPortReturn,
    IHashingPort,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, MerkleVerificationSecretForm,
    MerkleVerificationSecretProduct, MerkleVerificationSecretProductConstructorParams,
    MerkleVerificationSecretView,
};

use crate::declaration::{
    CT_MERKLE_VERIFICATION_SECRET_BYTES, CtMerkleDeclarationConstructorParamsOverrides,
    build_ct_merkle_declaration,
};
use crate::error::CtMerkleError;
use crate::settings::{CtMerkleSettingsConstructorParamsOverrides, build_ct_merkle_settings};

use super::{
    CtMerkleHashingConcrete, CtMerkleHashingConcreteConstructorParams,
    CtMerkleHashingConcreteConstructorParamsOverrides, build_ct_merkle_hashing_concrete,
    build_ct_merkle_hashing_concrete_constructor_params,
};

pub(super) fn deterministic_pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|idx| {
            let mixed = (idx.wrapping_mul(131))
                .wrapping_add(usize::from(seed).wrapping_mul(17))
                .wrapping_add(idx >> 8);
            u8::try_from(mixed & 0xFF).expect("masked byte fits u8")
        })
        .collect()
}

pub(super) fn test_key() -> StageIdempotencyKey {
    build_stage_idempotency_key(Default::default())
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
    .expect("valid byte input product")
}

pub(super) fn make_verification_secret(
    scheme_id: CommitmentSchemeId,
    codec_kind: MerkleCodecKind,
    seed: u8,
) -> MerkleVerificationSecretProduct {
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
            declared_byte_length: CT_MERKLE_VERIFICATION_SECRET_BYTES,
        }),
        secret_bytes: Some(deterministic_pattern(
            CT_MERKLE_VERIFICATION_SECRET_BYTES,
            seed,
        )),
    });
    MerkleVerificationSecretProduct::try_new(MerkleVerificationSecretProductConstructorParams {
        form: MerkleVerificationSecretForm {
            scheme_id,
            codec_kind,
        },
        view: MerkleVerificationSecretView {
            scheme_id,
            verification_secret: secret,
        },
    })
    .expect("valid verification secret product")
}

pub(super) fn make_secret_single_use(bytes: Vec<u8>) -> SingleUseWrapper {
    let secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: bytes.len(),
    };
    let form_descriptor = SingleUseFormDescriptor::Unscoped { secret_form };
    let secret: SecretWrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(bytes),
    });
    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        material: Some(SingleUseMaterial::Secret(secret)),
    })
}

pub(super) fn make_single_use_product(wrapper: SingleUseWrapper) -> HashingSingleUseInputProduct {
    let form = HashingSingleUseInputForm {
        single_use_form: wrapper.form_descriptor(),
    };
    HashingSingleUseInputProduct::try_new(HashingSingleUseInputProductConstructorParams {
        form,
        view: HashingSingleUseInputView {
            single_use_input: wrapper,
        },
    })
    .expect("valid single-use input product")
}

pub(super) fn assert_send_sync_static<T: Send + Sync + 'static>(_: &T) {}

pub(super) fn invoke_fresh(
    concrete: &CtMerkleHashingConcrete,
    idempotency_key: StageIdempotencyKey,
    plan_params: HashingStagePlanParams,
    input: HashingInput,
) -> HashingPortReturn {
    concrete.invoke(
        HashingPortParams { plan_params },
        HashingPortPayload {
            idempotency_key,
            envelope: HashingInvocationEnvelope::Fresh(input),
        },
    )
}

pub(super) fn assert_member_value_refusal(err: HashingError, expected_member: &CtMerkleError) {
    let expected_err = HashingError::new(HashingErrorConstructorParams {
        origin: HashingErrorOrigin::PreEffectMember {
            disposition: HashingRecoverableDisposition::ValueRefusal,
            member_identifier: HashingIdentifier::CtMerkle,
            source: Box::new(expected_member.clone()),
            unconsumed_single_use_inputs: Vec::new(),
        },
    });
    assert_eq!(err, expected_err);
    assert_eq!(err.disposition(), HashingDisposition::ValueRefusal);
    let downcast = err
        .downcast_member_source::<CtMerkleError>()
        .expect("must downcast to CtMerkleError");
    assert_eq!(downcast, expected_member);
    assert!(err.into_unconsumed_single_use_inputs().is_empty());
}

pub(super) fn assert_member_value_refusal_with_recovery(
    err: HashingError,
    expected_recovered: Vec<SingleUseWrapper>,
    check_member: impl FnOnce(&CtMerkleError),
) -> Vec<SingleUseWrapper> {
    let expected_err = HashingError::new(HashingErrorConstructorParams {
        origin: HashingErrorOrigin::PreEffectMember {
            disposition: HashingRecoverableDisposition::ValueRefusal,
            member_identifier: HashingIdentifier::CtMerkle,
            source: Box::new(CtMerkleError::AllZeroMerkleRoot),
            unconsumed_single_use_inputs: expected_recovered,
        },
    });
    assert_eq!(err, expected_err);
    assert_eq!(err.disposition(), HashingDisposition::ValueRefusal);
    let downcast = err
        .downcast_member_source::<CtMerkleError>()
        .expect("must downcast to CtMerkleError");
    check_member(downcast);
    err.into_unconsumed_single_use_inputs()
}

/// Covers: CR-02@v2, BRANCH-CONCRETE-CONSTRUCT-ACCESSORS-AND-DIAGNOSTICS
/// Contract: CtMerkleHashingConcrete::new constructs a Send + Sync + 'static concrete with read-only metadata accessors, Clone, and secret-free Debug, and test-support builders construct matching params and concrete instances.
/// Arrange: admitted CtMerkleSettings, canonical CtMerkleDeclaration, and builder overrides.
/// Act: construct via CtMerkleHashingConcrete::new and build_ct_merkle_hashing_concrete, clone, query accessors, and format Debug.
/// Assert: settings(), declaration(), and member_declaration() match inputs, Debug renders struct/settings/declaration metadata, and the concrete satisfies Send + Sync + 'static.
#[test]
fn construct_accessors_clone_and_secret_free_debug_match_contract() {
    // Arrange
    let settings = build_ct_merkle_settings(CtMerkleSettingsConstructorParamsOverrides::default());
    let declaration = build_ct_merkle_declaration(CtMerkleDeclarationConstructorParamsOverrides {
        member_declaration_params: None,
        admitted_settings: Some(Some(settings)),
    });
    let expected_params = CtMerkleHashingConcreteConstructorParams {
        settings,
        declaration: declaration.clone(),
    };

    // Act
    let built_params = build_ct_merkle_hashing_concrete_constructor_params(
        CtMerkleHashingConcreteConstructorParamsOverrides::default(),
    );
    let direct = CtMerkleHashingConcrete::new(expected_params.clone());
    let cloned = direct.clone();
    let built =
        build_ct_merkle_hashing_concrete(CtMerkleHashingConcreteConstructorParamsOverrides {
            settings: Some(settings),
            declaration: Some(declaration.clone()),
        });
    let debug_text = format!("{cloned:?}");

    // Assert
    assert_send_sync_static(&direct);
    assert_eq!(built_params, expected_params);
    assert_eq!(direct.settings(), settings);
    assert_eq!(direct.declaration(), &declaration);
    assert_eq!(
        direct.member_declaration(),
        declaration.member_declaration()
    );
    assert_eq!(built.settings(), settings);
    assert_eq!(built.declaration(), &declaration);
    assert!(debug_text.contains("CtMerkleHashingConcrete"));
    assert!(debug_text.contains("settings"));
    assert!(debug_text.contains("declaration"));
} // construct_accessors_clone_and_secret_free_debug_match_contract

/// Covers: CR-02@v2, EC-02, BRANCH-INVOKE-RESUME-BY-KEY-REFUSED@v2
/// Contract: IHashingPort::invoke refuses ResumeByKey across every HashingOperationKind ahead of acceptance and decoding with ValueRefusal downcasting to CtMerkleError::ResumeByKeyUnsupported and empty single-use recovery.
/// Arrange: CtMerkleHashingConcrete and all seven HashingStagePlanParams variants paired with HashingInvocationEnvelope::ResumeByKey.
/// Act: invoke each plan_params with ResumeByKey.
/// Assert: every invocation returns whole-error equal PreEffectMember ValueRefusal for HashingIdentifier::CtMerkle downcasting to ResumeByKeyUnsupported { operation } with Error::source() == None and empty unconsumed_single_use_inputs.
#[test]
fn invoke_refuses_resume_by_key_across_every_operation_kind() {
    // Arrange
    let concrete = build_ct_merkle_hashing_concrete(Default::default());
    let key = test_key();
    let uncustomized = HashingDomainTag::try_new(HashingDomainTagConstructorParams {
        customization_mode: HashingCustomizationMode::Uncustomized,
        tag_bytes: Vec::new(),
    })
    .expect("valid uncustomized tag");
    let cases = [
        HashingStagePlanParams::CommitMerkle {
            target_root_form: MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            emit_outboard: false,
        },
        HashingStagePlanParams::ExtractVerifiedSlice {
            max_slice_bytes: 4_096,
        },
        HashingStagePlanParams::VerifySliceProof {
            max_slice_bytes: 4_096,
        },
        HashingStagePlanParams::AnswerCustodyChallenge {
            output_codec_kind: MerkleCodecKind::FieldFrame,
        },
        HashingStagePlanParams::AuditCustodyResponse,
        HashingStagePlanParams::DigestBytes64 {
            expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
            domain_tag: uncustomized.clone(),
            secret_output_form: None,
        },
        HashingStagePlanParams::ExpandXof {
            expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
            domain_tag: uncustomized,
            output_target: hashing_port::declaration::HashingXofOutputTarget::PublicBytes {
                output_byte_length: 64,
            },
        },
    ];

    // Act & Assert
    for plan_params in cases {
        let op = plan_params.operation_kind();
        let expected_member_err = CtMerkleError::ResumeByKeyUnsupported { operation: op };
        let expected_err = HashingError::new(HashingErrorConstructorParams {
            origin: HashingErrorOrigin::PreEffectMember {
                disposition: HashingRecoverableDisposition::ValueRefusal,
                member_identifier: HashingIdentifier::CtMerkle,
                source: Box::new(expected_member_err.clone()),
                unconsumed_single_use_inputs: Vec::new(),
            },
        });
        let err = concrete
            .invoke(
                HashingPortParams { plan_params },
                HashingPortPayload {
                    idempotency_key: key,
                    envelope: HashingInvocationEnvelope::ResumeByKey,
                },
            )
            .expect_err("ResumeByKey must be refused");
        assert_eq!(err, expected_err);
        assert_eq!(err.disposition(), HashingDisposition::ValueRefusal);
        let downcast = err
            .downcast_member_source::<CtMerkleError>()
            .expect("must downcast to CtMerkleError");
        assert_eq!(downcast, &expected_member_err);
        assert!(downcast.source().is_none());
        assert!(err.into_unconsumed_single_use_inputs().is_empty());
    }
} // invoke_refuses_resume_by_key_across_every_operation_kind
