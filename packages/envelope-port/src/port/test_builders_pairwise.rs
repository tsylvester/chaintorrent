//! Unit tests for the 8 operation `Params`/`Payload` builders and 8 `Q17g` pairwise device-pairing `Input`/`Output` builders, defaults, and field overrides.

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseScope};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::key_commitment::{
    InitialPqKeyCommitmentViewOverrides, PqKeyCommitmentConstructorParamsOverrides,
    PqKeyCommitmentFormDescriptor, PqKeyCommitmentView, build_initial_pq_key_commitment_view,
    build_pq_key_commitment,
};

use crate::declaration::{
    MIN_KEY_GENERATION_SEED_BYTES, MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
    PairwiseGenerateKeysPlanParamsOverrides, PairwiseHpkeKemId,
    PairwiseSyncedSecretsFormDescriptor, VerifiedPopFormDescriptor,
    build_pairwise_generate_keys_plan_params,
};

use super::{
    EnvelopeGenerateKeysInput, EnvelopeGenerateKeysInvocation, EnvelopeGenerateKeysParamsOverrides,
    EnvelopeGenerateKeysPayloadOverrides, EnvelopeGenerateKeysPlanParams, EnvelopeUnwrapInput,
    EnvelopeUnwrapInvocation, EnvelopeUnwrapPayloadOverrides, EnvelopeUnwrapPlanParams,
    EnvelopeVerifyPopInput, EnvelopeVerifyPopInvocation, EnvelopeVerifyPopPayloadOverrides,
    EnvelopeVerifyPopPlanParams, EnvelopeWrapInput, EnvelopeWrapInvocation,
    EnvelopeWrapPayloadOverrides, EnvelopeWrapPlanParams, PairwiseGenerateKeysInput,
    PairwiseGenerateKeysInputOverrides, PairwiseGenerateKeysOutputOverrides,
    PairwiseUnwrapInputOverrides, PairwiseUnwrapOutputOverrides, PairwiseVerifyPopInput,
    PairwiseVerifyPopInputOverrides, PairwiseVerifyPopOutput, PairwiseVerifyPopOutputOverrides,
    PairwiseWrapInputOverrides, PairwiseWrapOutputOverrides, build_envelope_generate_keys_params,
    build_envelope_generate_keys_payload, build_envelope_unwrap_params,
    build_envelope_unwrap_payload, build_envelope_verify_pop_params,
    build_envelope_verify_pop_payload, build_envelope_wrap_params, build_envelope_wrap_payload,
    build_pairwise_generate_keys_input, build_pairwise_generate_keys_output,
    build_pairwise_unwrap_input, build_pairwise_unwrap_output, build_pairwise_verify_pop_input,
    build_pairwise_verify_pop_output, build_pairwise_wrap_input, build_pairwise_wrap_output,
};

/// Covers: CR-04, LC-08, IW-05
/// Contract: all 8 operation Params/Payload builders and 8 Q17g pairwise Input/Output builders construct aligned defaults (fresh RecipientDelivery operation defaults, 32-byte DerivedKeyMaterial seed, distinct InitialMlDsa87Anchor root and reader commitments, MemoryOnly ephemeral secret keys, Unscoped OutputEmission commit receipts, and custody-protected 16-byte RecipientEnvelopeSecret bundles) and apply field overrides without mutating unoverridden fields.
/// Arrange: override fixtures for an InnerFamilyCall StageIdempotencyKey and a custom InitialMlDsa87Anchor reader PQ commitment alongside HybridMlKem1024P384 plan-parameter and ResumeByKey invocation overrides.
/// Act: build default and overridden operation Params and Payload structs and pairwise Input and Output structs across generate_keys, verify_pop, wrap, and unwrap.
/// Assert: every operation Params and Payload default uses RecipientDelivery with aligned StageIdempotencyKey values while applying HybridMlKem1024P384, InnerFamilyCall, and ResumeByKey overrides, and every pairwise default matches its MlKem1024 form descriptor, distinct root/reader anchors, MemoryOnly vs CustodyProtected expose_for_custody behavior, Unscoped OutputEmission receipt, and reader-anchor overrides.
#[test]
fn operation_and_pairwise_builders_construct_aligned_boundaries_and_apply_overrides() {
    // Arrange
    let custom_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::InnerFamilyCall),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let custom_reader_anchor = build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
        form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        view: Some(PqKeyCommitmentView::InitialAnchor(
            build_initial_pq_key_commitment_view(InitialPqKeyCommitmentViewOverrides {
                scheme_id: None,
                commitment: Some([0xEE_u8; BYTES64_IDENTIFIER_BYTES]),
            }),
        )),
    });

    // Act
    let default_keygen_params = build_envelope_generate_keys_params(Default::default());
    let overridden_keygen_params =
        build_envelope_generate_keys_params(EnvelopeGenerateKeysParamsOverrides {
            plan_params: Some(EnvelopeGenerateKeysPlanParams::PairwiseDevicePairing(
                build_pairwise_generate_keys_plan_params(PairwiseGenerateKeysPlanParamsOverrides {
                    hpke_kem_id: Some(PairwiseHpkeKemId::HybridMlKem1024P384),
                }),
            )),
        });
    let default_verify_params = build_envelope_verify_pop_params(Default::default());
    let default_wrap_params = build_envelope_wrap_params(Default::default());
    let default_unwrap_params = build_envelope_unwrap_params(Default::default());

    let default_keygen_payload = build_envelope_generate_keys_payload(Default::default());
    let default_verify_payload = build_envelope_verify_pop_payload(Default::default());
    let default_wrap_payload = build_envelope_wrap_payload(Default::default());
    let default_unwrap_payload = build_envelope_unwrap_payload(Default::default());
    let resume_keygen_payload =
        build_envelope_generate_keys_payload(EnvelopeGenerateKeysPayloadOverrides {
            idempotency_key: Some(custom_key),
            invocation: Some(EnvelopeGenerateKeysInvocation::ResumeByKey),
        });
    let resume_verify_payload =
        build_envelope_verify_pop_payload(EnvelopeVerifyPopPayloadOverrides {
            idempotency_key: None,
            invocation: Some(EnvelopeVerifyPopInvocation::ResumeByKey),
        });
    let resume_wrap_payload = build_envelope_wrap_payload(EnvelopeWrapPayloadOverrides {
        idempotency_key: None,
        invocation: Some(EnvelopeWrapInvocation::ResumeByKey),
    });
    let resume_unwrap_payload = build_envelope_unwrap_payload(EnvelopeUnwrapPayloadOverrides {
        idempotency_key: None,
        invocation: Some(EnvelopeUnwrapInvocation::ResumeByKey),
    });

    let pairwise_keygen_in = build_pairwise_generate_keys_input(Default::default());
    let overridden_pairwise_keygen_in =
        build_pairwise_generate_keys_input(PairwiseGenerateKeysInputOverrides {
            reader_pq_anchor: Some(custom_reader_anchor.clone()),
            ..PairwiseGenerateKeysInputOverrides::default()
        });
    let default_pairwise_verify_in = build_pairwise_verify_pop_input(Default::default());
    let pairwise_verify_in = build_pairwise_verify_pop_input(PairwiseVerifyPopInputOverrides {
        reader_pq_anchor: Some(custom_reader_anchor.clone()),
        ..PairwiseVerifyPopInputOverrides::default()
    });
    let pairwise_wrap_in = build_pairwise_wrap_input(PairwiseWrapInputOverrides::default());
    let pairwise_unwrap_in = build_pairwise_unwrap_input(PairwiseUnwrapInputOverrides::default());

    let pairwise_keygen_out =
        build_pairwise_generate_keys_output(PairwiseGenerateKeysOutputOverrides::default());
    let default_pairwise_verify_out = build_pairwise_verify_pop_output(Default::default());
    let pairwise_verify_out = build_pairwise_verify_pop_output(PairwiseVerifyPopOutputOverrides {
        reader_pq_anchor: Some(custom_reader_anchor.clone()),
        ..PairwiseVerifyPopOutputOverrides::default()
    });
    let pairwise_wrap_out = build_pairwise_wrap_output(PairwiseWrapOutputOverrides::default());
    let pairwise_unwrap_out =
        build_pairwise_unwrap_output(PairwiseUnwrapOutputOverrides::default());

    // Assert
    assert!(matches!(
        default_keygen_params.plan_params,
        EnvelopeGenerateKeysPlanParams::RecipientDelivery(_)
    ));
    assert!(matches!(
        overridden_keygen_params.plan_params,
        EnvelopeGenerateKeysPlanParams::PairwiseDevicePairing(p)
            if p.hpke_kem_id == PairwiseHpkeKemId::HybridMlKem1024P384
    ));
    assert!(matches!(
        default_verify_params.plan_params,
        EnvelopeVerifyPopPlanParams::RecipientDelivery(_)
    ));
    assert!(matches!(
        default_wrap_params.plan_params,
        EnvelopeWrapPlanParams::RecipientDelivery(_)
    ));
    assert!(matches!(
        default_unwrap_params.plan_params,
        EnvelopeUnwrapPlanParams::RecipientDelivery(_)
    ));
    assert!(matches!(
        default_keygen_payload.invocation,
        EnvelopeGenerateKeysInvocation::Fresh(EnvelopeGenerateKeysInput::RecipientDelivery(_))
    ));
    assert_eq!(
        default_verify_payload.idempotency_key,
        default_keygen_payload.idempotency_key
    );
    assert!(matches!(
        default_verify_payload.invocation,
        EnvelopeVerifyPopInvocation::Fresh(EnvelopeVerifyPopInput::RecipientDelivery(_))
    ));
    assert_eq!(
        default_wrap_payload.idempotency_key,
        default_keygen_payload.idempotency_key
    );
    assert!(matches!(
        &default_wrap_payload.invocation,
        EnvelopeWrapInvocation::Fresh(boxed)
            if matches!(**boxed, EnvelopeWrapInput::RecipientDelivery(_))
    ));
    assert_eq!(
        default_unwrap_payload.idempotency_key,
        default_keygen_payload.idempotency_key
    );
    assert!(matches!(
        default_unwrap_payload.invocation,
        EnvelopeUnwrapInvocation::Fresh(EnvelopeUnwrapInput::RecipientDelivery(_))
    ));
    assert_eq!(resume_keygen_payload.idempotency_key, custom_key);
    assert_eq!(
        resume_keygen_payload.invocation,
        EnvelopeGenerateKeysInvocation::ResumeByKey
    );
    assert_eq!(
        resume_verify_payload.idempotency_key,
        default_keygen_payload.idempotency_key
    );
    assert_eq!(
        resume_verify_payload.invocation,
        EnvelopeVerifyPopInvocation::ResumeByKey
    );
    assert_eq!(
        resume_wrap_payload.idempotency_key,
        default_keygen_payload.idempotency_key
    );
    assert_eq!(
        resume_wrap_payload.invocation,
        EnvelopeWrapInvocation::ResumeByKey
    );
    assert_eq!(
        resume_unwrap_payload.idempotency_key,
        default_keygen_payload.idempotency_key
    );
    assert_eq!(
        resume_unwrap_payload.invocation,
        EnvelopeUnwrapInvocation::ResumeByKey
    );

    assert_eq!(
        pairwise_keygen_in.key_generation_seed.form_descriptor(),
        SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: MIN_KEY_GENERATION_SEED_BYTES,
        }
    );
    assert_eq!(
        pairwise_keygen_in.reader_pq_anchor.form_descriptor(),
        PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor
    );
    assert_eq!(
        default_pairwise_verify_in
            .recipient_public_key
            .form_descriptor(),
        EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral
    );
    assert_eq!(
        default_pairwise_verify_in.pop_statement.form_descriptor(),
        PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding
    );
    assert_eq!(
        default_pairwise_verify_in.reader_pq_anchor,
        pairwise_keygen_in.reader_pq_anchor
    );
    assert_eq!(
        default_pairwise_verify_out.verified_pop_form,
        VerifiedPopFormDescriptor::PairwiseDeviceBinding {
            hpke_kem_id: PairwiseHpkeKemId::PureMlKem1024,
            reader_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        }
    );
    assert_eq!(
        default_pairwise_verify_out
            .recipient_public_key
            .form_descriptor(),
        EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral
    );
    assert_eq!(
        default_pairwise_verify_out.reader_pq_anchor,
        pairwise_keygen_in.reader_pq_anchor
    );
    assert_eq!(
        overridden_pairwise_keygen_in,
        PairwiseGenerateKeysInput {
            reader_pq_anchor: custom_reader_anchor.clone(),
            ..pairwise_keygen_in
        }
    );
    assert_eq!(
        pairwise_verify_in,
        PairwiseVerifyPopInput {
            reader_pq_anchor: custom_reader_anchor.clone(),
            ..default_pairwise_verify_in
        }
    );

    assert_eq!(
        pairwise_wrap_in.recipient_public_key.form_descriptor(),
        EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral
    );
    assert_eq!(
        pairwise_wrap_in.root_pq_anchor.form_descriptor(),
        PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor
    );
    assert_ne!(
        pairwise_wrap_in.root_pq_anchor,
        pairwise_wrap_in.reader_pq_anchor
    );
    assert_eq!(
        pairwise_wrap_in.pairwise_secrets_payload.form_descriptor(),
        SecretFormDescriptor::RecipientEnvelopeSecret {
            declared_byte_length: MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
        }
    );
    assert_eq!(
        pairwise_wrap_in.wrap_coins.form_descriptor(),
        WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync
    );

    assert_eq!(
        pairwise_unwrap_in.recipient_secret_key.form_descriptor(),
        EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral
    );
    assert_eq!(
        pairwise_unwrap_in.recipient_public_key.form_descriptor(),
        EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral
    );
    assert_ne!(
        pairwise_unwrap_in.root_pq_anchor,
        pairwise_unwrap_in.reader_pq_anchor
    );
    assert_eq!(
        pairwise_unwrap_in.wrapped_envelope.form_descriptor(),
        EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync
    );

    assert_eq!(
        pairwise_keygen_out.generated_public_key.form_descriptor(),
        EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral
    );
    assert_eq!(
        pairwise_keygen_out.generated_secret_key.form_descriptor(),
        EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral
    );
    assert_eq!(
        pairwise_keygen_out
            .generated_secret_key
            .form_descriptor()
            .custody_class(),
        SecretCustodyClass::MemoryOnly
    );
    assert!(
        pairwise_keygen_out
            .generated_secret_key
            .expose_for_custody()
            .is_err()
    );
    assert_eq!(
        pairwise_verify_out,
        PairwiseVerifyPopOutput {
            reader_pq_anchor: custom_reader_anchor,
            ..default_pairwise_verify_out
        }
    );
    assert_eq!(
        pairwise_wrap_out.wrapped_envelope.form_descriptor(),
        EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync
    );
    assert_eq!(
        pairwise_wrap_out
            .wrap_coins_commit_receipt
            .form_descriptor
            .scope(),
        SingleUseScope::Unscoped
    );
    assert_eq!(
        pairwise_wrap_out.wrap_coins_commit_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert_eq!(
        pairwise_unwrap_out.synced_secrets_form,
        PairwiseSyncedSecretsFormDescriptor::RecipientEnvelopeSecretBundle
    );
    assert_eq!(
        pairwise_unwrap_out
            .synced_envelope_secrets
            .form_descriptor()
            .material_kind(),
        SecretMaterialKind::RecipientEnvelopeSecret
    );
    assert_eq!(
        pairwise_unwrap_out
            .synced_envelope_secrets
            .form_descriptor()
            .declared_byte_length(),
        MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES
    );
    assert!(
        pairwise_unwrap_out
            .synced_envelope_secrets
            .expose_for_custody()
            .is_ok()
    );
} // operation_and_pairwise_builders_construct_aligned_boundaries_and_apply_overrides
