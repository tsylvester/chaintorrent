//! Unit tests for the 8 recipient-delivery `envelope-port/port` `test-support` `Input` and `Output` builders, defaults, and field overrides.

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitReceiptOverrides, SingleUseFormDescriptor, SingleUseScope,
    build_single_use_commit_receipt,
};
use protocol_products::credential_forms::{
    CredentialProductConstructorParamsOverrides, CredentialProductFormDescriptor,
    build_credential_product,
};
use protocol_products::deployment_identity::{
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductConstructorParamsOverrides,
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopePublicKeyProductConstructorParamsOverrides, EnvelopeSecretKeyFormDescriptor,
    EnvelopeSecretKeyProductConstructorParamsOverrides, MIN_MLWE_WRAP_COINS_BYTES,
    PopStatementFormDescriptor, PopStatementProductConstructorParamsOverrides,
    WrapCoinsFormDescriptor, build_envelope_product, build_envelope_public_key_product,
    build_envelope_secret_key_product, build_pop_statement_product,
};
use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;

use crate::declaration::{
    MAX_KEY_GENERATION_SEED_BYTES, MIN_KEY_GENERATION_SEED_BYTES, VerifiedPopFormDescriptor,
};

use super::{
    RecipientGenerateKeysInput, RecipientGenerateKeysInputOverrides, RecipientGenerateKeysOutput,
    RecipientGenerateKeysOutputOverrides, RecipientUnwrapInput, RecipientUnwrapInputOverrides,
    RecipientUnwrapOutputOverrides, RecipientVerifyPopInput, RecipientVerifyPopInputOverrides,
    RecipientVerifyPopOutput, RecipientVerifyPopOutputOverrides, RecipientWrapInputOverrides,
    RecipientWrapOutput, RecipientWrapOutputOverrides, build_recipient_generate_keys_input,
    build_recipient_generate_keys_output, build_recipient_unwrap_input,
    build_recipient_unwrap_output, build_recipient_verify_pop_input,
    build_recipient_verify_pop_output, build_recipient_wrap_input, build_recipient_wrap_output,
};

/// Covers: CR-04, LC-08, IW-05
/// Contract: all 8 recipient-delivery Input and Output builders construct aligned Category 5 boundary defaults (32-byte DerivedKeyMaterial seed, EvmBytes20 principal, PostQuantumOrHybridHandshake signer commitment, CustodyProtected recipient secret keys, memory-only decrypted credentials, and AssetScope OutputEmission commit receipts) and apply field overrides without mutating unoverridden fields.
/// Arrange: override fixtures for a 64-byte EntropyDraw seed, ProtocolBytes64 principal, Category 3 recipient public/secret keys, PoP statement, credential, and envelope products, and an AssetScoped HolderAssistedGrantEmission commit receipt.
/// Act: build default and overridden recipient-delivery Input and Output structs across generate_keys, verify_pop, wrap, and unwrap.
/// Assert: every default matches its declared Category 5 form descriptor, cross-stage identity/digest alignment, secret custody class (expose_for_custody succeeds for recipient secret keys and fails for decrypted credentials), and AssetScope OutputEmission commit receipt, and every override replaces only its targeted field.
#[test]
fn recipient_builders_construct_aligned_channel_boundaries_and_apply_overrides() {
    // Arrange
    let max_entropy_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: MAX_KEY_GENERATION_SEED_BYTES,
        }),
        secret_bytes: None,
    });
    let pq_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: None,
    });
    let cat3_pk =
        build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient),
            view: None,
        });
    let cat3_sk =
        build_envelope_secret_key_product(EnvelopeSecretKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::ModuleLweCat3Recipient),
            view: None,
        });
    let cat3_pop = build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
        form_descriptor: Some(PopStatementFormDescriptor::MlweCat3T1ShortKeyPop),
        view: None,
    });
    let cat3_cred = build_credential_product(CredentialProductConstructorParamsOverrides {
        form_descriptor: Some(CredentialProductFormDescriptor::C12MpCat3Asset),
        view: None,
    });
    let cat3_env = build_envelope_product(EnvelopeProductConstructorParamsOverrides {
        form_descriptor: Some(EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe),
        view: None,
    });
    let grant_receipt = build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
            secret_form: SecretFormDescriptor::ProtocolWitness {
                declared_byte_length: MIN_MLWE_WRAP_COINS_BYTES,
            },
        }),
        commit_mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
    });

    // Act
    let recipient_keygen_in = build_recipient_generate_keys_input(Default::default());
    let overridden_recipient_keygen_in =
        build_recipient_generate_keys_input(RecipientGenerateKeysInputOverrides {
            key_generation_seed: Some(max_entropy_seed.clone()),
            recipient_principal: Some(pq_principal.clone()),
            ..RecipientGenerateKeysInputOverrides::default()
        });
    let default_recipient_verify_in = build_recipient_verify_pop_input(Default::default());
    let recipient_verify_in = build_recipient_verify_pop_input(RecipientVerifyPopInputOverrides {
        recipient_principal: Some(pq_principal.clone()),
        ..RecipientVerifyPopInputOverrides::default()
    });
    let default_recipient_wrap_in = build_recipient_wrap_input(Default::default());
    let recipient_wrap_in = build_recipient_wrap_input(RecipientWrapInputOverrides {
        credential_payload: Some(cat3_cred),
        ..RecipientWrapInputOverrides::default()
    });
    let default_recipient_unwrap_in = build_recipient_unwrap_input(Default::default());
    let recipient_unwrap_in = build_recipient_unwrap_input(RecipientUnwrapInputOverrides {
        wrapped_envelope: Some(cat3_env.clone()),
        ..RecipientUnwrapInputOverrides::default()
    });

    let default_recipient_keygen_out = build_recipient_generate_keys_output(Default::default());
    let recipient_keygen_out =
        build_recipient_generate_keys_output(RecipientGenerateKeysOutputOverrides {
            generated_public_key: None,
            generated_secret_key: Some(cat3_sk.clone()),
            registration_pop: Some(cat3_pop.clone()),
        });
    let default_recipient_verify_out = build_recipient_verify_pop_output(Default::default());
    let recipient_verify_out =
        build_recipient_verify_pop_output(RecipientVerifyPopOutputOverrides {
            verified_pop_form: Some(VerifiedPopFormDescriptor::RecipientRegistration {
                algebra: EnvelopeAlgebraIdentifier::ModuleLweCat3,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                signer_commitment_form:
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            }),
            recipient_public_key: Some(cat3_pk.clone()),
            recipient_principal: Some(pq_principal.clone()),
            ..RecipientVerifyPopOutputOverrides::default()
        });
    let recipient_wrap_out = build_recipient_wrap_output(Default::default());
    let overridden_recipient_wrap_out = build_recipient_wrap_output(RecipientWrapOutputOverrides {
        wrapped_envelope: Some(cat3_env.clone()),
        wrap_coins_commit_receipt: Some(grant_receipt),
    });
    let recipient_unwrap_out =
        build_recipient_unwrap_output(RecipientUnwrapOutputOverrides::default());

    // Assert
    assert_eq!(
        recipient_keygen_in.key_generation_seed.form_descriptor(),
        SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: MIN_KEY_GENERATION_SEED_BYTES,
        }
    );
    assert_eq!(
        recipient_keygen_in.recipient_principal.form_descriptor(),
        PrincipalIdFormDescriptor::EvmBytes20
    );
    assert_eq!(
        recipient_keygen_in.signer_key_commitment.form_descriptor(),
        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake
    );
    assert_eq!(
        default_recipient_verify_in
            .recipient_public_key
            .form_descriptor(),
        EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient
    );
    assert_eq!(
        default_recipient_verify_in.pop_statement.form_descriptor(),
        PopStatementFormDescriptor::MlweCat5T1ShortKeyPop
    );
    assert_eq!(
        default_recipient_verify_in.compatibility_suite,
        recipient_keygen_in.compatibility_suite
    );
    assert_eq!(
        default_recipient_verify_in.recipient_principal,
        recipient_keygen_in.recipient_principal
    );
    assert_eq!(
        default_recipient_verify_in.signer_key_commitment,
        recipient_keygen_in.signer_key_commitment
    );
    assert_eq!(
        default_recipient_verify_out.verified_pop_form,
        VerifiedPopFormDescriptor::RecipientRegistration {
            algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            signer_commitment_form:
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        }
    );
    assert_eq!(
        default_recipient_verify_out
            .recipient_public_key
            .form_descriptor(),
        EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient
    );
    assert_eq!(
        default_recipient_verify_out.compatibility_suite,
        recipient_keygen_in.compatibility_suite
    );
    assert_eq!(
        default_recipient_verify_out.recipient_principal,
        recipient_keygen_in.recipient_principal
    );
    assert_eq!(
        default_recipient_verify_out.signer_key_commitment,
        recipient_keygen_in.signer_key_commitment
    );
    assert_eq!(
        overridden_recipient_keygen_in
            .key_generation_seed
            .form_descriptor(),
        SecretFormDescriptor::EntropyDraw {
            declared_byte_length: MAX_KEY_GENERATION_SEED_BYTES,
        }
    );
    assert_eq!(
        overridden_recipient_keygen_in,
        RecipientGenerateKeysInput {
            key_generation_seed: max_entropy_seed,
            recipient_principal: pq_principal.clone(),
            ..recipient_keygen_in
        }
    );
    assert_eq!(
        recipient_verify_in,
        RecipientVerifyPopInput {
            recipient_principal: pq_principal.clone(),
            ..default_recipient_verify_in
        }
    );

    assert_eq!(
        default_recipient_wrap_in
            .recipient_public_key
            .form_descriptor(),
        EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient
    );
    assert_eq!(
        default_recipient_wrap_in
            .credential_payload
            .form_descriptor(),
        CredentialProductFormDescriptor::C12MpCat5Asset
    );
    assert_eq!(
        default_recipient_wrap_in.wrap_coins.form_descriptor(),
        WrapCoinsFormDescriptor::C12MpCat5AssetMlwe
    );
    assert_eq!(
        recipient_wrap_in.credential_payload.form_descriptor(),
        CredentialProductFormDescriptor::C12MpCat3Asset
    );
    assert_eq!(
        recipient_wrap_in.recipient_public_key,
        default_recipient_wrap_in.recipient_public_key
    );
    assert_eq!(
        recipient_wrap_in.parameter_set_digest,
        default_recipient_wrap_in.parameter_set_digest
    );
    assert_eq!(
        recipient_wrap_in.wrap_coins,
        default_recipient_wrap_in.wrap_coins
    );

    assert_eq!(
        default_recipient_unwrap_in
            .recipient_secret_key
            .form_descriptor(),
        EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient
    );
    assert_eq!(
        default_recipient_unwrap_in
            .recipient_public_key
            .form_descriptor(),
        EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient
    );
    assert_eq!(
        default_recipient_unwrap_in.parameter_set_digest,
        recipient_wrap_in.parameter_set_digest
    );
    assert_eq!(
        default_recipient_unwrap_in
            .wrapped_envelope
            .form_descriptor(),
        EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe
    );
    assert_eq!(
        recipient_unwrap_in,
        RecipientUnwrapInput {
            wrapped_envelope: cat3_env.clone(),
            ..default_recipient_unwrap_in
        }
    );

    assert_eq!(
        default_recipient_keygen_out
            .generated_public_key
            .form_descriptor(),
        EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient
    );
    assert_eq!(
        default_recipient_keygen_out
            .generated_secret_key
            .form_descriptor(),
        EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient
    );
    assert_eq!(
        default_recipient_keygen_out
            .generated_secret_key
            .form_descriptor()
            .custody_class(),
        SecretCustodyClass::CustodyProtected
    );
    assert!(
        default_recipient_keygen_out
            .generated_secret_key
            .expose_for_custody()
            .is_ok()
    );
    assert_eq!(
        default_recipient_keygen_out
            .registration_pop
            .form_descriptor(),
        PopStatementFormDescriptor::MlweCat5T1ShortKeyPop
    );
    assert_eq!(
        recipient_keygen_out
            .generated_secret_key
            .form_descriptor()
            .custody_class(),
        SecretCustodyClass::CustodyProtected
    );
    assert!(
        recipient_keygen_out
            .generated_secret_key
            .expose_for_custody()
            .is_ok()
    );
    assert_eq!(
        recipient_keygen_out,
        RecipientGenerateKeysOutput {
            generated_secret_key: cat3_sk,
            registration_pop: cat3_pop,
            ..default_recipient_keygen_out
        }
    );
    assert_eq!(
        recipient_verify_out,
        RecipientVerifyPopOutput {
            verified_pop_form: VerifiedPopFormDescriptor::RecipientRegistration {
                algebra: EnvelopeAlgebraIdentifier::ModuleLweCat3,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                signer_commitment_form:
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            },
            recipient_public_key: cat3_pk,
            recipient_principal: pq_principal,
            ..default_recipient_verify_out
        }
    );
    assert_eq!(
        recipient_wrap_out.wrapped_envelope.form_descriptor(),
        EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe
    );
    assert_eq!(
        recipient_wrap_out
            .wrap_coins_commit_receipt
            .form_descriptor
            .scope(),
        SingleUseScope::AssetScope
    );
    assert_eq!(
        recipient_wrap_out.wrap_coins_commit_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert_eq!(
        overridden_recipient_wrap_out
            .wrap_coins_commit_receipt
            .commit_mode,
        SingleUseCommitMode::HolderAssistedGrantEmission
    );
    assert_eq!(
        overridden_recipient_wrap_out,
        RecipientWrapOutput {
            wrapped_envelope: cat3_env,
            wrap_coins_commit_receipt: grant_receipt,
        }
    );
    assert_eq!(
        recipient_unwrap_out.decrypted_credential.form_descriptor(),
        CredentialProductFormDescriptor::C12MpCat5Asset
    );
    assert!(
        recipient_unwrap_out
            .decrypted_credential
            .expose_for_custody()
            .is_err()
    );
} // recipient_builders_construct_aligned_channel_boundaries_and_apply_overrides
