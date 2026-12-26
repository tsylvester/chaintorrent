//! Unit tests covering `IEnvelopePort::generate_keys` inner-hashing faults, degenerate key material, inner-entropy faults, Schnorr PoP proving degeneracy/hash-to-scalar mapping, and output encoding failures for [`super::ElgamalBls12_381ArkworksConcrete`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use entropy_port::call::{EntropyCallDepsOverrides, build_entropy_call_deps};
use entropy_port::declaration::EntropyIdentifier;
use entropy_port::error::{EntropyDisposition, EntropyError, EntropyMemberSourceParams};
use entropy_port::port::IEntropyPort;
use entropy_port::port_substitute::{
    EntropyPortSubstituteConstructorParamsOverrides, EntropySubstituteFaultKind,
    EntropySubstituteInitialState, EntropySubstituteMemberError, build_entropy_port_substitute,
};
use envelope_port::declaration::{
    EnvelopeOperation, EnvelopeOutputSlot, MIN_KEY_GENERATION_SEED_BYTES,
    RecipientGenerateKeysPlanParams,
};
use envelope_port::error::{EnvelopeError, EnvelopeUnconsumedSingleUseInputs};
use envelope_port::port::{
    EnvelopeGenerateKeysInput, EnvelopeGenerateKeysInvocation, EnvelopeGenerateKeysParams,
    EnvelopeGenerateKeysPayload, EnvelopeGenerateKeysPlanParams, IEnvelopePort,
    RecipientGenerateKeysInput,
};
use hash_to_scalar_capability::scalar_hash_trait::ScalarHashError;
use hashing_port::error::{
    HashingError, HashingErrorConstructorParams, HashingErrorOrigin, HashingRecoverableDisposition,
    HashingRecoverableRefusalDetail,
};
use pairing_protocol_capability::elgamal_envelope::ElGamalEnvelopeError;
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdConstructorParamsOverrides, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, build_compatibility_suite_id, build_principal_id,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    build_handshake_key_commitment,
};

use crate::declaration::{
    ElgamalBls12_381ArkworksDeclarationOverrides, build_elgamal_bls12_381_arkworks_declaration,
};
use crate::error::{
    ElgamalBls12_381ArkworksError, ElgamalBls12_381ArkworksErrorCause,
    ElgamalBls12_381ArkworksErrorConstructorParams, ElgamalBls12_381RefusalDetail,
};

use super::test_harness::{
    FixedBytesEntropyPort, StubHashingBehavior, assert_member_concrete_refusal,
    poll_future_bounded, wire_healthy_entropy_deps, wire_real_hashing_deps, wire_stub_hashing_deps,
};
use super::{
    ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides,
    build_elgamal_bls12_381_arkworks_concrete,
};

// Covers: CR-04@v2, CR-07@v2, LC-08@v2, BRANCH-GENERATE-KEYS-INNER-HASHING-FAILURE@v2, BRANCH-GENERATE-KEYS-DEGENERATE-KEY-MATERIAL@v2, BRANCH-GENERATE-KEYS-INNER-ENTROPY-FAILURE@v2, BRANCH-GENERATE-KEYS-POP-PROVE-OR-HASH-TO-SCALAR-FAILURE@v2, BRANCH-GENERATE-KEYS-OUTPUT-ENCODE-FAILURE@v2
// Contract: generate_keys preserves inner HashingError and EntropyError unchanged inside MemberSource with whole outer EnvelopeError equality, refuses degenerate key material and duplicate PoP nonces with DegenerateKeyMaterial, maps ScalarHash to HashToScalarFailed, and maps output product encoding failures to OutputProductEncode { slot }.
// Arrange: concretes wired with failing hashing stub, colliding/zero hashing stubs, AlwaysUnavailable entropy substitute, fixed identical nonce entropy port, plus direct output-encode and prove-error mapper calls.
// Act: invoke generate_keys across each faulted concrete and invoke private prove-error and output-encode helpers on failing inputs.
// Assert: every failure equals its exact expected outer EnvelopeError and downcast ElgamalBls12_381ArkworksError (including nested inner HashingError and EntropyError equality).
#[test]
fn generate_keys_preserves_inner_errors_and_maps_algebra_and_encode_failures() {
    // Arrange
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let params = EnvelopeGenerateKeysParams {
        plan_params: EnvelopeGenerateKeysPlanParams::RecipientDelivery(
            RecipientGenerateKeysPlanParams {
                chain_forms: SuiteChainFormsIdentifier::Evm,
                signer_commitment_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            },
        ),
    };
    let make_payload = || EnvelopeGenerateKeysPayload {
        idempotency_key: key,
        invocation: EnvelopeGenerateKeysInvocation::Fresh(
            EnvelopeGenerateKeysInput::RecipientDelivery(RecipientGenerateKeysInput {
                key_generation_seed: build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                            declared_byte_length: MIN_KEY_GENERATION_SEED_BYTES,
                        }),
                        secret_bytes: Some(vec![0x44_u8; MIN_KEY_GENERATION_SEED_BYTES]),
                    },
                ),
                compatibility_suite: build_compatibility_suite_id(
                    CompatibilitySuiteIdConstructorParamsOverrides::default(),
                ),
                recipient_principal: build_principal_id(PrincipalIdConstructorParamsOverrides {
                    form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                    ..PrincipalIdConstructorParamsOverrides::default()
                }),
                signer_key_commitment: build_handshake_key_commitment(
                    HandshakeKeyCommitmentConstructorParamsOverrides {
                        form_descriptor: Some(
                            HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                        ),
                        ..HandshakeKeyCommitmentConstructorParamsOverrides::default()
                    },
                ),
            }),
        ),
    };

    let (e_deps_1, _) = wire_healthy_entropy_deps(104);
    let fail_hash_concrete = build_elgamal_bls12_381_arkworks_concrete(
        e_deps_1,
        wire_stub_hashing_deps(StubHashingBehavior::FailAllWithLeaseConflict),
        ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides::default(),
    );
    let degen_concretes = [
        StubHashingBehavior::EmitIdenticalSecretXof(0x55),
        StubHashingBehavior::EmitZeroDigest,
    ]
    .map(|behavior| {
        let (e_deps, _) = wire_healthy_entropy_deps(105);
        build_elgamal_bls12_381_arkworks_concrete(
            e_deps,
            wire_stub_hashing_deps(behavior),
            ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides::default(),
        )
    });
    let decl = build_elgamal_bls12_381_arkworks_declaration(
        ElgamalBls12_381ArkworksDeclarationOverrides::default(),
    );
    let failing_entropy_sub = Arc::new(build_entropy_port_substitute(
        EntropyPortSubstituteConstructorParamsOverrides {
            handle_scope: Some(decl.inner_selections().entropy().handle_scope()),
            initial_state: Some(EntropySubstituteInitialState::AlwaysUnavailable),
            ..EntropyPortSubstituteConstructorParamsOverrides::default()
        },
    ));
    let mut failing_entropy_map: BTreeMap<EntropyIdentifier, Arc<dyn IEntropyPort>> =
        BTreeMap::new();
    failing_entropy_map.insert(EntropyIdentifier::Os, failing_entropy_sub);
    let fail_entropy_concrete = build_elgamal_bls12_381_arkworks_concrete(
        build_entropy_call_deps(failing_entropy_map, EntropyCallDepsOverrides::default()),
        wire_real_hashing_deps(),
        ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides::default(),
    );
    let mut dup_nonce_map: BTreeMap<EntropyIdentifier, Arc<dyn IEntropyPort>> = BTreeMap::new();
    dup_nonce_map.insert(
        EntropyIdentifier::Os,
        Arc::new(FixedBytesEntropyPort { fixed_byte: 0x22 }),
    );
    let dup_nonce_concrete = build_elgamal_bls12_381_arkworks_concrete(
        build_entropy_call_deps(dup_nonce_map, EntropyCallDepsOverrides::default()),
        wire_real_hashing_deps(),
        ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides::default(),
    );

    // Act
    let hash_err = poll_future_bounded(fail_hash_concrete.generate_keys(params, make_payload()))
        .expect_err("inner hashing failure must propagate");
    let degen_errs: Vec<EnvelopeError> = degen_concretes
        .iter()
        .map(|concrete| {
            poll_future_bounded(concrete.generate_keys(params, make_payload()))
                .expect_err("degenerate key material must be refused")
        })
        .collect();
    let entropy_err =
        poll_future_bounded(fail_entropy_concrete.generate_keys(params, make_payload()))
            .expect_err("inner entropy failure must propagate");
    let pop_degen_err =
        poll_future_bounded(dup_nonce_concrete.generate_keys(params, make_payload()))
            .expect_err("duplicate PoP nonces must fail");
    let scalar_hash_detail =
        super::op_keygen_and_pop::map_prove_pop_error(&ElGamalEnvelopeError::ScalarHash(
            ScalarHashError::UnknownAlgorithmWireCode { wire_code: 0 },
        ));
    let bad_pk = super::op_keygen_and_pop::encode_generated_public_key(
        build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default()),
        &[0_u8; 4],
        &[0_u8; 4],
    )
    .expect_err("truncated public key bytes must fail output encode");

    // Assert
    let make_expected_inner_hash = || {
        HashingError::new(HashingErrorConstructorParams {
            origin: HashingErrorOrigin::PreEffectRefusal {
                disposition: HashingRecoverableDisposition::ValueRefusal,
                detail: HashingRecoverableRefusalDetail::LiveLeaseConflict,
                unconsumed_single_use_inputs: Vec::new(),
            },
        })
    };
    let expected_member_hash =
        ElgamalBls12_381ArkworksError::new(ElgamalBls12_381ArkworksErrorConstructorParams {
            operation: EnvelopeOperation::GenerateKeys,
            cause: ElgamalBls12_381ArkworksErrorCause::Hashing(make_expected_inner_hash()),
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
        });
    let expected_hash_outer =
        ElgamalBls12_381ArkworksError::new(ElgamalBls12_381ArkworksErrorConstructorParams {
            operation: EnvelopeOperation::GenerateKeys,
            cause: ElgamalBls12_381ArkworksErrorCause::Hashing(make_expected_inner_hash()),
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
        })
        .into_envelope_error();
    assert_eq!(hash_err, expected_hash_outer);
    assert_eq!(
        hash_err.downcast_member_source_ref::<ElgamalBls12_381ArkworksError>(),
        Some(&expected_member_hash)
    );
    for degen_err in &degen_errs {
        assert_member_concrete_refusal(
            degen_err,
            EnvelopeOperation::GenerateKeys,
            ElgamalBls12_381RefusalDetail::DegenerateKeyMaterial,
            None,
        );
    }
    let make_expected_inner_entropy = || {
        EntropyError::from_member_source(EntropyMemberSourceParams {
            disposition: EntropyDisposition::PreEffectFailure,
            source: EntropySubstituteMemberError::InjectedFault {
                fault: EntropySubstituteFaultKind::OsSourceUnavailable,
                call_index: 0,
            },
        })
    };
    let expected_member_entropy =
        ElgamalBls12_381ArkworksError::new(ElgamalBls12_381ArkworksErrorConstructorParams {
            operation: EnvelopeOperation::GenerateKeys,
            cause: ElgamalBls12_381ArkworksErrorCause::Entropy(make_expected_inner_entropy()),
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
        });
    let expected_entropy_outer =
        ElgamalBls12_381ArkworksError::new(ElgamalBls12_381ArkworksErrorConstructorParams {
            operation: EnvelopeOperation::GenerateKeys,
            cause: ElgamalBls12_381ArkworksErrorCause::Entropy(make_expected_inner_entropy()),
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
        })
        .into_envelope_error();
    assert_eq!(entropy_err, expected_entropy_outer);
    let member_entropy_err = entropy_err
        .downcast_member_source_ref::<ElgamalBls12_381ArkworksError>()
        .expect("downcast to ElgamalBls12_381ArkworksError");
    assert_eq!(member_entropy_err, &expected_member_entropy);
    assert_eq!(
        member_entropy_err.downcast_inner_member_source::<EntropySubstituteMemberError>(),
        Some(&EntropySubstituteMemberError::InjectedFault {
            fault: EntropySubstituteFaultKind::OsSourceUnavailable,
            call_index: 0,
        })
    );
    assert_member_concrete_refusal(
        &pop_degen_err,
        EnvelopeOperation::GenerateKeys,
        ElgamalBls12_381RefusalDetail::DegenerateKeyMaterial,
        None,
    );
    assert_eq!(
        scalar_hash_detail,
        ElgamalBls12_381RefusalDetail::HashToScalarFailed
    );
    assert_eq!(
        bad_pk,
        ElgamalBls12_381ArkworksError::new(ElgamalBls12_381ArkworksErrorConstructorParams {
            operation: EnvelopeOperation::GenerateKeys,
            cause: ElgamalBls12_381ArkworksErrorCause::ConcreteRefusal(
                ElgamalBls12_381RefusalDetail::OutputProductEncode {
                    slot: EnvelopeOutputSlot::GeneratedPublicKey,
                },
            ),
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
        })
    );
} // generate_keys_preserves_inner_errors_and_maps_algebra_and_encode_failures
