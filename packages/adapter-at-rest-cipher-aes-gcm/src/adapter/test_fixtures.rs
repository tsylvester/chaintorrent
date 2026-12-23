//! Shared unit-test fixture builders and deterministic current-thread Tokio runner for [`super`] (`CR-07`, `IW-05`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use at_rest_cipher_port::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestAssociatedDataContext, AtRestCipherOperation,
    AtRestCipherPlanParams, AtRestCipherSuiteIdentifier, AtRestCiphertextFormDescriptor,
    AtRestCiphertextProduct, AtRestContextConstructorParams, AtRestContextFormDescriptor,
    AtRestContextView, AtRestCustodyPurpose, AtRestCustodySubject, AtRestEraseInputSlots,
    AtRestErasureReason, AtRestInputSlotForms, AtRestKeyBindingMode, AtRestOpenInputSlots,
    AtRestPlaintextFormDescriptor, AtRestRecoverableInput, AtRestSealInputSlots, DeviceCustodyRole,
    HolderKeyringContextView, InFlightLeaseContextView, PairwiseReaderSyncContextView,
};
use at_rest_cipher_port::error::{
    AtRestCipherError, AtRestCipherErrorNewParams, AtRestCipherTypedFailure,
    AtRestLiveRefusalDetail, AtRestPreEffectDisposition,
};
use at_rest_cipher_port::port::{
    AtRestCipherInput, AtRestCipherInvocationEnvelope, AtRestCipherPayload, AtRestCipherPortParams,
    AtRestEraseInput, AtRestOpenInput, AtRestSealInput,
};
use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParams, InputFingerprintConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_input_fingerprint,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use clock_port::call::{CallClockDeps, ClockPortMemberTable, WiredClockMember};
use clock_port::declaration::{
    ClockDeclaration, ClockDeclarationOverrides, ClockIdentifier, build_clock_declaration,
};
use clock_port::port::IClockPort;
use clock_port::port_substitute::ClockPortSubstitute;
use entropy_port::call::{EntropyCallDeps, EntropyMemberMap};
use entropy_port::declaration::{
    EntropyDeclaration, EntropyDeclarationConstructorParamsOverrides, EntropyIdentifier,
    build_entropy_declaration,
};
use entropy_port::port::IEntropyPort;
use entropy_port::port_substitute::EntropyPortSubstitute;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    build_principal_id,
};
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    HandshakeKeyCommitmentViewOverrides, InitialPqKeyCommitmentViewOverrides,
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor, PqKeyCommitmentView,
    SignatureSchemeId, build_handshake_key_commitment, build_handshake_key_commitment_view,
    build_initial_pq_key_commitment_view, build_pq_key_commitment,
};

use crate::declaration::{
    AES_256_GCM_MAX_ENTROPY_DRAW_BYTES, AES_256_GCM_MIN_ENTROPY_DRAW_BYTES,
    AES_256_GCM_REQUIRED_CLOCK_AUTHORITY_SCOPE, AES_256_GCM_REQUIRED_CLOCK_REQUEST_FORM,
    Aes256GcmAtRestDeclaration, Aes256GcmAtRestDeclarationOverrides,
    build_aes_256_gcm_at_rest_declaration,
};
use crate::error::{
    Aes256GcmAtRestError, Aes256GcmAtRestErrorCause, Aes256GcmAtRestErrorNewParams,
    Aes256GcmAtRestFailure,
};
use crate::settings::{
    Aes256GcmAtRestSettings, Aes256GcmAtRestSettingsOverrides, build_aes_256_gcm_at_rest_settings,
};

use super::{Aes256GcmAtRestCipherAdapter, Aes256GcmAtRestCipherAdapterConstructorParams};

pub(super) const TEST_START_UNIX_MILLIS: u64 = 1_700_000_000_500;

pub(super) fn run_current_thread_async<F>(future: F) -> F::Output
where
    F: std::future::Future,
{
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("current-thread tokio runtime builds");
    runtime.block_on(future)
}

pub(super) fn default_entropy_declaration() -> EntropyDeclaration {
    build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
        identifier: Some(EntropyIdentifier::Os),
        min_draw_byte_length: Some(AES_256_GCM_MIN_ENTROPY_DRAW_BYTES),
        max_draw_byte_length: Some(AES_256_GCM_MAX_ENTROPY_DRAW_BYTES),
        ..EntropyDeclarationConstructorParamsOverrides::default()
    })
}

pub(super) fn default_monotonic_clock_declaration() -> ClockDeclaration {
    build_clock_declaration(ClockDeclarationOverrides {
        identifier: Some(ClockIdentifier::OsClock),
        granted_authority_scope: Some(AES_256_GCM_REQUIRED_CLOCK_AUTHORITY_SCOPE),
        accepted_request_forms: Some(BTreeSet::from([AES_256_GCM_REQUIRED_CLOCK_REQUEST_FORM])),
        can_raise_post_admission_refusal_or_failure: Some(true),
    })
}

pub(super) fn entropy_deps_from_port(port: Arc<dyn IEntropyPort>) -> EntropyCallDeps {
    let mut members = EntropyMemberMap::new();
    let _ = members.insert(EntropyIdentifier::Os, port);
    EntropyCallDeps { members }
}

pub(super) fn clock_deps_from_port(
    declaration: ClockDeclaration,
    port: Box<dyn IClockPort>,
) -> CallClockDeps {
    let mut members: ClockPortMemberTable = BTreeMap::new();
    let _ = members.insert(
        ClockIdentifier::OsClock,
        WiredClockMember { declaration, port },
    );
    CallClockDeps { members }
}

pub(super) fn make_full_scope_declaration(
    max_managed_key_slots: usize,
    call_deadline_millis: u64,
    allowed_operations: BTreeSet<AtRestCipherOperation>,
) -> Aes256GcmAtRestDeclaration {
    let settings: Aes256GcmAtRestSettings =
        build_aes_256_gcm_at_rest_settings(Aes256GcmAtRestSettingsOverrides {
            allowed_purposes: Some(BTreeSet::from([
                AtRestCustodyPurpose::HolderKeyring,
                AtRestCustodyPurpose::InFlightLease,
                AtRestCustodyPurpose::SettledOutcomeSlot,
                AtRestCustodyPurpose::PairwiseReaderSync,
            ])),
            allowed_device_roles: Some(BTreeSet::from([
                DeviceCustodyRole::Root,
                DeviceCustodyRole::Reader,
            ])),
            allowed_operations: Some(allowed_operations),
            call_deadline_millis: Some(call_deadline_millis),
            max_managed_key_slots: Some(max_managed_key_slots),
            ..Aes256GcmAtRestSettingsOverrides::default()
        });
    build_aes_256_gcm_at_rest_declaration(Aes256GcmAtRestDeclarationOverrides {
        settings: Some(settings),
        ..Aes256GcmAtRestDeclarationOverrides::default()
    })
}

pub(super) fn build_adapter_with_substitutes(
    declaration: Aes256GcmAtRestDeclaration,
    entropy_sub: Arc<EntropyPortSubstitute>,
    clock_sub: ClockPortSubstitute,
) -> Aes256GcmAtRestCipherAdapter {
    let clock_decl = clock_sub.declaration().clone();
    let entropy_port: Arc<dyn IEntropyPort> = entropy_sub;
    Aes256GcmAtRestCipherAdapter::try_new(Aes256GcmAtRestCipherAdapterConstructorParams {
        declaration,
        entropy_declaration: default_entropy_declaration(),
        entropy_call_deps: entropy_deps_from_port(entropy_port),
        clock_call_deps: clock_deps_from_port(clock_decl, Box::new(clock_sub)),
    })
    .expect("valid adapter construction")
}

pub(super) fn make_root_keyring_context(slot_fill: u8) -> AtRestAssociatedDataContext {
    AtRestAssociatedDataContext::try_new(AtRestContextConstructorParams {
        form_descriptor: AtRestContextFormDescriptor::HolderKeyringRootEvm,
        view: AtRestContextView::HolderKeyring(HolderKeyringContextView {
            holder_principal: build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                view: None,
            }),
            device_role: DeviceCustodyRole::Root,
            pq_anchor_commitment: build_pq_key_commitment(
                PqKeyCommitmentConstructorParamsOverrides {
                    form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
                    view: Some(PqKeyCommitmentView::InitialAnchor(
                        build_initial_pq_key_commitment_view(InitialPqKeyCommitmentViewOverrides {
                            scheme_id: Some(SignatureSchemeId::MlDsa87),
                            commitment: Some([0x29_u8; BYTES64_IDENTIFIER_BYTES]),
                        }),
                    )),
                },
            ),
            device_signer_commitment: build_handshake_key_commitment(
                HandshakeKeyCommitmentConstructorParamsOverrides {
                    form_descriptor: Some(
                        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                    ),
                    view: Some(build_handshake_key_commitment_view(
                        HandshakeKeyCommitmentViewOverrides {
                            scheme_id: Some(SignatureSchemeId::MlDsa87),
                            commitment: Some([0x3B_u8; BYTES64_IDENTIFIER_BYTES]),
                        },
                    )),
                },
            ),
            wrapping_key_slot_id: [slot_fill; BYTES64_IDENTIFIER_BYTES],
            keyring_blob_version: 1,
        }),
    })
    .expect("valid Root keyring context")
}

pub(super) fn make_in_flight_lease_context(slot_index: u16) -> AtRestAssociatedDataContext {
    AtRestAssociatedDataContext::try_new(AtRestContextConstructorParams {
        form_descriptor: AtRestContextFormDescriptor::InFlightLeaseEvm,
        view: AtRestContextView::InFlightLease(InFlightLeaseContextView {
            holder_principal: build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                view: None,
            }),
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ),
            fencing_token: FencingToken::try_new(FencingTokenConstructorParams { sequence: 7 })
                .expect("nonzero fencing token"),
            input_fingerprint: build_input_fingerprint(
                InputFingerprintConstructorParamsOverrides::default(),
            ),
            custody_slot_index: slot_index,
        }),
    })
    .expect("valid InFlightLease context")
}

pub(super) fn make_pairwise_reader_context(transcript_fill: u8) -> AtRestAssociatedDataContext {
    AtRestAssociatedDataContext::try_new(AtRestContextConstructorParams {
        form_descriptor: AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm,
        view: AtRestContextView::PairwiseReaderSync(PairwiseReaderSyncContextView {
            pairwise_algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
            holder_principal: build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                view: None,
            }),
            target_role: DeviceCustodyRole::Reader,
            root_pq_commitment: build_pq_key_commitment(
                PqKeyCommitmentConstructorParamsOverrides {
                    form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
                    view: Some(PqKeyCommitmentView::InitialAnchor(
                        build_initial_pq_key_commitment_view(InitialPqKeyCommitmentViewOverrides {
                            scheme_id: Some(SignatureSchemeId::MlDsa87),
                            commitment: Some([0x29_u8; BYTES64_IDENTIFIER_BYTES]),
                        }),
                    )),
                },
            ),
            reader_device_commitment: build_handshake_key_commitment(
                HandshakeKeyCommitmentConstructorParamsOverrides {
                    form_descriptor: Some(
                        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                    ),
                    view: Some(build_handshake_key_commitment_view(
                        HandshakeKeyCommitmentViewOverrides {
                            scheme_id: Some(SignatureSchemeId::MlDsa87),
                            commitment: Some([0x3B_u8; BYTES64_IDENTIFIER_BYTES]),
                        },
                    )),
                },
            ),
            pairing_transcript_digest: [transcript_fill; BYTES64_IDENTIFIER_BYTES],
            admission_transaction_digest: [0x85_u8; BYTES64_IDENTIFIER_BYTES],
        }),
    })
    .expect("valid PairwiseReaderSync context")
}

pub(super) fn make_secret_subject(
    form: SecretFormDescriptor,
    bytes: Vec<u8>,
) -> AtRestCustodySubject {
    AtRestCustodySubject::SecretBuffer(
        SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: form,
            secret_bytes: bytes,
        })
        .expect("valid secret wrapper"),
    )
}

pub(super) fn make_single_use_subject(
    secret_form: SecretFormDescriptor,
    bytes: Vec<u8>,
) -> AtRestCustodySubject {
    let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: secret_form,
        secret_bytes: bytes,
    })
    .expect("valid secret wrapper");
    AtRestCustodySubject::SingleUseBuffer(
        SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
            form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form },
            material: SingleUseMaterial::Secret(secret),
        })
        .expect("valid single-use wrapper"),
    )
}

pub(super) fn make_pairwise_session_key(fill: u8) -> SecretWrapper {
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: AT_REST_AES_256_KEY_BYTES,
        },
        secret_bytes: vec![fill; AT_REST_AES_256_KEY_BYTES],
    })
    .expect("valid pairwise session key")
}

pub(super) fn root_keyring_seal_params(
    plaintext_form: AtRestPlaintextFormDescriptor,
) -> AtRestCipherPortParams {
    AtRestCipherPortParams {
        plan_params: AtRestCipherPlanParams {
            operation: AtRestCipherOperation::Seal,
            purpose: AtRestCustodyPurpose::HolderKeyring,
            suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
            key_binding_mode: AtRestKeyBindingMode::HolderManagedSlot,
            device_role: Some(DeviceCustodyRole::Root),
        },
        expected_input_slots: AtRestInputSlotForms::Seal(AtRestSealInputSlots {
            plaintext_form,
            context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
            pairwise_session_key_form: None,
        }),
    }
}

pub(super) fn in_flight_seal_params(
    plaintext_form: AtRestPlaintextFormDescriptor,
) -> AtRestCipherPortParams {
    AtRestCipherPortParams {
        plan_params: AtRestCipherPlanParams {
            operation: AtRestCipherOperation::Seal,
            purpose: AtRestCustodyPurpose::InFlightLease,
            suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
            key_binding_mode: AtRestKeyBindingMode::HolderManagedSlot,
            device_role: None,
        },
        expected_input_slots: AtRestInputSlotForms::Seal(AtRestSealInputSlots {
            plaintext_form,
            context_form: AtRestContextFormDescriptor::InFlightLeaseEvm,
            pairwise_session_key_form: None,
        }),
    }
}

pub(super) fn pairwise_seal_params(
    plaintext_form: AtRestPlaintextFormDescriptor,
) -> AtRestCipherPortParams {
    AtRestCipherPortParams {
        plan_params: AtRestCipherPlanParams {
            operation: AtRestCipherOperation::Seal,
            purpose: AtRestCustodyPurpose::PairwiseReaderSync,
            suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
            key_binding_mode: AtRestKeyBindingMode::PairwiseSessionDerived,
            device_role: Some(DeviceCustodyRole::Reader),
        },
        expected_input_slots: AtRestInputSlotForms::Seal(AtRestSealInputSlots {
            plaintext_form,
            context_form: AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm,
            pairwise_session_key_form: Some(SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: AT_REST_AES_256_KEY_BYTES,
            }),
        }),
    }
}

pub(super) fn open_params_for(
    purpose: AtRestCustodyPurpose,
    device_role: Option<DeviceCustodyRole>,
    ciphertext_form: AtRestCiphertextFormDescriptor,
) -> AtRestCipherPortParams {
    let key_binding_mode = purpose.key_binding_mode();
    let pairwise_session_key_form = match key_binding_mode {
        AtRestKeyBindingMode::HolderManagedSlot => None,
        AtRestKeyBindingMode::PairwiseSessionDerived => {
            Some(SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: AT_REST_AES_256_KEY_BYTES,
            })
        }
    };
    AtRestCipherPortParams {
        plan_params: AtRestCipherPlanParams {
            operation: AtRestCipherOperation::Open,
            purpose,
            suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
            key_binding_mode,
            device_role,
        },
        expected_input_slots: AtRestInputSlotForms::Open(AtRestOpenInputSlots {
            ciphertext_form,
            context_form: ciphertext_form.context_form(),
            pairwise_session_key_form,
        }),
    }
}

pub(super) fn erase_params_for(
    purpose: AtRestCustodyPurpose,
    device_role: Option<DeviceCustodyRole>,
    ciphertext_form: AtRestCiphertextFormDescriptor,
    erasure_reason: AtRestErasureReason,
) -> AtRestCipherPortParams {
    AtRestCipherPortParams {
        plan_params: AtRestCipherPlanParams {
            operation: AtRestCipherOperation::Erase,
            purpose,
            suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
            key_binding_mode: purpose.key_binding_mode(),
            device_role,
        },
        expected_input_slots: AtRestInputSlotForms::Erase(AtRestEraseInputSlots {
            ciphertext_form,
            context_form: ciphertext_form.context_form(),
            erasure_reason,
        }),
    }
}

pub(super) fn make_seal_payload(
    call_started_at_unix_millis: u64,
    subject: AtRestCustodySubject,
    context: AtRestAssociatedDataContext,
    pairwise_session_key: Option<SecretWrapper>,
) -> AtRestCipherPayload {
    AtRestCipherPayload {
        idempotency_key: build_stage_idempotency_key(
            StageIdempotencyKeyConstructorParamsOverrides::default(),
        ),
        call_started_at_unix_millis,
        envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Seal(AtRestSealInput {
            subject,
            context,
            pairwise_session_key,
        })),
    }
}

pub(super) fn make_open_payload(
    ciphertext: AtRestCiphertextProduct,
    context: AtRestAssociatedDataContext,
    pairwise_session_key: Option<SecretWrapper>,
) -> AtRestCipherPayload {
    AtRestCipherPayload {
        idempotency_key: build_stage_idempotency_key(
            StageIdempotencyKeyConstructorParamsOverrides::default(),
        ),
        call_started_at_unix_millis: TEST_START_UNIX_MILLIS,
        envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Open(AtRestOpenInput {
            ciphertext,
            context,
            pairwise_session_key,
        })),
    }
}

pub(super) fn make_erase_payload(
    ciphertext: AtRestCiphertextProduct,
    context: AtRestAssociatedDataContext,
    erasure_reason: AtRestErasureReason,
) -> AtRestCipherPayload {
    AtRestCipherPayload {
        idempotency_key: build_stage_idempotency_key(
            StageIdempotencyKeyConstructorParamsOverrides::default(),
        ),
        call_started_at_unix_millis: TEST_START_UNIX_MILLIS,
        envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Erase(
            AtRestEraseInput {
                ciphertext,
                context,
                erasure_reason,
            },
        )),
    }
}

pub(super) fn assert_stripped_refusal_error(
    actual: AtRestCipherError,
    operation: AtRestCipherOperation,
    detail: AtRestLiveRefusalDetail,
    expected_recoverable: Option<AtRestRecoverableInput>,
) {
    let split = actual.split_unconsumed_input();
    let expected_outer = AtRestCipherError::new(AtRestCipherErrorNewParams {
        operation,
        failure: AtRestCipherTypedFailure::PreEffectRefusal {
            disposition: AtRestPreEffectDisposition::ValueRefusal,
            detail,
            recoverable_input: None,
        },
    });
    assert_eq!(split.error, expected_outer);
    assert_eq!(split.unconsumed_input, expected_recoverable);
}

pub(super) fn assert_stripped_member_error(
    actual: AtRestCipherError,
    operation: AtRestCipherOperation,
    disposition: AtRestPreEffectDisposition,
    expected_cause: Aes256GcmAtRestErrorCause,
    expected_recoverable: Option<AtRestRecoverableInput>,
) -> AtRestCipherError {
    let split = actual.split_unconsumed_input();
    let expected_member = Aes256GcmAtRestError::new(Aes256GcmAtRestErrorNewParams {
        operation,
        failure: Aes256GcmAtRestFailure::PreEffect {
            disposition,
            cause: expected_cause,
            recoverable_input: None,
        },
    });
    let expected_outer = Aes256GcmAtRestError::new(Aes256GcmAtRestErrorNewParams {
        operation,
        failure: Aes256GcmAtRestFailure::PreEffect {
            disposition,
            cause: Aes256GcmAtRestErrorCause::BlockingCryptoTaskAborted,
            recoverable_input: None,
        },
    })
    .into_family_error();
    assert_eq!(split.error, expected_outer);
    let actual_member = split
        .error
        .downcast_member_source::<Aes256GcmAtRestError>()
        .expect("AtRestCipherError must carry downcastable Aes256GcmAtRestError");
    assert_eq!(actual_member, &expected_member);
    assert_eq!(split.unconsumed_input, expected_recoverable);
    split.error
}
