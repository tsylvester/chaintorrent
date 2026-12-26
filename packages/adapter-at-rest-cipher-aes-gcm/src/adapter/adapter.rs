//! Isolated concrete [`Aes256GcmAtRestCipherAdapter`] struct implementing [`IAtRestCipherPort`] with zero standalone exported functions beside the struct (`CR-07`, `IW-05`).

use std::fmt::{Debug, Formatter};
use std::sync::Mutex;

use at_rest_cipher_port::acceptance::{
    AtRestCipherAcceptanceDeps, AtRestCipherAcceptanceParams, AtRestCipherAcceptancePayload,
    accept_at_rest_cipher_forms,
};
use at_rest_cipher_port::declaration::{
    AtRestCipherOperation, AtRestComputedOutputForms, AtRestInputSlotForms,
};
use at_rest_cipher_port::error::{
    AtRestCipherError, AtRestCipherErrorNewParams, AtRestCipherTypedFailure,
    AtRestLiveRefusalDetail, AtRestPreEffectDisposition, AtRestReceiptSlot,
};
use at_rest_cipher_port::port::{
    AtRestCipherCallFuture, AtRestCipherInput, AtRestCipherInvocationEnvelope, AtRestCipherPayload,
    AtRestCipherPortParams, IAtRestCipherPort,
};
use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;
use clock_port::call::CallClockDeps;
use entropy_port::call::EntropyCallDeps;
use entropy_port::declaration::EntropyDeclaration;
use tracing::{Instrument, info_span};

use crate::declaration::Aes256GcmAtRestDeclaration;
use crate::error::{
    Aes256GcmAtRestError, Aes256GcmAtRestErrorCause, Aes256GcmAtRestErrorNewParams,
    Aes256GcmAtRestFailure,
};

use super::crypto_and_ports::{emit_error_outcome_event, encode_lowercase_hex};
use super::interface::{
    AES_256_GCM_ADAPTER_SPAN_NAME, Aes256GcmAtRestCipherAdapterConstructorError,
    Aes256GcmAtRestCipherAdapterConstructorParams, Aes256GcmAtRestCipherAdapterTryNewReturn,
};
use super::ledger::{
    AdapterLedgerState, check_fresh_envelope_slots, lock_ledger, map_acceptance_refusal_to_slot,
    resume_slot_for_operation,
};
use super::op_erase::execute_erase;
use super::op_open::execute_open;
use super::operations::{AdapterExecContext, execute_seal};

/// Concrete `Send`-future `IAtRestCipherPort` adapter implementing `Seal`, `Open`, and `Erase` over private RustCrypto `aes-gcm`, `zeroize`, and non-blocking `tokio` execution (`CR-07`, `IW-05`).
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v4, IW-05@v3, XA-10@v3, BRANCH-ADAPTER-TRY-NEW-AND-DECLARATION-VALID, BRANCH-ADAPTER-DEBUG-SECRET-FREE, BRANCH-INVOKE-SEAL-SUCCESS@v2, BRANCH-INVOKE-OPEN-SUCCESS@v2, BRANCH-INVOKE-ERASE-IDEMPOTENT-SUCCESS@v2
/// // Contract: Aes256GcmAtRestCipherAdapter constructs via try_new over validated inner entropy and clock declarations, seals and opens a HolderSeed secret in constant time, idempotently erases its managed key slot, and omits secret material from Debug.
/// // Arrange: an Aes256GcmAtRestCipherAdapter built with operational EntropyPortSubstitute and ClockPortSubstitute handles, a HolderKeyringRootEvm context, and a 32-byte HolderSeed secret.
/// // Act: seal the secret, open the sealed ciphertext, erase the ciphertext twice, and inspect Debug output.
/// // Assert: adapter.declaration() matches the admitted declaration, Open reconstructs the exact 32-byte SecretWrapper in constant time, both Erases confirm key_material_zeroized == true, and Debug reports member_identifier without secret bytes.
/// use std::collections::BTreeMap;
/// use std::sync::Arc;
/// use adapter_at_rest_cipher_aes_gcm::adapter::{
///     Aes256GcmAtRestCipherAdapter, Aes256GcmAtRestCipherAdapterConstructorParams,
/// };
/// use adapter_at_rest_cipher_aes_gcm::declaration::{
///     DeclareAes256GcmAtRestCipherDeps, DeclareAes256GcmAtRestCipherParams,
///     DeclareAes256GcmAtRestCipherPayload, declare_aes_256_gcm_at_rest_cipher,
/// };
/// use adapter_at_rest_cipher_aes_gcm::settings::{
///     AdmitAes256GcmAtRestSettingsDeps, AdmitAes256GcmAtRestSettingsParams,
///     admit_aes_256_gcm_at_rest_settings,
/// };
/// use at_rest_cipher_port::declaration::{
///     AT_REST_AES_256_KEY_BYTES, AtRestAssociatedDataContext, AtRestCipherOperation,
///     AtRestCipherPlanParams, AtRestCipherSuiteIdentifier, AtRestContextConstructorParams,
///     AtRestContextFormDescriptor, AtRestContextView, AtRestCustodyPurpose, AtRestCustodySubject,
///     AtRestEraseInputSlots, AtRestErasureReason, AtRestErasureReceiptReceiptParams,
///     AtRestInputSlotForms, AtRestKeyBindingMode, AtRestOpenInputSlots,
///     AtRestPlaintextFormDescriptor, AtRestSealInputSlots, DeviceCustodyRole,
///     HolderKeyringContextView,
/// };
/// use at_rest_cipher_port::port::{
///     AtRestCipherInput, AtRestCipherInvocationEnvelope, AtRestCipherOutput, AtRestCipherPayload,
///     AtRestCipherPortParams, AtRestEraseInput, AtRestOpenInput, AtRestSealInput,
///     IAtRestCipherPort,
/// };
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use clock_port::call::{CallClockDeps, ClockPortMemberTable, WiredClockMember};
/// use clock_port::declaration::ClockIdentifier;
/// use clock_port::port_substitute::{
///     ClockPortSubstituteConstructorParamsOverrides, build_clock_port_substitute,
/// };
/// use entropy_port::call::{EntropyCallDeps, EntropyMemberMap};
/// use entropy_port::declaration::EntropyIdentifier;
/// use entropy_port::port_substitute::{
///     EntropyPortSubstituteConstructorParamsOverrides, build_entropy_port_substitute,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
///     PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
/// };
/// use protocol_products::key_commitment::{
///     HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams,
///     HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentView,
///     InitialPqKeyCommitmentView, PqKeyCommitment, PqKeyCommitmentConstructorParams,
///     PqKeyCommitmentFormDescriptor, PqKeyCommitmentView, SignatureSchemeId,
/// };
///
/// // Arrange
/// let settings = admit_aes_256_gcm_at_rest_settings(
///     &AdmitAes256GcmAtRestSettingsDeps {},
///     AdmitAes256GcmAtRestSettingsParams {},
///     serde_json::json!({ "schema_version": "v1", "allowed_purposes": ["holder_keyring"], "allowed_device_roles": ["root"] }),
/// ).expect("valid settings").settings;
/// let declaration = declare_aes_256_gcm_at_rest_cipher(
///     &DeclareAes256GcmAtRestCipherDeps {},
///     DeclareAes256GcmAtRestCipherParams {},
///     DeclareAes256GcmAtRestCipherPayload { settings },
/// ).expect("valid declaration").declaration;
/// let entropy_sub = build_entropy_port_substitute(EntropyPortSubstituteConstructorParamsOverrides::default());
/// let entropy_declaration = entropy_sub.effective_declaration();
/// let mut entropy_members = EntropyMemberMap::new();
/// entropy_members.insert(EntropyIdentifier::Os, Arc::new(entropy_sub));
/// let clock_sub = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides::default());
/// let clock_declaration = clock_sub.declaration().clone();
/// let mut clock_members: ClockPortMemberTable = BTreeMap::new();
/// clock_members.insert(
///     ClockIdentifier::OsClock,
///     WiredClockMember { declaration: clock_declaration, port: Box::new(clock_sub) },
/// );
/// let adapter = Aes256GcmAtRestCipherAdapter::try_new(Aes256GcmAtRestCipherAdapterConstructorParams {
///     declaration: declaration.clone(),
///     entropy_declaration,
///     entropy_call_deps: EntropyCallDeps { members: entropy_members },
///     clock_call_deps: CallClockDeps { members: clock_members },
/// }).expect("valid adapter");
/// let context = AtRestAssociatedDataContext::try_new(AtRestContextConstructorParams {
///     form_descriptor: AtRestContextFormDescriptor::HolderKeyringRootEvm,
///     view: AtRestContextView::HolderKeyring(HolderKeyringContextView {
///         holder_principal: PrincipalId::try_new(PrincipalIdConstructorParams {
///             form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///             view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: [0x11_u8; EVM_PRINCIPAL_ID_BYTES] }),
///         }).expect("valid principal"),
///         device_role: DeviceCustodyRole::Root,
///         pq_anchor_commitment: PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
///             form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///             view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
///                 scheme_id: SignatureSchemeId::MlDsa87,
///                 commitment: [0x29_u8; BYTES64_IDENTIFIER_BYTES],
///             }),
///         }).expect("valid pq anchor"),
///         device_signer_commitment: HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
///             form_descriptor: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///             view: HandshakeKeyCommitmentView {
///                 scheme_id: SignatureSchemeId::MlDsa87,
///                 commitment: [0x3B_u8; BYTES64_IDENTIFIER_BYTES],
///             },
///         }).expect("valid signer"),
///         wrapping_key_slot_id: [0x41_u8; BYTES64_IDENTIFIER_BYTES],
///         keyring_blob_version: 1,
///     }),
/// }).expect("valid context");
/// let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_500,
/// }).expect("valid idempotency key");
/// let secret_form = SecretFormDescriptor::HolderSeed { declared_byte_length: AT_REST_AES_256_KEY_BYTES };
/// let raw_secret = *b"DOCTEST_SECRET_BYTES_DO_NOT_LEAK";
/// let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: secret_form,
///     secret_bytes: raw_secret.to_vec(),
/// }).expect("valid secret");
/// let expected_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: secret_form,
///     secret_bytes: raw_secret.to_vec(),
/// }).expect("valid expected secret");
/// let base_plan = AtRestCipherPlanParams {
///     operation: AtRestCipherOperation::Seal,
///     purpose: AtRestCustodyPurpose::HolderKeyring,
///     suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
///     key_binding_mode: AtRestKeyBindingMode::HolderManagedSlot,
///     device_role: Some(DeviceCustodyRole::Root),
/// };
/// let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build().expect("runtime builds");
///
/// // Act
/// let (opened_secret, first_zeroized, second_zeroized, rendered_debug) = runtime.block_on(async {
///     let seal_out = adapter.invoke(
///         AtRestCipherPortParams {
///             plan_params: base_plan,
///             expected_input_slots: AtRestInputSlotForms::Seal(AtRestSealInputSlots {
///                 plaintext_form: AtRestPlaintextFormDescriptor::SecretBuffer { secret_form },
///                 context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
///                 pairwise_session_key_form: None,
///             }),
///         },
///         AtRestCipherPayload {
///             idempotency_key,
///             call_started_at_unix_millis: 1_700_000_000_500,
///             envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Seal(AtRestSealInput {
///                 subject: AtRestCustodySubject::SecretBuffer(secret),
///                 context: context.clone(),
///                 pairwise_session_key: None,
///             })),
///         },
///     ).await.expect("seal succeeds");
///     let AtRestCipherOutput::SealedCiphertext(sealed) = seal_out else { panic!("expected SealedCiphertext"); };
///     let ct_form = sealed.ciphertext.form_descriptor();
///     let open_out = adapter.invoke(
///         AtRestCipherPortParams {
///             plan_params: AtRestCipherPlanParams { operation: AtRestCipherOperation::Open, ..base_plan },
///             expected_input_slots: AtRestInputSlotForms::Open(AtRestOpenInputSlots {
///                 ciphertext_form: ct_form,
///                 context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
///                 pairwise_session_key_form: None,
///             }),
///         },
///         AtRestCipherPayload {
///             idempotency_key,
///             call_started_at_unix_millis: 1_700_000_000_500,
///             envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Open(AtRestOpenInput {
///                 ciphertext: sealed.ciphertext.clone(),
///                 context: context.clone(),
///                 pairwise_session_key: None,
///             })),
///         },
///     ).await.expect("open succeeds");
///     let AtRestCipherOutput::OpenedPlaintext(opened) = open_out else { panic!("expected OpenedPlaintext"); };
///     let AtRestCustodySubject::SecretBuffer(opened_secret) = opened.subject else { panic!("expected SecretBuffer"); };
///     let erase_params = AtRestCipherPortParams {
///         plan_params: AtRestCipherPlanParams { operation: AtRestCipherOperation::Erase, ..base_plan },
///         expected_input_slots: AtRestInputSlotForms::Erase(AtRestEraseInputSlots {
///             ciphertext_form: ct_form,
///             context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
///             erasure_reason: AtRestErasureReason::UpgradeRetired,
///         }),
///     };
///     let first_erase = adapter.invoke(
///         erase_params.clone(),
///         AtRestCipherPayload {
///             idempotency_key,
///             call_started_at_unix_millis: 1_700_000_000_500,
///             envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Erase(AtRestEraseInput {
///                 ciphertext: sealed.ciphertext.clone(),
///                 context: context.clone(),
///                 erasure_reason: AtRestErasureReason::UpgradeRetired,
///             })),
///         },
///     ).await.expect("first erase succeeds");
///     let AtRestCipherOutput::ErasureConfirmed(first_erased) = first_erase else { panic!("expected ErasureConfirmed"); };
///     let first_receipt = first_erased.erasure_receipt.decode_receipt(AtRestErasureReceiptReceiptParams {
///         accepted_form: first_erased.erasure_receipt.form_descriptor(),
///     }).expect("first receipt decodes");
///     let second_erase = adapter.invoke(
///         erase_params,
///         AtRestCipherPayload {
///             idempotency_key,
///             call_started_at_unix_millis: 1_700_000_000_500,
///             envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Erase(AtRestEraseInput {
///                 ciphertext: sealed.ciphertext,
///                 context,
///                 erasure_reason: AtRestErasureReason::UpgradeRetired,
///             })),
///         },
///     ).await.expect("second idempotent erase succeeds");
///     let AtRestCipherOutput::ErasureConfirmed(second_erased) = second_erase else { panic!("expected ErasureConfirmed"); };
///     let second_receipt = second_erased.erasure_receipt.decode_receipt(AtRestErasureReceiptReceiptParams {
///         accepted_form: second_erased.erasure_receipt.form_descriptor(),
///     }).expect("second receipt decodes");
///     (
///         opened_secret,
///         first_receipt.key_material_zeroized,
///         second_receipt.key_material_zeroized,
///         format!("{adapter:?}"),
///     )
/// });
///
/// // Assert
/// assert_eq!(adapter.declaration(), &declaration);
/// assert_eq!(opened_secret, expected_secret);
/// assert!(first_zeroized);
/// assert!(second_zeroized);
/// assert!(rendered_debug.contains("Aes256Gcm"));
/// assert!(!rendered_debug.contains("DOCTEST_SECRET_BYTES_DO_NOT_LEAK"));
/// ```
pub struct Aes256GcmAtRestCipherAdapter {
    declaration: Aes256GcmAtRestDeclaration,
    entropy_declaration: EntropyDeclaration,
    entropy_call_deps: EntropyCallDeps,
    clock_call_deps: CallClockDeps,
    ledger: Mutex<AdapterLedgerState>,
}

impl Aes256GcmAtRestCipherAdapter {
    /// Validates wired inner `entropy-port` and `clock-port` bindings and least-authority declarations and constructs an [`Aes256GcmAtRestCipherAdapter`] (`CR-07`, `IW-05`).
    pub fn try_new(
        params: Aes256GcmAtRestCipherAdapterConstructorParams,
    ) -> Aes256GcmAtRestCipherAdapterTryNewReturn {
        let required_entropy_id = params
            .declaration
            .inner_entropy_selection()
            .member_identifier();
        if !params
            .entropy_call_deps
            .members
            .contains_key(&required_entropy_id)
        {
            return Err(
                Aes256GcmAtRestCipherAdapterConstructorError::UnwiredEntropyMember {
                    identifier: required_entropy_id,
                },
            );
        }

        let required_clock_id = params
            .declaration
            .inner_clock_selection()
            .member_identifier();
        let Some(wired_clock) = params.clock_call_deps.members.get(&required_clock_id) else {
            return Err(
                Aes256GcmAtRestCipherAdapterConstructorError::AbsentClockBinding {
                    identifier: required_clock_id,
                },
            );
        };

        let narrowed_entropy_declaration = params
            .declaration
            .validate_inner_entropy_declaration(&params.entropy_declaration)
            .map_err(Aes256GcmAtRestCipherAdapterConstructorError::DeclarationRefusal)?;
        let _narrowed_clock_declaration = params
            .declaration
            .validate_inner_clock_declaration(&wired_clock.declaration)
            .map_err(Aes256GcmAtRestCipherAdapterConstructorError::DeclarationRefusal)?;

        Ok(Self {
            declaration: params.declaration,
            entropy_declaration: narrowed_entropy_declaration,
            entropy_call_deps: params.entropy_call_deps,
            clock_call_deps: params.clock_call_deps,
            ledger: Mutex::new(AdapterLedgerState::new()),
        })
    }

    /// Borrows the admitted holder-scoped [`Aes256GcmAtRestDeclaration`] enforced by this adapter.
    #[must_use]
    pub const fn declaration(&self) -> &Aes256GcmAtRestDeclaration {
        &self.declaration
    }
}

impl Debug for Aes256GcmAtRestCipherAdapter {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        let (active_managed_key_slots, tracked_custody_records) = {
            let guard = lock_ledger(&self.ledger);
            (
                guard.active_managed_key_slot_count(),
                guard.custody_records.len(),
            )
        };
        formatter
            .debug_struct("Aes256GcmAtRestCipherAdapter")
            .field("member_identifier", &self.declaration.member_identifier())
            .field(
                "entropy_draw_bounds",
                &self.entropy_declaration.draw_bounds(),
            )
            .field(
                "max_managed_key_slots",
                &self.declaration.settings().max_managed_key_slots(),
            )
            .field("active_managed_key_slots", &active_managed_key_slots)
            .field("tracked_custody_records", &tracked_custody_records)
            .finish_non_exhaustive()
    }
}

fn receipt_refusal_and_emit(
    member_id: at_rest_cipher_port::declaration::AtRestCipherIdentifier,
    operation: AtRestCipherOperation,
    expected_slot: AtRestReceiptSlot,
    recoverable_input: Option<at_rest_cipher_port::declaration::AtRestRecoverableInput>,
) -> at_rest_cipher_port::port::AtRestCipherCallReturn {
    let err = AtRestCipherError::new(AtRestCipherErrorNewParams {
        operation,
        failure: AtRestCipherTypedFailure::PreEffectRefusal {
            disposition: AtRestPreEffectDisposition::ValueRefusal,
            detail: AtRestLiveRefusalDetail::ReceiptFormRefusal { expected_slot },
            recoverable_input,
        },
    });
    emit_error_outcome_event(member_id, &err);
    Err(err)
}

impl IAtRestCipherPort for Aes256GcmAtRestCipherAdapter {
    fn invoke<'a>(
        &'a self,
        params: AtRestCipherPortParams,
        payload: AtRestCipherPayload,
    ) -> AtRestCipherCallFuture<'a> {
        let operation = params.plan_params.operation;
        let member_id = self.declaration.member_identifier();
        let run_key = encode_lowercase_hex(payload.idempotency_key.correlation_id());
        let stage_id = encode_lowercase_hex(payload.idempotency_key.stage_identity_digest());
        let span = info_span!(
            AES_256_GCM_ADAPTER_SPAN_NAME,
            run_key = %run_key,
            stage_id = %stage_id,
            member_id = member_id.name(),
            operation = operation.name(),
        );

        let fut = async move {
            if payload.call_started_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
                return receipt_refusal_and_emit(
                    member_id,
                    operation,
                    AtRestReceiptSlot::ClockTimestamp,
                    payload.into_recoverable_input(),
                );
            }

            let computed = match accept_at_rest_cipher_forms(
                &AtRestCipherAcceptanceDeps,
                AtRestCipherAcceptanceParams {
                    declaration: self.declaration.member_declaration().clone(),
                    plan_params: params.plan_params,
                },
                AtRestCipherAcceptancePayload {
                    input_slot_forms: params.expected_input_slots,
                },
            ) {
                Ok(computed) => computed,
                Err(refusal) => {
                    let expected_slot = map_acceptance_refusal_to_slot(operation, &refusal);
                    return receipt_refusal_and_emit(
                        member_id,
                        operation,
                        expected_slot,
                        payload.into_recoverable_input(),
                    );
                }
            };

            if let Some(expected_slot) =
                check_fresh_envelope_slots(params.expected_input_slots, &payload.envelope)
            {
                return receipt_refusal_and_emit(
                    member_id,
                    operation,
                    expected_slot,
                    payload.into_recoverable_input(),
                );
            }

            if let Err(decl_err) = self
                .declaration
                .validate_stage_plan_params(params.plan_params)
            {
                let err = Aes256GcmAtRestError::new(Aes256GcmAtRestErrorNewParams {
                    operation,
                    failure: Aes256GcmAtRestFailure::PreEffect {
                        disposition: AtRestPreEffectDisposition::ValueRefusal,
                        cause: Aes256GcmAtRestErrorCause::AdapterDeclaration(decl_err),
                        recoverable_input: payload.into_recoverable_input(),
                    },
                })
                .into_family_error();
                emit_error_outcome_event(member_id, &err);
                return Err(err);
            }

            let AtRestCipherPayload {
                idempotency_key,
                call_started_at_unix_millis,
                envelope,
            } = payload;
            let input = match envelope {
                AtRestCipherInvocationEnvelope::Fresh(input) => input,
                AtRestCipherInvocationEnvelope::ResumeByKey => {
                    return receipt_refusal_and_emit(
                        member_id,
                        operation,
                        resume_slot_for_operation(operation),
                        None,
                    );
                }
            };

            let ctx = AdapterExecContext {
                declaration: &self.declaration,
                entropy_call_deps: &self.entropy_call_deps,
                clock_call_deps: &self.clock_call_deps,
                ledger: &self.ledger,
                plan_params: params.plan_params,
                idempotency_key,
                call_started_at_unix_millis,
            };

            match (input, computed, params.expected_input_slots) {
                (
                    AtRestCipherInput::Seal(seal_input),
                    AtRestComputedOutputForms::SealedCiphertext { ciphertext_form },
                    AtRestInputSlotForms::Seal(_),
                ) => execute_seal(&ctx, ciphertext_form, seal_input).await,
                (
                    AtRestCipherInput::Open(open_input),
                    AtRestComputedOutputForms::OpenedPlaintext { plaintext_form },
                    AtRestInputSlotForms::Open(open_slots),
                ) => {
                    execute_open(&ctx, plaintext_form, open_slots.ciphertext_form, open_input).await
                }
                (
                    AtRestCipherInput::Erase(erase_input),
                    AtRestComputedOutputForms::ErasureConfirmed {
                        erasure_receipt_form,
                    },
                    AtRestInputSlotForms::Erase(erase_slots),
                ) => {
                    execute_erase(
                        &ctx,
                        erasure_receipt_form,
                        erase_slots.ciphertext_form,
                        erase_input,
                    )
                    .await
                }
                (
                    AtRestCipherInput::Seal(seal_input),
                    AtRestComputedOutputForms::SealedCiphertext { .. }
                    | AtRestComputedOutputForms::OpenedPlaintext { .. }
                    | AtRestComputedOutputForms::ErasureConfirmed { .. },
                    AtRestInputSlotForms::Seal(_)
                    | AtRestInputSlotForms::Open(_)
                    | AtRestInputSlotForms::Erase(_),
                ) => receipt_refusal_and_emit(
                    member_id,
                    AtRestCipherOperation::Seal,
                    AtRestReceiptSlot::PlaintextSubject,
                    Some(seal_input.into_recoverable_input()),
                ),
                (
                    AtRestCipherInput::Open(open_input),
                    AtRestComputedOutputForms::SealedCiphertext { .. }
                    | AtRestComputedOutputForms::OpenedPlaintext { .. }
                    | AtRestComputedOutputForms::ErasureConfirmed { .. },
                    AtRestInputSlotForms::Seal(_)
                    | AtRestInputSlotForms::Open(_)
                    | AtRestInputSlotForms::Erase(_),
                ) => receipt_refusal_and_emit(
                    member_id,
                    AtRestCipherOperation::Open,
                    AtRestReceiptSlot::Ciphertext,
                    open_input.into_recoverable_input(),
                ),
                (
                    AtRestCipherInput::Erase(_),
                    AtRestComputedOutputForms::SealedCiphertext { .. }
                    | AtRestComputedOutputForms::OpenedPlaintext { .. }
                    | AtRestComputedOutputForms::ErasureConfirmed { .. },
                    AtRestInputSlotForms::Seal(_)
                    | AtRestInputSlotForms::Open(_)
                    | AtRestInputSlotForms::Erase(_),
                ) => receipt_refusal_and_emit(
                    member_id,
                    AtRestCipherOperation::Erase,
                    AtRestReceiptSlot::ErasureReason,
                    None,
                ),
            }
        }
        .instrument(span);

        Box::pin(fut)
    }
}
