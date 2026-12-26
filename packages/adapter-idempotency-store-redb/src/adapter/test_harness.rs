//! Shared `#[cfg(test)]` deterministic port-substitute test harness and payload builders for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::Arc;

use at_rest_cipher_port::call::{AtRestCipherCallDeps, SharedAtRestCipherPort};
use at_rest_cipher_port::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCanonicalDeclarationParams, AtRestCipherDeclaration,
    AtRestCipherIdentifier,
};
use at_rest_cipher_port::port_substitute::{
    AtRestSubstituteServiceState, InMemoryAtRestCipherPort,
    InMemoryAtRestCipherPortConstructorParams,
};
use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, FencingToken, IdempotencyScopeKind, InputFingerprint,
    InputFingerprintConstructorParams, OutputSlotCustodyMode, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    SettledOutputSlot, SettledOutputSlotConstructorParams, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigest, SecretFormDescriptor, SecretWrapper,
    SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use clock_port::call::{CallClockDeps, WiredClockMember};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclaration, ClockDeclarationConstructorParams, ClockIdentifier,
    ClockRequestForm,
};
use clock_port::port_substitute::{
    AdvanceSubstituteClockParams, ClockPortSubstitute, ClockPortSubstituteConstructorParams,
    ClockSubstituteServiceState,
};
use filesystem_port::declaration::FilesystemDeclaration;
use filesystem_port::port_substitute::{
    FilesystemPortSubstitute, FilesystemPortSubstituteConstructorParams, FilesystemSubstituteState,
    SUBSTITUTE_INTEGRITY_KEY_BYTES,
};
use idempotency_store_port::declaration::{
    CustodyEligibleProtocolProduct, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, IdempotencyRecordTableKind, IdempotencyStoreInputForm,
    IdempotencyStoreOperationKind, IdempotencyStorePlanParams, InputFingerprintRecord,
    InputFingerprintSlot, InputFingerprintSlotConstructorParams, InputFingerprintSlotForm,
    MultiUseOutputCustodyMode, OutcomeOutputSlotDeclaration, ProtocolProductCustodySlotParams,
    ServiceDeduplicationIdentity, SingleOutputOutcomeFormParams, SingleSlotInputFingerprintParams,
    SingleUseCustodySlot, SingleUseCustodySlotConstructorParams, SingleUseCustodySlotForm,
    SingleUseCustodyValue, ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};
use idempotency_store_port::error::{IdempotencyStoreError, IdempotencyStorePreCustodyDisposition};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IIdempotencyStorePort, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, IdempotencyStorePortParams, IdempotencyStorePortReturn,
    SettleStageOutcomeRequest,
};
use protocol_products::credential_forms::{
    IssuanceSecretFormDescriptor, IssuanceSecretProductConstructorParamsOverrides,
    build_issuance_secret_product,
};
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdView,
};
use telemetry_capture::capture::{ArmCaptureParams, CaptureGuard, arm};

use crate::declaration::{
    DeclareRedbIdempotencyStoreDeps, DeclareRedbIdempotencyStoreParams,
    DeclareRedbIdempotencyStorePayload, RedbIdempotencyStoreDeclaration,
    declare_redb_idempotency_store,
};
use crate::error::{
    PreCustodyRedbErrorParams, RedbIdempotencyStoreError, RedbOperationErrorContext,
    RedbOperationErrorContextNewParams, RedbScanOperationKind, RedbStorageFailureKind,
    RedbTypedFailureCause, RedbTypedOperationContext,
};
use crate::settings::{
    DEFAULT_CALL_DEADLINE_MILLIS, RedbIdempotencyStoreSettingsOverrides,
    build_redb_idempotency_store_settings,
};

use super::interface::{
    REDB_ADAPTER_INVOKE_SPAN_NAME, RedbIdempotencyStoreAdapter,
    RedbIdempotencyStoreAdapterConstructorParams,
};
use super::mock::{
    RedbIdempotencyStoreAdapterConstructorParamsOverrides, build_redb_idempotency_store_adapter,
    default_redb_filesystem_declaration,
};

pub(super) const TEST_INITIAL_WALL_MILLIS: u64 = 1_700_000_000_000_u64;
pub(super) const TEST_INITIAL_MONOTONIC_MILLIS: u64 = 10_000_u64;

pub(super) struct TestAdapterHarness {
    pub(super) adapter: RedbIdempotencyStoreAdapter,
    pub(super) plan_params: IdempotencyStorePlanParams,
    pub(super) clock: ClockPortSubstitute,
    pub(super) filesystem: FilesystemPortSubstitute,
    pub(super) cipher: Arc<InMemoryAtRestCipherPort>,
    pub(super) filesystem_declaration: FilesystemDeclaration,
    pub(super) at_rest_cipher_declaration: AtRestCipherDeclaration,
}

impl TestAdapterHarness {
    pub(super) fn new(namespace_str: &str) -> Self {
        Self::with_options(
            namespace_str,
            DEFAULT_CALL_DEADLINE_MILLIS,
            0_u64,
            PrincipalIdFormDescriptor::EvmBytes20,
        )
    }

    pub(super) fn with_options(
        namespace_str: &str,
        call_deadline_millis: u64,
        clock_auto_step_millis: u64,
        principal_form: PrincipalIdFormDescriptor,
    ) -> Self {
        let namespace = IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
            namespace: namespace_str.to_owned(),
        })
        .expect("test namespace is valid");
        let settings =
            build_redb_idempotency_store_settings(RedbIdempotencyStoreSettingsOverrides {
                namespace: Some(namespace),
                admitted_tables: Some(BTreeSet::from(IdempotencyRecordTableKind::ALL)),
                admitted_operations: Some(BTreeSet::from(IdempotencyStoreOperationKind::ALL)),
                call_deadline_millis: Some(call_deadline_millis),
                ..Default::default()
            });
        let declaration = declare_redb_idempotency_store(
            &DeclareRedbIdempotencyStoreDeps {},
            DeclareRedbIdempotencyStoreParams {},
            DeclareRedbIdempotencyStorePayload::HolderScoped(settings),
        )
        .expect("holder-scoped declaration is valid");
        let plan_params = declaration
            .holder_plan_params()
            .expect("holder-scoped declaration carries plan_params")
            .clone();
        let clock_decl = canonical_clock_declaration();
        let clock = ClockPortSubstitute::try_new(ClockPortSubstituteConstructorParams {
            declaration: clock_decl.clone(),
            initial_service_state: ClockSubstituteServiceState::Operational,
            initial_wall_unix_millis: TEST_INITIAL_WALL_MILLIS,
            initial_monotonic_millis: TEST_INITIAL_MONOTONIC_MILLIS,
            auto_step_millis: clock_auto_step_millis,
            couple_retry_wait_to_wall_clock: false,
            queued_faults: Vec::new(),
        })
        .expect("clock substitute constructs cleanly");
        let filesystem_declaration = default_redb_filesystem_declaration(call_deadline_millis);
        let integrity_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: SecretFormDescriptor::WrappingKey {
                declared_byte_length: SUBSTITUTE_INTEGRITY_KEY_BYTES,
            },
            secret_bytes: vec![0x5A_u8; SUBSTITUTE_INTEGRITY_KEY_BYTES],
        })
        .expect("32-byte integrity key is valid");
        let filesystem =
            FilesystemPortSubstitute::try_new(FilesystemPortSubstituteConstructorParams {
                declaration: filesystem_declaration.clone(),
                initial_state: FilesystemSubstituteState::Healthy,
                integrity_key,
            })
            .expect("filesystem substitute constructs cleanly");
        let at_rest_cipher_declaration =
            AtRestCipherDeclaration::canonical_for_member(AtRestCanonicalDeclarationParams {
                identifier: AtRestCipherIdentifier::Aes256Gcm,
            });
        let cipher = Arc::new(
            InMemoryAtRestCipherPort::try_new(InMemoryAtRestCipherPortConstructorParams {
                declaration: at_rest_cipher_declaration.clone(),
                initial_state: AtRestSubstituteServiceState::Operational,
                deterministic_seed: [0x6B_u8; AT_REST_AES_256_KEY_BYTES],
                max_tracked_ciphertexts: 4_096,
            })
            .expect("cipher substitute constructs cleanly"),
        );
        let holder_principal = match principal_form {
            PrincipalIdFormDescriptor::EvmBytes20 => {
                PrincipalId::try_new(PrincipalIdConstructorParams {
                    form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
                    view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                        bytes: [0x24_u8; EVM_PRINCIPAL_ID_BYTES],
                    }),
                })
                .expect("EVM principal is valid")
            }
            PrincipalIdFormDescriptor::ProtocolBytes64 => {
                protocol_products::deployment_identity::build_principal_id(
                    protocol_products::deployment_identity::PrincipalIdConstructorParamsOverrides {
                        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                        view: None,
                    },
                )
            }
        };
        let clock_deps = CallClockDeps {
            members: BTreeMap::from([(
                ClockIdentifier::OsClock,
                WiredClockMember {
                    declaration: clock_decl,
                    port: Box::new(clock.clone()),
                },
            )]),
        };
        let cipher_clone = Arc::clone(&cipher);
        let cipher_shared: SharedAtRestCipherPort = cipher_clone;
        let cipher_deps = AtRestCipherCallDeps {
            members: BTreeMap::from([(AtRestCipherIdentifier::Aes256Gcm, cipher_shared)]),
        };
        let adapter = build_redb_idempotency_store_adapter(
            clock_deps,
            Box::new(filesystem.clone()),
            cipher_deps,
            RedbIdempotencyStoreAdapterConstructorParamsOverrides {
                declaration: Some(declaration),
                holder_principal: Some(holder_principal),
                filesystem_declaration: Some(filesystem_declaration.clone()),
                at_rest_cipher_declaration: Some(at_rest_cipher_declaration.clone()),
            },
        );
        Self {
            adapter,
            plan_params,
            clock,
            filesystem,
            cipher,
            filesystem_declaration,
            at_rest_cipher_declaration,
        }
    }

    pub(super) fn reopen(&self) -> RedbIdempotencyStoreAdapter {
        let clock_decl = canonical_clock_declaration();
        let clock_deps = CallClockDeps {
            members: BTreeMap::from([(
                ClockIdentifier::OsClock,
                WiredClockMember {
                    declaration: clock_decl,
                    port: Box::new(self.clock.clone()),
                },
            )]),
        };
        let cipher_clone = Arc::clone(&self.cipher);
        let cipher_shared: SharedAtRestCipherPort = cipher_clone;
        let cipher_deps = AtRestCipherCallDeps {
            members: BTreeMap::from([(AtRestCipherIdentifier::Aes256Gcm, cipher_shared)]),
        };
        RedbIdempotencyStoreAdapter::try_new(RedbIdempotencyStoreAdapterConstructorParams {
            declaration: self.adapter.declaration().clone(),
            holder_principal: self.adapter.holder_principal().clone(),
            clock_deps,
            filesystem_declaration: self.filesystem_declaration.clone(),
            filesystem_port: Box::new(self.filesystem.clone()),
            at_rest_cipher_declaration: self.at_rest_cipher_declaration.clone(),
            at_rest_cipher_deps: cipher_deps,
        })
        .expect("reopened adapter constructs cleanly over shared backing substitutes")
    }

    pub(super) fn advance_wall(&self, delta_millis: u64) {
        let _ = self
            .clock
            .advance_clock(AdvanceSubstituteClockParams {
                wall_delta_millis: delta_millis,
                monotonic_delta_millis: 0,
            })
            .expect("clock advance succeeds");
    }

    pub(super) fn invoke(&self, payload: IdempotencyStorePayload) -> IdempotencyStorePortReturn {
        block_on_current_thread(self.adapter.invoke(
            IdempotencyStorePortParams {
                plan_params: self.plan_params.clone(),
            },
            payload,
        ))
    }

    pub(super) fn invoke_ok(&self, payload: IdempotencyStorePayload) -> IdempotencyStoreOutput {
        self.invoke(payload)
            .expect("expected adapter invoke to succeed")
    }

    pub(super) fn seed_raw_store_file_bytes(&self, bytes: Vec<u8>) {
        let key = make_stage_key(
            IdempotencyScopeKind::InnerFamilyCall,
            0x59,
            TEST_INITIAL_WALL_MILLIS,
        );
        block_on_current_thread(super::inner_fs::persist_redb_snapshot(
            &self.adapter,
            key,
            bytes,
        ))
        .expect("seeding raw store bytes succeeds");
    }
}

pub(super) fn canonical_clock_declaration() -> ClockDeclaration {
    ClockDeclaration::try_new(ClockDeclarationConstructorParams {
        identifier: ClockIdentifier::OsClock,
        granted_authority_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
        accepted_request_forms: BTreeSet::from([
            ClockRequestForm::WallClockSample,
            ClockRequestForm::MonotonicSample,
        ]),
        can_raise_post_admission_refusal_or_failure: true,
    })
    .expect("canonical clock declaration is valid")
}

pub(super) fn block_on_current_thread<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("current-thread tokio runtime builds")
        .block_on(future)
}

pub(super) fn arm_adapter_telemetry(max_records: usize) -> CaptureGuard {
    arm(ArmCaptureParams {
        targets: vec!["adapter_idempotency_store_redb".to_owned()],
        max_records,
    })
}

pub(super) fn make_stage_key(
    scope_kind: IdempotencyScopeKind,
    fill: u8,
    issued_at_unix_millis: u64,
) -> StageIdempotencyKey {
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id: [fill; CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [fill; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis,
    })
    .expect("non-zero test stage key is valid")
}

pub(super) fn make_fingerprint(fill: u8) -> InputFingerprintRecord {
    let slot = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
        slot_index: 0,
        slot_form: InputFingerprintSlotForm::PublicProductEncoding {
            declared_max_encoded_bytes: 64,
        },
        slot_digest: KeyedDigest {
            bytes: [fill; KEYED_DIGEST_BYTE_LENGTH],
        },
    })
    .expect("fingerprint slot is valid");
    InputFingerprintRecord::from_single_slot(SingleSlotInputFingerprintParams {
        composite_fingerprint: InputFingerprint::try_new(InputFingerprintConstructorParams {
            digest: KeyedDigest {
                bytes: [fill; KEYED_DIGEST_BYTE_LENGTH],
            },
        })
        .expect("composite fingerprint is valid"),
        slot,
    })
}

pub(super) fn make_public_outcome_form() -> IdempotencyOutcomeRecordForm {
    let slot_decl = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: 0,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
        minimum_record_version: SettlementOutcomeRecordVersion::V1,
        output_slot: slot_decl,
    })
}

pub(super) fn make_secret_custody_slot(slot_index: u16, fill: u8) -> SingleUseCustodySlot {
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 16,
    };
    let su_form = SingleUseFormDescriptor::AssetScoped { secret_form };
    let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: su_form,
        material: SingleUseMaterial::Secret(
            SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: secret_form,
                secret_bytes: vec![fill; 16],
            })
            .expect("secret wrapper is valid"),
        ),
    })
    .expect("single-use secret wrapper is valid");
    SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
        slot_index,
        slot_form: SingleUseCustodySlotForm::RawWrapper(su_form),
        value: SingleUseCustodyValue::RawWrapper(wrapper),
    })
    .expect("secret custody slot is valid")
}

pub(super) fn make_public_custody_slot(slot_index: u16, fill: u8) -> SingleUseCustodySlot {
    let su_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 12,
    };
    let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: su_form,
        material: SingleUseMaterial::Public(vec![fill; 12]),
    })
    .expect("public single-use wrapper is valid");
    SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
        slot_index,
        slot_form: SingleUseCustodySlotForm::RawWrapper(su_form),
        value: SingleUseCustodyValue::RawWrapper(wrapper),
    })
    .expect("public custody slot is valid")
}

pub(super) fn make_issuance_secret_slot(slot_index: u16) -> SingleUseCustodySlot {
    let secret = build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
        form_descriptor: Some(IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset),
        view: None,
    });
    SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
        slot_index,
        product: CustodyEligibleProtocolProduct::IssuanceSecret(secret),
    })
}

pub(super) fn make_acquire_payload(
    stage_key: StageIdempotencyKey,
    input_fingerprint: InputFingerprintRecord,
    single_use_custody_inputs: Vec<SingleUseCustodySlot>,
    deduplication_identity: Option<ServiceDeduplicationIdentity>,
    expected_outcome_form: IdempotencyOutcomeRecordForm,
) -> IdempotencyStorePayload {
    let custody_slots = single_use_custody_inputs
        .iter()
        .map(SingleUseCustodySlot::slot_form)
        .collect();
    let deduplication_form = deduplication_identity
        .as_ref()
        .map(ServiceDeduplicationIdentity::form_descriptor);
    IdempotencyStorePayload {
        input_form: IdempotencyStoreInputForm::AcquireStageLease {
            scope_kind: stage_key.scope_kind(),
            fingerprint_slots: input_fingerprint.slot_forms(),
            custody_slots,
            deduplication_form,
            expected_outcome_form: expected_outcome_form.clone(),
        },
        input: IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
            stage_key,
            input_fingerprint,
            single_use_custody_inputs,
            deduplication_identity,
            expected_outcome_form,
        })),
    }
}

pub(super) fn make_settle_public_payload(
    namespace: IdempotencyNamespace,
    stage_key: StageIdempotencyKey,
    input_fingerprint: InputFingerprint,
    fencing_token: FencingToken,
    settled_at_unix_millis: u64,
    encoded_bytes: Vec<u8>,
) -> IdempotencyStorePayload {
    let slot_decl = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: 0,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    let outcome_form =
        IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            output_slot: slot_decl,
        });
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace,
            stage_key,
            input_fingerprint,
            deduplication_identity: None,
            envelope: SettlementOutcomeEnvelope::try_new(
                SettlementOutcomeEnvelopeConstructorParams {
                    record_version: SettlementOutcomeRecordVersion::V1,
                    fencing_token,
                    settled_at_unix_millis,
                    payload: SettlementOutcomePayload::OutputProducts {
                        slots: vec![
                            SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
                                slot_index: 0,
                                custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                                encoded_bytes,
                            })
                            .expect("settled slot is valid"),
                        ],
                    },
                },
            )
            .expect("envelope is valid"),
            output_slot_declarations: vec![slot_decl],
        })
        .expect("outcome record is valid");
    IdempotencyStorePayload {
        input_form: IdempotencyStoreInputForm::SettleStageOutcome {
            scope_kind: stage_key.scope_kind(),
            record_version: SettlementOutcomeRecordVersion::V1,
            outcome_form,
            observed_fact_kind: None,
        },
        input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
            fencing_token,
            outcome_record,
            single_use_output_custody: Vec::new(),
        })),
    }
}

pub(super) fn assert_invoke_span_recorded(
    captured: &telemetry_capture::capture::CapturedTelemetry,
    expected_operation: &str,
    expected_namespace: &str,
) {
    let matched = captured.spans.iter().any(|span| {
        span.name == REDB_ADAPTER_INVOKE_SPAN_NAME
            && span.field("operation_kind") == Some(expected_operation)
            && span.field("holder_namespace") == Some(expected_namespace)
            && span.field("member_identifier") == Some("redb")
    });
    assert!(
        matched,
        "expected {REDB_ADAPTER_INVOKE_SPAN_NAME} span for op={expected_operation} ns={expected_namespace}, spans={:?}",
        captured.spans
    );
}

pub(super) fn assert_outcome_events_omit_duration_millis(
    captured: &telemetry_capture::capture::CapturedTelemetry,
) {
    let outcome_events: Vec<_> = captured
        .events
        .iter()
        .filter(|event| event.field("message") == Some("adapter_idempotency_store_redb_outcome"))
        .collect();
    assert!(
        !outcome_events.is_empty(),
        "expected at least one adapter_idempotency_store_redb_outcome event, got {:?}",
        captured.events
    );
    for event in outcome_events {
        assert!(
            event.field("duration_millis").is_none(),
            "outcome event must omit duration_millis, got {event:?}"
        );
    }
}

pub(super) fn assert_table_scan_deadline_error(
    err: &IdempotencyStoreError,
    namespace: &IdempotencyNamespace,
    table_kind: IdempotencyRecordTableKind,
) {
    let build_expected = || {
        RedbIdempotencyStoreError::from_pre_custody(PreCustodyRedbErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
            operation_context: RedbOperationErrorContext::new(RedbOperationErrorContextNewParams {
                target: RedbTypedOperationContext::TableScan {
                    operation: RedbScanOperationKind::ListLapsed,
                    table_kind: Some(table_kind),
                    namespace: Some(namespace.clone()),
                },
            }),
            cause: RedbTypedFailureCause::Storage {
                failure_kind: RedbStorageFailureKind::CallDeadlineExceeded,
                use_context_table: true,
            },
            unconsumed_single_use_slots: Vec::new(),
        })
    };
    let expected_outer = build_expected().into_family_error();
    assert_eq!(err, &expected_outer);
    let member = err
        .downcast_member_source::<RedbIdempotencyStoreError>()
        .expect("scan deadline breach preserves RedbIdempotencyStoreError");
    assert_eq!(member, &build_expected());
}

pub(super) fn holder_scoped_declaration(
    namespace: &str,
    call_deadline_millis: u64,
) -> RedbIdempotencyStoreDeclaration {
    let settings = build_redb_idempotency_store_settings(RedbIdempotencyStoreSettingsOverrides {
        namespace: Some(
            IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
                namespace: namespace.to_owned(),
            })
            .expect("namespace valid"),
        ),
        admitted_tables: Some(BTreeSet::from(IdempotencyRecordTableKind::ALL)),
        admitted_operations: Some(BTreeSet::from(IdempotencyStoreOperationKind::ALL)),
        call_deadline_millis: Some(call_deadline_millis),
        ..Default::default()
    });
    declare_redb_idempotency_store(
        &DeclareRedbIdempotencyStoreDeps {},
        DeclareRedbIdempotencyStoreParams {},
        DeclareRedbIdempotencyStorePayload::HolderScoped(settings),
    )
    .expect("holder declaration valid")
}
