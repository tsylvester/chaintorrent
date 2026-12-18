//! Reusable `test-support` builders for service-deduplication and settlement-outcome types in [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    OutputSlotCustodyMode, SettledOutputSlotConstructorParamsOverrides, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, StageIdempotencyKey, build_fencing_token,
    build_input_fingerprint, build_observed_service_settlement, build_settled_output_slot,
    build_settlement_outcome_envelope, build_stage_idempotency_key,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    SettlementTierIdentifier, build_deployment_id, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentActionKind,
    build_caip2_chain_id, build_intent_nonce, build_voucher_nonce,
};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
use protocol_products::merkle_commitment::{
    MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use super::interface::{
    IdempotencyNamespace, IdempotencyOutcomeArmForm, IdempotencyOutcomeRecord,
    IdempotencyOutcomeRecordConstructorParams, IdempotencyOutcomeRecordForm,
    IdempotencyOutcomeRecordFormConstructorParams, MIN_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES,
    MultiUseOutputCustodyMode, ObservedSettlementOutcomeFormParams,
    ObservedSettlementOutcomeRecord, ObservedSettlementOutcomeRecordConstructorParams,
    OutcomeOutputSlotDeclaration, OutcomeOutputSlotDeclarationConstructorParams,
    ServiceDeduplicationForm, ServiceDeduplicationIdentity,
    ServiceDeduplicationIdentityConstructorParams, SingleOutputOutcomeFormParams,
    SingleUseCustodySlotForm, ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
    ValidatedDeduplicationIdentityParams, ValidatedDeduplicationProduct,
};
use super::mock::{build_idempotency_namespace, default_custody_slot_form};

/// Optional field overrides for [`build_service_deduplication_identity_constructor_params`] and [`build_service_deduplication_identity`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServiceDeduplicationIdentityConstructorParamsOverrides {
    /// Optional target [`ServiceDeduplicationForm`] selecting a matching default candidate variant.
    pub form: Option<ServiceDeduplicationForm>,
    /// Optional explicit [`ServiceDeduplicationIdentityConstructorParams`] candidate.
    pub candidate: Option<ServiceDeduplicationIdentityConstructorParams>,
}

/// Alias for [`ServiceDeduplicationIdentityConstructorParamsOverrides`].
pub type ServiceDeduplicationIdentityOverrides =
    ServiceDeduplicationIdentityConstructorParamsOverrides;

/// Builds a valid [`ServiceDeduplicationIdentityConstructorParams`].
#[must_use]
pub fn build_service_deduplication_identity_constructor_params(
    overrides: ServiceDeduplicationIdentityConstructorParamsOverrides,
) -> ServiceDeduplicationIdentityConstructorParams {
    if let Some(explicit) = overrides.candidate {
        return explicit;
    }
    let form = overrides
        .form
        .unwrap_or(ServiceDeduplicationForm::ChainIntentNonce {
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        });
    match form {
        ServiceDeduplicationForm::ChainIntentNonce { principal_form } => {
            let namespace = match principal_form {
                PrincipalIdFormDescriptor::EvmBytes20 => Caip2ChainNamespace::Eip155,
                PrincipalIdFormDescriptor::ProtocolBytes64 => Caip2ChainNamespace::ChainPq,
            };
            ServiceDeduplicationIdentityConstructorParams::ChainIntent {
                chain_id: build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
                    namespace: Some(namespace),
                    chain_id: None,
                }),
                acting_principal: build_principal_id(PrincipalIdConstructorParamsOverrides {
                    form_descriptor: Some(principal_form),
                    view: None,
                }),
                action_kind: IntentActionKind::Lock,
                intent_nonce: build_intent_nonce(Default::default()),
            }
        }
        ServiceDeduplicationForm::ClaimVoucherIdentifier => {
            ServiceDeduplicationIdentityConstructorParams::ClaimVoucher {
                chain_id: build_caip2_chain_id(Default::default()),
                verifier_key_id: [0x72_u8; BYTES64_IDENTIFIER_BYTES],
                voucher_nonce: build_voucher_nonce(Default::default()),
            }
        }
        ServiceDeduplicationForm::KeyRotationCounter {
            principal_form,
            pq_commitment_form,
            signer_scheme,
        } => ServiceDeduplicationIdentityConstructorParams::KeyRotation {
            acting_principal: build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(principal_form),
                view: None,
            }),
            pq_commitment_form,
            signer_scheme,
            replay_mode: ReplayKeyingModeIdentifier::RotationCounter,
            rotation_counter: 1_u64,
        },
        ServiceDeduplicationForm::RegistryDeploymentAllocation { minimum_tier, .. } => {
            ServiceDeduplicationIdentityConstructorParams::RegistryDeployment {
                deployment_id: build_deployment_id(Default::default()),
                entitlement_id: None,
                interval_index: None,
                minimum_tier,
            }
        }
        ServiceDeduplicationForm::MerkleArtifactRoot { commitment_scheme } => {
            ServiceDeduplicationIdentityConstructorParams::MerkleArtifact {
                artifact_root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                    scheme_id: Some(commitment_scheme),
                    bytes: None,
                }),
            }
        }
        ServiceDeduplicationForm::HostScopedLabel => {
            ServiceDeduplicationIdentityConstructorParams::HostResource {
                resource_label: "local-redb-custody-handle-01".to_owned(),
            }
        }
    }
}

/// Builds a valid [`ServiceDeduplicationIdentity`] via [`ServiceDeduplicationIdentity::try_new`].
#[must_use]
pub fn build_service_deduplication_identity(
    overrides: ServiceDeduplicationIdentityOverrides,
) -> ServiceDeduplicationIdentity {
    ServiceDeduplicationIdentity::try_new(build_service_deduplication_identity_constructor_params(
        overrides,
    ))
    .expect("built ServiceDeduplicationIdentityConstructorParams satisfy deduplication invariants")
}

/// Optional field overrides for [`build_outcome_output_slot_declaration_constructor_params`] and [`build_outcome_output_slot_declaration`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct OutcomeOutputSlotDeclarationConstructorParamsOverrides {
    /// Optional replacement `slot_index`.
    pub slot_index: Option<u16>,
    /// Optional replacement [`OutputSlotCustodyMode`].
    pub custody_mode: Option<OutputSlotCustodyMode>,
    /// Optional explicit replacement `Option<SingleUseCustodySlotForm>` (`None` aligns automatically with `custody_mode`).
    pub single_use_custody_form: Option<Option<SingleUseCustodySlotForm>>,
}

/// Alias for [`OutcomeOutputSlotDeclarationConstructorParamsOverrides`].
pub type OutcomeOutputSlotDeclarationOverrides =
    OutcomeOutputSlotDeclarationConstructorParamsOverrides;

/// Builds a valid [`OutcomeOutputSlotDeclarationConstructorParams`].
#[must_use]
pub fn build_outcome_output_slot_declaration_constructor_params(
    overrides: OutcomeOutputSlotDeclarationConstructorParamsOverrides,
) -> OutcomeOutputSlotDeclarationConstructorParams {
    let custody_mode = overrides
        .custody_mode
        .unwrap_or(OutputSlotCustodyMode::PublicMultiUse);
    let single_use_custody_form = overrides.single_use_custody_form.unwrap_or_else(|| {
        if custody_mode.is_single_use() {
            Some(default_custody_slot_form(
                custody_mode.is_encrypted_at_rest(),
            ))
        } else {
            None
        }
    });
    OutcomeOutputSlotDeclarationConstructorParams {
        slot_index: overrides.slot_index.unwrap_or(0_u16),
        custody_mode,
        single_use_custody_form,
    }
}

/// Builds a valid [`OutcomeOutputSlotDeclaration`] via [`OutcomeOutputSlotDeclaration::try_new`].
#[must_use]
pub fn build_outcome_output_slot_declaration(
    overrides: OutcomeOutputSlotDeclarationOverrides,
) -> OutcomeOutputSlotDeclaration {
    OutcomeOutputSlotDeclaration::try_new(build_outcome_output_slot_declaration_constructor_params(
        overrides,
    ))
    .expect("built OutcomeOutputSlotDeclarationConstructorParams satisfy output custody invariants")
}

/// Optional field overrides for [`build_idempotency_outcome_record_form_constructor_params`] and [`build_idempotency_outcome_record_form`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdempotencyOutcomeRecordFormConstructorParamsOverrides {
    /// Optional replacement `minimum_record_version`.
    pub minimum_record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional replacement [`IdempotencyOutcomeArmForm`].
    pub arm_form: Option<IdempotencyOutcomeArmForm>,
}

/// Alias for [`IdempotencyOutcomeRecordFormConstructorParamsOverrides`].
pub type IdempotencyOutcomeRecordFormOverrides =
    IdempotencyOutcomeRecordFormConstructorParamsOverrides;

/// Builds a valid [`IdempotencyOutcomeRecordFormConstructorParams`].
#[must_use]
pub fn build_idempotency_outcome_record_form_constructor_params(
    overrides: IdempotencyOutcomeRecordFormConstructorParamsOverrides,
) -> IdempotencyOutcomeRecordFormConstructorParams {
    IdempotencyOutcomeRecordFormConstructorParams {
        minimum_record_version: overrides
            .minimum_record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
        arm_form: overrides
            .arm_form
            .unwrap_or_else(|| IdempotencyOutcomeArmForm::OutputProducts {
                output_slots: vec![build_outcome_output_slot_declaration(Default::default())],
            }),
    }
}

/// Builds a valid [`IdempotencyOutcomeRecordForm`] via [`IdempotencyOutcomeRecordForm::try_new`].
#[must_use]
pub fn build_idempotency_outcome_record_form(
    overrides: IdempotencyOutcomeRecordFormOverrides,
) -> IdempotencyOutcomeRecordForm {
    IdempotencyOutcomeRecordForm::try_new(build_idempotency_outcome_record_form_constructor_params(
        overrides,
    ))
    .expect("built IdempotencyOutcomeRecordFormConstructorParams carry ascending output slots")
}

/// Optional field overrides for [`build_idempotency_outcome_record_constructor_params`] and [`build_idempotency_outcome_record`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdempotencyOutcomeRecordConstructorParamsOverrides {
    /// Optional replacement [`IdempotencyNamespace`].
    pub namespace: Option<IdempotencyNamespace>,
    /// Optional replacement [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`InputFingerprint`].
    pub input_fingerprint: Option<InputFingerprint>,
    /// Optional explicit `Option<ServiceDeduplicationIdentity>`.
    pub deduplication_identity: Option<Option<ServiceDeduplicationIdentity>>,
    /// Optional replacement [`SettlementOutcomeEnvelope`].
    pub envelope: Option<SettlementOutcomeEnvelope>,
    /// Optional replacement `Vec<OutcomeOutputSlotDeclaration>` (`None` aligns automatically with `envelope`).
    pub output_slot_declarations: Option<Vec<OutcomeOutputSlotDeclaration>>,
}

/// Alias for [`IdempotencyOutcomeRecordConstructorParamsOverrides`].
pub type IdempotencyOutcomeRecordOverrides = IdempotencyOutcomeRecordConstructorParamsOverrides;

/// Builds a valid [`IdempotencyOutcomeRecordConstructorParams`].
#[must_use]
pub fn build_idempotency_outcome_record_constructor_params(
    overrides: IdempotencyOutcomeRecordConstructorParamsOverrides,
) -> IdempotencyOutcomeRecordConstructorParams {
    let stage_key = overrides
        .stage_key
        .unwrap_or_else(|| build_stage_idempotency_key(Default::default()));
    let envelope = overrides.envelope.unwrap_or_else(|| {
        let default_settled_at = stage_key.issued_at_unix_millis().saturating_add(1_000);
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            settled_at_unix_millis: Some(default_settled_at),
            payload: Some(SettlementOutcomePayload::OutputProducts {
                slots: vec![build_settled_output_slot(
                    SettledOutputSlotConstructorParamsOverrides {
                        slot_index: Some(0_u16),
                        custody_mode: Some(OutputSlotCustodyMode::PublicMultiUse),
                        encoded_bytes: Some(vec![0xAB_u8; MIN_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES]),
                    },
                )],
            }),
            ..Default::default()
        })
    });
    let output_slot_declarations =
        overrides
            .output_slot_declarations
            .unwrap_or_else(|| match envelope.payload() {
                SettlementOutcomePayload::OutputProducts { slots } => slots
                    .iter()
                    .map(|slot| {
                        build_outcome_output_slot_declaration(
                            OutcomeOutputSlotDeclarationOverrides {
                                slot_index: Some(slot.slot_index()),
                                custody_mode: Some(slot.custody_mode()),
                                single_use_custody_form: None,
                            },
                        )
                    })
                    .collect(),
                SettlementOutcomePayload::ObservedSettlement(_) => Vec::new(),
            });
    IdempotencyOutcomeRecordConstructorParams {
        namespace: overrides
            .namespace
            .unwrap_or_else(|| build_idempotency_namespace(Default::default())),
        stage_key,
        input_fingerprint: overrides
            .input_fingerprint
            .unwrap_or_else(|| build_input_fingerprint(Default::default())),
        deduplication_identity: overrides.deduplication_identity.unwrap_or(None),
        envelope,
        output_slot_declarations,
    }
}

/// Builds a valid [`IdempotencyOutcomeRecord`] via [`IdempotencyOutcomeRecord::try_new`].
#[must_use]
pub fn build_idempotency_outcome_record(
    overrides: IdempotencyOutcomeRecordOverrides,
) -> IdempotencyOutcomeRecord {
    IdempotencyOutcomeRecord::try_new(build_idempotency_outcome_record_constructor_params(
        overrides,
    ))
    .expect("built IdempotencyOutcomeRecordConstructorParams satisfy outcome record invariants")
}

/// Optional field overrides for [`build_validated_deduplication_identity_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidatedDeduplicationIdentityParamsOverrides {
    /// Optional replacement [`ValidatedDeduplicationProduct`].
    pub product: Option<ValidatedDeduplicationProduct>,
}

/// Builds a valid [`ValidatedDeduplicationIdentityParams`].
#[must_use]
pub fn build_validated_deduplication_identity_params(
    overrides: ValidatedDeduplicationIdentityParamsOverrides,
) -> ValidatedDeduplicationIdentityParams {
    ValidatedDeduplicationIdentityParams {
        product: overrides.product.unwrap_or_else(|| {
            ValidatedDeduplicationProduct::RegistryDeployment {
                deployment_id: build_deployment_id(Default::default()),
                entitlement_id: None,
                interval_index: None,
                minimum_tier: SettlementTierIdentifier::Soft,
            }
        }),
    }
}

/// Optional field overrides for [`build_valid_outcome_output_slot_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ValidOutcomeOutputSlotParamsOverrides {
    /// Optional replacement `slot_index`.
    pub slot_index: Option<u16>,
    /// Optional replacement [`ValidOutcomeOutputSlotKind`].
    pub slot_kind: Option<ValidOutcomeOutputSlotKind>,
}

/// Builds a valid [`ValidOutcomeOutputSlotParams`].
#[must_use]
pub const fn build_valid_outcome_output_slot_params(
    overrides: ValidOutcomeOutputSlotParamsOverrides,
) -> ValidOutcomeOutputSlotParams {
    ValidOutcomeOutputSlotParams {
        slot_index: match overrides.slot_index {
            Some(index) => index,
            None => 0_u16,
        },
        slot_kind: match overrides.slot_kind {
            Some(kind) => kind,
            None => {
                ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical)
            }
        },
    }
}

/// Optional field overrides for [`build_observed_settlement_outcome_form_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ObservedSettlementOutcomeFormParamsOverrides {
    /// Optional replacement `minimum_record_version`.
    pub minimum_record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional explicit `Option<ObservedSettlementFactKind>`.
    pub allowed_fact_kind: Option<Option<ObservedSettlementFactKind>>,
}

/// Builds a valid [`ObservedSettlementOutcomeFormParams`].
#[must_use]
pub const fn build_observed_settlement_outcome_form_params(
    overrides: ObservedSettlementOutcomeFormParamsOverrides,
) -> ObservedSettlementOutcomeFormParams {
    ObservedSettlementOutcomeFormParams {
        minimum_record_version: match overrides.minimum_record_version {
            Some(version) => version,
            None => SettlementOutcomeRecordVersion::V1,
        },
        allowed_fact_kind: match overrides.allowed_fact_kind {
            Some(fact) => fact,
            None => None,
        },
    }
}

/// Optional field overrides for [`build_single_output_outcome_form_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SingleOutputOutcomeFormParamsOverrides {
    /// Optional replacement `minimum_record_version`.
    pub minimum_record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional replacement [`OutcomeOutputSlotDeclaration`].
    pub output_slot: Option<OutcomeOutputSlotDeclaration>,
}

/// Builds a valid [`SingleOutputOutcomeFormParams`].
#[must_use]
pub fn build_single_output_outcome_form_params(
    overrides: SingleOutputOutcomeFormParamsOverrides,
) -> SingleOutputOutcomeFormParams {
    SingleOutputOutcomeFormParams {
        minimum_record_version: overrides
            .minimum_record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
        output_slot: overrides
            .output_slot
            .unwrap_or_else(|| build_outcome_output_slot_declaration(Default::default())),
    }
}

/// Optional field overrides for [`build_observed_settlement_outcome_record_constructor_params`] and [`build_observed_settlement_outcome_record`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObservedSettlementOutcomeRecordConstructorParamsOverrides {
    /// Optional replacement [`IdempotencyNamespace`].
    pub namespace: Option<IdempotencyNamespace>,
    /// Optional replacement [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`InputFingerprint`].
    pub input_fingerprint: Option<InputFingerprint>,
    /// Optional explicit `Option<ServiceDeduplicationIdentity>`.
    pub deduplication_identity: Option<Option<ServiceDeduplicationIdentity>>,
    /// Optional replacement [`SettlementOutcomeRecordVersion`].
    pub record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional replacement [`FencingToken`].
    pub fencing_token: Option<FencingToken>,
    /// Optional replacement `settled_at_unix_millis`.
    pub settled_at_unix_millis: Option<u64>,
    /// Optional replacement [`ObservedServiceSettlement`].
    pub observed_settlement: Option<ObservedServiceSettlement>,
}

/// Alias for [`ObservedSettlementOutcomeRecordConstructorParamsOverrides`].
pub type ObservedSettlementOutcomeRecordOverrides =
    ObservedSettlementOutcomeRecordConstructorParamsOverrides;

/// Builds a valid [`ObservedSettlementOutcomeRecordConstructorParams`].
#[must_use]
pub fn build_observed_settlement_outcome_record_constructor_params(
    overrides: ObservedSettlementOutcomeRecordConstructorParamsOverrides,
) -> ObservedSettlementOutcomeRecordConstructorParams {
    let stage_key = overrides
        .stage_key
        .unwrap_or_else(|| build_stage_idempotency_key(Default::default()));
    let observed_settlement = overrides.observed_settlement.unwrap_or_else(|| {
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            observed_at_unix_millis: Some(stage_key.issued_at_unix_millis().saturating_add(500)),
            ..Default::default()
        })
    });
    let default_settled_at = stage_key
        .issued_at_unix_millis()
        .max(observed_settlement.observed_at_unix_millis())
        .saturating_add(500);
    ObservedSettlementOutcomeRecordConstructorParams {
        namespace: overrides
            .namespace
            .unwrap_or_else(|| build_idempotency_namespace(Default::default())),
        stage_key,
        input_fingerprint: overrides
            .input_fingerprint
            .unwrap_or_else(|| build_input_fingerprint(Default::default())),
        deduplication_identity: overrides.deduplication_identity.unwrap_or(None),
        record_version: overrides
            .record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
        fencing_token: overrides
            .fencing_token
            .unwrap_or_else(|| build_fencing_token(Default::default())),
        settled_at_unix_millis: overrides
            .settled_at_unix_millis
            .unwrap_or(default_settled_at),
        observed_settlement,
    }
}

/// Builds a valid [`ObservedSettlementOutcomeRecord`] via [`ObservedSettlementOutcomeRecord::try_new`].
#[must_use]
pub fn build_observed_settlement_outcome_record(
    overrides: ObservedSettlementOutcomeRecordOverrides,
) -> ObservedSettlementOutcomeRecord {
    ObservedSettlementOutcomeRecord::try_new(
        build_observed_settlement_outcome_record_constructor_params(overrides),
    )
    .expect("built ObservedSettlementOutcomeRecordConstructorParams satisfy causal bounds")
}
