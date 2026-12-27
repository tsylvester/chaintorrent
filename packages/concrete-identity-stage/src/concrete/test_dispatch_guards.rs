//! Unit tests covering `Fresh` dispatch guards: `EnvelopeKeyDisjointFromWalletKey`, `UpgradeCustodyInPlace` post-write verification failure & rollback compensation, and fail-closed `CustodyError` propagation on `PurgeRevokedDeviceLocalState` in [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, build_execution_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use chain_port::quorum_view::{ReadQuorumViewParamsOverrides, build_read_quorum_view_params};
use custody_port::call::{CustodyCallDeps, CustodyCallMember};
use custody_port::declaration::{
    CustodyIdentifier, CustodyMemberDeclarationOverrides, CustodyOperationKind, CustodyRecordKind,
    DeviceRole, build_custody_member_declaration,
};
use custody_port::error::CustodyDisposition;
use custody_port::port_substitute::{
    CustodyPortSubstituteConstructorParamsOverrides, CustodySubstituteMemberError,
    build_custody_port_substitute,
};
use identity_stage_port::declaration::{
    IdentityLocalPurgeTarget, IdentityStageFreshInput, IdentityStageInvocationEnvelope,
    IdentityStageOperationPlanParams, IdentityStagePayload, IdentityStageUnconsumedInputs,
    IdentitySubmissionMode, MIN_CUSTODY_ADAPTER_VERSION, PurgeRevokedDeviceFreshInput,
    PurgeRevokedDeviceFreshInputConstructorParams, PurgeRevokedDevicePlanParams,
    RegisterEnvelopeKeysFreshInput, RegisterEnvelopeKeysPlanParams,
    UpgradeCustodyInPlaceFreshInput, UpgradeCustodyInPlaceFreshInputConstructorParams,
    UpgradeCustodyInPlacePlanParams,
};
use identity_stage_port::error::{IdentityStageDisposition, IdentityStageRecoveryAction};
use identity_stage_port::port::IIdentityStagePort;
use protocol_products::compatibility_suite::{
    CompatibilityStatementConstructorParamsOverrides, build_compatibility_statement_product,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalIdConstructorParamsOverrides, SettlementTierIdentifier,
    build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProduct,
    EnvelopePublicKeyProductConstructorParams, EnvelopePublicKeyView, MlweEnvelopePublicKeyView,
    PopStatementFormDescriptor, PopStatementProductConstructorParamsOverrides,
    build_pop_statement_product,
};
use protocol_products::intent_and_voucher_forms::{
    EvmSignedIntentViewOverrides, SignedIntentConstructorParamsOverrides,
    SignedIntentFormDescriptor, SignedIntentView, build_evm_signed_intent_view,
    build_signed_intent_product,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, build_handshake_key_commitment,
};

use crate::error::{IdentityLifecycleError, LifecycleStageRefusal};

use super::test_env::{block_on_ready, build_real_stage_deps, make_evm_port_params};
use super::{
    AccountLifecycleConstructorParamsOverrides, AccountLifecycleDepsOverrides,
    AccountLifecycleRuntimeConfigOverrides, build_account_lifecycle_runtime_config,
    build_account_lifecycle_stage,
};

/// Covers: `IW-01@v3`, `IW-03@v3`, `IW-07@v3`, `BRANCH-INVOKE-FRESH-RECEIPT-DECODE-OR-BOUND-REFUSED`, `BRANCH-INVOKE-FRESH-REGISTER-ENVELOPE-KEYS`
/// Contract: `RegisterEnvelopeKeys` enforces `EnvelopeKeyDisjointFromWalletKey` ahead of lease acquisition, returning `ValueRefusal`, `LifecycleStageRefusal::EnvelopeKeyOverlapsWalletKey`, and intact `SignedIntent` recovery.
/// Arrange: a `RegisterEnvelopeKeys` fresh input whose `envelope_public_key.matrix_seed_b` overlaps the leading 32 bytes of `signed_intent.signer_key_commitment`.
/// Act: invoke `Fresh(RegisterEnvelopeKeys)`.
/// Assert: returns `ValueRefusal` and `FixPlanOrReceiptForm`, downcasts to exact `LifecycleStageRefusal::EnvelopeKeyOverlapsWalletKey`, and recovers the `SignedIntent` intact.
#[test]
fn register_envelope_keys_refuses_envelope_key_overlapping_wallet_key() {
    // Arrange
    let stage = build_account_lifecycle_stage(AccountLifecycleConstructorParamsOverrides {
        deps: Some(build_real_stage_deps(
            AccountLifecycleDepsOverrides::default(),
        )),
        ..AccountLifecycleConstructorParamsOverrides::default()
    });
    let shared_commitment = [0xAB_u8; BYTES64_IDENTIFIER_BYTES];
    let overlapping_intent = build_signed_intent_product(SignedIntentConstructorParamsOverrides {
        form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
        view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
            EvmSignedIntentViewOverrides {
                signer_key_commitment: Some(shared_commitment),
                ..EvmSignedIntentViewOverrides::default()
            },
        ))),
    });
    let overlapping_pk =
        EnvelopePublicKeyProduct::try_new(EnvelopePublicKeyProductConstructorParams {
            form_descriptor: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
            view: EnvelopePublicKeyView::ModuleLweCat5Recipient(MlweEnvelopePublicKeyView {
                suite_id: stage.runtime_config().resume_defaults.suite.clone(),
                matrix_seed_b: [0xAB_u8; 32_usize],
                public_vector_t_b: vec![0xCD_u8; 1_024_usize],
            }),
        })
        .unwrap_or_else(|_| unreachable!());
    let params = make_evm_port_params(IdentityStageOperationPlanParams::RegisterEnvelopeKeys(
        RegisterEnvelopeKeysPlanParams {
            envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
            credential_form: CredentialForm::C12MpCat5Asset,
            submission_mode: IdentitySubmissionMode::PaymasterSponsored,
        },
    ));
    let payload = IdentityStagePayload {
        idempotency_key: build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
        ),
        envelope: IdentityStageInvocationEnvelope::Fresh(Box::new(
            IdentityStageFreshInput::RegisterEnvelopeKeys(RegisterEnvelopeKeysFreshInput {
                principal: build_principal_id(PrincipalIdConstructorParamsOverrides::default()),
                signed_intent: overlapping_intent,
                envelope_public_key: overlapping_pk,
                pop_statement: build_pop_statement_product(
                    PopStatementProductConstructorParamsOverrides {
                        form_descriptor: Some(PopStatementFormDescriptor::MlweCat5T1ShortKeyPop),
                        view: None,
                    },
                ),
                compatibility_statement: build_compatibility_statement_product(
                    CompatibilityStatementConstructorParamsOverrides::default(),
                ),
            }),
        )),
    };

    // Act
    let err = block_on_ready(stage.invoke(params, payload)).unwrap_err();

    // Assert
    let expected_src =
        IdentityLifecycleError::LifecycleStage(LifecycleStageRefusal::EnvelopeKeyOverlapsWalletKey);
    assert_eq!(err.disposition(), IdentityStageDisposition::ValueRefusal);
    assert_eq!(
        err.recovery_action(),
        IdentityStageRecoveryAction::FixPlanOrReceiptForm
    );
    assert_eq!(
        err.downcast_member_source_ref::<IdentityLifecycleError>(),
        Some(&expected_src)
    );
    match err.into_unconsumed_inputs() {
        IdentityStageUnconsumedInputs::SignedIntent(recovered) => {
            assert_eq!(
                recovered.form_descriptor(),
                SignedIntentFormDescriptor::EvmEip712
            );
            let _receipt = recovered
                .commit(SingleUseCommitParams {
                    mode: SingleUseCommitMode::OutputEmission,
                })
                .unwrap_or_else(|_| unreachable!());
        }
        IdentityStageUnconsumedInputs::None
        | IdentityStageUnconsumedInputs::PairwisePairing { .. } => {
            panic!("expected recovered SignedIntent on EnvelopeKeyOverlapsWalletKey");
        }
    }
} // register_envelope_keys_refuses_envelope_key_overlapping_wallet_key

/// Covers: `IW-02@v3`, `IW-04@v3`, `XA-04`, `BRANCH-INVOKE-FRESH-UPGRADE-CUSTODY-IN-PLACE`
/// Contract: `UpgradeCustodyInPlace` performs post-write on-chain verification via `read_quorum_view` and returns `SettledPostEffectFailure` / `VerifyCustodyAndRollback` carrying `LifecycleStageRefusal::CustodyUpgradeVerificationFailed` on verification failure.
/// Arrange: an `AccountLifecycleStage` with `quorum_view_params: Some(...)` whose quorum read fails post-write verification against the single-endpoint substitute.
/// Act: invoke `Fresh(UpgradeCustodyInPlace)` advancing from version `1` to `2`.
/// Assert: returns `SettledPostEffectFailure`, `VerifyCustodyAndRollback`, downcast `CustodyUpgradeVerificationFailed { previous_version: 1, target_version: 2 }`, and empty unconsumed inputs.
#[test]
fn upgrade_custody_in_place_returns_settled_post_effect_failure_on_verification_mismatch() {
    // Arrange
    let stage = build_account_lifecycle_stage(AccountLifecycleConstructorParamsOverrides {
        runtime_config: Some(build_account_lifecycle_runtime_config(
            AccountLifecycleRuntimeConfigOverrides {
                quorum_view_params: Some(Some(build_read_quorum_view_params(
                    ReadQuorumViewParamsOverrides::default(),
                ))),
                ..AccountLifecycleRuntimeConfigOverrides::default()
            },
        )),
        deps: Some(build_real_stage_deps(
            AccountLifecycleDepsOverrides::default(),
        )),
        ..AccountLifecycleConstructorParamsOverrides::default()
    });
    let target_version = MIN_CUSTODY_ADAPTER_VERSION.saturating_add(1_u32);
    let params = make_evm_port_params(IdentityStageOperationPlanParams::UpgradeCustodyInPlace(
        UpgradeCustodyInPlacePlanParams {
            target_adapter_version: target_version,
            recipient_envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
            protected_secret_kinds: BTreeSet::from([SecretMaterialKind::IdentitySigningKey]),
        },
    ));
    let payload = IdentityStagePayload {
        idempotency_key: build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
        ),
        envelope: IdentityStageInvocationEnvelope::Fresh(Box::new(
            IdentityStageFreshInput::UpgradeCustodyInPlace(
                UpgradeCustodyInPlaceFreshInput::try_new(
                    UpgradeCustodyInPlaceFreshInputConstructorParams {
                        principal: build_principal_id(
                            PrincipalIdConstructorParamsOverrides::default(),
                        ),
                        previous_adapter_version: MIN_CUSTODY_ADAPTER_VERSION,
                        wrapping_key_id: [0x41_u8; BYTES64_IDENTIFIER_BYTES],
                        derivation_params_digest: [0x42_u8; BYTES64_IDENTIFIER_BYTES],
                        custody_secret: build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey {
                                    declared_byte_length: 32_usize,
                                }),
                                secret_bytes: None,
                            },
                        ),
                    },
                )
                .unwrap_or_else(|_| unreachable!()),
            ),
        )),
    };

    // Act
    let err = block_on_ready(stage.invoke(params, payload)).unwrap_err();

    // Assert
    let expected_src = IdentityLifecycleError::LifecycleStage(
        LifecycleStageRefusal::CustodyUpgradeVerificationFailed {
            previous_version: MIN_CUSTODY_ADAPTER_VERSION,
            target_version,
        },
    );
    assert_eq!(
        err.disposition(),
        IdentityStageDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        err.recovery_action(),
        IdentityStageRecoveryAction::VerifyCustodyAndRollback
    );
    assert_eq!(
        err.downcast_member_source_ref::<IdentityLifecycleError>(),
        Some(&expected_src)
    );
    assert!(err.into_unconsumed_inputs().is_empty());
} // upgrade_custody_in_place_returns_settled_post_effect_failure_on_verification_mismatch

/// Covers: `EC-04@v3`, `IW-04@v3`, `XA-04`, `BRANCH-INVOKE-FRESH-PURGE-REVOKED-DEVICE-LOCAL-STATE`
/// Contract: `PurgeRevokedDeviceLocalState` propagates `CustodyError` fail-closed unchanged via `CustodyError::into_parts` without swallowing `ValueRefusal` member errors when the custody store lacks the probed signer record.
/// Arrange: an `AccountLifecycleStage` wired with an unprovisioned `CustodyPortSubstitute` that returns `CustodySubstituteMemberError::MissingCustodiedRecord` on `ReadCustodiedMaterial(DeviceMlDsa87SignerKey)`.
/// Act: invoke `Fresh(PurgeRevokedDeviceLocalState)`.
/// Assert: returns `ValueRefusal` and `CompleteRevokedDevicePurge`, downcasts to `IdentityLifecycleError::Custody(custody_err)` with `CustodyDisposition::ValueRefusal`, `CustodyOperationKind::ReadCustodiedMaterial`, and opaque `CustodySubstituteMemberError::MissingCustodiedRecord { device_role: Root, record_kind: DeviceMlDsa87SignerKey }`, and emits empty unconsumed inputs.
#[test]
fn purge_revoked_device_propagates_custody_error_fail_closed() {
    // Arrange
    let unprovisioned_sub =
        build_custody_port_substitute(CustodyPortSubstituteConstructorParamsOverrides::default());
    let mut custody_members = BTreeMap::new();
    let _ = custody_members.insert(
        CustodyIdentifier::Keyring,
        CustodyCallMember {
            declaration: build_custody_member_declaration(
                CustodyMemberDeclarationOverrides::default(),
            ),
            port: Arc::new(unprovisioned_sub),
        },
    );
    let stage = build_account_lifecycle_stage(AccountLifecycleConstructorParamsOverrides {
        deps: Some(build_real_stage_deps(AccountLifecycleDepsOverrides {
            custody: Some(CustodyCallDeps {
                members: custody_members,
            }),
            ..AccountLifecycleDepsOverrides::default()
        })),
        ..AccountLifecycleConstructorParamsOverrides::default()
    });
    let params = make_evm_port_params(
        IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(
            PurgeRevokedDevicePlanParams {
                minimum_revocation_tier: SettlementTierIdentifier::Hard,
                max_view_age_seconds: 60_u32,
                purge_targets: BTreeSet::from([
                    IdentityLocalPurgeTarget::PersistedEnvelopes,
                    IdentityLocalPurgeTarget::RecipientEnvelopeSecrets,
                ]),
            },
        ),
    );
    let payload = IdentityStagePayload {
        idempotency_key: build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
        ),
        envelope: IdentityStageInvocationEnvelope::Fresh(Box::new(
            IdentityStageFreshInput::PurgeRevokedDeviceLocalState(
                PurgeRevokedDeviceFreshInput::try_new(
                    PurgeRevokedDeviceFreshInputConstructorParams {
                        principal: build_principal_id(
                            PrincipalIdConstructorParamsOverrides::default(),
                        ),
                        device_key_commitment: build_handshake_key_commitment(
                            HandshakeKeyCommitmentConstructorParamsOverrides::default(),
                        ),
                        revocation_tier: SettlementTierIdentifier::Hard,
                        revocation_view_age_seconds: 5_u32,
                    },
                )
                .unwrap_or_else(|_| unreachable!()),
            ),
        )),
    };

    // Act
    let err = block_on_ready(stage.invoke(params, payload)).unwrap_err();

    // Assert
    assert_eq!(err.disposition(), IdentityStageDisposition::ValueRefusal);
    assert_eq!(
        err.recovery_action(),
        IdentityStageRecoveryAction::CompleteRevokedDevicePurge
    );
    let inner = err
        .downcast_member_source_ref::<IdentityLifecycleError>()
        .expect("opaque IdentityLifecycleError source");
    let IdentityLifecycleError::Custody(custody_err) = inner else {
        panic!("expected IdentityLifecycleError::Custody, got {inner:?}");
    };
    assert_eq!(custody_err.disposition(), CustodyDisposition::ValueRefusal);
    assert_eq!(
        custody_err.operation_kind(),
        Some(CustodyOperationKind::ReadCustodiedMaterial)
    );
    assert_eq!(
        custody_err.downcast_member_source::<CustodySubstituteMemberError>(),
        Some(&CustodySubstituteMemberError::MissingCustodiedRecord {
            device_role: DeviceRole::Root,
            record_kind: CustodyRecordKind::DeviceMlDsa87SignerKey,
        })
    );
    assert!(err.into_unconsumed_inputs().is_empty());
} // purge_revoked_device_propagates_custody_error_fail_closed
