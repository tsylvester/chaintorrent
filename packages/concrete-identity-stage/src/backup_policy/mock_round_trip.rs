//! `test-support` round-trip parameter/output builders and owned [`StubRecoveryBundleUnsealer`] for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitReceipt,
    SingleUseCommitReceiptOverrides, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_commit_receipt,
};
use custody_port::declaration::{
    CustodyBlobVersion, CustodyIdentifier, CustodyKdfProfile, CustodyStagePlanParams,
    CustodyStagePlanParamsInfallibleParams, CustodyUserPresenceMode, DeviceRole,
    RoleAndFinalityScopedOperationPlan, WrappingKeyProtectionKind,
};
use hashing_port::declaration::HashingIdentifier;
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, PrincipalIdFormDescriptor};

use crate::error::{IdentityLifecycleError, RecoveryBundleRefusal};
use crate::recovery_bundle::{
    HOLDER_SEED_BYTES, PUBLISHER_DERIVATION_SEED_BYTES, RecoveryBundleProvenanceStatus,
    RecoveryBundleSecretMaterial, RecoveryBundleSecretMaterialOverrides,
    RecoveryBundleUnsealReturn, RecoveryUnlockSecret, build_recovery_bundle_secret_material,
};

use super::identifiers::BackupProfileMode;
use super::interface::{
    BackupStatus, IRecoveryBundleUnsealer, RecoveryBundleUnsealerParams,
    RecoveryBundleUnsealerPayload, RecoveryConfirmationPersistencePayload,
    RoundTripVerificationOutput, RoundTripVerificationParams,
};
use super::mock::{
    DEFAULT_EVM_PRINCIPAL_BYTES, DEFAULT_PQ_ANCHOR_COMMITMENT, DEFAULT_VERIFIED_AT_UTC_SECS,
    RecoveryConfirmationPersistencePayloadOverrides,
    build_recovery_confirmation_persistence_payload,
};

const DEFAULT_HOLDER_SEED_BYTES: [u8; HOLDER_SEED_BYTES] = [0x41_u8; HOLDER_SEED_BYTES];

fn default_root_read_custody_plan_params() -> CustodyStagePlanParams {
    CustodyStagePlanParams::new(CustodyStagePlanParamsInfallibleParams {
        operation_plan: RoleAndFinalityScopedOperationPlan::ReadOnly {
            device_role: DeviceRole::Root,
        },
        expected_blob_version: CustodyBlobVersion::V1,
        wrapping_key_protection: WrappingKeyProtectionKind::OsNativeKeystore,
        kdf_profile: CustodyKdfProfile::Kmac256Sp800_185,
        user_presence_mode: CustodyUserPresenceMode::InteractiveDaemonConfirmation,
        admits_crash_repetition: false,
    })
}

fn default_presence_confirmation_nonce() -> SingleUseWrapper {
    build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: 32_usize,
        }),
        material: Some(SingleUseMaterial::Public(vec![0x77_u8; 32_usize])),
    })
}

fn default_unlock_secret() -> RecoveryUnlockSecret {
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: 32_usize,
        }),
        secret_bytes: Some(vec![0x66_u8; 32_usize]),
    });
    RecoveryUnlockSecret::RecoveryKey256(secret)
}

/// Optional field overrides for [`build_round_trip_verification_params`].
#[derive(Default)]
pub struct RoundTripVerificationParamsOverrides<'a> {
    /// Optional replacement profile mode.
    pub profile_mode: Option<BackupProfileMode>,
    /// Optional replacement device role.
    pub device_role: Option<DeviceRole>,
    /// Optional replacement custody identifier.
    pub custody_identifier: Option<CustodyIdentifier>,
    /// Optional replacement custody stage plan params.
    pub custody_plan_params: Option<CustodyStagePlanParams>,
    /// Optional replacement hashing identifier.
    pub hashing_identifier: Option<HashingIdentifier>,
    /// Optional replacement execution stage idempotency key.
    pub execution_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement active principal form.
    pub active_principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement active principal bytes.
    pub active_principal_bytes: Option<&'a [u8]>,
    /// Optional replacement active PQ-anchor commitment.
    pub active_pq_anchor_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement active publisher derivation seed flag.
    pub has_active_publisher_derivation_seed: Option<bool>,
    /// Optional replacement re-read `.ctrecovery.json` bytes.
    pub re_read_bundle_json_bytes: Option<&'a [u8]>,
    /// Optional replacement freshly entered unlock secret.
    pub freshly_entered_unlock_secret: Option<RecoveryUnlockSecret>,
    /// Optional replacement `XA-02` presence confirmation nonce wrapper.
    pub presence_confirmation_nonce: Option<SingleUseWrapper>,
    /// Optional replacement verified-at UTC timestamp in seconds.
    pub verified_at_utc_secs: Option<u64>,
}

/// Builds a valid [`RoundTripVerificationParams`] fixture.
#[must_use]
pub fn build_round_trip_verification_params<'a>(
    overrides: RoundTripVerificationParamsOverrides<'a>,
) -> RoundTripVerificationParams<'a> {
    RoundTripVerificationParams {
        profile_mode: overrides
            .profile_mode
            .unwrap_or(BackupProfileMode::FullNetworked),
        device_role: overrides.device_role.unwrap_or(DeviceRole::Root),
        custody_identifier: overrides
            .custody_identifier
            .unwrap_or(CustodyIdentifier::Keyring),
        custody_plan_params: overrides
            .custody_plan_params
            .unwrap_or_else(default_root_read_custody_plan_params),
        hashing_identifier: overrides
            .hashing_identifier
            .unwrap_or(HashingIdentifier::CtMerkle),
        execution_key: overrides.execution_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        active_principal_form: overrides
            .active_principal_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        active_principal_bytes: overrides
            .active_principal_bytes
            .unwrap_or(&DEFAULT_EVM_PRINCIPAL_BYTES),
        active_pq_anchor_commitment: overrides
            .active_pq_anchor_commitment
            .unwrap_or(DEFAULT_PQ_ANCHOR_COMMITMENT),
        has_active_publisher_derivation_seed: overrides
            .has_active_publisher_derivation_seed
            .unwrap_or(false),
        re_read_bundle_json_bytes: overrides.re_read_bundle_json_bytes.unwrap_or(b"{}"),
        freshly_entered_unlock_secret: overrides
            .freshly_entered_unlock_secret
            .unwrap_or_else(default_unlock_secret),
        presence_confirmation_nonce: overrides
            .presence_confirmation_nonce
            .unwrap_or_else(default_presence_confirmation_nonce),
        verified_at_utc_secs: overrides
            .verified_at_utc_secs
            .unwrap_or(DEFAULT_VERIFIED_AT_UTC_SECS),
    }
}

/// Optional field overrides for [`build_round_trip_verification_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoundTripVerificationOutputOverrides {
    /// Optional replacement backup status.
    pub status: Option<BackupStatus>,
    /// Optional replacement persistence payload.
    pub persistence_payload: Option<RecoveryConfirmationPersistencePayload>,
    /// Optional replacement `XA-02` presence commit receipt.
    pub presence_commit_receipt: Option<SingleUseCommitReceipt>,
    /// Optional replacement pre-KDF provenance status.
    pub provenance_status: Option<RecoveryBundleProvenanceStatus>,
}

/// Builds a valid [`RoundTripVerificationOutput`] fixture.
#[must_use]
pub fn build_round_trip_verification_output(
    overrides: RoundTripVerificationOutputOverrides,
) -> RoundTripVerificationOutput {
    RoundTripVerificationOutput {
        status: overrides.status.unwrap_or(BackupStatus::Verified),
        persistence_payload: overrides.persistence_payload.unwrap_or_else(|| {
            build_recovery_confirmation_persistence_payload(
                RecoveryConfirmationPersistencePayloadOverrides::default(),
            )
        }),
        presence_commit_receipt: overrides.presence_commit_receipt.unwrap_or_else(|| {
            build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                    declared_byte_length: 32_usize,
                }),
                commit_mode: Some(SingleUseCommitMode::OutputEmission),
            })
        }),
        provenance_status: overrides
            .provenance_status
            .unwrap_or(RecoveryBundleProvenanceStatus::Absent),
    }
}

type UnsealStubHandler = Box<
    dyn Fn(
            RecoveryBundleUnsealerParams,
            RecoveryBundleUnsealerPayload<'_>,
        ) -> RecoveryBundleUnsealReturn
        + Send
        + Sync,
>;

/// Owned deterministic test stub implementing [`IRecoveryBundleUnsealer`] without mocking any imported symbol.
pub struct StubRecoveryBundleUnsealer {
    handler: UnsealStubHandler,
}

impl StubRecoveryBundleUnsealer {
    /// Wraps a custom deterministic unseal callback.
    #[must_use]
    pub fn new<F>(handler: F) -> Self
    where
        F: Fn(
                RecoveryBundleUnsealerParams,
                RecoveryBundleUnsealerPayload<'_>,
            ) -> RecoveryBundleUnsealReturn
            + Send
            + Sync
            + 'static,
    {
        Self {
            handler: Box::new(handler),
        }
    }

    /// Constructs a stub returning validated [`RecoveryBundleSecretMaterial`] carrying `holder_seed` and optional `publisher_derivation_seed`.
    #[must_use]
    pub fn returning_seeds(
        holder_seed: [u8; HOLDER_SEED_BYTES],
        publisher_derivation_seed: Option<[u8; PUBLISHER_DERIVATION_SEED_BYTES]>,
    ) -> Self {
        Self::new(move |_params, _payload| {
            let holder = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                    declared_byte_length: HOLDER_SEED_BYTES,
                }),
                secret_bytes: Some(holder_seed.to_vec()),
            });
            let publisher = publisher_derivation_seed.map(|bytes| {
                build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::PublisherDerivationSeed {
                        declared_byte_length: PUBLISHER_DERIVATION_SEED_BYTES,
                    }),
                    secret_bytes: Some(bytes.to_vec()),
                })
            });
            Ok(RecoveryBundleSecretMaterial {
                holder_seed: holder,
                publisher_derivation_seed: publisher,
            })
        })
    }

    /// Constructs a stub failing deterministically with `IdentityLifecycleError::RecoveryBundle(refusal)`.
    #[must_use]
    pub fn failing_with_recovery_bundle_refusal(refusal: RecoveryBundleRefusal) -> Self {
        Self::new(move |_params, _payload| {
            Err(IdentityLifecycleError::RecoveryBundle(refusal.clone()))
        })
    }
}

impl Default for StubRecoveryBundleUnsealer {
    fn default() -> Self {
        Self::new(|_params, _payload| {
            Ok(build_recovery_bundle_secret_material(
                RecoveryBundleSecretMaterialOverrides {
                    holder_seed: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                                declared_byte_length: HOLDER_SEED_BYTES,
                            }),
                            secret_bytes: Some(DEFAULT_HOLDER_SEED_BYTES.to_vec()),
                        },
                    )),
                    publisher_derivation_seed: None,
                },
            ))
        })
    }
}

impl IRecoveryBundleUnsealer for StubRecoveryBundleUnsealer {
    fn unseal(
        &self,
        params: RecoveryBundleUnsealerParams,
        payload: RecoveryBundleUnsealerPayload<'_>,
    ) -> RecoveryBundleUnsealReturn {
        (self.handler)(params, payload)
    }
}
