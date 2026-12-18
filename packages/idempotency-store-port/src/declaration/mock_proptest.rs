//! Multi-sample seeded `proptest` form and record strategies (`arb_*`) covering every closed variant, boundary extreme, and interior range in [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::{
    InputFingerprintConstructorParams, MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigest, MAX_SECRET_BYTE_LENGTH, MIN_SECRET_BYTE_LENGTH,
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH, PublicSingleUseMaterialKind,
    SingleUseFormDescriptor,
};
use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use proptest::sample;
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{PqKeyCommitmentFormDescriptor, SignatureSchemeId};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::interface::{
    CustodyStorageEnvelope, EncryptedCustodySlotRecord,
    EncryptedCustodySlotRecordConstructorParams, IdempotencyNamespace,
    IdempotencyNamespaceConstructorParams, InputFingerprintRecord,
    InputFingerprintRecordConstructorParams, InputFingerprintSlot,
    InputFingerprintSlotConstructorParams, InputFingerprintSlotForm, LeaseDurationBounds,
    LeaseDurationBoundsConstructorParams, MAX_INPUT_FINGERPRINT_SLOTS, MAX_LEASE_DURATION_MILLIS,
    MAX_NAMESPACE_BYTE_LENGTH, MAX_RETENTION_DURATION_MILLIS,
    MIN_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES, MIN_LEASE_DURATION_MILLIS, MIN_NAMESPACE_BYTE_LENGTH,
    MIN_RETENTION_DURATION_MILLIS, RetentionAndLeasePolicy,
    RetentionAndLeasePolicyConstructorParams, RetentionBounds, RetentionBoundsConstructorParams,
    ServiceDeduplicationForm, SingleUseCustodySlotForm,
};
pub use super::mock_proptest_keys_and_leases::{
    arb_in_flight_saga_lease, arb_in_flight_stage_lease, arb_lapsed_saga_lease,
    arb_lapsed_stage_lease, arb_namespaced_record_key, arb_namespaced_saga_run_key,
    arb_namespaced_stage_key, arb_non_current_fencing_witness, arb_stage_payload_mismatch_witness,
};
pub use super::mock_proptest_records::{
    arb_idempotency_outcome_record, arb_idempotency_outcome_record_form,
    arb_observed_settlement_outcome_record, arb_outcome_output_slot_declaration,
    arb_service_deduplication_identity,
};
pub use super::mock_proptest_saga_and_forms::{
    arb_idempotency_store_declaration, arb_idempotency_store_input_form,
    arb_idempotency_store_output_form, arb_idempotency_store_plan_params,
    arb_saga_run_progress_record, arb_saga_stage_progress_entry,
};

const NAMESPACE_EDGE_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
const NAMESPACE_SEPARATOR_ALPHABET: &[u8] = b"_.-";

pub(super) fn arb_non_zero_keyed_digest() -> BoxedStrategy<KeyedDigest> {
    let mut low = [0_u8; KEYED_DIGEST_BYTE_LENGTH];
    low[KEYED_DIGEST_BYTE_LENGTH - 1] = 1_u8;
    let max = [u8::MAX; KEYED_DIGEST_BYTE_LENGTH];
    let interior = (
        0_usize..KEYED_DIGEST_BYTE_LENGTH,
        1_u8..=u8::MAX,
        collection::vec(any::<u8>(), KEYED_DIGEST_BYTE_LENGTH),
    )
        .prop_map(|(idx, nz, raw)| {
            let mut bytes = [0_u8; KEYED_DIGEST_BYTE_LENGTH];
            bytes.copy_from_slice(&raw);
            bytes[idx] = nz;
            bytes
        });
    prop_oneof![Just(low), Just(max), interior]
        .prop_map(|bytes| KeyedDigest { bytes })
        .boxed()
}

fn secret_form_for_kind(
    kind: SecretMaterialKind,
    declared_byte_length: usize,
) -> SecretFormDescriptor {
    match kind {
        SecretMaterialKind::IdentitySigningKey => SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length,
        },
        SecretMaterialKind::PostQuantumAnchorKey => SecretFormDescriptor::PostQuantumAnchorKey {
            declared_byte_length,
        },
        SecretMaterialKind::RecipientEnvelopeSecret => {
            SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length,
            }
        }
        SecretMaterialKind::IssuanceSecret => SecretFormDescriptor::IssuanceSecret {
            declared_byte_length,
        },
        SecretMaterialKind::HolderSeed => SecretFormDescriptor::HolderSeed {
            declared_byte_length,
        },
        SecretMaterialKind::PublisherDerivationSeed => {
            SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length,
            }
        }
        SecretMaterialKind::WrappingKey => SecretFormDescriptor::WrappingKey {
            declared_byte_length,
        },
        SecretMaterialKind::DecryptedCredential => SecretFormDescriptor::DecryptedCredential {
            declared_byte_length,
        },
        SecretMaterialKind::PieceGroupKey => SecretFormDescriptor::PieceGroupKey {
            declared_byte_length,
        },
        SecretMaterialKind::VerificationSecret => SecretFormDescriptor::VerificationSecret {
            declared_byte_length,
        },
        SecretMaterialKind::CipherState => SecretFormDescriptor::CipherState {
            declared_byte_length,
        },
        SecretMaterialKind::EphemeralPairingSecret => {
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length,
            }
        }
        SecretMaterialKind::TrapdoorSetupIntermediate => {
            SecretFormDescriptor::TrapdoorSetupIntermediate {
                declared_byte_length,
            }
        }
        SecretMaterialKind::ProtocolWitness => SecretFormDescriptor::ProtocolWitness {
            declared_byte_length,
        },
        SecretMaterialKind::DerivedKeyMaterial => SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length,
        },
        SecretMaterialKind::EntropyDraw => SecretFormDescriptor::EntropyDraw {
            declared_byte_length,
        },
    }
}

/// Multi-sample seeded `proptest` strategy for [`IdempotencyNamespace`].
pub fn arb_idempotency_namespace() -> BoxedStrategy<IdempotencyNamespace> {
    let min_one = Just("a".repeat(MIN_NAMESPACE_BYTE_LENGTH));
    let max_full = Just("z9".repeat(MAX_NAMESPACE_BYTE_LENGTH / 2));
    let segmented = Just("surface.holder_01.stage-commit-v1".to_owned());
    let interior = (
        collection::vec(
            collection::vec(0_usize..NAMESPACE_EDGE_ALPHABET.len(), 1..=12),
            1..=4,
        ),
        collection::vec(0_usize..NAMESPACE_SEPARATOR_ALPHABET.len(), 0..=3),
    )
        .prop_map(|(segments, seps)| {
            let mut out = Vec::new();
            for (idx, seg) in segments.iter().enumerate() {
                if idx > 0 {
                    let sep = NAMESPACE_SEPARATOR_ALPHABET[seps.get(idx - 1).copied().unwrap_or(0)];
                    if out.len() + 1 + seg.len() <= MAX_NAMESPACE_BYTE_LENGTH {
                        out.push(sep);
                    } else {
                        break;
                    }
                }
                for &ch_idx in seg {
                    if out.len() < MAX_NAMESPACE_BYTE_LENGTH {
                        out.push(NAMESPACE_EDGE_ALPHABET[ch_idx]);
                    }
                }
            }
            if out.last().is_some_and(|b| matches!(b, b'_' | b'.' | b'-')) {
                out.pop();
            }
            if out.is_empty() {
                out.push(b'a');
            }
            String::from_utf8(out).expect("ASCII namespace alphabet forms valid UTF-8")
        });
    prop_oneof![min_one, max_full, segmented, interior]
        .prop_map(|namespace| {
            IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams { namespace })
                .expect("generated namespace satisfies canonical syntax and length bounds")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` strategy for [`LeaseDurationBounds`].
pub fn arb_lease_duration_bounds() -> BoxedStrategy<LeaseDurationBounds> {
    let narrow_floor = Just((MIN_LEASE_DURATION_MILLIS, MIN_LEASE_DURATION_MILLIS));
    let full_window = Just((MIN_LEASE_DURATION_MILLIS, MAX_LEASE_DURATION_MILLIS));
    let narrow_ceiling = Just((MAX_LEASE_DURATION_MILLIS, MAX_LEASE_DURATION_MILLIS));
    let interior = (
        MIN_LEASE_DURATION_MILLIS..=MAX_LEASE_DURATION_MILLIS,
        MIN_LEASE_DURATION_MILLIS..=MAX_LEASE_DURATION_MILLIS,
    )
        .prop_map(|(a, b)| (a.min(b), a.max(b)));
    prop_oneof![narrow_floor, full_window, narrow_ceiling, interior]
        .prop_map(|(min_millis, max_millis)| {
            LeaseDurationBounds::try_new(LeaseDurationBoundsConstructorParams {
                min_millis,
                max_millis,
            })
            .expect("ordered lease duration bounds satisfy global ceilings")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` strategy for [`RetentionBounds`].
pub fn arb_retention_bounds() -> BoxedStrategy<RetentionBounds> {
    let narrow_floor = Just((MIN_RETENTION_DURATION_MILLIS, MIN_RETENTION_DURATION_MILLIS));
    let full_window = Just((MIN_RETENTION_DURATION_MILLIS, MAX_RETENTION_DURATION_MILLIS));
    let narrow_ceiling = Just((MAX_RETENTION_DURATION_MILLIS, MAX_RETENTION_DURATION_MILLIS));
    let interior = (
        MIN_RETENTION_DURATION_MILLIS..=MAX_RETENTION_DURATION_MILLIS,
        MIN_RETENTION_DURATION_MILLIS..=MAX_RETENTION_DURATION_MILLIS,
    )
        .prop_map(|(a, b)| (a.min(b), a.max(b)));
    prop_oneof![narrow_floor, full_window, narrow_ceiling, interior]
        .prop_map(|(min_millis, max_millis)| {
            RetentionBounds::try_new(RetentionBoundsConstructorParams {
                min_millis,
                max_millis,
            })
            .expect("ordered retention bounds satisfy global ceilings")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` strategy for [`RetentionAndLeasePolicy`].
pub fn arb_retention_and_lease_policy() -> BoxedStrategy<RetentionAndLeasePolicy> {
    let min_extreme = Just((MIN_LEASE_DURATION_MILLIS, MIN_RETENTION_DURATION_MILLIS));
    let equal_extreme = Just((MAX_LEASE_DURATION_MILLIS, MAX_LEASE_DURATION_MILLIS));
    let max_extreme = Just((MAX_LEASE_DURATION_MILLIS, MAX_RETENTION_DURATION_MILLIS));
    let interior = (MIN_LEASE_DURATION_MILLIS..=MAX_LEASE_DURATION_MILLIS).prop_flat_map(|lease| {
        let floor = lease.max(MIN_RETENTION_DURATION_MILLIS);
        (Just(lease), floor..=MAX_RETENTION_DURATION_MILLIS)
    });
    prop_oneof![min_extreme, equal_extreme, max_extreme, interior]
        .prop_map(|(lease_duration_millis, retention_duration_millis)| {
            RetentionAndLeasePolicy::try_new(RetentionAndLeasePolicyConstructorParams {
                lease_duration_millis,
                retention_duration_millis,
            })
            .expect("generated timing pair satisfies global ceilings and retention >= lease")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` strategy for [`InputFingerprintSlotForm`].
pub fn arb_input_fingerprint_slot_form() -> BoxedStrategy<InputFingerprintSlotForm> {
    let public_arm = prop_oneof![
        Just(1_usize),
        Just(MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH),
        2_usize..=MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH,
    ]
    .prop_map(
        |declared_max_encoded_bytes| InputFingerprintSlotForm::PublicProductEncoding {
            declared_max_encoded_bytes,
        },
    );
    let secret_len = prop_oneof![
        Just(MIN_SECRET_BYTE_LENGTH),
        Just(MAX_SECRET_BYTE_LENGTH),
        1_usize..=4_096_usize,
    ];
    let secret_arm =
        (sample::select(SecretMaterialKind::ALL.to_vec()), secret_len).prop_map(|(kind, len)| {
            InputFingerprintSlotForm::SecretWrapperDigest {
                secret_form: secret_form_for_kind(kind, len),
            }
        });
    let single_use_len = prop_oneof![
        Just(MIN_SINGLE_USE_BYTE_LENGTH),
        Just(MAX_SINGLE_USE_BYTE_LENGTH),
        1_usize..=4_096_usize,
    ];
    let single_use_secret_arm = (
        0_u8..3_u8,
        sample::select(SecretMaterialKind::ALL.to_vec()),
        single_use_len.clone(),
    )
        .prop_map(|(scope_sel, kind, len)| {
            let secret_form = secret_form_for_kind(kind, len);
            let single_use_form = match scope_sel {
                0 => SingleUseFormDescriptor::Unscoped { secret_form },
                1 => SingleUseFormDescriptor::AssetScoped { secret_form },
                _ => SingleUseFormDescriptor::EntitlementScoped { secret_form },
            };
            InputFingerprintSlotForm::SingleUseWrapperDigest { single_use_form }
        });
    let single_use_public_arm = (
        sample::select(PublicSingleUseMaterialKind::ALL.to_vec()),
        single_use_len,
    )
        .prop_map(|(material_kind, declared_byte_length)| {
            InputFingerprintSlotForm::SingleUseWrapperDigest {
                single_use_form: SingleUseFormDescriptor::PublicUnscoped {
                    material_kind,
                    declared_byte_length,
                },
            }
        });
    prop_oneof![
        public_arm,
        secret_arm,
        single_use_secret_arm,
        single_use_public_arm,
    ]
    .boxed()
}

/// Multi-sample seeded `proptest` strategy for [`InputFingerprintRecord`].
pub fn arb_input_fingerprint_record() -> BoxedStrategy<InputFingerprintRecord> {
    let slot_count = prop_oneof![
        Just(1_usize),
        Just(MAX_INPUT_FINGERPRINT_SLOTS),
        2_usize..MAX_INPUT_FINGERPRINT_SLOTS,
    ];
    (
        arb_non_zero_keyed_digest(),
        slot_count.prop_flat_map(|count| {
            collection::vec(
                (
                    arb_input_fingerprint_slot_form(),
                    arb_non_zero_keyed_digest(),
                    1_u16..=8_u16,
                ),
                count,
            )
        }),
    )
        .prop_map(|(composite_digest, raw_slots)| {
            let composite_fingerprint =
                boundary_wrappers::idempotency_primitives::InputFingerprint::try_new(
                    InputFingerprintConstructorParams {
                        digest: composite_digest,
                    },
                )
                .expect("non-zero KeyedDigest constructs InputFingerprint");
            let mut next_index = 0_u16;
            let mut slots = Vec::with_capacity(raw_slots.len());
            for (idx, (slot_form, slot_digest, step)) in raw_slots.into_iter().enumerate() {
                if idx > 0 {
                    next_index = next_index.saturating_add(step);
                }
                slots.push(
                    InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
                        slot_index: next_index,
                        slot_form,
                        slot_digest,
                    })
                    .expect("generated InputFingerprintSlot satisfies bounds and non-zero digest"),
                );
            }
            InputFingerprintRecord::try_new(InputFingerprintRecordConstructorParams {
                composite_fingerprint,
                slots,
            })
            .expect("generated strictly ascending non-empty slots construct InputFingerprintRecord")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` strategy for custody-eligible [`SingleUseCustodySlotForm`].
pub fn arb_single_use_custody_slot_form() -> BoxedStrategy<SingleUseCustodySlotForm> {
    let protected_kinds: Vec<SecretMaterialKind> = SecretMaterialKind::ALL
        .into_iter()
        .filter(|kind| kind.custody_class() == SecretCustodyClass::CustodyProtected)
        .collect();
    let byte_len = prop_oneof![
        Just(MIN_SINGLE_USE_BYTE_LENGTH),
        Just(MAX_SINGLE_USE_BYTE_LENGTH),
        1_usize..=4_096_usize,
    ];
    let raw_secret = (
        0_u8..3_u8,
        sample::select(protected_kinds),
        byte_len.clone(),
    )
        .prop_map(|(scope_sel, kind, len)| {
            let secret_form = secret_form_for_kind(kind, len);
            let single_use_form = match scope_sel {
                0 => SingleUseFormDescriptor::Unscoped { secret_form },
                1 => SingleUseFormDescriptor::AssetScoped { secret_form },
                _ => SingleUseFormDescriptor::EntitlementScoped { secret_form },
            };
            SingleUseCustodySlotForm::RawWrapper(single_use_form)
        });
    let raw_public = (
        sample::select(PublicSingleUseMaterialKind::ALL.to_vec()),
        byte_len,
    )
        .prop_map(|(material_kind, declared_byte_length)| {
            SingleUseCustodySlotForm::RawWrapper(SingleUseFormDescriptor::PublicUnscoped {
                material_kind,
                declared_byte_length,
            })
        });
    let deployment_arm = sample::select(DeploymentIdFormDescriptor::ALL.to_vec())
        .prop_map(SingleUseCustodySlotForm::DeploymentAllocation);
    let issuance_arm = sample::select(IssuanceSecretFormDescriptor::ALL.to_vec())
        .prop_map(SingleUseCustodySlotForm::IssuanceSecret);
    let intent_arm = sample::select(SignedIntentFormDescriptor::ALL.to_vec())
        .prop_map(SingleUseCustodySlotForm::SignedIntent);
    let voucher_arm = sample::select(ClaimVoucherFormDescriptor::ALL.to_vec())
        .prop_map(SingleUseCustodySlotForm::ClaimVoucher);
    prop_oneof![
        raw_secret,
        raw_public,
        deployment_arm,
        issuance_arm,
        intent_arm,
        voucher_arm,
    ]
    .boxed()
}

/// Multi-sample seeded `proptest` strategy for [`EncryptedCustodySlotRecord`].
pub fn arb_encrypted_custody_slot_record() -> BoxedStrategy<EncryptedCustodySlotRecord> {
    let ct_len = prop_oneof![
        Just(MIN_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES),
        Just(32_usize),
        MIN_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES..=512_usize,
    ];
    let pub_len = prop_oneof![
        Just(MIN_SINGLE_USE_BYTE_LENGTH),
        Just(32_usize),
        MIN_SINGLE_USE_BYTE_LENGTH..=512_usize,
    ];
    (
        any::<u16>(),
        arb_single_use_custody_slot_form(),
        arb_non_zero_keyed_digest(),
        ct_len,
        pub_len,
        1_u8..=u8::MAX,
    )
        .prop_map(
            |(slot_index, slot_form, payload_digest, ct_bytes_len, pub_bytes_len, fill)| {
                let storage_envelope = if slot_form.requires_at_rest_encryption() {
                    CustodyStorageEnvelope::AtRestEncryptedCiphertext {
                        ciphertext_bytes: vec![fill; ct_bytes_len],
                    }
                } else {
                    CustodyStorageEnvelope::CanonicalPublicBytes {
                        encoded_bytes: vec![fill; pub_bytes_len],
                    }
                };
                EncryptedCustodySlotRecord::try_new(EncryptedCustodySlotRecordConstructorParams {
                    slot_index,
                    slot_form,
                    payload_digest,
                    storage_envelope,
                })
                .expect("generated custody record satisfies digest, encryption, and length bounds")
            },
        )
        .boxed()
}

/// Multi-sample seeded `proptest` strategy for authoritative [`ServiceDeduplicationForm`].
pub fn arb_service_deduplication_form() -> BoxedStrategy<ServiceDeduplicationForm> {
    let intent_arm = sample::select(PrincipalIdFormDescriptor::ALL.to_vec())
        .prop_map(|principal_form| ServiceDeduplicationForm::ChainIntentNonce { principal_form });
    let voucher_arm = Just(ServiceDeduplicationForm::ClaimVoucherIdentifier);
    let rotation_arm = (
        sample::select(PrincipalIdFormDescriptor::ALL.to_vec()),
        sample::select(PqKeyCommitmentFormDescriptor::ALL.to_vec()),
    )
        .prop_map(|(principal_form, pq_commitment_form)| {
            ServiceDeduplicationForm::KeyRotationCounter {
                principal_form,
                pq_commitment_form,
                signer_scheme: SignatureSchemeId::MlDsa87,
            }
        });
    let registry_arm = (
        sample::select(DeploymentIdFormDescriptor::ALL.to_vec()),
        sample::select(SettlementTierIdentifier::ALL.to_vec()),
    )
        .prop_map(|(deployment_id_form, minimum_tier)| {
            ServiceDeduplicationForm::RegistryDeploymentAllocation {
                deployment_id_form,
                minimum_tier,
            }
        });
    let merkle_arm =
        sample::select(CommitmentSchemeId::ALL.to_vec()).prop_map(|commitment_scheme| {
            ServiceDeduplicationForm::MerkleArtifactRoot { commitment_scheme }
        });
    let host_arm = Just(ServiceDeduplicationForm::HostScopedLabel);
    prop_oneof![
        intent_arm,
        voucher_arm,
        rotation_arm,
        registry_arm,
        merkle_arm,
        host_arm,
    ]
    .boxed()
}
