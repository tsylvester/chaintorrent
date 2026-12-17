//! Coherent custody-slot, outcome-form, and deduplication-form `proptest` helper strategies for [`super::mock_proptest`].

use boundary_wrappers::idempotency_primitives::{
    MAX_SETTLED_OUTPUT_SLOTS, ObservedSettlementFactKind, OutputSlotCustodyMode,
    SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH, PublicSingleUseMaterialKind,
    SingleUseFormDescriptor,
};
use proptest::collection;
use proptest::option;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use proptest::sample;
use protocol_products::credential_forms::{IdentityScope, IssuanceSecretFormDescriptor};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{PqKeyCommitmentFormDescriptor, SignatureSchemeId};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    IdempotencyOutcomeArmForm, IdempotencyOutcomeRecordForm, IdempotencyOutcomeRecordFormOverrides,
    OutcomeOutputSlotDeclarationOverrides, ServiceDeduplicationForm, SingleUseCustodySlotForm,
    build_idempotency_outcome_record_form, build_outcome_output_slot_declaration,
};

fn protected_secret_form(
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
        SecretMaterialKind::WrappingKey
        | SecretMaterialKind::DecryptedCredential
        | SecretMaterialKind::PieceGroupKey
        | SecretMaterialKind::VerificationSecret
        | SecretMaterialKind::CipherState
        | SecretMaterialKind::EphemeralPairingSecret
        | SecretMaterialKind::TrapdoorSetupIntermediate
        | SecretMaterialKind::ProtocolWitness
        | SecretMaterialKind::DerivedKeyMaterial
        | SecretMaterialKind::EntropyDraw => SecretFormDescriptor::WrappingKey {
            declared_byte_length,
        },
    }
}

pub(super) fn arb_coherent_custody_slot_form(
    principal_form: PrincipalIdFormDescriptor,
    maybe_scope: Option<IdentityScope>,
) -> BoxedStrategy<SingleUseCustodySlotForm> {
    let protected_kinds: Vec<SecretMaterialKind> = SecretMaterialKind::ALL
        .into_iter()
        .filter(|kind| kind.custody_class() == SecretCustodyClass::CustodyProtected)
        .collect();
    let byte_len = prop_oneof![
        Just(MIN_SINGLE_USE_BYTE_LENGTH),
        Just(MAX_SINGLE_USE_BYTE_LENGTH),
        2_usize..=4_096_usize,
    ];
    let raw_secret = (
        any::<bool>(),
        sample::select(protected_kinds),
        byte_len.clone(),
    )
        .prop_map(move |(use_scoped, kind, len)| {
            let secret_form = protected_secret_form(kind, len);
            let single_use_form = match (use_scoped, maybe_scope) {
                (false, _) => SingleUseFormDescriptor::Unscoped { secret_form },
                (true, Some(IdentityScope::Asset) | None) => {
                    SingleUseFormDescriptor::AssetScoped { secret_form }
                }
                (true, Some(IdentityScope::Entitlement)) => {
                    SingleUseFormDescriptor::EntitlementScoped { secret_form }
                }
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
    let issuance_choices: Vec<IssuanceSecretFormDescriptor> = IssuanceSecretFormDescriptor::ALL
        .into_iter()
        .filter(|form| maybe_scope.is_none_or(|scope| form.identity_scope() == scope))
        .collect();
    let issuance_arm =
        sample::select(issuance_choices).prop_map(SingleUseCustodySlotForm::IssuanceSecret);
    let intent_form = match principal_form {
        PrincipalIdFormDescriptor::EvmBytes20 => SignedIntentFormDescriptor::EvmEip712,
        PrincipalIdFormDescriptor::ProtocolBytes64 => SignedIntentFormDescriptor::PqNativeMlDsa87,
    };
    let voucher_form = match principal_form {
        PrincipalIdFormDescriptor::EvmBytes20 => ClaimVoucherFormDescriptor::BaseDualSigned,
        PrincipalIdFormDescriptor::ProtocolBytes64 => ClaimVoucherFormDescriptor::PqPureMlDsa87,
    };
    prop_oneof![
        raw_secret,
        raw_public,
        deployment_arm,
        issuance_arm,
        Just(SingleUseCustodySlotForm::SignedIntent(intent_form)),
        Just(SingleUseCustodySlotForm::ClaimVoucher(voucher_form)),
    ]
    .boxed()
}

pub(super) fn arb_coherent_outcome_form(
    principal_form: PrincipalIdFormDescriptor,
    maybe_scope: Option<IdentityScope>,
) -> BoxedStrategy<IdempotencyOutcomeRecordForm> {
    let slot_count = prop_oneof![
        Just(1_usize),
        Just(MAX_SETTLED_OUTPUT_SLOTS),
        2_usize..=4_usize,
    ];
    let products_arm = slot_count
        .prop_flat_map(move |count| {
            collection::vec(
                (
                    any::<bool>(),
                    arb_coherent_custody_slot_form(principal_form, maybe_scope),
                    1_u16..=4_u16,
                ),
                count,
            )
        })
        .prop_map(|entries| {
            let mut next_index = 0_u16;
            let mut output_slots = Vec::with_capacity(entries.len());
            for (pos, (claim_once, custody_form, step)) in entries.into_iter().enumerate() {
                if pos > 0 {
                    next_index = next_index.saturating_add(step);
                }
                let (custody_mode, single_use_custody_form) =
                    match (claim_once, custody_form.requires_at_rest_encryption()) {
                        (true, true) => (
                            OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
                            Some(custody_form),
                        ),
                        (true, false) => (
                            OutputSlotCustodyMode::PublicSingleUseClaimOnce,
                            Some(custody_form),
                        ),
                        (false, true) => (OutputSlotCustodyMode::EncryptedMultiUse, None),
                        (false, false) => (OutputSlotCustodyMode::PublicMultiUse, None),
                    };
                output_slots.push(build_outcome_output_slot_declaration(
                    OutcomeOutputSlotDeclarationOverrides {
                        slot_index: Some(next_index),
                        custody_mode: Some(custody_mode),
                        single_use_custody_form: Some(single_use_custody_form),
                    },
                ));
            }
            IdempotencyOutcomeArmForm::OutputProducts { output_slots }
        });
    let observed_arm = option::of(sample::select(ObservedSettlementFactKind::ALL.to_vec()))
        .prop_map(
            |allowed_fact_kind| IdempotencyOutcomeArmForm::ObservedSettlement { allowed_fact_kind },
        );
    (
        sample::select(SettlementOutcomeRecordVersion::ALL.to_vec()),
        prop_oneof![products_arm, observed_arm],
    )
        .prop_map(|(minimum_record_version, arm_form)| {
            build_idempotency_outcome_record_form(IdempotencyOutcomeRecordFormOverrides {
                minimum_record_version: Some(minimum_record_version),
                arm_form: Some(arm_form),
            })
        })
        .boxed()
}

pub(super) fn arb_coherent_deduplication_form(
    principal_form: PrincipalIdFormDescriptor,
) -> BoxedStrategy<Option<ServiceDeduplicationForm>> {
    let rotation_arm = sample::select(PqKeyCommitmentFormDescriptor::ALL.to_vec()).prop_map(
        move |pq_commitment_form| {
            Some(ServiceDeduplicationForm::KeyRotationCounter {
                principal_form,
                pq_commitment_form,
                signer_scheme: SignatureSchemeId::MlDsa87,
            })
        },
    );
    let registry_arm = (
        sample::select(DeploymentIdFormDescriptor::ALL.to_vec()),
        sample::select(SettlementTierIdentifier::ALL.to_vec()),
    )
        .prop_map(|(deployment_id_form, minimum_tier)| {
            Some(ServiceDeduplicationForm::RegistryDeploymentAllocation {
                deployment_id_form,
                minimum_tier,
            })
        });
    let merkle_arm =
        sample::select(CommitmentSchemeId::ALL.to_vec()).prop_map(|commitment_scheme| {
            Some(ServiceDeduplicationForm::MerkleArtifactRoot { commitment_scheme })
        });
    prop_oneof![
        Just(None),
        Just(Some(ServiceDeduplicationForm::ChainIntentNonce {
            principal_form,
        })),
        Just(Some(ServiceDeduplicationForm::ClaimVoucherIdentifier)),
        rotation_arm,
        registry_arm,
        merkle_arm,
        Just(Some(ServiceDeduplicationForm::HostScopedLabel)),
    ]
    .boxed()
}
