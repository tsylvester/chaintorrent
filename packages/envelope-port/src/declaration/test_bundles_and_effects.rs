//! Unit tests for single-use input-slot classification, auxiliary output form-descriptor and stage-bundle projections, and `EnvelopeDeclaredEffect` projections.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use super::{
    EnvelopeChannelRole, EnvelopeDeclaredEffect, EnvelopeEffectPosture, EnvelopeFinalityMode,
    EnvelopeInputForms, EnvelopeInputSlot, EnvelopeOperation, EnvelopeOutputForms,
    EnvelopeStagePlanParams, MAX_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
    MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES, PairwiseGenerateKeysPlanParamsOverrides,
    PairwiseHpkeKemId, PairwiseSyncedSecretsFormDescriptor, PairwiseUnwrapPlanParamsOverrides,
    PairwiseVerifyPopPlanParamsOverrides, PairwiseWrapPlanParamsOverrides,
    RecipientGenerateKeysPlanParamsOverrides, RecipientUnwrapPlanParamsOverrides,
    RecipientVerifyPopPlanParamsOverrides, RecipientWrapPlanParamsOverrides,
    VerifiedPopFormDescriptor, build_pairwise_generate_keys_input_forms,
    build_pairwise_generate_keys_output_forms, build_pairwise_generate_keys_plan_params,
    build_pairwise_unwrap_input_forms, build_pairwise_unwrap_output_forms,
    build_pairwise_unwrap_plan_params, build_pairwise_verify_pop_input_forms,
    build_pairwise_verify_pop_output_forms, build_pairwise_verify_pop_plan_params,
    build_pairwise_wrap_input_forms, build_pairwise_wrap_output_forms,
    build_pairwise_wrap_plan_params, build_recipient_generate_keys_input_forms,
    build_recipient_generate_keys_output_forms, build_recipient_generate_keys_plan_params,
    build_recipient_unwrap_input_forms, build_recipient_unwrap_output_forms,
    build_recipient_unwrap_plan_params, build_recipient_verify_pop_input_forms,
    build_recipient_verify_pop_output_forms, build_recipient_verify_pop_plan_params,
    build_recipient_wrap_input_forms, build_recipient_wrap_output_forms,
    build_recipient_wrap_plan_params,
};

/// Covers: CR-04, IW-05, BRANCH-SLOT-SINGLE-USE-WRAP-COINS, BRANCH-SLOT-NON-SINGLE-USE
/// Contract: EnvelopeInputSlot::is_single_use returns true exclusively for WrapCoins and false for all 13 multi-use input slots.
/// Arrange: all 14 closed EnvelopeInputSlot variants in EnvelopeInputSlot::ALL.
/// Act: evaluate slot.is_single_use() for every variant.
/// Assert: WrapCoins returns true and every other EnvelopeInputSlot variant returns false.
#[test]
fn envelope_input_slot_classifies_wrap_coins_alone_as_single_use() {
    // Arrange
    let non_single_use_slots = [
        EnvelopeInputSlot::KeyGenerationSeed,
        EnvelopeInputSlot::CompatibilitySuite,
        EnvelopeInputSlot::RecipientPrincipal,
        EnvelopeInputSlot::SignerKeyCommitment,
        EnvelopeInputSlot::RootPqAnchor,
        EnvelopeInputSlot::ReaderPqAnchor,
        EnvelopeInputSlot::RecipientPublicKey,
        EnvelopeInputSlot::RecipientSecretKey,
        EnvelopeInputSlot::PopStatement,
        EnvelopeInputSlot::ParameterSetDigest,
        EnvelopeInputSlot::CredentialPayload,
        EnvelopeInputSlot::PairwiseSecretsPayload,
        EnvelopeInputSlot::WrappedEnvelope,
    ];

    // Act
    let wrap_coins_single_use = EnvelopeInputSlot::WrapCoins.is_single_use();

    // Assert
    assert!(wrap_coins_single_use);
    for slot in non_single_use_slots {
        assert!(
            !slot.is_single_use(),
            "expected multi-use for {}",
            slot.name()
        );
    }
} // envelope_input_slot_classifies_wrap_coins_alone_as_single_use

/// Covers: CR-04, LC-08, IW-05, S32, BRANCH-AUXILIARY-DESCRIPTOR-AND-BUNDLE-PROJECTIONS
/// Contract: VerifiedPopFormDescriptor, PairwiseSyncedSecretsFormDescriptor, EnvelopeStagePlanParams, EnvelopeInputForms, and EnvelopeOutputForms project exact roles, operations, algebras, custody classifications, and byte bounds without reading payload bytes.
/// Arrange: both VerifiedPopFormDescriptor variants, PairwiseSyncedSecretsFormDescriptor::RecipientEnvelopeSecretBundle, and all eight (ChannelRole, Operation) variants of EnvelopeStagePlanParams, EnvelopeInputForms, and EnvelopeOutputForms constructed via builders.
/// Act: query channel_role(), envelope_algebra(), material_kind(), custody_class(), min_byte_length(), max_byte_length(), and operation() across every descriptor and bundle variant.
/// Assert: every projection matches its independent expected role, operation, algebra, RecipientEnvelopeSecret / CustodyProtected custody, or (16, 262_128) plaintext byte bounds.
#[test]
fn auxiliary_descriptors_and_stage_bundles_project_roles_operations_algebras_and_bounds() {
    // Arrange
    let recipient_pop = VerifiedPopFormDescriptor::RecipientRegistration {
        algebra: EnvelopeAlgebraIdentifier::DualModuleLweBls12_381,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        signer_commitment_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
    };
    let pairwise_pop = VerifiedPopFormDescriptor::PairwiseDeviceBinding {
        hpke_kem_id: PairwiseHpkeKemId::HybridMlKem1024P384,
        reader_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
    };
    let synced_form = PairwiseSyncedSecretsFormDescriptor::RecipientEnvelopeSecretBundle;
    let plan_cases = [
        (
            EnvelopeStagePlanParams::RecipientGenerateKeys(
                build_recipient_generate_keys_plan_params(
                    RecipientGenerateKeysPlanParamsOverrides::default(),
                ),
            ),
            EnvelopeChannelRole::RecipientDelivery,
            EnvelopeOperation::GenerateKeys,
        ),
        (
            EnvelopeStagePlanParams::PairwiseGenerateKeys(
                build_pairwise_generate_keys_plan_params(
                    PairwiseGenerateKeysPlanParamsOverrides::default(),
                ),
            ),
            EnvelopeChannelRole::PairwiseDevicePairing,
            EnvelopeOperation::GenerateKeys,
        ),
        (
            EnvelopeStagePlanParams::RecipientVerifyPop(build_recipient_verify_pop_plan_params(
                RecipientVerifyPopPlanParamsOverrides::default(),
            )),
            EnvelopeChannelRole::RecipientDelivery,
            EnvelopeOperation::VerifyPop,
        ),
        (
            EnvelopeStagePlanParams::PairwiseVerifyPop(build_pairwise_verify_pop_plan_params(
                PairwiseVerifyPopPlanParamsOverrides::default(),
            )),
            EnvelopeChannelRole::PairwiseDevicePairing,
            EnvelopeOperation::VerifyPop,
        ),
        (
            EnvelopeStagePlanParams::RecipientWrap(build_recipient_wrap_plan_params(
                RecipientWrapPlanParamsOverrides::default(),
            )),
            EnvelopeChannelRole::RecipientDelivery,
            EnvelopeOperation::Wrap,
        ),
        (
            EnvelopeStagePlanParams::PairwiseWrap(build_pairwise_wrap_plan_params(
                PairwiseWrapPlanParamsOverrides::default(),
            )),
            EnvelopeChannelRole::PairwiseDevicePairing,
            EnvelopeOperation::Wrap,
        ),
        (
            EnvelopeStagePlanParams::RecipientUnwrap(build_recipient_unwrap_plan_params(
                RecipientUnwrapPlanParamsOverrides::default(),
            )),
            EnvelopeChannelRole::RecipientDelivery,
            EnvelopeOperation::Unwrap,
        ),
        (
            EnvelopeStagePlanParams::PairwiseUnwrap(build_pairwise_unwrap_plan_params(
                PairwiseUnwrapPlanParamsOverrides::default(),
            )),
            EnvelopeChannelRole::PairwiseDevicePairing,
            EnvelopeOperation::Unwrap,
        ),
    ];
    let input_cases = [
        (
            EnvelopeInputForms::RecipientGenerateKeys(build_recipient_generate_keys_input_forms(
                Default::default(),
            )),
            EnvelopeChannelRole::RecipientDelivery,
            EnvelopeOperation::GenerateKeys,
        ),
        (
            EnvelopeInputForms::PairwiseGenerateKeys(build_pairwise_generate_keys_input_forms(
                Default::default(),
            )),
            EnvelopeChannelRole::PairwiseDevicePairing,
            EnvelopeOperation::GenerateKeys,
        ),
        (
            EnvelopeInputForms::RecipientVerifyPop(build_recipient_verify_pop_input_forms(
                Default::default(),
            )),
            EnvelopeChannelRole::RecipientDelivery,
            EnvelopeOperation::VerifyPop,
        ),
        (
            EnvelopeInputForms::PairwiseVerifyPop(build_pairwise_verify_pop_input_forms(
                Default::default(),
            )),
            EnvelopeChannelRole::PairwiseDevicePairing,
            EnvelopeOperation::VerifyPop,
        ),
        (
            EnvelopeInputForms::RecipientWrap(build_recipient_wrap_input_forms(Default::default())),
            EnvelopeChannelRole::RecipientDelivery,
            EnvelopeOperation::Wrap,
        ),
        (
            EnvelopeInputForms::PairwiseWrap(build_pairwise_wrap_input_forms(Default::default())),
            EnvelopeChannelRole::PairwiseDevicePairing,
            EnvelopeOperation::Wrap,
        ),
        (
            EnvelopeInputForms::RecipientUnwrap(build_recipient_unwrap_input_forms(
                Default::default(),
            )),
            EnvelopeChannelRole::RecipientDelivery,
            EnvelopeOperation::Unwrap,
        ),
        (
            EnvelopeInputForms::PairwiseUnwrap(build_pairwise_unwrap_input_forms(
                Default::default(),
            )),
            EnvelopeChannelRole::PairwiseDevicePairing,
            EnvelopeOperation::Unwrap,
        ),
    ];
    let output_cases = [
        (
            EnvelopeOutputForms::RecipientGenerateKeys(build_recipient_generate_keys_output_forms(
                Default::default(),
            )),
            EnvelopeChannelRole::RecipientDelivery,
            EnvelopeOperation::GenerateKeys,
        ),
        (
            EnvelopeOutputForms::PairwiseGenerateKeys(build_pairwise_generate_keys_output_forms(
                Default::default(),
            )),
            EnvelopeChannelRole::PairwiseDevicePairing,
            EnvelopeOperation::GenerateKeys,
        ),
        (
            EnvelopeOutputForms::RecipientVerifyPop(build_recipient_verify_pop_output_forms(
                Default::default(),
            )),
            EnvelopeChannelRole::RecipientDelivery,
            EnvelopeOperation::VerifyPop,
        ),
        (
            EnvelopeOutputForms::PairwiseVerifyPop(build_pairwise_verify_pop_output_forms(
                Default::default(),
            )),
            EnvelopeChannelRole::PairwiseDevicePairing,
            EnvelopeOperation::VerifyPop,
        ),
        (
            EnvelopeOutputForms::RecipientWrap(build_recipient_wrap_output_forms(
                Default::default(),
            )),
            EnvelopeChannelRole::RecipientDelivery,
            EnvelopeOperation::Wrap,
        ),
        (
            EnvelopeOutputForms::PairwiseWrap(build_pairwise_wrap_output_forms(Default::default())),
            EnvelopeChannelRole::PairwiseDevicePairing,
            EnvelopeOperation::Wrap,
        ),
        (
            EnvelopeOutputForms::RecipientUnwrap(build_recipient_unwrap_output_forms(
                Default::default(),
            )),
            EnvelopeChannelRole::RecipientDelivery,
            EnvelopeOperation::Unwrap,
        ),
        (
            EnvelopeOutputForms::PairwiseUnwrap(build_pairwise_unwrap_output_forms(
                Default::default(),
            )),
            EnvelopeChannelRole::PairwiseDevicePairing,
            EnvelopeOperation::Unwrap,
        ),
    ];

    // Act
    // Assert
    assert_eq!(
        recipient_pop.channel_role(),
        EnvelopeChannelRole::RecipientDelivery
    );
    assert_eq!(
        recipient_pop.envelope_algebra(),
        EnvelopeAlgebraIdentifier::DualModuleLweBls12_381
    );
    assert_eq!(
        pairwise_pop.channel_role(),
        EnvelopeChannelRole::PairwiseDevicePairing
    );
    assert_eq!(
        pairwise_pop.envelope_algebra(),
        EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise
    );
    assert_eq!(
        synced_form.material_kind(),
        SecretMaterialKind::RecipientEnvelopeSecret
    );
    assert_eq!(
        synced_form.custody_class(),
        SecretCustodyClass::CustodyProtected
    );
    assert_eq!(
        synced_form.min_byte_length(),
        MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES
    );
    assert_eq!(
        synced_form.max_byte_length(),
        MAX_PAIRWISE_PLAINTEXT_SECRETS_BYTES
    );
    assert_eq!(synced_form.min_byte_length(), 16);
    assert_eq!(synced_form.max_byte_length(), 262_128);
    for (params, expected_role, expected_op) in plan_cases {
        assert_eq!(params.channel_role(), expected_role);
        assert_eq!(params.operation(), expected_op);
    }
    for (forms, expected_role, expected_op) in input_cases {
        assert_eq!(forms.channel_role(), expected_role);
        assert_eq!(forms.operation(), expected_op);
    }
    for (forms, expected_role, expected_op) in output_cases {
        assert_eq!(forms.channel_role(), expected_role);
        assert_eq!(forms.operation(), expected_op);
    }
} // auxiliary_descriptors_and_stage_bundles_project_roles_operations_algebras_and_bounds

/// Covers: CR-04, BRANCH-DECLARED-EFFECT-STATELESS, BRANCH-DECLARED-EFFECT-IRREVERSIBLE
/// Contract: EnvelopeDeclaredEffect projects StatelessInProcess to (StatelessInProcess, false, None, false) and Irreversible to (Irreversible, true, Some(finality_mode), refusal_can_follow_own_effect).
/// Arrange: EnvelopeDeclaredEffect::StatelessInProcess and two Irreversible instances covering (Compensable, false) and (Terminal, true).
/// Act: evaluate effect_posture(), performs_irreversible_effect(), finality_mode(), and refusal_can_follow_own_effect() on all three values.
/// Assert: StatelessInProcess returns (StatelessInProcess, false, None, false) and both Irreversible values return (Irreversible, true, Some(mode), flag).
#[test]
fn envelope_declared_effect_projects_stateless_and_irreversible_postures() {
    // Arrange
    let stateless = EnvelopeDeclaredEffect::StatelessInProcess;
    let compensable = EnvelopeDeclaredEffect::Irreversible {
        finality_mode: EnvelopeFinalityMode::Compensable,
        refusal_can_follow_own_effect: false,
    };
    let terminal = EnvelopeDeclaredEffect::Irreversible {
        finality_mode: EnvelopeFinalityMode::Terminal,
        refusal_can_follow_own_effect: true,
    };

    // Act
    let stateless_tuple = (
        stateless.effect_posture(),
        stateless.performs_irreversible_effect(),
        stateless.finality_mode(),
        stateless.refusal_can_follow_own_effect(),
    );
    let compensable_tuple = (
        compensable.effect_posture(),
        compensable.performs_irreversible_effect(),
        compensable.finality_mode(),
        compensable.refusal_can_follow_own_effect(),
    );
    let terminal_tuple = (
        terminal.effect_posture(),
        terminal.performs_irreversible_effect(),
        terminal.finality_mode(),
        terminal.refusal_can_follow_own_effect(),
    );

    // Assert
    assert_eq!(
        stateless_tuple,
        (
            EnvelopeEffectPosture::StatelessInProcess,
            false,
            None,
            false
        )
    );
    assert_eq!(
        compensable_tuple,
        (
            EnvelopeEffectPosture::Irreversible,
            true,
            Some(EnvelopeFinalityMode::Compensable),
            false,
        )
    );
    assert_eq!(
        terminal_tuple,
        (
            EnvelopeEffectPosture::Irreversible,
            true,
            Some(EnvelopeFinalityMode::Terminal),
            true,
        )
    );
} // envelope_declared_effect_projects_stateless_and_irreversible_postures

/// Covers: CR-04, LC-08, IW-05, S32, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed identifier, form descriptor, stage bundle, and effect declaration in envelope-port/declaration derives total Ord matching ALL and ascending wire_code order.
/// Arrange: ALL slices of all 12 parameterless closed sets plus parameterized VerifiedPopFormDescriptor, EnvelopeDeclaredEffect, EnvelopeStagePlanParams, EnvelopeInputForms, and EnvelopeOutputForms samples.
/// Act: check adjacent Ord and wire_code windows and collect reversed samples into BTreeSet.
/// Assert: every ALL slice is strictly ascending in Ord and wire_code, and every BTreeSet reproduces the ascending samples.
#[test]
fn closed_sets_satisfy_canonical_ord_and_btreeset_ordering() {
    use super::{
        EnvelopeCrashRepetitionPolicy, EnvelopeCrossSlotRelation, EnvelopeDeclarationDomain,
        EnvelopeIdentifier, EnvelopeOutputSlot,
    };
    use std::collections::BTreeSet;

    fn assert_ord_and_code<T: Copy + Ord + std::fmt::Debug>(all: &[T], code: fn(T) -> u8) {
        assert!(
            all.windows(2)
                .all(|w| w[0] < w[1] && code(w[0]) < code(w[1]))
        );
        let set: BTreeSet<T> = all.iter().rev().copied().collect();
        assert_eq!(set.into_iter().collect::<Vec<_>>(), all);
    }

    // Arrange / Act / Assert
    assert_ord_and_code(
        &EnvelopeDeclarationDomain::ALL,
        EnvelopeDeclarationDomain::wire_code,
    );
    assert_ord_and_code(&EnvelopeIdentifier::ALL, EnvelopeIdentifier::wire_code);
    assert_ord_and_code(&EnvelopeChannelRole::ALL, EnvelopeChannelRole::wire_code);
    assert_ord_and_code(&PairwiseHpkeKemId::ALL, PairwiseHpkeKemId::wire_code);
    assert_ord_and_code(&EnvelopeOperation::ALL, EnvelopeOperation::wire_code);
    assert_ord_and_code(&EnvelopeInputSlot::ALL, EnvelopeInputSlot::wire_code);
    assert_ord_and_code(&EnvelopeOutputSlot::ALL, EnvelopeOutputSlot::wire_code);
    assert_ord_and_code(
        &EnvelopeCrossSlotRelation::ALL,
        EnvelopeCrossSlotRelation::wire_code,
    );
    assert_ord_and_code(
        &EnvelopeEffectPosture::ALL,
        EnvelopeEffectPosture::wire_code,
    );
    assert_ord_and_code(&EnvelopeFinalityMode::ALL, EnvelopeFinalityMode::wire_code);
    assert_ord_and_code(
        &EnvelopeCrashRepetitionPolicy::ALL,
        EnvelopeCrashRepetitionPolicy::wire_code,
    );
    assert_ord_and_code(
        &PairwiseSyncedSecretsFormDescriptor::ALL,
        PairwiseSyncedSecretsFormDescriptor::wire_code,
    );
    assert!(
        PairwiseHpkeKemId::PureMlKem1024.iana_kem_id()
            < PairwiseHpkeKemId::HybridMlKem1024P384.iana_kem_id()
    );

    let verified_pops = [
        VerifiedPopFormDescriptor::RecipientRegistration {
            algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            signer_commitment_form:
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        },
        VerifiedPopFormDescriptor::PairwiseDeviceBinding {
            hpke_kem_id: PairwiseHpkeKemId::PureMlKem1024,
            reader_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        },
    ];
    assert!(verified_pops[0] < verified_pops[1]);

    let effects = [
        EnvelopeDeclaredEffect::StatelessInProcess,
        EnvelopeDeclaredEffect::Irreversible {
            finality_mode: EnvelopeFinalityMode::Compensable,
            refusal_can_follow_own_effect: false,
        },
        EnvelopeDeclaredEffect::Irreversible {
            finality_mode: EnvelopeFinalityMode::Terminal,
            refusal_can_follow_own_effect: true,
        },
    ];
    assert!(effects.windows(2).all(|w| w[0] < w[1]));

    let plans = [
        EnvelopeStagePlanParams::RecipientGenerateKeys(build_recipient_generate_keys_plan_params(
            Default::default(),
        )),
        EnvelopeStagePlanParams::PairwiseUnwrap(build_pairwise_unwrap_plan_params(
            Default::default(),
        )),
    ];
    assert!(plans[0] < plans[1]);

    let inputs = [
        EnvelopeInputForms::RecipientGenerateKeys(build_recipient_generate_keys_input_forms(
            Default::default(),
        )),
        EnvelopeInputForms::PairwiseUnwrap(build_pairwise_unwrap_input_forms(Default::default())),
    ];
    assert!(inputs[0] < inputs[1]);

    let outputs = [
        EnvelopeOutputForms::RecipientGenerateKeys(build_recipient_generate_keys_output_forms(
            Default::default(),
        )),
        EnvelopeOutputForms::PairwiseUnwrap(build_pairwise_unwrap_output_forms(Default::default())),
    ];
    assert!(outputs[0] < outputs[1]);
} // closed_sets_satisfy_canonical_ord_and_btreeset_ordering
