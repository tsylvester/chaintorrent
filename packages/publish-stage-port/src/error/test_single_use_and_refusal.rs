//! Unit tests proving single-use input form descriptors, carrier inspection, constant-time equality, refusal detail classification, disposition admission, and narrowed refusal detail widening for [`super`].

use boundary_wrappers::idempotency_primitives::build_observed_settlement_outcome;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor,
    SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    SingleUsePieceGroupKeyProductConstructorParamsOverrides,
    build_single_use_encapsulated_key_product, build_single_use_piece_group_key_product,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteKdfIdentifier, UpstreamAttestationPresence,
};
use protocol_products::credential_forms::{
    IssuanceSecretFormDescriptor, IssuanceSecretProductConstructorParamsOverrides,
    build_issuance_secret_product,
};
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, DeploymentIdFormDescriptor,
    SingleUseDeploymentIdConstructorParamsOverrides, build_single_use_deployment_id,
};
use protocol_products::envelope_and_pop_forms::{
    WrapCoinsFormDescriptor, WrapCoinsProductConstructorParamsOverrides, build_wrap_coins_product,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimProofClassIdentifier, ClaimVoucherConstructorParamsOverrides,
    ClaimVoucherFormDescriptor, SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor,
    build_claim_voucher_product, build_signed_intent_product,
};
use protocol_products::merkle_commitment::PlaintextRootDisclosureMode;
use subtle::ConstantTimeEq;

use crate::declaration::{
    CatalogPricingTier, KeyDerivationLineage, PublishStageIdentifier, PublishStageInputSlotRole,
    PublishStageOperationKind,
};

use super::interface::{
    ClaimVoucherRejectionReason, ContentTermsRejectionReason, KeyHierarchyRejectionReason,
    PublishStageDisposition, PublishStageRefusalDetail, PublishStageRefusalDetailKind,
    PublishStageSingleUseInput, PublishStageSingleUseInputForm, PublishStageSingleUseInputKind,
};

/// Covers: PC-01, PC-02, PC-03, CR-05, BRANCH-CLOSED-SET-ORDER, BRANCH-SINGLE-USE-INPUT-FORM-PROJECTIONS
/// Contract: `PublishStageSingleUseInputKind::slot_role` maps every kind to its owning `PublishStageInputSlotRole`, and `PublishStageSingleUseInputForm` projects `kind`, `slot_role`, deterministic derived `Ord`, and `<kind.name()>(<inner_descriptor>)` `Display`.
/// Arrange: all eight `PublishStageSingleUseInputForm` variants plus two distinct inner descriptors within `IssuanceSecret`.
/// Act: query `kind()`, `slot_role()`, `Ord` comparisons across adjacent forms, and `Display` strings.
/// Assert: every variant maps to its exact kind and slot role, derived `Ord` matches `PublishStageSingleUseInputKind::ALL` order then inner descriptor `Ord`, and `Display` equals `<kind.name()>(<inner>)`.
#[test]
fn single_use_input_form_projects_kind_slot_order_and_display() {
    // Arrange
    let raw_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: 32,
        },
    };
    let forms = [
        (
            PublishStageSingleUseInputForm::DeploymentAllocation(
                DeploymentIdFormDescriptor::CanonicalBytes64,
            ),
            PublishStageSingleUseInputKind::DeploymentAllocation,
            PublishStageInputSlotRole::DeploymentAllocation,
            format!(
                "deployment_allocation({})",
                DeploymentIdFormDescriptor::CanonicalBytes64.name()
            ),
        ),
        (
            PublishStageSingleUseInputForm::IssuanceSecret(
                IssuanceSecretFormDescriptor::C12MpCat5Asset,
            ),
            PublishStageSingleUseInputKind::IssuanceSecret,
            PublishStageInputSlotRole::CredentialAndSidecar,
            format!(
                "issuance_secret({})",
                IssuanceSecretFormDescriptor::C12MpCat5Asset.name()
            ),
        ),
        (
            PublishStageSingleUseInputForm::EncapsulatedKey(
                EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
            ),
            PublishStageSingleUseInputKind::EncapsulatedKey,
            PublishStageInputSlotRole::CredentialAndSidecar,
            format!(
                "encapsulated_key({})",
                EncapsulatedKeyFormDescriptor::C12MpCat5Asset.name()
            ),
        ),
        (
            PublishStageSingleUseInputForm::PieceGroupKey(
                PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
            ),
            PublishStageSingleUseInputKind::PieceGroupKey,
            PublishStageInputSlotRole::CredentialAndSidecar,
            format!(
                "piece_group_key({})",
                PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour.name()
            ),
        ),
        (
            PublishStageSingleUseInputForm::WrapCoins(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
            PublishStageSingleUseInputKind::WrapCoins,
            PublishStageInputSlotRole::EnvelopeAndDelivery,
            format!(
                "wrap_coins({})",
                WrapCoinsFormDescriptor::C12MpCat5AssetMlwe.name()
            ),
        ),
        (
            PublishStageSingleUseInputForm::SignedIntent(SignedIntentFormDescriptor::EvmEip712),
            PublishStageSingleUseInputKind::SignedIntent,
            PublishStageInputSlotRole::SignedIntentAndLocators,
            format!(
                "signed_intent({})",
                SignedIntentFormDescriptor::EvmEip712.name()
            ),
        ),
        (
            PublishStageSingleUseInputForm::ClaimVoucher(
                ClaimVoucherFormDescriptor::BaseDualSigned,
            ),
            PublishStageSingleUseInputKind::ClaimVoucher,
            PublishStageInputSlotRole::PublisherAuthorityProof,
            format!(
                "claim_voucher({})",
                ClaimVoucherFormDescriptor::BaseDualSigned.name()
            ),
        ),
        (
            PublishStageSingleUseInputForm::RawSingleUse(raw_form),
            PublishStageSingleUseInputKind::RawSingleUse,
            PublishStageInputSlotRole::PublisherDerivationSecret,
            format!("raw_single_use({raw_form})"),
        ),
    ];
    let inner_earlier = PublishStageSingleUseInputForm::IssuanceSecret(
        IssuanceSecretFormDescriptor::C12MpCat5Asset,
    );
    let inner_later = PublishStageSingleUseInputForm::IssuanceSecret(
        IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
    );

    // Act
    let ordered_forms: Vec<PublishStageSingleUseInputForm> =
        forms.iter().map(|(form, _, _, _)| *form).collect();

    // Assert
    for (form, expected_kind, expected_slot, expected_display) in &forms {
        assert_eq!(form.kind(), *expected_kind);
        assert_eq!(expected_kind.slot_role(), *expected_slot);
        assert_eq!(form.slot_role(), *expected_slot);
        assert_eq!(form.to_string(), *expected_display);
    }
    for pair in ordered_forms.windows(2) {
        assert!(pair[0] < pair[1], "expected {:?} < {:?}", pair[0], pair[1]);
    }
    assert!(inner_earlier < inner_later);
} // single_use_input_form_projects_kind_slot_order_and_display

/// Covers: PC-01, PC-02, PC-03, CR-05, BRANCH-SINGLE-USE-INPUT-INSPECT
/// Contract: every `PublishStageSingleUseInput` variant exposes its exact `input_form()`, `kind()`, and `slot_role()` without consuming or exposing payload bytes.
/// Arrange: one real built single-use carrier for each of the eight `PublishStageSingleUseInput` variants.
/// Act: inspect `input_form()`, `kind()`, and `slot_role()` on each carrier.
/// Assert: every variant returns its exact matching `PublishStageSingleUseInputForm`, `PublishStageSingleUseInputKind`, and `PublishStageInputSlotRole`.
#[test]
fn single_use_input_inspect_projects_form_kind_and_slot_across_all_eight_variants() {
    // Arrange
    let deployment =
        build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides::default());
    let expected_deployment_form =
        PublishStageSingleUseInputForm::DeploymentAllocation(deployment.form_descriptor());

    let issuance =
        build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides::default());
    let expected_issuance_form =
        PublishStageSingleUseInputForm::IssuanceSecret(issuance.form_descriptor());

    let encapsulated = build_single_use_encapsulated_key_product(
        SingleUseEncapsulatedKeyProductConstructorParamsOverrides::default(),
    );
    let expected_encapsulated_form =
        PublishStageSingleUseInputForm::EncapsulatedKey(encapsulated.form_descriptor());

    let piece_key = build_single_use_piece_group_key_product(
        SingleUsePieceGroupKeyProductConstructorParamsOverrides::default(),
    );
    let expected_piece_key_form =
        PublishStageSingleUseInputForm::PieceGroupKey(piece_key.form_descriptor());

    let wrap_coins =
        build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides::default());
    let expected_wrap_coins_form =
        PublishStageSingleUseInputForm::WrapCoins(wrap_coins.form_descriptor());

    let signed_intent =
        build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());
    let expected_signed_intent_form =
        PublishStageSingleUseInputForm::SignedIntent(signed_intent.form_descriptor());

    let claim_voucher =
        build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides::default());
    let expected_claim_voucher_form =
        PublishStageSingleUseInputForm::ClaimVoucher(claim_voucher.form_descriptor());

    let raw = build_single_use_wrapper(Default::default());
    let expected_raw_form = PublishStageSingleUseInputForm::RawSingleUse(raw.form_descriptor());

    let carriers = [
        (
            PublishStageSingleUseInput::DeploymentAllocation(deployment),
            expected_deployment_form,
            PublishStageSingleUseInputKind::DeploymentAllocation,
            PublishStageInputSlotRole::DeploymentAllocation,
        ),
        (
            PublishStageSingleUseInput::IssuanceSecret(issuance),
            expected_issuance_form,
            PublishStageSingleUseInputKind::IssuanceSecret,
            PublishStageInputSlotRole::CredentialAndSidecar,
        ),
        (
            PublishStageSingleUseInput::EncapsulatedKey(encapsulated),
            expected_encapsulated_form,
            PublishStageSingleUseInputKind::EncapsulatedKey,
            PublishStageInputSlotRole::CredentialAndSidecar,
        ),
        (
            PublishStageSingleUseInput::PieceGroupKey(piece_key),
            expected_piece_key_form,
            PublishStageSingleUseInputKind::PieceGroupKey,
            PublishStageInputSlotRole::CredentialAndSidecar,
        ),
        (
            PublishStageSingleUseInput::WrapCoins(wrap_coins),
            expected_wrap_coins_form,
            PublishStageSingleUseInputKind::WrapCoins,
            PublishStageInputSlotRole::EnvelopeAndDelivery,
        ),
        (
            PublishStageSingleUseInput::SignedIntent(signed_intent),
            expected_signed_intent_form,
            PublishStageSingleUseInputKind::SignedIntent,
            PublishStageInputSlotRole::SignedIntentAndLocators,
        ),
        (
            PublishStageSingleUseInput::ClaimVoucher(claim_voucher),
            expected_claim_voucher_form,
            PublishStageSingleUseInputKind::ClaimVoucher,
            PublishStageInputSlotRole::PublisherAuthorityProof,
        ),
        (
            PublishStageSingleUseInput::RawSingleUse(raw),
            expected_raw_form,
            PublishStageSingleUseInputKind::RawSingleUse,
            PublishStageInputSlotRole::PublisherDerivationSecret,
        ),
    ];

    // Act
    let observed: Vec<_> = carriers
        .into_iter()
        .map(|(carrier, expected_form, expected_kind, expected_slot)| {
            (
                carrier.input_form(),
                carrier.kind(),
                carrier.slot_role(),
                expected_form,
                expected_kind,
                expected_slot,
            )
        })
        .collect();

    // Assert
    for (form, kind, slot, expected_form, expected_kind, expected_slot) in observed {
        assert_eq!(form, expected_form);
        assert_eq!(kind, expected_kind);
        assert_eq!(slot, expected_slot);
    }
} // single_use_input_inspect_projects_form_kind_and_slot_across_all_eight_variants

/// Covers: PC-01, PC-02, PC-03, CR-05, BRANCH-SINGLE-USE-INPUT-CT-EQ-SAME-VARIANT, BRANCH-SINGLE-USE-INPUT-CT-EQ-DISTINCT-VARIANT
/// Contract: under test configuration, `PublishStageSingleUseInput` delegates `ConstantTimeEq` and `PartialEq` to matching inner wrappers and returns `false` across distinct variants or differing secret bytes.
/// Arrange: matching pairs for all eight variants, a differing-bytes `RawSingleUse` pair, and a cross-variant pair.
/// Act: evaluate `ct_eq` and `PartialEq::eq` on matching same-variant, differing same-variant, and distinct-variant pairs.
/// Assert: identical same-variant pairs return `Choice::from(1_u8)` and `==`, differing same-variant and cross-variant pairs return `Choice::from(0_u8)` and `!=`.
#[test]
fn single_use_input_constant_time_equality_handles_same_and_distinct_variants() {
    // Arrange
    let matching_pairs = [
        (
            PublishStageSingleUseInput::DeploymentAllocation(build_single_use_deployment_id(
                Default::default(),
            )),
            PublishStageSingleUseInput::DeploymentAllocation(build_single_use_deployment_id(
                Default::default(),
            )),
        ),
        (
            PublishStageSingleUseInput::IssuanceSecret(build_issuance_secret_product(
                Default::default(),
            )),
            PublishStageSingleUseInput::IssuanceSecret(build_issuance_secret_product(
                Default::default(),
            )),
        ),
        (
            PublishStageSingleUseInput::EncapsulatedKey(build_single_use_encapsulated_key_product(
                Default::default(),
            )),
            PublishStageSingleUseInput::EncapsulatedKey(build_single_use_encapsulated_key_product(
                Default::default(),
            )),
        ),
        (
            PublishStageSingleUseInput::PieceGroupKey(build_single_use_piece_group_key_product(
                Default::default(),
            )),
            PublishStageSingleUseInput::PieceGroupKey(build_single_use_piece_group_key_product(
                Default::default(),
            )),
        ),
        (
            PublishStageSingleUseInput::WrapCoins(build_wrap_coins_product(Default::default())),
            PublishStageSingleUseInput::WrapCoins(build_wrap_coins_product(Default::default())),
        ),
        (
            PublishStageSingleUseInput::SignedIntent(build_signed_intent_product(
                Default::default(),
            )),
            PublishStageSingleUseInput::SignedIntent(build_signed_intent_product(
                Default::default(),
            )),
        ),
        (
            PublishStageSingleUseInput::ClaimVoucher(build_claim_voucher_product(
                Default::default(),
            )),
            PublishStageSingleUseInput::ClaimVoucher(build_claim_voucher_product(
                Default::default(),
            )),
        ),
        (
            PublishStageSingleUseInput::RawSingleUse(build_single_use_wrapper(Default::default())),
            PublishStageSingleUseInput::RawSingleUse(build_single_use_wrapper(Default::default())),
        ),
    ];
    let raw_a = PublishStageSingleUseInput::RawSingleUse(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    secret_bytes: Some(vec![0x11; 32]),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        },
    ));
    let raw_b = PublishStageSingleUseInput::RawSingleUse(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    secret_bytes: Some(vec![0x22; 32]),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        },
    ));
    let deployment = PublishStageSingleUseInput::DeploymentAllocation(
        build_single_use_deployment_id(Default::default()),
    );

    // Act
    let matching_ct_results: Vec<bool> = matching_pairs
        .iter()
        .map(|(left, right)| bool::from(left.ct_eq(right)))
        .collect();
    let same_bytes_diff = bool::from(raw_a.ct_eq(&raw_b));
    let cross_variant = bool::from(raw_a.ct_eq(&deployment));

    // Assert
    for ((left, right), ct_equal) in matching_pairs.into_iter().zip(matching_ct_results) {
        assert!(ct_equal);
        assert_eq!(left, right);
    }
    assert!(!same_bytes_diff);
    assert_ne!(raw_a, raw_b);
    assert!(!cross_variant);
    assert_ne!(raw_a, deployment);
} // single_use_input_constant_time_equality_handles_same_and_distinct_variants

/// Covers: PC-01, PC-02, PC-03, CR-05, LC-03, LI-01, XA-04, BRANCH-REFUSAL-DETAIL-KIND, BRANCH-REFUSAL-DETAIL-ADMITS-PRE-EFFECT-ONLY, BRANCH-REFUSAL-DETAIL-ADMITS-SETTLED-OR-VALUE-REFUSAL, BRANCH-REFUSAL-DETAIL-ADMITS-LIVE-LEASE-CONFLICT
/// Contract: every `PublishStageRefusalDetail` variant projects its matching `PublishStageRefusalDetailKind` and enforces the exact disposition admissibility matrix across all four dispositions.
/// Arrange: all sixteen `PublishStageRefusalDetail` variants paired with their expected `PublishStageRefusalDetailKind` and `[ValueRefusal, PreEffectFailure, SettledPostEffectFailure, AmbiguousInFlightFailure]` admissibility masks.
/// Act: evaluate `kind()` and `admits_disposition()` across every variant and all four dispositions.
/// Assert: every variant returns its exact kind and matches its exact 4-element disposition admissibility mask.
#[test]
fn refusal_detail_projects_kind_and_enforces_disposition_admissibility_matrix() {
    // Arrange
    let pre_only = [true, true, false, false];
    let settled_or_value = [true, false, true, false];
    let live_lease = [true, true, false, true];
    let cases = [
        (
            PublishStageRefusalDetail::ReceiptFormRefusal {
                expected_slot: PublishStageInputSlotRole::DeploymentAllocation,
            },
            PublishStageRefusalDetailKind::ReceiptFormRefusal,
            pre_only,
        ),
        (
            PublishStageRefusalDetail::UnselectedIdentifier {
                identifier: PublishStageIdentifier::ExplicitPublisher,
            },
            PublishStageRefusalDetailKind::UnselectedIdentifier,
            pre_only,
        ),
        (
            PublishStageRefusalDetail::ReplayedFailure {
                outcome: build_observed_settlement_outcome(Default::default()),
            },
            PublishStageRefusalDetailKind::ReplayedFailure,
            settled_or_value,
        ),
        (
            PublishStageRefusalDetail::LiveLeaseConflict,
            PublishStageRefusalDetailKind::LiveLeaseConflict,
            live_lease,
        ),
        (
            PublishStageRefusalDetail::KeyPayloadMismatch,
            PublishStageRefusalDetailKind::KeyPayloadMismatch,
            pre_only,
        ),
        (
            PublishStageRefusalDetail::AlreadyClaimedSingleUseOutput,
            PublishStageRefusalDetailKind::AlreadyClaimedSingleUseOutput,
            settled_or_value,
        ),
        (
            PublishStageRefusalDetail::PublisherAuthorityRejected {
                proof_class: Some(ClaimProofClassIdentifier::Provenance),
            },
            PublishStageRefusalDetailKind::PublisherAuthorityRejected,
            pre_only,
        ),
        (
            PublishStageRefusalDetail::MissingDayOnePqKeyCommitment {
                chain_namespace: Caip2ChainNamespace::Eip155,
            },
            PublishStageRefusalDetailKind::MissingDayOnePqKeyCommitment,
            pre_only,
        ),
        (
            PublishStageRefusalDetail::DeploymentMetadataRegistrationRefused {
                slot: PublishStageInputSlotRole::CredentialAndSidecar,
            },
            PublishStageRefusalDetailKind::DeploymentMetadataRegistrationRefused,
            pre_only,
        ),
        (
            PublishStageRefusalDetail::EscrowPublisherRightsForbidden {
                operation: PublishStageOperationKind::SetDynamicPricingAndMint,
                pricing_tier: CatalogPricingTier::ExplicitPricedGeneralCatalog,
            },
            PublishStageRefusalDetailKind::EscrowPublisherRightsForbidden,
            pre_only,
        ),
        (
            PublishStageRefusalDetail::EscrowMaintainerCommitmentForbidden,
            PublishStageRefusalDetailKind::EscrowMaintainerCommitmentForbidden,
            pre_only,
        ),
        (
            PublishStageRefusalDetail::UpstreamAttestationRefused {
                presence: UpstreamAttestationPresence::RecordedAbsence,
            },
            PublishStageRefusalDetailKind::UpstreamAttestationRefused,
            pre_only,
        ),
        (
            PublishStageRefusalDetail::ClaimVoucherRejected {
                voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
                proof_class: ClaimProofClassIdentifier::MaintainerOauth,
                reason: ClaimVoucherRejectionReason::NonceAlreadySpent,
            },
            PublishStageRefusalDetailKind::ClaimVoucherRejected,
            pre_only,
        ),
        (
            PublishStageRefusalDetail::KeyDerivationPolicyRefused {
                lineage: KeyDerivationLineage::ExplicitPublisherHierarchy,
                kdf_suite: SuiteKdfIdentifier::Blake3Keyed,
                reason: KeyHierarchyRejectionReason::DisallowedKdfForSuite,
            },
            PublishStageRefusalDetailKind::KeyDerivationPolicyRefused,
            pre_only,
        ),
        (
            PublishStageRefusalDetail::CatalogPolicyRefused {
                chain_namespace: Caip2ChainNamespace::Eip155,
                pricing_tier: CatalogPricingTier::ExplicitConfidentialZeroPrice,
                disclosure_mode: PlaintextRootDisclosureMode::Absent,
                statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            },
            PublishStageRefusalDetailKind::CatalogPolicyRefused,
            pre_only,
        ),
        (
            PublishStageRefusalDetail::ContentTermsRejected {
                pricing_tier: CatalogPricingTier::ExplicitPricedProjectDogfood,
                content_terms_form: Some(ContentTermsFormDescriptor::RightsHolder),
                reason: ContentTermsRejectionReason::PolicyIncompatibleWithTier,
            },
            PublishStageRefusalDetailKind::ContentTermsRejected,
            pre_only,
        ),
    ];

    // Act
    let case_count = cases.len();
    let observed: Vec<_> = cases
        .into_iter()
        .map(|(detail, expected_kind, expected_mask)| {
            let observed_kind = detail.kind();
            let observed_mask = [
                detail.admits_disposition(PublishStageDisposition::ValueRefusal),
                detail.admits_disposition(PublishStageDisposition::PreEffectFailure),
                detail.admits_disposition(PublishStageDisposition::SettledPostEffectFailure),
                detail.admits_disposition(PublishStageDisposition::AmbiguousInFlightFailure),
            ];
            (observed_kind, expected_kind, observed_mask, expected_mask)
        })
        .collect();

    // Assert
    assert_eq!(case_count, PublishStageRefusalDetailKind::ALL.len());
    for (observed_kind, expected_kind, observed_mask, expected_mask) in observed {
        assert_eq!(observed_kind, expected_kind);
        assert_eq!(observed_mask, expected_mask);
    }
} // refusal_detail_projects_kind_and_enforces_disposition_admissibility_matrix
