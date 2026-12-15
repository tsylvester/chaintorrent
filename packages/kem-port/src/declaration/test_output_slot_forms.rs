//! Unit tests covering `KemOutputSlotForms` descriptor resolution, projections, and `KemSlotInheritanceRule` provenance inheritance rules.

use boundary_wrappers::single_use_wrapper::SingleUseScope;
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor,
};
use protocol_products::credential_forms::{
    CredentialForm, CredentialProductFormDescriptor, IdentityScope, IssuanceSecretFormDescriptor,
    ParameterSetFormDescriptor, ReissueWitnessFormDescriptor,
};
use protocol_products::deployment_identity::ParameterSetDigestFormDescriptor;

use super::interface::{
    KemInheritedProperty, KemInputSlot, KemOperation, KemOutputSlot, KemOutputSlotForms,
};
use super::mock::{KemSlotInheritanceRuleOverrides, build_kem_slot_inheritance_rule};

/// Covers: CR-08, R01, R09, S32, BRANCH-OUTPUT-SLOT-FORMS-RESOLVE-AND-PROJECTIONS
/// Contract: KemOutputSlotForms::resolve_for_operation derives exact per-slot output descriptors across all thirty-five (KemOperation, CredentialForm) pairs and projects operation, credential_form, identity_scope, and single_use_scope.
/// Arrange: all five closed KemOperation variants and all seven closed CredentialForm variants.
/// Act: invoke KemOutputSlotForms::resolve_for_operation across every (operation, credential_form) pair and query its projections.
/// Assert: resolved variants carry exact MintIssuance vs TransferReissue witnesses, retained issuance secrets on Issue, and matching SingleUseScope (AssetScope vs EntitlementScope).
#[test]
fn kem_output_slot_forms_resolves_descriptors_and_projects_operation_form_and_scopes() {
    use IdentityScope::{Asset, Entitlement};
    use SingleUseScope::{AssetScope, EntitlementScope};

    // Arrange
    let expected_rows = [
        (
            (CredentialForm::C12MpCat5Asset, Asset),
            (AssetScope, ParameterSetFormDescriptor::C12MpCat5Asset),
            (
                IssuanceSecretFormDescriptor::C12MpCat5Asset,
                CredentialProductFormDescriptor::C12MpCat5Asset,
            ),
            (
                ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
                ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer,
            ),
            (
                CapsuleFormDescriptor::C12MpCat5Asset,
                EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
            ),
        ),
        (
            (CredentialForm::BonehBoyenBls12_381Asset, Asset),
            (
                AssetScope,
                ParameterSetFormDescriptor::BonehBoyenBls12_381Asset,
            ),
            (
                IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
                CredentialProductFormDescriptor::BonehBoyenBls12_381Asset,
            ),
            (
                ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint,
                ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetTransfer,
            ),
            (
                CapsuleFormDescriptor::BonehBoyenBls12_381Asset,
                EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset,
            ),
        ),
        (
            (CredentialForm::BonehBoyenBls12_381Entitlement, Entitlement),
            (
                EntitlementScope,
                ParameterSetFormDescriptor::BonehBoyenBls12_381Entitlement,
            ),
            (
                IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement,
                CredentialProductFormDescriptor::BonehBoyenBls12_381Entitlement,
            ),
            (
                ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementMint,
                ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementTransfer,
            ),
            (
                CapsuleFormDescriptor::BonehBoyenBls12_381Entitlement,
                EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Entitlement,
            ),
        ),
        (
            (CredentialForm::BonehBoyenBn254Asset, Asset),
            (AssetScope, ParameterSetFormDescriptor::BonehBoyenBn254Asset),
            (
                IssuanceSecretFormDescriptor::BonehBoyenBn254Asset,
                CredentialProductFormDescriptor::BonehBoyenBn254Asset,
            ),
            (
                ReissueWitnessFormDescriptor::BonehBoyenBn254AssetMint,
                ReissueWitnessFormDescriptor::BonehBoyenBn254AssetTransfer,
            ),
            (
                CapsuleFormDescriptor::BonehBoyenBn254Asset,
                EncapsulatedKeyFormDescriptor::BonehBoyenBn254Asset,
            ),
        ),
        (
            (CredentialForm::BonehBoyenBn254Entitlement, Entitlement),
            (
                EntitlementScope,
                ParameterSetFormDescriptor::BonehBoyenBn254Entitlement,
            ),
            (
                IssuanceSecretFormDescriptor::BonehBoyenBn254Entitlement,
                CredentialProductFormDescriptor::BonehBoyenBn254Entitlement,
            ),
            (
                ReissueWitnessFormDescriptor::BonehBoyenBn254EntitlementMint,
                ReissueWitnessFormDescriptor::BonehBoyenBn254EntitlementTransfer,
            ),
            (
                CapsuleFormDescriptor::BonehBoyenBn254Entitlement,
                EncapsulatedKeyFormDescriptor::BonehBoyenBn254Entitlement,
            ),
        ),
        (
            (CredentialForm::AlternativeDDualEntitlement, Entitlement),
            (
                EntitlementScope,
                ParameterSetFormDescriptor::AlternativeDDualEntitlement,
            ),
            (
                IssuanceSecretFormDescriptor::AlternativeDDualEntitlement,
                CredentialProductFormDescriptor::AlternativeDDualEntitlement,
            ),
            (
                ReissueWitnessFormDescriptor::AlternativeDDualEntitlementMint,
                ReissueWitnessFormDescriptor::AlternativeDDualEntitlementTransfer,
            ),
            (
                CapsuleFormDescriptor::AlternativeDDualEntitlement,
                EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
            ),
        ),
        (
            (CredentialForm::C12MpCat3Asset, Asset),
            (AssetScope, ParameterSetFormDescriptor::C12MpCat3Asset),
            (
                IssuanceSecretFormDescriptor::C12MpCat3Asset,
                CredentialProductFormDescriptor::C12MpCat3Asset,
            ),
            (
                ReissueWitnessFormDescriptor::C12MpCat3AssetMint,
                ReissueWitnessFormDescriptor::C12MpCat3AssetTransfer,
            ),
            (
                CapsuleFormDescriptor::C12MpCat3Asset,
                EncapsulatedKeyFormDescriptor::C12MpCat3Asset,
            ),
        ),
    ];

    // Act
    let pair_count = expected_rows.len() * KemOperation::ALL.len();

    // Assert
    assert_eq!(pair_count, 35);
    assert_eq!(expected_rows.map(|row| (row.0).0), CredentialForm::ALL);
    for (
        (credential_form, expected_scope),
        (expected_single_use, expected_parameter_set),
        (expected_issuance_secret, expected_credential_product),
        (expected_mint_witness, expected_transfer_witness),
        (expected_capsule, expected_encapsulated_key),
    ) in expected_rows
    {
        for operation in KemOperation::ALL {
            let resolved = KemOutputSlotForms::resolve_for_operation(operation, credential_form);
            assert_eq!(resolved.operation(), operation);
            assert_eq!(resolved.credential_form(), credential_form);
            assert_eq!(resolved.identity_scope(), expected_scope);
            assert_eq!(resolved.single_use_scope(), expected_single_use);

            let expected_forms = match operation {
                KemOperation::Setup => KemOutputSlotForms::Setup {
                    parameter_set_form: expected_parameter_set,
                    issuance_secret_form: expected_issuance_secret,
                    parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                },
                KemOperation::Issue => KemOutputSlotForms::Issue {
                    retained_issuance_secret_form: expected_issuance_secret,
                    issued_credential_form: expected_credential_product,
                    reissue_witness_form: expected_mint_witness,
                },
                KemOperation::Reissue => KemOutputSlotForms::Reissue {
                    reissued_credential_form: expected_credential_product,
                    reissue_witness_form: expected_transfer_witness,
                },
                KemOperation::Encapsulate => KemOutputSlotForms::Encapsulate {
                    capsule_form: expected_capsule,
                    encapsulated_key_form: expected_encapsulated_key,
                },
                KemOperation::Decapsulate => KemOutputSlotForms::Decapsulate {
                    encapsulated_key_form: expected_encapsulated_key,
                },
            };
            assert_eq!(resolved, expected_forms);
        }
    }
} // kem_output_slot_forms_resolves_descriptors_and_projects_operation_form_and_scopes

/// Covers: CD-08, CR-08, S32, BRANCH-OUTPUT-SLOT-FORMS-INHERITANCE-RULES
/// Contract: KemOutputSlotForms::inheritance_rules returns an empty slice on Setup, records provenance across all seven input slots on Issue/Reissue/Encapsulate/Decapsulate, and includes EntitlementBinding from IdentityBinding solely under IdentityScope::Entitlement.
/// Arrange: resolved KemOutputSlotForms across all five operations under Asset (C12MpCat5Asset) and Entitlement (AlternativeDDualEntitlement) forms plus expected rules built via build_kem_slot_inheritance_rule.
/// Act: query inheritance_rules(self) on each resolved KemOutputSlotForms instance.
/// Assert: Setup rules are empty, non-Setup rules cover every emitted output slot and all seven input slots across the four transforms, and EntitlementBinding appears solely on Entitlement-scoped Issue, Reissue, and Decapsulate.
#[test]
fn kem_output_slot_forms_projects_provenance_inheritance_rules_by_operation_and_scope() {
    use CredentialForm::{AlternativeDDualEntitlement, C12MpCat5Asset};
    use KemInheritedProperty::{DeploymentBinding, EntitlementBinding};
    use KemOperation::{Decapsulate, Encapsulate, Issue, Reissue, Setup};
    use KemOutputSlot::{
        Capsule, EncapsulatedKey, IssuedCredential, ReissueWitness, ReissuedCredential,
        RetainedIssuanceSecret,
    };

    // Arrange
    let resolve = KemOutputSlotForms::resolve_for_operation;
    let expected_digest_rule =
        build_kem_slot_inheritance_rule(KemSlotInheritanceRuleOverrides::default());
    let expected_entitlement_rule =
        build_kem_slot_inheritance_rule(KemSlotInheritanceRuleOverrides {
            output_slot: Some(IssuedCredential),
            source_input_slot: Some(KemInputSlot::IdentityBinding),
            property: Some(EntitlementBinding),
        });
    let asset_setup = resolve(Setup, C12MpCat5Asset);
    let entitlement_setup = resolve(Setup, AlternativeDDualEntitlement);
    let asset_issue = resolve(Issue, C12MpCat5Asset);
    let entitlement_issue = resolve(Issue, AlternativeDDualEntitlement);
    let asset_reissue = resolve(Reissue, C12MpCat5Asset);
    let entitlement_reissue = resolve(Reissue, AlternativeDDualEntitlement);
    let asset_encapsulate = resolve(Encapsulate, C12MpCat5Asset);
    let entitlement_encapsulate = resolve(Encapsulate, AlternativeDDualEntitlement);
    let asset_decapsulate = resolve(Decapsulate, C12MpCat5Asset);
    let entitlement_decapsulate = resolve(Decapsulate, AlternativeDDualEntitlement);

    // Act
    let asset_issue_rules = asset_issue.inheritance_rules();
    let entitlement_issue_rules = entitlement_issue.inheritance_rules();

    // Assert
    assert!(asset_setup.inheritance_rules().is_empty());
    assert!(entitlement_setup.inheritance_rules().is_empty());
    assert!(asset_issue_rules.contains(&expected_digest_rule));
    assert!(!asset_issue_rules.contains(&expected_entitlement_rule));
    assert!(entitlement_issue_rules.contains(&expected_digest_rule));
    assert!(entitlement_issue_rules.contains(&expected_entitlement_rule));

    for asset_forms in [
        asset_issue,
        asset_reissue,
        asset_encapsulate,
        asset_decapsulate,
    ] {
        assert!(!asset_forms.inheritance_rules().is_empty());
        assert!(
            asset_forms
                .inheritance_rules()
                .iter()
                .all(|r| r.property != EntitlementBinding)
        );
    }

    let encap_rules = entitlement_encapsulate.inheritance_rules();
    assert!(encap_rules.iter().all(|r| {
        r.property != EntitlementBinding && r.source_input_slot != KemInputSlot::IdentityBinding
    }));
    for out_slot in [Capsule, EncapsulatedKey] {
        assert!(encap_rules.iter().any(|r| {
            r.source_input_slot == KemInputSlot::DeploymentId
                && r.output_slot == out_slot
                && r.property == DeploymentBinding
        }));
    }

    for (forms, expected_entitlement_outputs) in [
        (entitlement_issue, &[IssuedCredential, ReissueWitness][..]),
        (
            entitlement_reissue,
            &[ReissuedCredential, ReissueWitness][..],
        ),
        (entitlement_decapsulate, &[EncapsulatedKey][..]),
    ] {
        for &slot in expected_entitlement_outputs {
            assert!(forms.inheritance_rules().iter().any(|r| {
                r.output_slot == slot
                    && r.source_input_slot == KemInputSlot::IdentityBinding
                    && r.property == EntitlementBinding
            }));
        }
    }

    let issue_slots = &[RetainedIssuanceSecret, IssuedCredential, ReissueWitness][..];
    let reissue_slots = &[ReissuedCredential, ReissueWitness][..];
    let encap_slots = &[Capsule, EncapsulatedKey][..];
    let decap_slots = &[EncapsulatedKey][..];
    for (forms, expected_outputs) in [
        (asset_issue, issue_slots),
        (entitlement_issue, issue_slots),
        (asset_reissue, reissue_slots),
        (entitlement_reissue, reissue_slots),
        (asset_encapsulate, encap_slots),
        (entitlement_encapsulate, encap_slots),
        (asset_decapsulate, decap_slots),
        (entitlement_decapsulate, decap_slots),
    ] {
        let rules = forms.inheritance_rules();
        for &slot in expected_outputs {
            assert!(rules.iter().any(|r| r.output_slot == slot));
        }
        assert!(
            rules
                .iter()
                .all(|r| expected_outputs.contains(&r.output_slot))
        );
    }

    for (forms, src, out) in [
        (
            asset_issue,
            KemInputSlot::IssuanceSecret,
            RetainedIssuanceSecret,
        ),
        (
            asset_reissue,
            KemInputSlot::SourceCredential,
            ReissuedCredential,
        ),
        (
            asset_reissue,
            KemInputSlot::SourceCredential,
            ReissueWitness,
        ),
        (asset_decapsulate, KemInputSlot::Credential, EncapsulatedKey),
        (asset_decapsulate, KemInputSlot::Capsule, EncapsulatedKey),
    ] {
        assert!(
            forms
                .inheritance_rules()
                .iter()
                .any(|r| r.source_input_slot == src && r.output_slot == out)
        );
    }
} // kem_output_slot_forms_projects_provenance_inheritance_rules_by_operation_and_scope
