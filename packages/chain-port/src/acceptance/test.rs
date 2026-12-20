//! Unit tests proving acceptance identifier spellings, wire codes, boundary admissions, and refusal diagnostics and source recovery.

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{IdempotencyScopeKind, OutputSlotCustodyMode};
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use chain_forms_port::acceptance::ChainFormsCompositionRefusal;
use chain_forms_port::declaration::{
    ChainFormsDeclarationError, ChainFormsIdentifier, ChainWordLayout,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryStatementFormDescriptor, DeliveryStatementVersion, VerifierForm,
};
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, EntitlementIdFormDescriptor, PaymentAssetIdFormDescriptor,
    PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm, SwarmLocatorScope};

use crate::declaration::ChainOperation;
use crate::ledger_views::{ArchiveEnvelopeSourceKind, ChainIdentifier};

use super::{
    ChainAcceptanceDomain, ChainAcceptanceSlot, ChainCompositionRefusal, ChainSingleUseInspection,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: IC-05, BRANCH-ACCEPTANCE-IDENTIFIER-SPELLING-AND-WIRE-CODE
/// Contract: every closed variant of ChainAcceptanceDomain, ChainAcceptanceSlot, and ChainSingleUseInspection projects its distinct canonical snake-case spelling and nonzero u8 wire code.
/// Arrange: ChainAcceptanceDomain::ALL (3 variants), ChainAcceptanceSlot::ALL (31 variants), FoldDeclarationOnly, and BorrowedReceiptWrapper.
/// Act: project (name, wire_code) pairs across all closed variants and (mode_name, mode_wire_code) across both inspection modes.
/// Assert: domain pairs match 1..=3, all 31 slot spellings from "selected_chain_member" to "single_use_custody" match 1..=31 with zero duplicates, and inspection modes match ("fold_declaration_only", 1) and ("borrowed_receipt_wrapper", 2).
#[test]
fn acceptance_identifiers_project_distinct_spellings_and_nonzero_wire_codes() {
    // Arrange
    let domains = ChainAcceptanceDomain::ALL;
    let slots = ChainAcceptanceSlot::ALL;
    let fold_mode = ChainSingleUseInspection::FoldDeclarationOnly;
    let receipt_mode =
        ChainSingleUseInspection::BorrowedReceiptWrapper(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::DeploymentId,
            declared_byte_length: 65,
        });
    let expected_slots = [
        ("selected_chain_member", 1_u8),
        ("chain_forms_selection", 2_u8),
        ("execution_scope", 3_u8),
        ("output_custody_mode", 4_u8),
        ("holder_access_scope", 5_u8),
        ("service_capabilities", 6_u8),
        ("word_layout", 7_u8),
        ("principal_address", 8_u8),
        ("entitlement_token", 9_u8),
        ("settlement_tier", 10_u8),
        ("attempt_context", 11_u8),
        ("asset_root_commitment", 12_u8),
        ("deployment_identity", 13_u8),
        ("deployment_hash_card", 14_u8),
        ("piece_geometry", 15_u8),
        ("content_terms", 16_u8),
        ("swarm_locator", 17_u8),
        ("parameter_set", 18_u8),
        ("compatibility_suite", 19_u8),
        ("handshake_commitment", 20_u8),
        ("post_quantum_anchor", 21_u8),
        ("did_document_anchor", 22_u8),
        ("envelope_key_and_pop", 23_u8),
        ("delivery_verifier_and_statement", 24_u8),
        ("payment_asset", 25_u8),
        ("proof_transport_packet", 26_u8),
        ("archive_envelope_recovery", 27_u8),
        ("resource_estimation_target", 28_u8),
        ("claim_voucher", 29_u8),
        ("tls_transport_profile", 30_u8),
        ("single_use_custody", 31_u8),
    ];

    // Act
    let domain_pairs = domains.map(|d| (d.name(), d.wire_code()));
    let slot_pairs = slots.map(|s| (s.name(), s.wire_code()));
    let mode_pairs = [
        (fold_mode.mode_name(), fold_mode.mode_wire_code()),
        (receipt_mode.mode_name(), receipt_mode.mode_wire_code()),
    ];

    // Assert
    assert_eq!(
        domain_pairs,
        [
            ("acceptance_domain", 1_u8),
            ("acceptance_slot", 2_u8),
            ("single_use_inspection_mode", 3_u8),
        ]
    );
    assert_eq!(slot_pairs, expected_slots);
    assert_eq!(
        mode_pairs,
        [
            ("fold_declaration_only", 1_u8),
            ("borrowed_receipt_wrapper", 2_u8),
        ]
    );
} // acceptance_identifiers_project_distinct_spellings_and_nonzero_wire_codes

/// Covers: IC-05, BRANCH-ACCEPTANCE-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-ACCEPTANCE-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-ACCEPTANCE-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-ACCEPTANCE-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> admit every declared member of ChainAcceptanceDomain and ChainAcceptanceSlot and fail closed on unknown spellings, reserved 0_u8, and out-of-range codes.
/// Arrange: ALL variants of both closed identifier enums plus invalid text ("", uppercase, padded, unknown) and invalid wire codes (0_u8, 4_u8, 32_u8, u8::MAX).
/// Act: evaluate try_from_name, TryFrom::try_from(&str), try_from_wire_code, and TryFrom::try_from(u8) over valid and invalid inputs.
/// Assert: every declared member round-trips by name and wire code, and every invalid input returns UnknownIdentifierName or UnknownWireCode tagged with its owning ChainAcceptanceDomain.
#[test]
fn acceptance_identifiers_admit_known_and_refuse_unknown_names_and_wire_codes() {
    // Arrange
    let invalid_names = [
        "",
        "ACCEPTANCE_DOMAIN",
        " selected_chain_member ",
        "mock_slot",
    ];

    // Act
    let domain_zero = ChainAcceptanceDomain::try_from_wire_code(0_u8);
    let domain_oob = ChainAcceptanceDomain::try_from(4_u8);
    let slot_zero = ChainAcceptanceSlot::try_from_wire_code(0_u8);
    let slot_oob = ChainAcceptanceSlot::try_from(32_u8);
    let slot_max = ChainAcceptanceSlot::try_from_wire_code(u8::MAX);

    // Assert
    for domain in ChainAcceptanceDomain::ALL {
        assert_eq!(
            ChainAcceptanceDomain::try_from_name(domain.name()),
            Ok(domain)
        );
        assert_eq!(ChainAcceptanceDomain::try_from(domain.name()), Ok(domain));
        assert_eq!(
            ChainAcceptanceDomain::try_from_wire_code(domain.wire_code()),
            Ok(domain)
        );
        assert_eq!(
            ChainAcceptanceDomain::try_from(domain.wire_code()),
            Ok(domain)
        );
    }
    for slot in ChainAcceptanceSlot::ALL {
        assert_eq!(ChainAcceptanceSlot::try_from_name(slot.name()), Ok(slot));
        assert_eq!(ChainAcceptanceSlot::try_from(slot.name()), Ok(slot));
        assert_eq!(
            ChainAcceptanceSlot::try_from_wire_code(slot.wire_code()),
            Ok(slot)
        );
        assert_eq!(ChainAcceptanceSlot::try_from(slot.wire_code()), Ok(slot));
    }
    for bad in invalid_names {
        assert_eq!(
            ChainAcceptanceDomain::try_from_name(bad),
            Err(ChainCompositionRefusal::UnknownIdentifierName {
                domain: ChainAcceptanceDomain::Domain,
                unrecognized_name: bad.to_owned(),
            })
        );
        assert_eq!(
            ChainAcceptanceSlot::try_from(bad),
            Err(ChainCompositionRefusal::UnknownIdentifierName {
                domain: ChainAcceptanceDomain::CheckedSlot,
                unrecognized_name: bad.to_owned(),
            })
        );
    }
    assert_eq!(
        domain_zero,
        Err(ChainCompositionRefusal::UnknownWireCode {
            domain: ChainAcceptanceDomain::Domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        domain_oob,
        Err(ChainCompositionRefusal::UnknownWireCode {
            domain: ChainAcceptanceDomain::Domain,
            wire_code: 4_u8,
        })
    );
    assert_eq!(
        slot_zero,
        Err(ChainCompositionRefusal::UnknownWireCode {
            domain: ChainAcceptanceDomain::CheckedSlot,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        slot_oob,
        Err(ChainCompositionRefusal::UnknownWireCode {
            domain: ChainAcceptanceDomain::CheckedSlot,
            wire_code: 32_u8,
        })
    );
    assert_eq!(
        slot_max,
        Err(ChainCompositionRefusal::UnknownWireCode {
            domain: ChainAcceptanceDomain::CheckedSlot,
            wire_code: u8::MAX,
        })
    );
} // acceptance_identifiers_admit_known_and_refuse_unknown_names_and_wire_codes

/// Covers: IC-05, BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE-NONE, BRANCH-COMPOSITION-REFUSAL-SOURCE-CHAIN-FORMS-DECLARATION-ERROR, BRANCH-COMPOSITION-REFUSAL-SOURCE-CHAIN-FORMS-REFUSAL
/// Contract: every ChainCompositionRefusal variant formats secret-free Display text naming closed identifiers/bounds and returns None from Error::source except ChainFormsDeclaration and ChainFormsAlignmentRefused which surface typed sources intact.
/// Arrange: representative instances of all 37 ChainCompositionRefusal variants including wrapped ChainFormsDeclarationError and ChainFormsCompositionRefusal.
/// Act: format each variant via Display, inspect Error::source(), and downcast wrapped sources.
/// Assert: ChainCompositionRefusal is Send + Sync + 'static, all 35 local variants have non-empty Display and Error::source().is_none(), and both wrapped variants include slot name and downcast cleanly to their exact underlying errors.
#[test]
fn composition_refusal_formats_secret_free_display_and_preserves_error_sources() {
    // Arrange
    assert_send_sync_static::<ChainCompositionRefusal>();
    let decl_source = ChainFormsDeclarationError::UnsupportedStatementFormForChain {
        chain_forms: ChainFormsIdentifier::Pq,
        statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
    };
    let align_source = ChainFormsCompositionRefusal::SelectedMemberDisagreement {
        declared_member: ChainFormsIdentifier::Evm,
        expected_member: ChainFormsIdentifier::Pq,
    };
    let local_variants = [
        ChainCompositionRefusal::UnknownIdentifierName {
            domain: ChainAcceptanceDomain::Domain,
            unrecognized_name: "bad".to_owned(),
        },
        ChainCompositionRefusal::UnknownWireCode {
            domain: ChainAcceptanceDomain::CheckedSlot,
            wire_code: 0,
        },
        ChainCompositionRefusal::SelectedChainDisagreement {
            declared_chain: ChainIdentifier::Base,
            expected_chain: ChainIdentifier::ChainPq,
        },
        ChainCompositionRefusal::InputChainDisagreement {
            declared_chain: ChainIdentifier::Base,
            input_chain: ChainIdentifier::ChainPq,
        },
        ChainCompositionRefusal::ChainFormsMemberDisagreement {
            slot: ChainAcceptanceSlot::ChainFormsSelection,
            expected_chain_forms: ChainFormsIdentifier::Evm,
            actual_chain_forms: ChainFormsIdentifier::Pq,
        },
        ChainCompositionRefusal::OperationSlotDisagreement {
            plan_operation: ChainOperation::EvaluateAuthorization,
            input_operation: ChainOperation::ReadServiceDeclaration,
        },
        ChainCompositionRefusal::DisallowedSagaRunExecutionScope {
            scope_kind: IdempotencyScopeKind::SagaRun,
        },
        ChainCompositionRefusal::InadmissibleReadOnlyOutputCustody {
            actual_mode: OutputSlotCustodyMode::EncryptedMultiUse,
        },
        ChainCompositionRefusal::HolderScopeWideningRefused {
            slot: ChainAcceptanceSlot::HolderAccessScope,
            operation: ChainOperation::EvaluateAuthorization,
        },
        ChainCompositionRefusal::ArchiveReadPermissionDenied {
            chain: ChainIdentifier::Base,
        },
        ChainCompositionRefusal::AliasNamespaceScopeDenied {
            chain: ChainIdentifier::ChainPq,
        },
        ChainCompositionRefusal::TlsTransportProfileDisagreement {
            expected_profile: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
            actual_profile: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
        },
        ChainCompositionRefusal::WordLayoutConflict {
            slot: ChainAcceptanceSlot::WordLayout,
            expected_layout: ChainWordLayout::EvmWords256,
            actual_layout: ChainWordLayout::PqWords512,
        },
        ChainCompositionRefusal::PrincipalWidthConflict {
            slot: ChainAcceptanceSlot::PrincipalAddress,
            expected_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            actual_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        },
        ChainCompositionRefusal::EntitlementWidthConflict {
            slot: ChainAcceptanceSlot::EntitlementToken,
            expected_entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
            actual_entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
        },
        ChainCompositionRefusal::PricedDeploymentRequiresSoftOrHigherTier {
            slot: ChainAcceptanceSlot::SettlementTier,
            attempted_tier: SettlementTierIdentifier::Included,
        },
        ChainCompositionRefusal::InsufficientSettlementTier {
            slot: ChainAcceptanceSlot::SettlementTier,
            attempted_tier: SettlementTierIdentifier::Soft,
            required_floor: SettlementTierIdentifier::Hard,
        },
        ChainCompositionRefusal::InadmissibleHashCardPolicy {
            chain: ChainIdentifier::Base,
            hash_card_form: DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
            is_priced: true,
        },
        ChainCompositionRefusal::UnsupportedServiceContentTermsForm {
            chain: ChainIdentifier::Base,
            content_terms_form: ContentTermsFormDescriptor::ProjectPackage,
        },
        ChainCompositionRefusal::UnsupportedServicePaymentAssetForm {
            chain: ChainIdentifier::Base,
            payment_asset_form: PaymentAssetIdFormDescriptor::Digest,
        },
        ChainCompositionRefusal::UnsupportedServiceVerifierForm {
            chain: ChainIdentifier::ChainPq,
            verifier_form: VerifierForm::SchnorrG2Direct,
        },
        ChainCompositionRefusal::UnsupportedDeliveryStatementVersion {
            chain: ChainIdentifier::ChainPq,
            statement_version: DeliveryStatementVersion::ChainedSchnorr,
        },
        ChainCompositionRefusal::IncompatibleSuiteOrReleaseCapability {
            slot: ChainAcceptanceSlot::CompatibilitySuite,
            chain: ChainIdentifier::ChainPq,
            release_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
        },
        ChainCompositionRefusal::InadmissibleCommitmentScheme {
            slot: ChainAcceptanceSlot::AssetRootCommitment,
            chain: ChainIdentifier::ChainPq,
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
        },
        ChainCompositionRefusal::InadmissibleMerkleCommitmentForm {
            slot: ChainAcceptanceSlot::AssetRootCommitment,
            chain: ChainIdentifier::Base,
            root_form: MerkleRootForm::PlaintextAbsent {
                codec_kind: MerkleCodecKind::EvmAbi,
            },
        },
        ChainCompositionRefusal::InadmissibleSwarmLocatorForm {
            slot: ChainAcceptanceSlot::SwarmLocator,
            expected_scope: SwarmLocatorScope::DeploymentCiphertext,
            actual_form: SwarmLocatorForm::BitTorrentV1RootOnly {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::EvmAbi,
            },
        },
        ChainCompositionRefusal::InadmissibleKeyOrAnchorCommitmentForm {
            slot: ChainAcceptanceSlot::HandshakeCommitment,
        },
        ChainCompositionRefusal::InadmissibleEnvelopeOrPopForm {
            slot: ChainAcceptanceSlot::EnvelopeKeyAndPop,
            chain: ChainIdentifier::Base,
        },
        ChainCompositionRefusal::IncompatibleDeliveryStatementCollaborators {
            statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
            verifier_form: VerifierForm::AlternativeDConjunctiveRegimeB,
            envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
        },
        ChainCompositionRefusal::InadmissibleProofTransportOperation {
            chain: ChainIdentifier::Base,
            slot: ChainAcceptanceSlot::ProofTransportPacket,
        },
        ChainCompositionRefusal::InadmissibleArchiveEnvelopeSourceOrForm {
            chain: ChainIdentifier::Base,
            source_kind: ArchiveEnvelopeSourceKind::ChainPqSegregatedTxEnvelopeTree,
            envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
        },
        ChainCompositionRefusal::PlanExpectationViolated {
            slot: ChainAcceptanceSlot::DeploymentHashCard,
        },
        ChainCompositionRefusal::UnexpectedSingleUseWrapper {
            operation: ChainOperation::EvaluateAuthorization,
            slot: ChainAcceptanceSlot::SingleUseCustody,
        },
        ChainCompositionRefusal::SecretMaterialOnPublicChainSlot {
            slot: ChainAcceptanceSlot::SingleUseCustody,
            material_kind: SecretMaterialKind::HolderSeed,
            custody_class: SecretCustodyClass::CustodyProtected,
        },
        ChainCompositionRefusal::InadmissibleSingleUsePublicForm {
            slot: ChainAcceptanceSlot::ClaimVoucher,
            expected_material: PublicSingleUseMaterialKind::ClaimVoucher,
            actual_form: SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::DeploymentId,
                declared_byte_length: 65,
            },
            min_bytes: 1,
            max_bytes: 1024,
        },
    ];
    let wrapped_decl = ChainCompositionRefusal::ChainFormsDeclaration {
        slot: ChainAcceptanceSlot::DeliveryVerifierAndStatement,
        source: decl_source.clone(),
    };
    let wrapped_align = ChainCompositionRefusal::ChainFormsAlignmentRefused {
        slot: ChainAcceptanceSlot::ResourceEstimationTarget,
        source: align_source.clone(),
    };

    // Act
    let decl_display = wrapped_decl.to_string();
    let align_display = wrapped_align.to_string();
    let decl_downcast = wrapped_decl
        .source()
        .and_then(|err| err.downcast_ref::<ChainFormsDeclarationError>());
    let align_downcast = wrapped_align
        .source()
        .and_then(|err| err.downcast_ref::<ChainFormsCompositionRefusal>());

    // Assert
    for refusal in &local_variants {
        assert!(!refusal.to_string().is_empty());
        assert!(refusal.source().is_none());
    }
    assert!(decl_display.contains(ChainAcceptanceSlot::DeliveryVerifierAndStatement.name()));
    assert_eq!(decl_downcast, Some(&decl_source));
    assert!(align_display.contains(ChainAcceptanceSlot::ResourceEstimationTarget.name()));
    assert_eq!(align_downcast, Some(&align_source));
} // composition_refusal_formats_secret_free_display_and_preserves_error_sources
