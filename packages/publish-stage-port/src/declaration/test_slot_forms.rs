//! Unit tests for `PublishStageInputForms`, `PublishStageOutputInheritance`, and `PublishStageOutputForms` in [`super`].

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor,
    SidecarEntryFormDescriptor, SidecarWrapSuiteIdentifier, WrappedPieceGroupKeyFormDescriptor,
};
use protocol_products::credential_forms::{CredentialForm, IssuanceSecretFormDescriptor};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    PopStatementFormDescriptor,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};
use protocol_products::piece_geometry::CounterLayout;
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm, SwarmLocatorScope};

use super::interface::{
    MAX_PUBLISHER_DERIVATION_SEED_BYTES, MIN_PUBLISHER_DERIVATION_SEED_BYTES,
    PublishStageDeclarationError, PublishStageInputForms, PublishStageInputSlotRole,
    PublishStageOutputForms, PublishStageOutputInheritance, PublishStageOutputSlotRole,
};
use super::mock::{
    PublishStageInputFormsConstructorParamsOverrides,
    PublishStageOutputFormsConstructorParamsOverrides,
    PublishStageOutputInheritanceParamsOverrides,
    build_publish_stage_input_forms_constructor_params,
    build_publish_stage_output_forms_constructor_params,
    build_publish_stage_output_inheritance_params,
};

/// Covers: PC-01, CR-05, R10, BRANCH-INPUT-FORMS-INVALID-MERKLE-ROLE, BRANCH-INPUT-FORMS-CREDENTIAL-MISMATCH, BRANCH-INPUT-FORMS-COUNTER-LAYOUT-MISMATCH, BRANCH-INPUT-FORMS-WRAP-SUITE-MISMATCH
/// Contract: PublishStageInputForms::try_new refuses misplaced Merkle root roles, cross-slot credential mismatches across every cryptographic slot, counter-layout mismatches, and wrap-suite mismatches.
/// Arrange: invalid input-form parameter bundles mutating plaintext/ciphertext/sidecar Merkle roles, issuance/capsule/encapsulated-key/sidecar-entry/delivery-statement credential forms, piece-group and wrapped-key counter layouts, and sidecar wrap suite.
/// Act: invoke PublishStageInputForms::try_new on each invalid bundle.
/// Assert: every bundle fails with its exact PublishStageDeclarationError variant and expected/actual descriptors.
#[test]
fn input_forms_refuses_merkle_credential_counter_and_wrap_suite_mismatches() {
    // Arrange
    let wrong_plaintext = MerkleRootForm::ClaimSet {
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let wrong_ciphertext = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let wrong_sidecar = MerkleRootForm::Ciphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::EvmAbi,
    };

    let bad_pt = build_publish_stage_input_forms_constructor_params(
        PublishStageInputFormsConstructorParamsOverrides {
            plaintext_root_form: Some(wrong_plaintext),
            ..Default::default()
        },
    );
    let bad_ct = build_publish_stage_input_forms_constructor_params(
        PublishStageInputFormsConstructorParamsOverrides {
            ciphertext_root_form: Some(wrong_ciphertext),
            ..Default::default()
        },
    );
    let bad_sc = build_publish_stage_input_forms_constructor_params(
        PublishStageInputFormsConstructorParamsOverrides {
            sidecar_root_form: Some(wrong_sidecar),
            ..Default::default()
        },
    );
    let bad_issuance = build_publish_stage_input_forms_constructor_params(
        PublishStageInputFormsConstructorParamsOverrides {
            issuance_secret_form: Some(IssuanceSecretFormDescriptor::C12MpCat3Asset),
            ..Default::default()
        },
    );
    let bad_capsule = build_publish_stage_input_forms_constructor_params(
        PublishStageInputFormsConstructorParamsOverrides {
            capsule_form: Some(CapsuleFormDescriptor::C12MpCat3Asset),
            ..Default::default()
        },
    );
    let bad_encap = build_publish_stage_input_forms_constructor_params(
        PublishStageInputFormsConstructorParamsOverrides {
            encapsulated_key_form: Some(EncapsulatedKeyFormDescriptor::C12MpCat3Asset),
            ..Default::default()
        },
    );
    let bad_sidecar_cred = build_publish_stage_input_forms_constructor_params(
        PublishStageInputFormsConstructorParamsOverrides {
            sidecar_entry_form: Some(SidecarEntryFormDescriptor::C12MpCat3AssetKmac256),
            ..Default::default()
        },
    );
    let bad_stmt_cred = build_publish_stage_input_forms_constructor_params(
        PublishStageInputFormsConstructorParamsOverrides {
            delivery_statement_form: Some(
                DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeBAsset,
            ),
            ..Default::default()
        },
    );
    let bad_key_counter = build_publish_stage_input_forms_constructor_params(
        PublishStageInputFormsConstructorParamsOverrides {
            piece_group_key_form: Some(PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo),
            ..Default::default()
        },
    );
    let bad_wrapped_counter = build_publish_stage_input_forms_constructor_params(
        PublishStageInputFormsConstructorParamsOverrides {
            wrapped_piece_group_key_form: Some(
                WrappedPieceGroupKeyFormDescriptor::Kmac256NinetySixIvThirtyTwo,
            ),
            ..Default::default()
        },
    );
    let bad_wrap_suite = build_publish_stage_input_forms_constructor_params(
        PublishStageInputFormsConstructorParamsOverrides {
            wrapped_piece_group_key_form: Some(
                WrappedPieceGroupKeyFormDescriptor::Blake3KeyedSixtyFourIvSixtyFour,
            ),
            ..Default::default()
        },
    );

    // Act
    let r_pt = PublishStageInputForms::try_new(bad_pt);
    let r_ct = PublishStageInputForms::try_new(bad_ct);
    let r_sc = PublishStageInputForms::try_new(bad_sc);
    let cred_results = [
        PublishStageInputForms::try_new(bad_issuance),
        PublishStageInputForms::try_new(bad_capsule),
        PublishStageInputForms::try_new(bad_encap),
        PublishStageInputForms::try_new(bad_sidecar_cred),
        PublishStageInputForms::try_new(bad_stmt_cred),
    ];
    let counter_results = [
        PublishStageInputForms::try_new(bad_key_counter),
        PublishStageInputForms::try_new(bad_wrapped_counter),
    ];
    let r_wrap = PublishStageInputForms::try_new(bad_wrap_suite);

    // Assert
    assert_eq!(
        r_pt,
        Err(PublishStageDeclarationError::InvalidMerkleRootSlotRole {
            slot: PublishStageInputSlotRole::MerkleCommitments,
            form: wrong_plaintext,
        })
    );
    assert_eq!(
        r_ct,
        Err(PublishStageDeclarationError::InvalidMerkleRootSlotRole {
            slot: PublishStageInputSlotRole::MerkleCommitments,
            form: wrong_ciphertext,
        })
    );
    assert_eq!(
        r_sc,
        Err(PublishStageDeclarationError::InvalidMerkleRootSlotRole {
            slot: PublishStageInputSlotRole::MerkleCommitments,
            form: wrong_sidecar,
        })
    );
    for result in cred_results {
        assert_eq!(
            result,
            Err(PublishStageDeclarationError::CredentialFormSlotMismatch {
                expected: CredentialForm::C12MpCat5Asset,
                actual: CredentialForm::C12MpCat3Asset,
            })
        );
    }
    for result in counter_results {
        assert_eq!(
            result,
            Err(PublishStageDeclarationError::CounterLayoutSlotMismatch {
                expected: CounterLayout::SixtyFourIvSixtyFour,
                actual: CounterLayout::NinetySixIvThirtyTwo,
            })
        );
    }
    assert_eq!(
        r_wrap,
        Err(PublishStageDeclarationError::WrapSuiteSlotMismatch {
            expected: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
            actual: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
        })
    );
} // input_forms_refuses_merkle_credential_counter_and_wrap_suite_mismatches

/// Covers: PC-01, CR-05, R10, BRANCH-INPUT-FORMS-DELIVERY-ENVELOPE-MISMATCH, BRANCH-INPUT-FORMS-INVALID-PUBLISHER-SEED, BRANCH-INPUT-FORMS-VALID
/// Contract: PublishStageInputForms::try_new refuses delivery proof, recipient public-key, envelope product, PoP algebra, and publisher seed mismatches, and admits coherent bundles with either Some or None publisher seed.
/// Arrange: six invalid delivery/envelope/PoP/seed bundles plus two valid bundles (with explicit publisher seed and with None seed).
/// Act: invoke PublishStageInputForms::try_new on all eight bundles and inspect getters on the valid bundles.
/// Assert: every invalid bundle fails with its exact slot-mismatch or seed error, and valid bundles preserve all 31 slot descriptors across getters.
#[test]
fn input_forms_enforces_delivery_envelope_pop_seed_and_valid_construction() {
    // Arrange
    let bad_proof = build_publish_stage_input_forms_constructor_params(
        PublishStageInputFormsConstructorParamsOverrides {
            delivery_proof_form: Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA),
            ..Default::default()
        },
    );
    let bad_pk = build_publish_stage_input_forms_constructor_params(
        PublishStageInputFormsConstructorParamsOverrides {
            envelope_public_key_form: Some(EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient),
            ..Default::default()
        },
    );
    let bad_env = build_publish_stage_input_forms_constructor_params(
        PublishStageInputFormsConstructorParamsOverrides {
            envelope_product_form: Some(EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe),
            ..Default::default()
        },
    );
    let bad_pop = build_publish_stage_input_forms_constructor_params(
        PublishStageInputFormsConstructorParamsOverrides {
            pop_statement_form: Some(PopStatementFormDescriptor::MlweCat3T1ShortKeyPop),
            ..Default::default()
        },
    );
    let bad_seed_kind = build_publish_stage_input_forms_constructor_params(
        PublishStageInputFormsConstructorParamsOverrides {
            publisher_seed_form: Some(Some(SecretFormDescriptor::WrappingKey {
                declared_byte_length: 32,
            })),
            ..Default::default()
        },
    );
    let bad_seed_len = build_publish_stage_input_forms_constructor_params(
        PublishStageInputFormsConstructorParamsOverrides {
            publisher_seed_form: Some(Some(SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length: 16,
            })),
            ..Default::default()
        },
    );
    let valid_explicit = build_publish_stage_input_forms_constructor_params(Default::default());
    let valid_none_seed = build_publish_stage_input_forms_constructor_params(
        PublishStageInputFormsConstructorParamsOverrides {
            publisher_seed_form: Some(None),
            ..Default::default()
        },
    );

    // Act
    let r_proof = PublishStageInputForms::try_new(bad_proof);
    let r_pk = PublishStageInputForms::try_new(bad_pk);
    let r_env = PublishStageInputForms::try_new(bad_env);
    let r_pop = PublishStageInputForms::try_new(bad_pop);
    let r_seed_kind = PublishStageInputForms::try_new(bad_seed_kind);
    let r_seed_len = PublishStageInputForms::try_new(bad_seed_len);
    let r_valid = PublishStageInputForms::try_new(valid_explicit);
    let r_valid_none = PublishStageInputForms::try_new(valid_none_seed);

    // Assert
    assert_eq!(
        r_proof,
        Err(
            PublishStageDeclarationError::DeliveryProofFormSlotMismatch {
                expected: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
                actual: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA,
            }
        )
    );
    assert_eq!(
        r_pk,
        Err(
            PublishStageDeclarationError::EnvelopePublicKeySlotMismatch {
                expected: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                actual: EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient,
            }
        )
    );
    assert_eq!(
        r_env,
        Err(PublishStageDeclarationError::EnvelopeFormSlotMismatch {
            expected: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
            actual: EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe,
        })
    );
    assert_eq!(
        r_pop,
        Err(PublishStageDeclarationError::PopAlgebraSlotMismatch {
            expected: EnvelopeAlgebraIdentifier::ModuleLweCat5,
            actual: EnvelopeAlgebraIdentifier::ModuleLweCat3,
        })
    );
    assert_eq!(
        r_seed_kind,
        Err(
            PublishStageDeclarationError::InvalidPublisherSeedMaterialKind {
                actual_kind: SecretMaterialKind::WrappingKey,
            }
        )
    );
    assert_eq!(
        r_seed_len,
        Err(
            PublishStageDeclarationError::PublisherSeedByteLengthOutOfBounds {
                declared_byte_length: 16,
                min_bytes: MIN_PUBLISHER_DERIVATION_SEED_BYTES,
                max_bytes: MAX_PUBLISHER_DERIVATION_SEED_BYTES,
            }
        )
    );
    let (Ok(explicit), Ok(none_seed)) = (&r_valid, &r_valid_none) else {
        assert!(r_valid.is_ok() && r_valid_none.is_ok());
        return;
    };
    assert_eq!(
        explicit.deployment_id_form(),
        valid_explicit.deployment_id_form
    );
    assert_eq!(
        explicit.compatibility_statement_form(),
        valid_explicit.compatibility_statement_form
    );
    assert_eq!(explicit.release_set_form(), valid_explicit.release_set_form);
    assert_eq!(
        explicit.piece_geometry_form(),
        valid_explicit.piece_geometry_form
    );
    assert_eq!(explicit.group_index_form(), valid_explicit.group_index_form);
    assert_eq!(
        explicit.plaintext_root_form(),
        valid_explicit.plaintext_root_form
    );
    assert_eq!(
        explicit.ciphertext_root_form(),
        valid_explicit.ciphertext_root_form
    );
    assert_eq!(
        explicit.sidecar_root_form(),
        valid_explicit.sidecar_root_form
    );
    assert_eq!(
        explicit.content_terms_form(),
        valid_explicit.content_terms_form
    );
    assert_eq!(
        explicit.swarm_locator_form(),
        valid_explicit.swarm_locator_form
    );
    assert_eq!(
        explicit.payment_asset_form(),
        valid_explicit.payment_asset_form
    );
    assert_eq!(
        explicit.upstream_attestation_presence(),
        valid_explicit.upstream_attestation_presence
    );
    assert_eq!(
        explicit.publisher_seed_form(),
        valid_explicit.publisher_seed_form
    );
    assert_eq!(
        explicit.parameter_set_form(),
        valid_explicit.parameter_set_form
    );
    assert_eq!(
        explicit.issuance_secret_form(),
        valid_explicit.issuance_secret_form
    );
    assert_eq!(explicit.capsule_form(), valid_explicit.capsule_form);
    assert_eq!(
        explicit.encapsulated_key_form(),
        valid_explicit.encapsulated_key_form
    );
    assert_eq!(
        explicit.piece_group_key_form(),
        valid_explicit.piece_group_key_form
    );
    assert_eq!(
        explicit.wrapped_piece_group_key_form(),
        valid_explicit.wrapped_piece_group_key_form
    );
    assert_eq!(
        explicit.sidecar_entry_form(),
        valid_explicit.sidecar_entry_form
    );
    assert_eq!(
        explicit.envelope_public_key_form(),
        valid_explicit.envelope_public_key_form
    );
    assert_eq!(
        explicit.envelope_product_form(),
        valid_explicit.envelope_product_form
    );
    assert_eq!(
        explicit.pop_statement_form(),
        valid_explicit.pop_statement_form
    );
    assert_eq!(
        explicit.delivery_statement_form(),
        valid_explicit.delivery_statement_form
    );
    assert_eq!(
        explicit.delivery_proof_form(),
        valid_explicit.delivery_proof_form
    );
    assert_eq!(
        explicit.signed_intent_form(),
        valid_explicit.signed_intent_form
    );
    assert_eq!(
        explicit.authority_proof_class(),
        valid_explicit.authority_proof_class
    );
    assert_eq!(
        explicit.claim_voucher_form(),
        valid_explicit.claim_voucher_form
    );
    assert_eq!(
        explicit.pq_key_commitment_form(),
        valid_explicit.pq_key_commitment_form
    );
    assert_eq!(
        explicit.did_document_anchor_form(),
        valid_explicit.did_document_anchor_form
    );
    assert_eq!(
        explicit.handshake_key_commitment_form(),
        valid_explicit.handshake_key_commitment_form
    );
    assert_eq!(none_seed.publisher_seed_form(), None);
} // input_forms_enforces_delivery_envelope_pop_seed_and_valid_construction

/// Covers: PC-01, FF-09, R10, BRANCH-OUTPUT-INHERITANCE-FROM-PARAMS, BRANCH-OUTPUT-FORMS-LOCATOR-SCOPE-MISMATCH, BRANCH-OUTPUT-FORMS-PROOF-OR-CREDENTIAL-MISMATCH, BRANCH-OUTPUT-FORMS-VALID
/// Contract: PublishStageOutputInheritance::from_params copies all eight input-slot provenance roles infallibly, and PublishStageOutputForms::try_new refuses wrong locator scopes, mismatched delivery proof, and mismatched sidecar credential while admitting valid bundles.
/// Arrange: custom PublishStageOutputInheritanceParams, four invalid PublishStageOutputFormsConstructorParams bundles, and one valid output-forms bundle.
/// Act: construct PublishStageOutputInheritance and invoke PublishStageOutputForms::try_new on all five bundles.
/// Assert: all eight inheritance getters match, every invalid output bundle returns its exact refusal error, and the valid output bundle preserves all nine fields across getters.
#[test]
fn output_inheritance_and_output_forms_enforce_scopes_proof_and_credential_parity() {
    // Arrange
    let inheritance_params = build_publish_stage_output_inheritance_params(
        PublishStageOutputInheritanceParamsOverrides {
            hash_card_authority_source: Some(PublishStageInputSlotRole::SignedIntentAndLocators),
            ..Default::default()
        },
    );
    let root_only_locator = SwarmLocatorForm::BitTorrentV1RootOnly {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let bad_ct_locator = build_publish_stage_output_forms_constructor_params(
        PublishStageOutputFormsConstructorParamsOverrides {
            ciphertext_locator_form: Some(root_only_locator),
            ..Default::default()
        },
    );
    let bad_sc_locator = build_publish_stage_output_forms_constructor_params(
        PublishStageOutputFormsConstructorParamsOverrides {
            sidecar_locator_form: Some(root_only_locator),
            ..Default::default()
        },
    );
    let bad_proof = build_publish_stage_output_forms_constructor_params(
        PublishStageOutputFormsConstructorParamsOverrides {
            delivery_proof_form: Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA),
            ..Default::default()
        },
    );
    let bad_cred = build_publish_stage_output_forms_constructor_params(
        PublishStageOutputFormsConstructorParamsOverrides {
            sidecar_entry_form: Some(SidecarEntryFormDescriptor::C12MpCat3AssetKmac256),
            ..Default::default()
        },
    );
    let valid_params = build_publish_stage_output_forms_constructor_params(Default::default());

    // Act
    let inheritance = PublishStageOutputInheritance::from_params(inheritance_params);
    let r_ct_loc = PublishStageOutputForms::try_new(bad_ct_locator);
    let r_sc_loc = PublishStageOutputForms::try_new(bad_sc_locator);
    let r_proof = PublishStageOutputForms::try_new(bad_proof);
    let r_cred = PublishStageOutputForms::try_new(bad_cred);
    let r_valid = PublishStageOutputForms::try_new(valid_params);

    // Assert
    assert_eq!(
        inheritance.hash_card_terms_source(),
        inheritance_params.hash_card_terms_source
    );
    assert_eq!(
        inheritance.hash_card_statement_source(),
        inheritance_params.hash_card_statement_source
    );
    assert_eq!(
        inheritance.hash_card_geometry_source(),
        inheritance_params.hash_card_geometry_source
    );
    assert_eq!(
        inheritance.hash_card_commitments_source(),
        inheritance_params.hash_card_commitments_source
    );
    assert_eq!(
        inheritance.hash_card_authority_source(),
        PublishStageInputSlotRole::SignedIntentAndLocators
    );
    assert_eq!(
        inheritance.sidecar_credential_source(),
        inheritance_params.sidecar_credential_source
    );
    assert_eq!(
        inheritance.locator_commitment_source(),
        inheritance_params.locator_commitment_source
    );
    assert_eq!(
        inheritance.delivery_envelope_source(),
        inheritance_params.delivery_envelope_source
    );
    assert_eq!(
        r_ct_loc,
        Err(PublishStageDeclarationError::LocatorScopeMismatch {
            slot: PublishStageOutputSlotRole::CiphertextLocator,
            expected_scope: SwarmLocatorScope::DeploymentCiphertext,
            actual_scope: SwarmLocatorScope::RootOnly,
        })
    );
    assert_eq!(
        r_sc_loc,
        Err(PublishStageDeclarationError::LocatorScopeMismatch {
            slot: PublishStageOutputSlotRole::SidecarLocator,
            expected_scope: SwarmLocatorScope::DeploymentSidecar,
            actual_scope: SwarmLocatorScope::RootOnly,
        })
    );
    assert_eq!(
        r_proof,
        Err(
            PublishStageDeclarationError::DeliveryProofFormSlotMismatch {
                expected: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
                actual: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA,
            }
        )
    );
    assert_eq!(
        r_cred,
        Err(PublishStageDeclarationError::CredentialFormSlotMismatch {
            expected: CredentialForm::C12MpCat5Asset,
            actual: CredentialForm::C12MpCat3Asset,
        })
    );
    let Ok(output) = r_valid else {
        assert!(r_valid.is_ok());
        return;
    };
    assert_eq!(output.hash_card_form(), valid_params.hash_card_form);
    assert_eq!(output.sidecar_entry_form(), valid_params.sidecar_entry_form);
    assert_eq!(
        output.ciphertext_locator_form(),
        valid_params.ciphertext_locator_form
    );
    assert_eq!(
        output.sidecar_locator_form(),
        valid_params.sidecar_locator_form
    );
    assert_eq!(
        output.delivery_statement_form(),
        valid_params.delivery_statement_form
    );
    assert_eq!(
        output.delivery_proof_form(),
        valid_params.delivery_proof_form
    );
    assert_eq!(
        output.outcome_record_version(),
        valid_params.outcome_record_version
    );
    assert_eq!(
        output.output_slot_custody_mode(),
        valid_params.output_slot_custody_mode
    );
    assert_eq!(output.inheritance(), valid_params.inheritance);
} // output_inheritance_and_output_forms_enforce_scopes_proof_and_credential_parity
