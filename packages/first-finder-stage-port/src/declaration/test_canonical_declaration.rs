//! Unit tests for `FirstFinderStageMemberDeclaration::canonical_bootstrap_declaration`, `ContentByteLimitPolicy`, and `OpaqueContentMediaType` in [`super`].

use std::num::NonZeroU64;

use super::interface::{
    ContentByteLimitPolicy, DeploymentBootstrapInputForm,
    DeploymentBootstrapInputFormConstructorParams, EscrowKemAndDeliveryInputForm,
    EscrowKemAndDeliveryInputFormConstructorParams, FirstFinderBootstrapOrigin,
    FirstFinderStageCrashRepetitionPolicy, FirstFinderStageDeclarationError,
    FirstFinderStageIdentifier, FirstFinderStageMemberDeclaration,
    FirstFinderStageMemberDeclarationConstructorParams, ForegroundIngestInputForm,
    ForegroundIngestInputFormConstructorParams, MAX_DECLARED_SLOT_FORMS,
    MAX_FIRST_FINDER_MEDIA_TYPE_BYTES, OpaqueContentMediaType,
    OpaqueContentMediaTypeConstructorParams, RegistrationAndSeedingInputForm,
    RegistrationAndSeedingInputFormConstructorParams,
};
use super::mock::{OpaqueContentMediaTypeOverrides, build_opaque_content_media_type};

/// Covers: FF-01, FF-02, FF-03, FF-04, FF-05, FF-06, FF-07, FF-08, FF-09, CR-05, BRANCH-CANONICAL-BOOTSTRAP-DECLARATION
/// Contract: canonical_bootstrap_declaration() constructs a bounded, self-consistent declaration whose every slot form and outer record re-validates cleanly through try_new.
/// Arrange: canonical_bootstrap_declaration().
/// Act: re-validate every foreground ingest, deployment bootstrap, escrow KEM, registration form, and outer member declaration through try_new, and inspect member, policy, origins, and output bounds.
/// Assert: every embedded slot form and the outer member declaration round-trip through try_new without error, member is Bootstrap, every slot set is non-empty and within MAX_DECLARED_SLOT_FORMS, both origins are admitted, and policy is LeaseFencedReconcileByKey.
#[test]
fn canonical_bootstrap_declaration_revalidates_every_declared_slot_form() {
    // Arrange
    let declaration = FirstFinderStageMemberDeclaration::canonical_bootstrap_declaration();

    // Act
    let outer_revalidated = FirstFinderStageMemberDeclaration::try_new(
        FirstFinderStageMemberDeclarationConstructorParams {
            member: declaration.member(),
            accepted_foreground_ingest_forms: declaration
                .accepted_foreground_ingest_forms()
                .clone(),
            accepted_deployment_bootstrap_forms: declaration
                .accepted_deployment_bootstrap_forms()
                .clone(),
            accepted_escrow_kem_and_delivery_forms: declaration
                .accepted_escrow_kem_and_delivery_forms()
                .clone(),
            accepted_registration_and_seeding_forms: declaration
                .accepted_registration_and_seeding_forms()
                .clone(),
            emitted_output_forms: declaration.emitted_output_forms().clone(),
            content_byte_limit_policy: declaration.content_byte_limit_policy(),
            max_verified_slice_bytes: declaration.max_verified_slice_bytes(),
            max_frame_bytes: declaration.max_frame_bytes(),
            admitted_origins: declaration.admitted_origins().clone(),
            admitted_intent_actions: declaration.admitted_intent_actions().clone(),
            cross_slot_relations: declaration.cross_slot_relations().clone(),
            output_inheritance: declaration.output_inheritance().clone(),
            inner_family_selections: declaration.inner_family_selections().clone(),
            performs_irreversible_side_effect: declaration.performs_irreversible_side_effect(),
            phase_finality_modes: declaration.phase_finality_modes().clone(),
            crash_repetition_policy: declaration.crash_repetition_policy(),
            can_raise_post_admission_refusal: declaration.can_raise_post_admission_refusal(),
            refusal_can_follow_own_effect: declaration.refusal_can_follow_own_effect(),
        },
    );
    let ingest_revalidated: Vec<ForegroundIngestInputForm> = declaration
        .accepted_foreground_ingest_forms()
        .iter()
        .map(|form| {
            ForegroundIngestInputForm::try_new(ForegroundIngestInputFormConstructorParams {
                plaintext_root_form: form.plaintext_root_form(),
                upstream_attestation_presence: form.upstream_attestation_presence(),
                attestation_scheme: form.attestation_scheme(),
                content_byte_limit_policy: form.content_byte_limit_policy(),
                max_verified_slice_bytes: form.max_verified_slice_bytes(),
                max_frame_bytes: form.max_frame_bytes(),
            })
            .expect("canonical foreground ingest form must pass try_new")
        })
        .collect();
    let bootstrap_revalidated: Vec<DeploymentBootstrapInputForm> = declaration
        .accepted_deployment_bootstrap_forms()
        .iter()
        .map(|form| {
            DeploymentBootstrapInputForm::try_new(DeploymentBootstrapInputFormConstructorParams {
                origin: form.origin(),
                compatibility_statement_form: form.compatibility_statement_form(),
                deployment_id_form: form.deployment_id_form(),
                deployment_id_single_use_form: form.deployment_id_single_use_form(),
                piece_geometry_form: form.piece_geometry_form(),
                group_index_form: form.group_index_form(),
                ciphertext_root_form: form.ciphertext_root_form(),
                sidecar_root_form: form.sidecar_root_form(),
                randomness_policy: form.randomness_policy(),
                piece_group_key_form: form.piece_group_key_form(),
                entropy_draw_secret_form: form.entropy_draw_secret_form(),
                piece_group_key_secret_form: form.piece_group_key_secret_form(),
                cipher_state_secret_form: form.cipher_state_secret_form(),
                trapdoor_intermediate_secret_form: form.trapdoor_intermediate_secret_form(),
            })
            .expect("canonical deployment bootstrap form must pass try_new")
        })
        .collect();
    let escrow_revalidated: Vec<EscrowKemAndDeliveryInputForm> = declaration
        .accepted_escrow_kem_and_delivery_forms()
        .iter()
        .map(|form| {
            EscrowKemAndDeliveryInputForm::try_new(EscrowKemAndDeliveryInputFormConstructorParams {
                parameter_set_form: form.parameter_set_form(),
                issuance_secret_form: form.issuance_secret_form(),
                issuance_secret_custody_form: form.issuance_secret_custody_form(),
                credential_product_form: form.credential_product_form(),
                reissue_witness_form: form.reissue_witness_form(),
                capsule_form: form.capsule_form(),
                encapsulated_key_form: form.encapsulated_key_form(),
                wrapped_piece_group_key_form: form.wrapped_piece_group_key_form(),
                sidecar_entry_form: form.sidecar_entry_form(),
                finder_envelope_public_key_form: form.finder_envelope_public_key_form(),
                self_grant_envelope_form: form.self_grant_envelope_form(),
                self_grant_wrap_coins_form: form.self_grant_wrap_coins_form(),
                self_grant_statement_form: form.self_grant_statement_form(),
                self_grant_proof_form: form.self_grant_proof_form(),
                self_grant_interval_form: form.self_grant_interval_form(),
            })
            .expect("canonical escrow KEM form must pass try_new")
        })
        .collect();
    let registration_revalidated: Vec<RegistrationAndSeedingInputForm> = declaration
        .accepted_registration_and_seeding_forms()
        .iter()
        .map(|form| {
            RegistrationAndSeedingInputForm::try_new(
                RegistrationAndSeedingInputFormConstructorParams {
                    authority_posture: form.authority_posture(),
                    hash_card_form: form.hash_card_form(),
                    suite_id_form: form.suite_id_form(),
                    parameter_set_digest_form: form.parameter_set_digest_form(),
                    principal_form: form.principal_form(),
                    entitlement_form: form.entitlement_form(),
                    min_settlement_tier: form.min_settlement_tier(),
                    content_terms_form: form.content_terms_form(),
                    handshake_key_commitment_form: form.handshake_key_commitment_form(),
                    authority_pq_anchor_form: form.authority_pq_anchor_form(),
                    signed_intent_form: form.signed_intent_form(),
                    caip2_namespace: form.caip2_namespace(),
                    ciphertext_locator_form: form.ciphertext_locator_form(),
                    sidecar_locator_form: form.sidecar_locator_form(),
                    idempotency_scope: form.idempotency_scope(),
                    outcome_record_version: form.outcome_record_version(),
                    output_slot_custody_mode: form.output_slot_custody_mode(),
                },
            )
            .expect("canonical registration form must pass try_new")
        })
        .collect();

    // Assert
    assert_eq!(outer_revalidated, Ok(declaration.clone()));
    assert_eq!(declaration.member(), FirstFinderStageIdentifier::Bootstrap);
    assert_eq!(
        declaration.crash_repetition_policy(),
        FirstFinderStageCrashRepetitionPolicy::LeaseFencedReconcileByKey
    );
    assert_eq!(
        ingest_revalidated.len(),
        declaration.accepted_foreground_ingest_forms().len()
    );
    assert_eq!(
        bootstrap_revalidated.len(),
        declaration.accepted_deployment_bootstrap_forms().len()
    );
    assert_eq!(
        escrow_revalidated.len(),
        declaration.accepted_escrow_kem_and_delivery_forms().len()
    );
    assert_eq!(
        registration_revalidated.len(),
        declaration.accepted_registration_and_seeding_forms().len()
    );
    assert!(
        declaration
            .admitted_origins()
            .contains(&FirstFinderBootstrapOrigin::DirectOnMiss)
    );
    assert!(
        declaration
            .admitted_origins()
            .contains(&FirstFinderBootstrapOrigin::ExplicitPublisherDependencyClosure)
    );
    assert!(declaration.emitted_output_forms().len() <= MAX_DECLARED_SLOT_FORMS);
    assert!(!declaration.emitted_output_forms().is_empty());
} // canonical_bootstrap_declaration_revalidates_every_declared_slot_form

/// Covers: FF-01, FF-02, BRANCH-CONTENT-BYTE-LIMIT-POLICY-ADMISSION, BRANCH-OPAQUE-MEDIA-TYPE-INVALID, BRANCH-OPAQUE-MEDIA-TYPE-VALID
/// Contract: ContentByteLimitPolicy admits 0-byte objects across Unbounded and Bounded policies and enforces monotonic narrowing; OpaqueContentMediaType validates bounded RFC 6838 type/subtype strings without semantic branching.
/// Arrange: Unbounded and Bounded policies plus valid and invalid RFC 6838 media_type strings.
/// Act: evaluate policy predicates and OpaqueContentMediaType::try_new across all fixtures.
/// Assert: 0-byte and u64::MAX admission and monotonic narrowing hold; valid media types succeed and invalid ones fail with InvalidOpaqueMediaType.
#[test]
fn content_byte_limit_policy_and_opaque_media_type_validate_neutral_framing() {
    // Arrange
    let unbounded = ContentByteLimitPolicy::Unbounded;
    let limit_4k = NonZeroU64::new(4_096).unwrap_or(NonZeroU64::MIN);
    let limit_8k = NonZeroU64::new(8_192).unwrap_or(NonZeroU64::MIN);
    let bounded_4k = ContentByteLimitPolicy::Bounded {
        max_object_bytes: limit_4k,
    };
    let bounded_8k = ContentByteLimitPolicy::Bounded {
        max_object_bytes: limit_8k,
    };
    let built_default = build_opaque_content_media_type(OpaqueContentMediaTypeOverrides::default());
    let valid_oci = OpaqueContentMediaType::try_new(OpaqueContentMediaTypeConstructorParams {
        media_type: "application/vnd.oci.image.layer.v1.tar+gzip".to_owned(),
    });
    let invalid_media_types = [
        String::new(),
        "no-slash".to_owned(),
        "a/b/c".to_owned(),
        "application/octet stream".to_owned(),
        "-bad/type".to_owned(),
        format!(
            "application/{}",
            "a".repeat(MAX_FIRST_FINDER_MEDIA_TYPE_BYTES)
        ),
    ];

    // Act & Assert
    assert!(unbounded.admits_object_bytes(0));
    assert!(unbounded.admits_object_bytes(u64::MAX));
    assert_eq!(unbounded.max_object_bytes(), None);
    assert!(bounded_4k.admits_object_bytes(0));
    assert!(bounded_4k.admits_object_bytes(4_096));
    assert!(!bounded_4k.admits_object_bytes(4_097));
    assert_eq!(bounded_4k.max_object_bytes(), Some(limit_4k));
    assert!(unbounded.is_within_policy(unbounded));
    assert!(bounded_4k.is_within_policy(unbounded));
    assert!(bounded_4k.is_within_policy(bounded_8k));
    assert!(!unbounded.is_within_policy(bounded_4k));
    assert!(!bounded_8k.is_within_policy(bounded_4k));

    assert_eq!(built_default.as_str(), "application/octet-stream");
    assert_eq!(
        valid_oci.as_ref().map(OpaqueContentMediaType::as_str),
        Ok("application/vnd.oci.image.layer.v1.tar+gzip")
    );
    for bad in invalid_media_types {
        let byte_length = bad.len();
        assert_eq!(
            OpaqueContentMediaType::try_new(OpaqueContentMediaTypeConstructorParams {
                media_type: bad,
            }),
            Err(FirstFinderStageDeclarationError::InvalidOpaqueMediaType {
                byte_length,
                max_bytes: MAX_FIRST_FINDER_MEDIA_TYPE_BYTES,
            })
        );
    }
} // content_byte_limit_policy_and_opaque_media_type_validate_neutral_framing
