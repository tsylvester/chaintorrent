//! Unit tests proving secret-free `Display`, `Error::source() == None`, and thread-safety bounds for [`ResolutionStageCompositionRefusal`].

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};
use protocol_products::swarm_locators::SwarmLocatorKind;

use crate::declaration::{
    ResolutionCrashRepetitionPolicy, ResolutionCrossSlotRelation, ResolutionInnerFamilySlot,
    ResolutionOperatingMode, ResolutionStageFinalityMode, ResolutionStageIdentifier,
    ResolutionStageInputForm, ResolutionStageInputSlot, ResolutionStageOperationKind,
    ResolutionStageOutputForm,
};

use super::interface::ResolutionStageCompositionRefusal;

fn assert_send_sync_static<T: Error + Send + Sync + 'static>() {}

/// Covers: IC-05, BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE
/// Contract: every ResolutionStageCompositionRefusal variant formats non-empty, distinct, secret-free canonical diagnostics in Display, satisfies Send + Sync + 'static, and returns None from Error::source().
/// Arrange: one representative value of all 18 ResolutionStageCompositionRefusal variants.
/// Act: check Send + Sync + 'static, format each variant with Display, and call Error::source().
/// Assert: every Display string is non-empty, distinct, contains its canonical closed identifier spellings, and every Error::source() is None.
#[test]
fn all_eighteen_composition_refusal_variants_display_canonically_with_none_source() {
    // Arrange
    assert_send_sync_static::<ResolutionStageCompositionRefusal>();
    let cases: &[(ResolutionStageCompositionRefusal, &[&str])] = &[
        (
            ResolutionStageCompositionRefusal::UnsupportedOperatingMode {
                member_id: ResolutionStageIdentifier::HedgedResolution,
                operating_mode: ResolutionOperatingMode::CacheOnly,
            },
            &["hedged_resolution", "cache_only"],
        ),
        (
            ResolutionStageCompositionRefusal::UnsupportedOperationKind {
                member_id: ResolutionStageIdentifier::HedgedResolution,
                operation_kind: ResolutionStageOperationKind::PrefetchSetMatch,
            },
            &["hedged_resolution", "prefetch_set_match"],
        ),
        (
            ResolutionStageCompositionRefusal::InputFormOperationMismatch {
                expected_operation: ResolutionStageOperationKind::ResolvePackage,
                actual_operation: ResolutionStageOperationKind::SynthesizeOutagePackument,
                input_slot: ResolutionStageInputSlot::OutageAliasQuery,
            },
            &[
                "resolve_package",
                "synthesize_outage_packument",
                "outage_alias_query",
            ],
        ),
        (
            ResolutionStageCompositionRefusal::InputFormOperatingModeMismatch {
                expected_mode: ResolutionOperatingMode::CacheOnly,
                required_mode: ResolutionOperatingMode::DefaultHedged,
                input_slot: ResolutionStageInputSlot::PackageRequest,
            },
            &["cache_only", "default_hedged", "package_request"],
        ),
        (
            ResolutionStageCompositionRefusal::UnacceptedInputForm {
                member_id: ResolutionStageIdentifier::HedgedResolution,
                input_slot: ResolutionStageInputSlot::PackageRequest,
                input_form: ResolutionStageInputForm::ResolvePackageHedged {
                    commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                    hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                },
            },
            &[
                "hedged_resolution",
                "package_request",
                "ct_merkle_512_4k_v1",
                "compatibility_statement_pure_pq_lattice",
            ],
        ),
        (
            ResolutionStageCompositionRefusal::MissingRequiredInnerFamilySlot {
                member_id: ResolutionStageIdentifier::HedgedResolution,
                operating_mode: ResolutionOperatingMode::DefaultHedged,
                operation_kind: ResolutionStageOperationKind::EnqueueGrantRequestBatch,
                missing_slot: ResolutionInnerFamilySlot::IdempotencyStore,
            },
            &[
                "hedged_resolution",
                "default_hedged",
                "enqueue_grant_request_batch",
                "idempotency_store",
            ],
        ),
        (
            ResolutionStageCompositionRefusal::MissingRequiredCrossSlotRelation {
                member_id: ResolutionStageIdentifier::HedgedResolution,
                operating_mode: ResolutionOperatingMode::CacheOnly,
                operation_kind: ResolutionStageOperationKind::ResolvePackage,
                missing_relation: ResolutionCrossSlotRelation::CacheOnlyZeroRemoteTraffic,
            },
            &[
                "hedged_resolution",
                "cache_only",
                "resolve_package",
                "cache_only_zero_remote_traffic",
            ],
        ),
        (
            ResolutionStageCompositionRefusal::ConsentRequiredForOperation {
                operating_mode: ResolutionOperatingMode::DefaultHedged,
                operation_kind: ResolutionStageOperationKind::EnqueueGrantRequestBatch,
            },
            &["default_hedged", "enqueue_grant_request_batch"],
        ),
        (
            ResolutionStageCompositionRefusal::CrossSlotRelationViolation {
                relation: ResolutionCrossSlotRelation::SetMatchGrantedParameterSetAlignment,
                input_slot: ResolutionStageInputSlot::SetMatchPrefetch,
            },
            &[
                "set_match_granted_parameter_set_alignment",
                "set_match_prefetch",
            ],
        ),
        (
            ResolutionStageCompositionRefusal::ReleaseSetStatementFormIncompatible {
                release_set_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            },
            &[
                "release_compatibility_set_pq_only",
                "compatibility_statement_classical_pairing_launch",
            ],
        ),
        (
            ResolutionStageCompositionRefusal::ChainNamespacePrincipalMismatch {
                expected_namespace: Caip2ChainNamespace::ChainPq,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                input_slot: ResolutionStageInputSlot::PackageRequest,
            },
            &["chainpq", "evm_bytes20", "package_request"],
        ),
        (
            ResolutionStageCompositionRefusal::GrantBatchNamespaceMismatch {
                policy_namespace: Caip2ChainNamespace::Eip155,
                input_namespace: Caip2ChainNamespace::ChainPq,
            },
            &["eip155", "chainpq"],
        ),
        (
            ResolutionStageCompositionRefusal::UnsupportedFinalityMode {
                member_id: ResolutionStageIdentifier::HedgedResolution,
                finality_mode: ResolutionStageFinalityMode::Resumable,
            },
            &["hedged_resolution", "resumable"],
        ),
        (
            ResolutionStageCompositionRefusal::InputFormFinalityModeMismatch {
                plan_finality_mode: ResolutionStageFinalityMode::Compensable,
                slot_finality_mode: ResolutionStageFinalityMode::Resumable,
                input_slot: ResolutionStageInputSlot::GrantRequestBatch,
            },
            &["compensable", "resumable", "grant_request_batch"],
        ),
        (
            ResolutionStageCompositionRefusal::IrreversibleEffectDeclarationMismatch {
                member_id: ResolutionStageIdentifier::HedgedResolution,
                operation_kind: ResolutionStageOperationKind::ResolvePackage,
            },
            &["hedged_resolution", "resolve_package"],
        ),
        (
            ResolutionStageCompositionRefusal::IncompatibleCrashRepetitionPolicy {
                member_id: ResolutionStageIdentifier::HedgedResolution,
                operation_kind: ResolutionStageOperationKind::PrefetchSetMatch,
                actual_policy: ResolutionCrashRepetitionPolicy::PureRetryableProbe,
            },
            &[
                "hedged_resolution",
                "prefetch_set_match",
                "pure_retryable_probe",
            ],
        ),
        (
            ResolutionStageCompositionRefusal::CompensableFinalityRequiredAfterEffect {
                member_id: ResolutionStageIdentifier::HedgedResolution,
                operation_kind: ResolutionStageOperationKind::EnqueueGrantRequestBatch,
                actual_finality_mode: ResolutionStageFinalityMode::Resumable,
            },
            &[
                "hedged_resolution",
                "enqueue_grant_request_batch",
                "resumable",
            ],
        ),
        (
            ResolutionStageCompositionRefusal::UndeclaredEmittedOutputForm {
                member_id: ResolutionStageIdentifier::HedgedResolution,
                output_form: ResolutionStageOutputForm::EvaluatedIndependenceHealth {
                    operating_mode: ResolutionOperatingMode::CacheOnly,
                    active_probe_verified: true,
                },
            },
            &["hedged_resolution", "cache_only"],
        ),
    ];

    // Act
    let mut rendered_set = BTreeSet::new();
    for (refusal, expected_tokens) in cases {
        let rendered = refusal.to_string();

        // Assert
        assert!(!rendered.is_empty());
        assert!(refusal.source().is_none());
        assert!(
            rendered_set.insert(rendered.clone()),
            "Display output must be distinct across variants: {rendered}"
        );
        for token in *expected_tokens {
            assert!(
                rendered.contains(token),
                "Display output '{rendered}' missing expected token '{token}'"
            );
        }
    }
    assert_eq!(rendered_set.len(), 18);
} // all_eighteen_composition_refusal_variants_display_canonically_with_none_source

/// Covers: IC-05, BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE
/// Contract: Display on UnacceptedInputForm and UndeclaredEmittedOutputForm formats every closed input form, output form, and MerkleRootForm variant via canonical spellings without leaking raw bytes.
/// Arrange: UnacceptedInputForm covering all six ResolutionStageInputForm variants and all six MerkleRootForm variants, plus UndeclaredEmittedOutputForm covering all six ResolutionStageOutputForm variants.
/// Act: render each refusal through Display and query Error::source().
/// Assert: every rendered string is distinct, non-empty, contains its expected canonical tokens, and source() is None.
#[test]
fn refusal_display_covers_all_input_output_and_merkle_root_form_variants() {
    // Arrange
    let merkle_root_cases: &[(MerkleRootForm, &[&str])] = &[
        (
            MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            },
            &["resolve_package_cache_only", "plaintext_public", "evm_abi"],
        ),
        (
            MerkleRootForm::PlaintextKeyed {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            &[
                "resolve_package_cache_only",
                "plaintext_keyed",
                "ct_merkle_512_4k_v1",
                "field_frame",
            ],
        ),
        (
            MerkleRootForm::PlaintextAbsent {
                codec_kind: MerkleCodecKind::EvmAbi,
            },
            &["resolve_package_cache_only", "plaintext_absent", "evm_abi"],
        ),
        (
            MerkleRootForm::Ciphertext {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                codec_kind: MerkleCodecKind::EvmAbi,
            },
            &[
                "resolve_package_cache_only",
                "ciphertext",
                "blake3_bao_1k",
                "evm_abi",
            ],
        ),
        (
            MerkleRootForm::Sidecar {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::EvmAbi,
            },
            &[
                "resolve_package_cache_only",
                "sidecar",
                "ct_merkle_512_4k_v1",
                "evm_abi",
            ],
        ),
        (
            MerkleRootForm::ClaimSet {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            &["resolve_package_cache_only", "claim_set", "field_frame"],
        ),
    ];
    let mut refusal_cases: Vec<(ResolutionStageCompositionRefusal, &[&str])> = Vec::new();
    for &(plaintext_root_form, expected_tokens) in merkle_root_cases {
        refusal_cases.push((
            ResolutionStageCompositionRefusal::UnacceptedInputForm {
                member_id: ResolutionStageIdentifier::HedgedResolution,
                input_slot: ResolutionStageInputSlot::PackageRequest,
                input_form: ResolutionStageInputForm::ResolvePackageCacheOnly {
                    plaintext_root_form,
                },
            },
            expected_tokens,
        ));
    }
    let input_form_cases: &[(ResolutionStageInputForm, &[&str])] = &[
        (
            ResolutionStageInputForm::ResolvePackageHedged {
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
            &[
                "resolve_package_hedged",
                "ct_merkle_512_4k_v1",
                "compatibility_statement_pure_pq_lattice",
                "deployment_hash_card_first_finder_escrow_public",
                "evm_bytes20",
            ],
        ),
        (
            ResolutionStageInputForm::SynthesizeOutagePackument {
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                hash_card_form: DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
            &[
                "synthesize_outage_packument",
                "ct_merkle_512_4k_v1",
                "deployment_hash_card_explicit_publisher_confidential",
                "protocol_bytes64",
            ],
        ),
        (
            ResolutionStageInputForm::EnqueueGrantRequestBatch {
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
                caip2_namespace: Caip2ChainNamespace::ChainPq,
                finality_mode: ResolutionStageFinalityMode::Compensable,
            },
            &[
                "enqueue_grant_request_batch",
                "protocol_bytes64",
                "signed_intent_pq_native_ml_dsa_87",
                "chainpq",
                "compensable",
            ],
        ),
        (
            ResolutionStageInputForm::PrefetchSetMatch {
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                locator_kind: SwarmLocatorKind::MerkleStreamNative,
                credential_form: CredentialForm::C12MpCat5Asset,
                finality_mode: ResolutionStageFinalityMode::Resumable,
            },
            &[
                "prefetch_set_match",
                "ct_merkle_512_4k_v1",
                "merkle_stream_native",
                "c12_mp_cat5_asset",
                "resumable",
            ],
        ),
        (
            ResolutionStageInputForm::EvaluateIndependenceHealth {
                operating_mode: ResolutionOperatingMode::DefaultHedged,
                tls_profile_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
                secret_custody_class: SecretCustodyClass::CustodyProtected,
            },
            &[
                "evaluate_independence_health",
                "default_hedged",
                "tls_profile_webpki_browser_endpoint",
                "custody_protected",
            ],
        ),
    ];
    for &(input_form, expected_tokens) in input_form_cases {
        refusal_cases.push((
            ResolutionStageCompositionRefusal::UnacceptedInputForm {
                member_id: ResolutionStageIdentifier::HedgedResolution,
                input_slot: input_form.input_slot(),
                input_form,
            },
            expected_tokens,
        ));
    }
    let output_form_cases: &[(ResolutionStageOutputForm, &[&str])] = &[
        (
            ResolutionStageOutputForm::ResolvedPackageCacheOnly {
                plaintext_root_form: MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
            },
            &["resolved_package_cache_only", "plaintext_public", "evm_abi"],
        ),
        (
            ResolutionStageOutputForm::ResolvedPackageHedged {
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                non_blocking_upstream_serve: true,
            },
            &[
                "resolved_package_hedged",
                "ct_merkle_512_4k_v1",
                "compatibility_statement_pure_pq_lattice",
                "non_blocking_upstream_serve=true",
            ],
        ),
        (
            ResolutionStageOutputForm::SynthesizedOutagePackument {
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                dist_tags_best_effort: true,
            },
            &[
                "synthesized_outage_packument",
                "ct_merkle_512_4k_v1",
                "dist_tags_best_effort=true",
            ],
        ),
        (
            ResolutionStageOutputForm::EnqueuedGrantRequestBatch {
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                caip2_namespace: Caip2ChainNamespace::Eip155,
                finality_mode: ResolutionStageFinalityMode::Compensable,
                open_request_authorizes_nothing: true,
            },
            &[
                "enqueued_grant_request_batch",
                "evm_bytes20",
                "eip155",
                "compensable",
                "open_request_authorizes_nothing=true",
            ],
        ),
        (
            ResolutionStageOutputForm::PrefetchedSetMatch {
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                locator_kind: SwarmLocatorKind::BitTorrentV1,
                credential_form: CredentialForm::C12MpCat5Asset,
                finality_mode: ResolutionStageFinalityMode::Compensable,
            },
            &[
                "prefetched_set_match",
                "ct_merkle_512_4k_v1",
                "bittorrent_v1",
                "c12_mp_cat5_asset",
                "compensable",
            ],
        ),
        (
            ResolutionStageOutputForm::EvaluatedIndependenceHealth {
                operating_mode: ResolutionOperatingMode::DefaultHedged,
                active_probe_verified: true,
            },
            &[
                "evaluated_independence_health",
                "default_hedged",
                "active_probe_verified=true",
            ],
        ),
    ];
    for &(output_form, expected_tokens) in output_form_cases {
        refusal_cases.push((
            ResolutionStageCompositionRefusal::UndeclaredEmittedOutputForm {
                member_id: ResolutionStageIdentifier::HedgedResolution,
                output_form,
            },
            expected_tokens,
        ));
    }

    // Act
    let mut distinct = BTreeSet::new();
    for (refusal, expected_tokens) in &refusal_cases {
        let rendered = refusal.to_string();

        // Assert
        assert!(!rendered.is_empty());
        assert!(refusal.source().is_none());
        assert!(distinct.insert(rendered.clone()));
        for token in *expected_tokens {
            assert!(
                rendered.contains(token),
                "Display output '{rendered}' missing expected token '{token}'"
            );
        }
    }
    assert_eq!(distinct.len(), refusal_cases.len());
} // refusal_display_covers_all_input_output_and_merkle_root_form_variants
