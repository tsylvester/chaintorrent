//! Unit tests proving mode, operation, source-stage, policy-identifier, and form-descriptor projections.

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};
use protocol_products::swarm_locators::SwarmLocatorKind;

use super::interface::{
    ActiveHealthProbeStatus, DurableGrantRequestState, GrantRequestAssetDisposition,
    HealthProbeComponent, OutageAliasEvidenceKind, ResolutionInnerFamilySlot,
    ResolutionOperatingMode, ResolutionSourceStage, ResolutionStageFinalityMode,
    ResolutionStageInputSlot, ResolutionStageOperationKind, SetMatchStatus,
};
use super::interface_forms_and_policies::{ResolutionStageInputForm, ResolutionStageOutputForm};

/// Covers: PR-03, PR-06, PR-07, PR-08, SI-20, BRANCH-MODE-DEFAULT-HEDGED-PROJECTIONS, BRANCH-MODE-CACHE-ONLY-PROJECTIONS, BRANCH-OPERATION-MODE-ADMISSION, BRANCH-OPERATION-EFFECT-AND-RECONCILIATION-CLASSIFICATION, BRANCH-SOURCE-STAGE-MODE-AND-GATE-PROJECTIONS
/// Contract: operating mode, stage operation kind, and source stage projections enforce `PR-03`, `PR-06`–`PR-08`, and `SI-20` isolation.
/// Arrange: all closed variants of `ResolutionOperatingMode`, `ResolutionStageOperationKind`, and `ResolutionSourceStage`.
/// Act: query traffic/identity/sequence projections on modes, mode-admission/irreversibility/reconciliation on operations, and mode/decryption/remote/ingest-unavailable flags on source stages.
/// Assert: each variant returns the exact specification boolean or canonical source slice.
#[test]
fn mode_operation_and_source_stage_projections_enforce_pr03_and_si20_contracts() {
    // Arrange
    let hedged = ResolutionOperatingMode::DefaultHedged;
    let cache_only = ResolutionOperatingMode::CacheOnly;

    // Act
    let hedged_seq = hedged.canonical_source_sequence();
    let cache_only_seq = cache_only.canonical_source_sequence();

    // Assert
    assert!(hedged.permits_chain_relayer_or_swarm_traffic());
    assert!(hedged.creates_chain_identity_or_requests());
    assert_eq!(hedged_seq, &ResolutionSourceStage::ALL);

    assert!(!cache_only.permits_chain_relayer_or_swarm_traffic());
    assert!(!cache_only.creates_chain_identity_or_requests());
    assert_eq!(
        cache_only_seq,
        &[
            ResolutionSourceStage::LocalPlaintextCas,
            ResolutionSourceStage::IngestSource,
        ]
    );

    let operation_cases = [
        (
            "ResolvePackage",
            ResolutionStageOperationKind::ResolvePackage,
            true,
            true,
            true,
            false,
        ),
        (
            "SynthesizeOutagePackument",
            ResolutionStageOperationKind::SynthesizeOutagePackument,
            true,
            false,
            false,
            false,
        ),
        (
            "EnqueueGrantRequestBatch",
            ResolutionStageOperationKind::EnqueueGrantRequestBatch,
            true,
            false,
            true,
            true,
        ),
        (
            "PrefetchSetMatch",
            ResolutionStageOperationKind::PrefetchSetMatch,
            true,
            false,
            true,
            true,
        ),
        (
            "EvaluateIndependenceHealth",
            ResolutionStageOperationKind::EvaluateIndependenceHealth,
            true,
            true,
            false,
            false,
        ),
    ];
    for (case, op, hedged_ok, cache_ok, irreversible, reconciles) in operation_cases {
        assert_eq!(
            op.is_admitted_in_mode(hedged),
            hedged_ok,
            "{case}: hedged admission"
        );
        assert_eq!(
            op.is_admitted_in_mode(cache_only),
            cache_ok,
            "{case}: cache_only admission"
        );
        assert_eq!(
            op.performs_irreversible_effect(),
            irreversible,
            "{case}: irreversible"
        );
        assert_eq!(
            op.requires_reconciliation_on_lease_lapse(),
            reconciles,
            "{case}: reconciliation"
        );
    }

    let source_cases = [
        (
            "LocalPlaintextCas",
            ResolutionSourceStage::LocalPlaintextCas,
            true,
            true,
            false,
            false,
            false,
        ),
        (
            "LocalCiphertextHeldCredential",
            ResolutionSourceStage::LocalCiphertextHeldCredential,
            true,
            false,
            true,
            true,
            false,
        ),
        (
            "SwarmCiphertextHeldCredential",
            ResolutionSourceStage::SwarmCiphertextHeldCredential,
            true,
            false,
            true,
            true,
            false,
        ),
        (
            "IngestSource",
            ResolutionSourceStage::IngestSource,
            true,
            true,
            false,
            true,
            false,
        ),
        (
            "SwarmCiphertextBoundedWaitGrant",
            ResolutionSourceStage::SwarmCiphertextBoundedWaitGrant,
            true,
            false,
            true,
            true,
            true,
        ),
    ];
    for (case, stage, hedged_ok, cache_ok, decrypt_auth, remote, ingest_unavail) in source_cases {
        assert_eq!(
            stage.is_admitted_in_mode(hedged),
            hedged_ok,
            "{case}: hedged"
        );
        assert_eq!(
            stage.is_admitted_in_mode(cache_only),
            cache_ok,
            "{case}: cache_only"
        );
        assert_eq!(
            stage.requires_decryption_authorization(),
            decrypt_auth,
            "{case}: decrypt"
        );
        assert_eq!(
            stage.requires_remote_network_or_chain(),
            remote,
            "{case}: remote"
        );
        assert_eq!(
            stage.requires_ingest_unavailable(),
            ingest_unavail,
            "{case}: ingest_unavail"
        );
    }
} // mode_operation_and_source_stage_projections_enforce_pr03_and_si20_contracts

/// Covers: PR-09, PR-10, PR-11, LC-12, SI-13, SI-20, BRANCH-POLICY-IDENTIFIER-PROJECTIONS
/// Contract: policy and status identifier projections classify finality wiring, cache-only slots/components, grant emission, zero open-request authorization, `SET_MATCH`, outage disambiguation, and active probe readiness.
/// Arrange: every closed variant of `ResolutionStageFinalityMode`, `ResolutionInnerFamilySlot`, `GrantRequestAssetDisposition`, `DurableGrantRequestState`, `SetMatchStatus`, `OutageAliasEvidenceKind`, `HealthProbeComponent`, and `ActiveHealthProbeStatus`.
/// Act: evaluate each identifier's projection method over its full `ALL` slice.
/// Assert: every projection matches its exact contract across all variants.
#[test]
fn policy_and_status_identifier_projections_match_every_variant() {
    // Arrange
    let cache_only_slots = BTreeSet::from([
        ResolutionInnerFamilySlot::Cas,
        ResolutionInnerFamilySlot::Ingest,
        ResolutionInnerFamilySlot::Storage,
        ResolutionInnerFamilySlot::Clock,
    ]);
    let cache_only_components = BTreeSet::from([
        HealthProbeComponent::PlaintextCas,
        HealthProbeComponent::IngestEndpoint,
    ]);

    // Act & Assert
    assert!(ResolutionStageFinalityMode::Compensable.requires_finalizer_and_compensation_wiring());
    assert!(!ResolutionStageFinalityMode::Resumable.requires_finalizer_and_compensation_wiring());

    for slot in ResolutionInnerFamilySlot::ALL {
        assert!(slot.is_admitted_in_mode(ResolutionOperatingMode::DefaultHedged));
        assert_eq!(
            slot.is_admitted_in_mode(ResolutionOperatingMode::CacheOnly),
            cache_only_slots.contains(&slot),
            "slot {slot:?} cache_only admission"
        );
    }

    for disposition in GrantRequestAssetDisposition::ALL {
        assert_eq!(
            disposition.emits_chain_grant_request(),
            disposition == GrantRequestAssetDisposition::EligibleBatchedFree,
            "disposition {disposition:?} grant emission"
        );
    }

    for state in DurableGrantRequestState::ALL {
        assert!(
            !state.confers_authorization_without_entitlement_view(),
            "LC-12: state {state:?} must never confer authorization alone"
        );
    }

    for status in SetMatchStatus::ALL {
        let expected = match status {
            SetMatchStatus::MatchedHeldDeployment | SetMatchStatus::RefetchedMatchingDeployment => {
                true
            }
            SetMatchStatus::PendingGrant | SetMatchStatus::MismatchRefetchRequired => false,
        };
        assert_eq!(status.satisfies_set_match(), expected, "status {status:?}");
    }

    for evidence in OutageAliasEvidenceKind::ALL {
        assert_eq!(
            evidence.resolves_unambiguously(),
            evidence != OutageAliasEvidenceKind::CompetingRootsNoClientEvidence,
            "evidence {evidence:?}"
        );
    }

    for component in HealthProbeComponent::ALL {
        assert!(component.is_admitted_in_mode(ResolutionOperatingMode::DefaultHedged));
        assert_eq!(
            component.is_admitted_in_mode(ResolutionOperatingMode::CacheOnly),
            cache_only_components.contains(&component),
            "component {component:?} cache_only admission"
        );
    }

    for probe_status in ActiveHealthProbeStatus::ALL {
        assert_eq!(
            probe_status.is_ready(),
            probe_status == ActiveHealthProbeStatus::ReadyActiveProbePassed,
            "probe_status {probe_status:?}"
        );
    }
} // policy_and_status_identifier_projections_match_every_variant

/// Covers: PR-03, PR-09, PR-10, PR-11, PR-12, LC-12, SI-13, SI-20, BRANCH-CLOSED-SET-ORDER, BRANCH-FORM-DESCRIPTOR-PROJECTIONS
/// Contract: every `ResolutionStageInputForm` and `ResolutionStageOutputForm` variant projects its operation kind, slot, required operating mode, and optional finality mode, and orders deterministically under `Ord` across variants and fields.
/// Arrange: representative instances of all 6 input form variants and all 6 output form variants, plus same-variant single-field pairs for both `ResolutionStageInputForm` and `ResolutionStageOutputForm`.
/// Act: evaluate `operation_kind`, `input_slot`/`inherited_input_slot`, `required_operating_mode`, `declared_finality_mode`, cross-variant `Ord` ordering, and same-variant single-field `Ord` ordering.
/// Assert: every projection returns the exact expected identifier or `Option<ResolutionStageFinalityMode>`, and `Ord` ranks both adjacent variants and same-variant single-field pairs deterministically.
#[test]
fn form_descriptor_projections_and_deterministic_ordering_hold_across_all_variants() {
    // Arrange
    let input_field_low = ResolutionStageInputForm::EnqueueGrantRequestBatch {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        caip2_namespace: Caip2ChainNamespace::Eip155,
        finality_mode: ResolutionStageFinalityMode::Compensable,
    };
    let input_field_high = ResolutionStageInputForm::EnqueueGrantRequestBatch {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        caip2_namespace: Caip2ChainNamespace::Eip155,
        finality_mode: ResolutionStageFinalityMode::Resumable,
    };
    let output_field_low = ResolutionStageOutputForm::EnqueuedGrantRequestBatch {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        caip2_namespace: Caip2ChainNamespace::Eip155,
        finality_mode: ResolutionStageFinalityMode::Compensable,
        open_request_authorizes_nothing: true,
    };
    let output_field_high = ResolutionStageOutputForm::EnqueuedGrantRequestBatch {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        caip2_namespace: Caip2ChainNamespace::Eip155,
        finality_mode: ResolutionStageFinalityMode::Resumable,
        open_request_authorizes_nothing: true,
    };
    let input_cases = [
        (
            "ResolvePackageCacheOnly",
            ResolutionStageInputForm::ResolvePackageCacheOnly {
                plaintext_root_form: MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
            },
            ResolutionStageOperationKind::ResolvePackage,
            ResolutionStageInputSlot::PackageRequest,
            ResolutionOperatingMode::CacheOnly,
            None,
        ),
        (
            "ResolvePackageHedged",
            ResolutionStageInputForm::ResolvePackageHedged {
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
            ResolutionStageOperationKind::ResolvePackage,
            ResolutionStageInputSlot::PackageRequest,
            ResolutionOperatingMode::DefaultHedged,
            None,
        ),
        (
            "SynthesizeOutagePackument",
            ResolutionStageInputForm::SynthesizeOutagePackument {
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
            ResolutionStageOperationKind::SynthesizeOutagePackument,
            ResolutionStageInputSlot::OutageAliasQuery,
            ResolutionOperatingMode::DefaultHedged,
            None,
        ),
        (
            "EnqueueGrantRequestBatch",
            ResolutionStageInputForm::EnqueueGrantRequestBatch {
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
                caip2_namespace: Caip2ChainNamespace::Eip155,
                finality_mode: ResolutionStageFinalityMode::Compensable,
            },
            ResolutionStageOperationKind::EnqueueGrantRequestBatch,
            ResolutionStageInputSlot::GrantRequestBatch,
            ResolutionOperatingMode::DefaultHedged,
            Some(ResolutionStageFinalityMode::Compensable),
        ),
        (
            "PrefetchSetMatch",
            ResolutionStageInputForm::PrefetchSetMatch {
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                locator_kind: SwarmLocatorKind::BitTorrentV1,
                credential_form: CredentialForm::C12MpCat5Asset,
                finality_mode: ResolutionStageFinalityMode::Resumable,
            },
            ResolutionStageOperationKind::PrefetchSetMatch,
            ResolutionStageInputSlot::SetMatchPrefetch,
            ResolutionOperatingMode::DefaultHedged,
            Some(ResolutionStageFinalityMode::Resumable),
        ),
        (
            "EvaluateIndependenceHealth",
            ResolutionStageInputForm::EvaluateIndependenceHealth {
                operating_mode: ResolutionOperatingMode::CacheOnly,
                tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                secret_custody_class: SecretCustodyClass::CustodyProtected,
            },
            ResolutionStageOperationKind::EvaluateIndependenceHealth,
            ResolutionStageInputSlot::HealthProbeQuery,
            ResolutionOperatingMode::CacheOnly,
            None,
        ),
    ];

    let output_cases = [
        (
            "ResolvedPackageCacheOnly",
            ResolutionStageOutputForm::ResolvedPackageCacheOnly {
                plaintext_root_form: MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
            },
            ResolutionStageOperationKind::ResolvePackage,
            ResolutionStageInputSlot::PackageRequest,
            None,
        ),
        (
            "ResolvedPackageHedged",
            ResolutionStageOutputForm::ResolvedPackageHedged {
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                non_blocking_upstream_serve: true,
            },
            ResolutionStageOperationKind::ResolvePackage,
            ResolutionStageInputSlot::PackageRequest,
            None,
        ),
        (
            "SynthesizedOutagePackument",
            ResolutionStageOutputForm::SynthesizedOutagePackument {
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                dist_tags_best_effort: true,
            },
            ResolutionStageOperationKind::SynthesizeOutagePackument,
            ResolutionStageInputSlot::OutageAliasQuery,
            None,
        ),
        (
            "EnqueuedGrantRequestBatch",
            ResolutionStageOutputForm::EnqueuedGrantRequestBatch {
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                caip2_namespace: Caip2ChainNamespace::Eip155,
                finality_mode: ResolutionStageFinalityMode::Compensable,
                open_request_authorizes_nothing: true,
            },
            ResolutionStageOperationKind::EnqueueGrantRequestBatch,
            ResolutionStageInputSlot::GrantRequestBatch,
            Some(ResolutionStageFinalityMode::Compensable),
        ),
        (
            "PrefetchedSetMatch",
            ResolutionStageOutputForm::PrefetchedSetMatch {
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                locator_kind: SwarmLocatorKind::BitTorrentV1,
                credential_form: CredentialForm::C12MpCat5Asset,
                finality_mode: ResolutionStageFinalityMode::Resumable,
            },
            ResolutionStageOperationKind::PrefetchSetMatch,
            ResolutionStageInputSlot::SetMatchPrefetch,
            Some(ResolutionStageFinalityMode::Resumable),
        ),
        (
            "EvaluatedIndependenceHealth",
            ResolutionStageOutputForm::EvaluatedIndependenceHealth {
                operating_mode: ResolutionOperatingMode::DefaultHedged,
                active_probe_verified: true,
            },
            ResolutionStageOperationKind::EvaluateIndependenceHealth,
            ResolutionStageInputSlot::HealthProbeQuery,
            None,
        ),
    ];

    // Act & Assert
    for (idx, (case, form, op, slot, mode, finality)) in input_cases.iter().enumerate() {
        assert_eq!(form.operation_kind(), *op, "{case}: operation_kind");
        assert_eq!(form.input_slot(), *slot, "{case}: input_slot");
        assert_eq!(
            form.required_operating_mode(),
            *mode,
            "{case}: required_operating_mode"
        );
        assert_eq!(
            form.declared_finality_mode(),
            *finality,
            "{case}: declared_finality_mode"
        );
        if let Some(prev_idx) = idx.checked_sub(1) {
            assert!(
                input_cases[prev_idx].1 < *form,
                "{case}: deterministic input Ord"
            );
        }
    }

    for (idx, (case, form, op, slot, finality)) in output_cases.iter().enumerate() {
        assert_eq!(form.operation_kind(), *op, "{case}: operation_kind");
        assert_eq!(
            form.inherited_input_slot(),
            *slot,
            "{case}: inherited_input_slot"
        );
        assert_eq!(
            form.declared_finality_mode(),
            *finality,
            "{case}: declared_finality_mode"
        );
        if let Some(prev_idx) = idx.checked_sub(1) {
            assert!(
                output_cases[prev_idx].1 < *form,
                "{case}: deterministic output Ord"
            );
        }
    }

    assert!(
        input_field_low < input_field_high,
        "BRANCH-CLOSED-SET-ORDER: ResolutionStageInputForm orders same-variant single-field pair"
    );
    assert!(
        output_field_low < output_field_high,
        "BRANCH-CLOSED-SET-ORDER: ResolutionStageOutputForm orders same-variant single-field pair"
    );
} // form_descriptor_projections_and_deterministic_ordering_hold_across_all_variants
