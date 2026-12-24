//! Reusable `test-support` builders and `46`-family member-selection enumerators for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use artifact_verifier_port::declaration::ArtifactVerifierIdentifier;
use at_rest_cipher_port::declaration::AtRestCipherIdentifier;
use cas_port::declaration::CasIdentifier;
use chain_forms_port::declaration::ChainFormsIdentifier;
use chain_port::ledger_views::ChainIdentifier;
use cipher_port::declaration::CipherIdentifier;
use claim_stage_port::declaration::ClaimStageIdentifier;
use claim_verifier_port::declaration::ClaimVerifierIdentifier;
use clock_port::declaration::ClockIdentifier;
use consumption_stage_port::declaration::ConsumptionStageIdentifier;
use credential_store_port::declaration::CredentialStoreIdentifier;
use custody_port::declaration::CustodyIdentifier;
use delivery_stage_port::declaration::DeliveryStageIdentifier;
use discovery_port::declaration::DiscoveryIdentifier;
use entropy_port::declaration::EntropyIdentifier;
use envelope_port::declaration::EnvelopeIdentifier;
use filesystem_port::declaration::FilesystemIdentifier;
use firewall_port::declaration::FirewallIdentifier;
use first_finder_stage_port::declaration::FirstFinderStageIdentifier;
use hashing_port::declaration::HashingIdentifier;
use idempotency_store_port::declaration::IdempotencyStoreIdentifier;
use identity_port::declaration::IdentityIdentifier;
use identity_stage_port::declaration::IdentityStageIdentifier;
use ingest_port::declaration::IngestIdentifier;
use install_stage_port::declaration::InstallStageIdentifier;
use ipc_port::declaration::IpcIdentifier;
use kdf_port::declaration::KdfIdentifier;
use kem_port::declaration::KemIdentifier;
use lifecycle_port::declaration::LifecycleIdentifier;
use operator_escalation_port::declaration::OperatorEscalationIdentifier;
use package_host_port::declaration::PackageHostIdentifier;
use pairing_stage_port::declaration::PairingStageIdentifier;
use payment_port::declaration::PaymentIdentifier;
use platform_paths_port::declaration::PlatformPathsIdentifier;
use proof_port::declaration::DeliveryProofIdentifier;
use protocol_products::compatibility_suite::{
    SuiteCanonicalCodecIdentifier, SuiteChainFormsIdentifier, SuiteEnvelopeConstructionIdentifier,
    SuiteKdfIdentifier, SuiteKemConstructionIdentifier, SuitePayloadCipherIdentifier,
    SuiteProofConstructionIdentifier,
};
use publish_stage_port::declaration::PublishStageIdentifier;
use publisher_proof_port::declaration::PublisherProofIdentifier;
use redirect_port::declaration::RedirectIdentifier;
use resolution_stage_port::declaration::ResolutionStageIdentifier;
use seed_host_port::declaration::SeedHostIdentifier;
use sidecar_stage_port::declaration::SidecarStageIdentifier;
use signature_port::declaration::SignatureIdentifier;
use storage_port::declaration::StorageIdentifier;
use submission_port::declaration::SubmissionIdentifier;
use transport_port::declaration::TransportIdentifier;
use wallet_port::declaration::WalletIdentifier;

use crate::error::{
    AdmittedDocumentByteLength, AdmittedDocumentByteLengthParamsOverrides,
    OrchestratorFamilyIdentifier, SlotName, SlotNameConstructorParamsOverrides, StageId,
    StageIdConstructorParamsOverrides, build_admitted_document_byte_length, build_slot_name,
    build_stage_id,
};

use super::interface::{
    BoundedPlanText, BoundedPlanTextConstructorParams, DEFAULT_MAX_PLAN_DOCUMENT_BYTES,
    PlanDocumentByteCeiling, PlanDocumentByteCeilingParams, PlanDocumentByteCeilingPreset,
    PlanDocumentByteCeilingPresetParams, PlanDocumentVersion, PlanName, PlanNameConstructorParams,
    StageParameterKey, StageParameterKeyConstructorParams,
};
use super::interface_document::{
    AdmitPlanDocumentDeps, AdmitPlanDocumentParams, AdmitPlanDocumentPayload,
    AdmitPlanDocumentReturn, AdmittedEdgeSet, AdmittedPlanCompatibilityBinding,
    AdmittedPlanDocument, AdmittedPlanEdge, AdmittedPlanStage, AdmittedStageMap, MemberSettingsMap,
    NarrowedPlanScalar, NarrowedPlanValue, PlanCompatibilityReleaseBinding, StageParameterMap,
};
use super::interface_selection::{AdmittedMemberSelection, MemberSpellingAdmissionParams};

const DEFAULT_PLAN_NAME_RAW: &str = "self_host_plan";
const DEFAULT_STAGE_PARAM_KEY_RAW: &str = "mode";
const DEFAULT_PLAN_TEXT_RAW: &str = "standard";

/// Optional field overrides for [`build_plan_document_byte_ceiling_preset_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlanDocumentByteCeilingPresetParamsOverrides {
    /// Optional replacement ceiling preset.
    pub preset: Option<PlanDocumentByteCeilingPreset>,
}

/// Builds a valid [`PlanDocumentByteCeilingPresetParams`] instance with documented defaults and overrides.
#[must_use]
pub fn build_plan_document_byte_ceiling_preset_params(
    overrides: PlanDocumentByteCeilingPresetParamsOverrides,
) -> PlanDocumentByteCeilingPresetParams {
    PlanDocumentByteCeilingPresetParams {
        preset: overrides
            .preset
            .unwrap_or(PlanDocumentByteCeilingPreset::Standard),
    }
}

/// Optional field overrides for [`build_plan_document_byte_ceiling_params`] and [`build_plan_document_byte_ceiling`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlanDocumentByteCeilingParamsOverrides {
    /// Optional replacement raw byte ceiling value.
    pub max_bytes: Option<usize>,
}

/// Builds a valid [`PlanDocumentByteCeilingParams`] instance with documented defaults and overrides.
#[must_use]
pub fn build_plan_document_byte_ceiling_params(
    overrides: PlanDocumentByteCeilingParamsOverrides,
) -> PlanDocumentByteCeilingParams {
    PlanDocumentByteCeilingParams {
        max_bytes: overrides
            .max_bytes
            .unwrap_or(DEFAULT_MAX_PLAN_DOCUMENT_BYTES),
    }
}

/// Builds a valid real [`PlanDocumentByteCeiling`] instance from [`build_plan_document_byte_ceiling_params`].
#[must_use]
pub fn build_plan_document_byte_ceiling(
    overrides: PlanDocumentByteCeilingParamsOverrides,
) -> PlanDocumentByteCeiling {
    PlanDocumentByteCeiling::try_new(build_plan_document_byte_ceiling_params(overrides))
        .expect("built PlanDocumentByteCeilingParams satisfy bounded byte-ceiling invariants")
}

/// Optional field overrides for [`build_plan_name_constructor_params`] and [`build_plan_name`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PlanNameConstructorParamsOverrides {
    /// Optional replacement raw plan identifier string.
    pub raw: Option<String>,
}

/// Builds a valid [`PlanNameConstructorParams`] instance with documented defaults and overrides.
#[must_use]
pub fn build_plan_name_constructor_params(
    overrides: PlanNameConstructorParamsOverrides,
) -> PlanNameConstructorParams {
    PlanNameConstructorParams {
        raw: overrides
            .raw
            .unwrap_or_else(|| DEFAULT_PLAN_NAME_RAW.to_owned()),
    }
}

/// Builds a valid real [`PlanName`] instance from [`build_plan_name_constructor_params`].
#[must_use]
pub fn build_plan_name(overrides: PlanNameConstructorParamsOverrides) -> PlanName {
    PlanName::try_new(build_plan_name_constructor_params(overrides))
        .expect("built PlanNameConstructorParams satisfy canonical plan-name invariants")
}

/// Optional field overrides for [`build_stage_parameter_key_constructor_params`] and [`build_stage_parameter_key`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct StageParameterKeyConstructorParamsOverrides {
    /// Optional replacement raw stage parameter key string.
    pub raw: Option<String>,
}

/// Builds a valid [`StageParameterKeyConstructorParams`] instance with documented defaults and overrides.
#[must_use]
pub fn build_stage_parameter_key_constructor_params(
    overrides: StageParameterKeyConstructorParamsOverrides,
) -> StageParameterKeyConstructorParams {
    StageParameterKeyConstructorParams {
        raw: overrides
            .raw
            .unwrap_or_else(|| DEFAULT_STAGE_PARAM_KEY_RAW.to_owned()),
    }
}

/// Builds a valid real [`StageParameterKey`] instance from [`build_stage_parameter_key_constructor_params`].
#[must_use]
pub fn build_stage_parameter_key(
    overrides: StageParameterKeyConstructorParamsOverrides,
) -> StageParameterKey {
    StageParameterKey::try_new(build_stage_parameter_key_constructor_params(overrides))
        .expect("built StageParameterKeyConstructorParams satisfy canonical snake-case invariants")
}

/// Optional field overrides for [`build_bounded_plan_text_constructor_params`] and [`build_bounded_plan_text`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct BoundedPlanTextConstructorParamsOverrides {
    /// Optional replacement raw plan text string.
    pub raw: Option<String>,
}

/// Builds a valid [`BoundedPlanTextConstructorParams`] instance with documented defaults and overrides.
#[must_use]
pub fn build_bounded_plan_text_constructor_params(
    overrides: BoundedPlanTextConstructorParamsOverrides,
) -> BoundedPlanTextConstructorParams {
    BoundedPlanTextConstructorParams {
        raw: overrides
            .raw
            .unwrap_or_else(|| DEFAULT_PLAN_TEXT_RAW.to_owned()),
    }
}

/// Builds a valid real [`BoundedPlanText`] instance from [`build_bounded_plan_text_constructor_params`].
#[must_use]
pub fn build_bounded_plan_text(
    overrides: BoundedPlanTextConstructorParamsOverrides,
) -> BoundedPlanText {
    BoundedPlanText::try_new(build_bounded_plan_text_constructor_params(overrides))
        .expect("built BoundedPlanTextConstructorParams satisfy bounded text invariants")
}

/// Optional field overrides for [`build_member_spelling_admission_params`] (excluding borrowed `member_spelling`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct MemberSpellingAdmissionParamsOverrides {
    /// Optional replacement [`StageId`].
    pub stage_id: Option<StageId>,
    /// Optional replacement [`OrchestratorFamilyIdentifier`].
    pub family: Option<OrchestratorFamilyIdentifier>,
}

/// Builds a valid [`MemberSpellingAdmissionParams`] taking the borrowed `member_spelling` ahead of overrides.
#[must_use]
pub fn build_member_spelling_admission_params<'a>(
    member_spelling: &'a str,
    overrides: MemberSpellingAdmissionParamsOverrides,
) -> MemberSpellingAdmissionParams<'a> {
    MemberSpellingAdmissionParams {
        stage_id: overrides
            .stage_id
            .unwrap_or_else(|| build_stage_id(StageIdConstructorParamsOverrides::default())),
        family: overrides
            .family
            .unwrap_or(OrchestratorFamilyIdentifier::Chain),
        member_spelling,
    }
}

/// Optional field overrides for [`build_admitted_plan_compatibility_binding`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmittedPlanCompatibilityBindingOverrides {
    /// Optional replacement [`PlanCompatibilityReleaseBinding`].
    pub release_binding: Option<PlanCompatibilityReleaseBinding>,
    /// Optional replacement [`SuiteChainFormsIdentifier`].
    pub chain_forms: Option<SuiteChainFormsIdentifier>,
    /// Optional replacement [`SuiteKemConstructionIdentifier`].
    pub kem: Option<SuiteKemConstructionIdentifier>,
    /// Optional replacement [`SuiteEnvelopeConstructionIdentifier`].
    pub envelope: Option<SuiteEnvelopeConstructionIdentifier>,
    /// Optional replacement [`SuiteProofConstructionIdentifier`].
    pub proof: Option<SuiteProofConstructionIdentifier>,
    /// Optional replacement [`SuitePayloadCipherIdentifier`].
    pub payload_cipher: Option<SuitePayloadCipherIdentifier>,
    /// Optional replacement [`SuiteKdfIdentifier`].
    pub kdf: Option<SuiteKdfIdentifier>,
    /// Optional replacement [`SuiteCanonicalCodecIdentifier`].
    pub canonical_codec: Option<SuiteCanonicalCodecIdentifier>,
}

/// Builds a valid [`AdmittedPlanCompatibilityBinding`] instance with documented defaults and overrides.
#[must_use]
pub fn build_admitted_plan_compatibility_binding(
    overrides: AdmittedPlanCompatibilityBindingOverrides,
) -> AdmittedPlanCompatibilityBinding {
    AdmittedPlanCompatibilityBinding {
        release_binding: overrides
            .release_binding
            .unwrap_or(PlanCompatibilityReleaseBinding::DualStagePurePostQuantumLattice),
        chain_forms: overrides
            .chain_forms
            .unwrap_or(SuiteChainFormsIdentifier::ChainPq),
        kem: overrides
            .kem
            .unwrap_or(SuiteKemConstructionIdentifier::C12Mp),
        envelope: overrides
            .envelope
            .unwrap_or(SuiteEnvelopeConstructionIdentifier::MlweEnvelope),
        proof: overrides
            .proof
            .unwrap_or(SuiteProofConstructionIdentifier::Lnp22Ve),
        payload_cipher: overrides
            .payload_cipher
            .unwrap_or(SuitePayloadCipherIdentifier::Aes256Ctr),
        kdf: overrides.kdf.unwrap_or(SuiteKdfIdentifier::Kmac256),
        canonical_codec: overrides
            .canonical_codec
            .unwrap_or(SuiteCanonicalCodecIdentifier::EvmAbi),
    }
}

/// Optional field overrides for [`build_admitted_plan_stage`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AdmittedPlanStageOverrides {
    /// Optional replacement [`StageId`].
    pub stage_id: Option<StageId>,
    /// Optional replacement [`AdmittedMemberSelection`].
    pub selection: Option<AdmittedMemberSelection>,
    /// Optional replacement [`StageParameterMap`].
    pub parameters: Option<StageParameterMap>,
}

/// Builds a valid [`AdmittedPlanStage`] instance with documented defaults and overrides.
#[must_use]
pub fn build_admitted_plan_stage(overrides: AdmittedPlanStageOverrides) -> AdmittedPlanStage {
    let parameters = overrides.parameters.unwrap_or_else(|| {
        let mut map = BTreeMap::new();
        map.insert(
            build_stage_parameter_key(StageParameterKeyConstructorParamsOverrides::default()),
            NarrowedPlanValue::Scalar(NarrowedPlanScalar::Text(build_bounded_plan_text(
                BoundedPlanTextConstructorParamsOverrides::default(),
            ))),
        );
        map
    });
    AdmittedPlanStage {
        stage_id: overrides
            .stage_id
            .unwrap_or_else(|| build_stage_id(StageIdConstructorParamsOverrides::default())),
        selection: overrides
            .selection
            .unwrap_or(AdmittedMemberSelection::Chain(ChainIdentifier::Base)),
        parameters,
    }
}

/// Optional field overrides for [`build_admitted_plan_edge`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AdmittedPlanEdgeOverrides {
    /// Optional replacement producer [`StageId`].
    pub from_stage: Option<StageId>,
    /// Optional replacement producer output [`SlotName`].
    pub from_output_slot: Option<SlotName>,
    /// Optional replacement consumer [`StageId`].
    pub to_stage: Option<StageId>,
    /// Optional replacement consumer input [`SlotName`].
    pub to_input_slot: Option<SlotName>,
}

/// Builds a valid [`AdmittedPlanEdge`] instance with documented defaults and overrides.
#[must_use]
pub fn build_admitted_plan_edge(overrides: AdmittedPlanEdgeOverrides) -> AdmittedPlanEdge {
    AdmittedPlanEdge {
        from_stage: overrides.from_stage.unwrap_or_else(|| {
            build_stage_id(StageIdConstructorParamsOverrides {
                raw: Some("stage_alpha".to_owned()),
            })
        }),
        from_output_slot: overrides.from_output_slot.unwrap_or_else(|| {
            build_slot_name(SlotNameConstructorParamsOverrides {
                raw: Some("output_slot".to_owned()),
            })
        }),
        to_stage: overrides.to_stage.unwrap_or_else(|| {
            build_stage_id(StageIdConstructorParamsOverrides {
                raw: Some("stage_beta".to_owned()),
            })
        }),
        to_input_slot: overrides.to_input_slot.unwrap_or_else(|| {
            build_slot_name(SlotNameConstructorParamsOverrides {
                raw: Some("input_slot".to_owned()),
            })
        }),
    }
}

/// Optional field overrides for [`build_admitted_plan_document`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AdmittedPlanDocumentOverrides {
    /// Optional replacement [`AdmittedDocumentByteLength`].
    pub admitted_byte_length: Option<AdmittedDocumentByteLength>,
    /// Optional replacement [`PlanDocumentVersion`].
    pub schema_version: Option<PlanDocumentVersion>,
    /// Optional replacement [`PlanName`].
    pub plan_name: Option<PlanName>,
    /// Optional replacement for the optional [`AdmittedPlanCompatibilityBinding`].
    pub compatibility_suite: Option<Option<AdmittedPlanCompatibilityBinding>>,
    /// Optional replacement [`AdmittedStageMap`].
    pub stages: Option<AdmittedStageMap>,
    /// Optional replacement [`AdmittedEdgeSet`].
    pub edges: Option<AdmittedEdgeSet>,
    /// Optional replacement [`MemberSettingsMap`].
    pub member_settings: Option<MemberSettingsMap>,
}

/// Builds a valid [`AdmittedPlanDocument`] instance with documented defaults and overrides.
#[must_use]
pub fn build_admitted_plan_document(
    overrides: AdmittedPlanDocumentOverrides,
) -> AdmittedPlanDocument {
    let stages = overrides.stages.unwrap_or_else(|| {
        let stage = build_admitted_plan_stage(AdmittedPlanStageOverrides::default());
        let mut map = BTreeMap::new();
        map.insert(stage.stage_id.clone(), stage);
        map
    });
    AdmittedPlanDocument {
        admitted_byte_length:
            overrides.admitted_byte_length.unwrap_or_else(|| {
                build_admitted_document_byte_length(
                    AdmittedDocumentByteLengthParamsOverrides::default(),
                )
            }),
        schema_version: overrides.schema_version.unwrap_or(PlanDocumentVersion::V1),
        plan_name: overrides
            .plan_name
            .unwrap_or_else(|| build_plan_name(PlanNameConstructorParamsOverrides::default())),
        compatibility_suite: overrides.compatibility_suite.unwrap_or(None),
        stages,
        edges: overrides.edges.unwrap_or_default(),
        member_settings: overrides.member_settings.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_admit_plan_document_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitPlanDocumentDepsOverrides {}

/// Builds a valid [`AdmitPlanDocumentDeps`] instance.
#[must_use]
pub fn build_admit_plan_document_deps(
    _overrides: AdmitPlanDocumentDepsOverrides,
) -> AdmitPlanDocumentDeps {
    AdmitPlanDocumentDeps {}
}

/// Optional field overrides for [`build_admit_plan_document_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdmitPlanDocumentParamsOverrides {
    /// Optional replacement [`PlanDocumentByteCeiling`].
    pub byte_ceiling: Option<PlanDocumentByteCeiling>,
    /// Optional replacement admitted [`PlanDocumentVersion`] set.
    pub admitted_versions: Option<BTreeSet<PlanDocumentVersion>>,
}

/// Builds a valid [`AdmitPlanDocumentParams`] instance with documented defaults and overrides.
#[must_use]
pub fn build_admit_plan_document_params(
    overrides: AdmitPlanDocumentParamsOverrides,
) -> AdmitPlanDocumentParams {
    let admitted_versions = overrides.admitted_versions.unwrap_or_else(|| {
        let mut versions = BTreeSet::new();
        versions.insert(PlanDocumentVersion::V1);
        versions
    });
    AdmitPlanDocumentParams {
        byte_ceiling: overrides.byte_ceiling.unwrap_or_else(|| {
            build_plan_document_byte_ceiling(PlanDocumentByteCeilingParamsOverrides::default())
        }),
        admitted_versions,
    }
}

/// Optional field overrides for [`build_admit_plan_document_payload`] (excluding borrowed `raw_document_bytes`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitPlanDocumentPayloadOverrides {}

/// Builds a valid [`AdmitPlanDocumentPayload`] taking borrowed `raw_document_bytes` ahead of overrides.
#[must_use]
pub fn build_admit_plan_document_payload<'a>(
    raw_document_bytes: &'a [u8],
    _overrides: AdmitPlanDocumentPayloadOverrides,
) -> AdmitPlanDocumentPayload<'a> {
    AdmitPlanDocumentPayload { raw_document_bytes }
}

/// Standalone function mock matching [`super::AdmitPlanDocumentFn`] returning built defaults with zero extra parameters.
pub fn mock_admit_plan_document(
    _deps: &AdmitPlanDocumentDeps,
    _params: AdmitPlanDocumentParams,
    _payload: AdmitPlanDocumentPayload<'_>,
) -> AdmitPlanDocumentReturn {
    Ok(build_admitted_plan_document(
        AdmittedPlanDocumentOverrides::default(),
    ))
}

/// Enumerates every closed [`AdmittedMemberSelection`] member across all `46` upstream families in strictly ascending `Ord` order.
#[must_use]
pub fn all_46_family_member_selections() -> Vec<AdmittedMemberSelection> {
    let mut out = Vec::new();
    macro_rules! push_all {
        ($variant:ident, $ty:ty) => {
            for item in <$ty>::ALL {
                out.push(AdmittedMemberSelection::$variant(item));
            }
        };
    }
    push_all!(ArtifactVerifier, ArtifactVerifierIdentifier);
    push_all!(AtRestCipher, AtRestCipherIdentifier);
    push_all!(Cas, CasIdentifier);
    push_all!(Chain, ChainIdentifier);
    push_all!(ChainForms, ChainFormsIdentifier);
    push_all!(Cipher, CipherIdentifier);
    push_all!(ClaimStage, ClaimStageIdentifier);
    push_all!(ClaimVerifier, ClaimVerifierIdentifier);
    push_all!(Clock, ClockIdentifier);
    push_all!(ConsumptionStage, ConsumptionStageIdentifier);
    push_all!(CredentialStore, CredentialStoreIdentifier);
    push_all!(Custody, CustodyIdentifier);
    push_all!(DeliveryStage, DeliveryStageIdentifier);
    push_all!(Discovery, DiscoveryIdentifier);
    push_all!(Entropy, EntropyIdentifier);
    push_all!(Envelope, EnvelopeIdentifier);
    push_all!(Filesystem, FilesystemIdentifier);
    push_all!(Firewall, FirewallIdentifier);
    push_all!(FirstFinderStage, FirstFinderStageIdentifier);
    push_all!(Hashing, HashingIdentifier);
    push_all!(IdempotencyStore, IdempotencyStoreIdentifier);
    push_all!(Identity, IdentityIdentifier);
    push_all!(IdentityStage, IdentityStageIdentifier);
    push_all!(Ingest, IngestIdentifier);
    push_all!(InstallStage, InstallStageIdentifier);
    push_all!(Ipc, IpcIdentifier);
    push_all!(Kdf, KdfIdentifier);
    push_all!(Kem, KemIdentifier);
    push_all!(Lifecycle, LifecycleIdentifier);
    push_all!(OperatorEscalation, OperatorEscalationIdentifier);
    push_all!(PackageHost, PackageHostIdentifier);
    push_all!(PairingStage, PairingStageIdentifier);
    push_all!(Payment, PaymentIdentifier);
    push_all!(PlatformPaths, PlatformPathsIdentifier);
    push_all!(Proof, DeliveryProofIdentifier);
    push_all!(PublishStage, PublishStageIdentifier);
    push_all!(PublisherProof, PublisherProofIdentifier);
    push_all!(Redirect, RedirectIdentifier);
    push_all!(ResolutionStage, ResolutionStageIdentifier);
    push_all!(SeedHost, SeedHostIdentifier);
    push_all!(SidecarStage, SidecarStageIdentifier);
    push_all!(Signature, SignatureIdentifier);
    push_all!(Storage, StorageIdentifier);
    push_all!(Submission, SubmissionIdentifier);
    push_all!(Transport, TransportIdentifier);
    push_all!(Wallet, WalletIdentifier);
    out
}
