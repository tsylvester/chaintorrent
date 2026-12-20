//! Implementations of `ArtifactVerifierInput`, `ArtifactVerifierOutput`, `ArtifactVerifierPlanParams`, and `ArtifactVerifierDeclaration` for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    CompositeInputFingerprintParams, InputFingerprint,
};
use boundary_wrappers::secret_wrapper::KeyedDigestParams;
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUsePayloadKind};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, ProductKeyedDigestParams,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use super::interface::{
    ARTIFACT_VERIFIER_FINGERPRINT_CUSTOMIZATION, ARTIFACT_VERIFIER_SINGLE_USE_DIGEST_CUSTOMIZATION,
    ArtifactProvenanceFormDescriptor, ArtifactTargetArchitecture, ArtifactTargetOs,
    ArtifactUpdateChannel, ArtifactVerifierCrossSlotRelation, ArtifactVerifierIdentifier,
    ArtifactVerifierInnerSelectionPolicy, ArtifactVerifierRequiredSlotSet,
    ArtifactVerifierSideEffectDeclaration, DowngradeComparisonPolicy,
    INPUT_SLOT_PRESENCE_HEADER_BYTES, MAX_PROVENANCE_PAYLOAD_BYTES, MAX_SIGNATURE_BUNDLE_BYTES,
    MAX_TRUSTED_SIGNER_KEYS, MAX_VERIFIED_ARTIFACT_BYTES, MIN_PROVENANCE_PAYLOAD_BYTES,
    MIN_SIGNATURE_BUNDLE_BYTES, MIN_VERIFIED_ARTIFACT_BYTES, NativeArtifactRole,
    RotationAnchorRequirement, SignedArtifactBundleFormDescriptor, SingleUseTicketRequirement,
    VerifiedArtifactAttestationFormDescriptor,
};
use super::interface_envelopes::{
    ArtifactInputFingerprintParams, ArtifactInputFingerprintReturn, ArtifactVerifierDeclaration,
    ArtifactVerifierDeclarationConstructorParams, ArtifactVerifierDeclarationReturn,
    ArtifactVerifierInput, ArtifactVerifierInputForms, ArtifactVerifierOutput,
    ArtifactVerifierOutputForms, ArtifactVerifierPlanParams,
    ArtifactVerifierPlanParamsConstructorParams, ArtifactVerifierPlanParamsReturn,
    CanonicalMemberDeclarationParams, VerifiedAttestationSlotInheritance,
};
use super::interface_error::ArtifactVerifierDeclarationError;
use super::interface_products::{ArtifactReleaseVersion, SignerKeyTrustRule, TrustedSignerKeyId};

const fn single_use_material_tag(form: SingleUseFormDescriptor) -> u8 {
    match form {
        SingleUseFormDescriptor::PublicUnscoped { material_kind, .. } => material_kind.tag(),
        SingleUseFormDescriptor::Unscoped { secret_form }
        | SingleUseFormDescriptor::AssetScoped { secret_form }
        | SingleUseFormDescriptor::EntitlementScoped { secret_form } => {
            secret_form.material_kind().tag()
        }
    }
}

impl ArtifactVerifierInput {
    /// Non-consumingly projects every required and optional slot's closed form descriptor.
    #[must_use]
    pub fn input_forms(&self) -> ArtifactVerifierInputForms {
        ArtifactVerifierInputForms {
            bundle_form: self.signed_bundle.form_descriptor(),
            provenance_form: self.provenance_bundle.form_descriptor(),
            compatibility_suite_form: self.compatibility_suite.form_descriptor(),
            signer_commitment_form: self.signer_key_commitment.form_descriptor(),
            rotation_anchor_form: self
                .rotation_anchor
                .as_ref()
                .map(|anchor| anchor.form_descriptor()),
            single_use_ticket_form: self
                .single_use_ticket
                .as_ref()
                .map(|ticket| ticket.form_descriptor()),
        }
    }

    /// Computes a deterministic secret-safe `InputFingerprint` across all present slots without consuming `single_use_ticket`.
    pub fn compute_input_fingerprint(
        &self,
        params: ArtifactInputFingerprintParams<'_>,
    ) -> ArtifactInputFingerprintReturn {
        let product_params = ProductKeyedDigestParams {
            secret: params.secret,
            digest_key: params.digest_key,
            context: params.context,
        };
        let mut digests = Vec::with_capacity(6);
        digests.push(self.signed_bundle.keyed_digest(product_params)?);
        digests.push(self.provenance_bundle.keyed_digest(product_params)?);
        digests.push(
            self.compatibility_suite
                .keyed_digest(product_params)
                .map_err(ArtifactVerifierDeclarationError::DeploymentIdentity)?,
        );
        digests.push(
            self.signer_key_commitment
                .keyed_digest(product_params)
                .map_err(ArtifactVerifierDeclarationError::KeyCommitment)?,
        );
        if let Some(anchor) = self.rotation_anchor.as_ref() {
            digests.push(
                anchor
                    .keyed_digest(product_params)
                    .map_err(ArtifactVerifierDeclarationError::KeyCommitment)?,
            );
        }
        if let Some(ticket) = self.single_use_ticket.as_ref() {
            digests.push(
                ticket
                    .keyed_digest(KeyedDigestParams {
                        digest_key: params.digest_key,
                        customization: ARTIFACT_VERIFIER_SINGLE_USE_DIGEST_CUSTOMIZATION,
                        context: params.context,
                    })
                    .map_err(ArtifactVerifierDeclarationError::SingleUseWrapper)?,
            );
        }

        let (ticket_scope_tag, ticket_payload_tag, ticket_material_tag) =
            match self.single_use_ticket.as_ref() {
                Some(ticket) => {
                    let form = ticket.form_descriptor();
                    (
                        form.scope().tag(),
                        form.payload_kind().tag(),
                        single_use_material_tag(form),
                    )
                }
                None => (0_u8, 0_u8, 0_u8),
            };
        let header: [u8; INPUT_SLOT_PRESENCE_HEADER_BYTES] = [
            self.signed_bundle.form_descriptor().wire_code(),
            self.provenance_bundle.form_descriptor().wire_code(),
            self.compatibility_suite.form_descriptor().wire_code(),
            self.signer_key_commitment.form_descriptor().wire_code(),
            self.rotation_anchor
                .as_ref()
                .map_or(0_u8, |anchor| anchor.form_descriptor().wire_code()),
            ticket_scope_tag,
            ticket_payload_tag,
            ticket_material_tag,
        ];

        InputFingerprint::from_components(CompositeInputFingerprintParams {
            digest_key: params.digest_key,
            customization: ARTIFACT_VERIFIER_FINGERPRINT_CUSTOMIZATION,
            public_input_bytes: &header,
            secret_digests: &digests,
        })
        .map_err(ArtifactVerifierDeclarationError::IdempotencyPrimitive)
    }
}

impl ArtifactVerifierOutput {
    /// Projects the emitted attestation form paired with [`VerifiedAttestationSlotInheritance::canonical`].
    #[must_use]
    pub fn output_forms(&self) -> ArtifactVerifierOutputForms {
        ArtifactVerifierOutputForms {
            attestation_form: self.verified_attestation.form_descriptor(),
            inheritance: VerifiedAttestationSlotInheritance::canonical(),
        }
    }
}

impl ArtifactVerifierPlanParams {
    /// Validates downgrade policy, trusted signer map bounds and non-revoked liveness, and pre-parse byte ceilings.
    pub fn try_new(
        params: ArtifactVerifierPlanParamsConstructorParams,
    ) -> ArtifactVerifierPlanParamsReturn {
        if matches!(
            params.downgrade_policy,
            DowngradeComparisonPolicy::RequireStrictUpgrade
        ) && params.installed_version_floor.is_none()
        {
            return Err(ArtifactVerifierDeclarationError::StrictUpgradeRequiresInstalledFloor);
        }
        if params.trusted_signers.is_empty() {
            return Err(ArtifactVerifierDeclarationError::EmptyTrustedSignerMap);
        }
        if params.trusted_signers.len() > MAX_TRUSTED_SIGNER_KEYS {
            return Err(
                ArtifactVerifierDeclarationError::TrustedSignerCountExceedsMaximum {
                    max_keys: MAX_TRUSTED_SIGNER_KEYS,
                    actual_keys: params.trusted_signers.len(),
                },
            );
        }
        let has_non_revoked = params
            .trusted_signers
            .values()
            .any(|rule| rule.lifecycle_state().is_admitted_in_verified_attestation());
        if !has_non_revoked {
            return Err(ArtifactVerifierDeclarationError::TrustedSignerMapContainsOnlyRevokedKeys);
        }
        if params.max_artifact_bytes < MIN_VERIFIED_ARTIFACT_BYTES
            || params.max_artifact_bytes > MAX_VERIFIED_ARTIFACT_BYTES
        {
            return Err(
                ArtifactVerifierDeclarationError::PlanArtifactCeilingOutOfBounds {
                    max_allowed: MAX_VERIFIED_ARTIFACT_BYTES,
                    actual_bytes: params.max_artifact_bytes,
                },
            );
        }
        if params.max_signature_bundle_bytes < MIN_SIGNATURE_BUNDLE_BYTES
            || params.max_signature_bundle_bytes > MAX_SIGNATURE_BUNDLE_BYTES
        {
            return Err(
                ArtifactVerifierDeclarationError::PlanSignatureBundleCeilingOutOfBounds {
                    max_allowed: MAX_SIGNATURE_BUNDLE_BYTES,
                    actual_bytes: params.max_signature_bundle_bytes,
                },
            );
        }
        if params.max_provenance_payload_bytes < MIN_PROVENANCE_PAYLOAD_BYTES
            || params.max_provenance_payload_bytes > MAX_PROVENANCE_PAYLOAD_BYTES
        {
            return Err(
                ArtifactVerifierDeclarationError::PlanProvenanceCeilingOutOfBounds {
                    max_allowed: MAX_PROVENANCE_PAYLOAD_BYTES,
                    actual_bytes: params.max_provenance_payload_bytes,
                },
            );
        }
        Ok(Self {
            target_os: params.target_os,
            target_arch: params.target_arch,
            expected_artifact_role: params.expected_artifact_role,
            required_update_channel: params.required_update_channel,
            installed_version_floor: params.installed_version_floor,
            downgrade_policy: params.downgrade_policy,
            rotation_anchor_policy: params.rotation_anchor_policy,
            single_use_ticket_policy: params.single_use_ticket_policy,
            trusted_signers: params.trusted_signers,
            max_artifact_bytes: params.max_artifact_bytes,
            max_signature_bundle_bytes: params.max_signature_bundle_bytes,
            max_provenance_payload_bytes: params.max_provenance_payload_bytes,
        })
    }

    /// Target host operating system.
    #[must_use]
    pub const fn target_os(&self) -> ArtifactTargetOs {
        self.target_os
    }

    /// Target host CPU architecture.
    #[must_use]
    pub const fn target_arch(&self) -> ArtifactTargetArchitecture {
        self.target_arch
    }

    /// Expected native artifact role.
    #[must_use]
    pub const fn expected_artifact_role(&self) -> NativeArtifactRole {
        self.expected_artifact_role
    }

    /// Required update channel.
    #[must_use]
    pub const fn required_update_channel(&self) -> ArtifactUpdateChannel {
        self.required_update_channel
    }

    /// Optional installed baseline release-version floor.
    #[must_use]
    pub const fn installed_version_floor(&self) -> Option<ArtifactReleaseVersion> {
        self.installed_version_floor
    }

    /// Release-version downgrade comparison policy.
    #[must_use]
    pub const fn downgrade_policy(&self) -> DowngradeComparisonPolicy {
        self.downgrade_policy
    }

    /// Post-quantum rotation-anchor requirement policy.
    #[must_use]
    pub const fn rotation_anchor_policy(&self) -> RotationAnchorRequirement {
        self.rotation_anchor_policy
    }

    /// Single-use authorization-ticket requirement policy.
    #[must_use]
    pub const fn single_use_ticket_policy(&self) -> SingleUseTicketRequirement {
        self.single_use_ticket_policy
    }

    /// Deterministic ordered map of trusted, retired-historical, and revoked signer keys.
    #[must_use]
    pub const fn trusted_signers(&self) -> &BTreeMap<TrustedSignerKeyId, SignerKeyTrustRule> {
        &self.trusted_signers
    }

    /// Stage pre-parse artifact payload byte ceiling.
    #[must_use]
    pub const fn max_artifact_bytes(&self) -> u64 {
        self.max_artifact_bytes
    }

    /// Stage pre-parse signature-bundle byte ceiling.
    #[must_use]
    pub const fn max_signature_bundle_bytes(&self) -> usize {
        self.max_signature_bundle_bytes
    }

    /// Stage pre-parse provenance-payload byte ceiling.
    #[must_use]
    pub const fn max_provenance_payload_bytes(&self) -> usize {
        self.max_provenance_payload_bytes
    }

    /// Deterministically projects the expected output attestation form ahead of execution.
    #[must_use]
    pub const fn expected_output_attestation_form(
        &self,
    ) -> VerifiedArtifactAttestationFormDescriptor {
        VerifiedArtifactAttestationFormDescriptor::for_artifact_role(self.expected_artifact_role)
    }
}

fn require_non_empty_set<T>(
    set: &BTreeSet<T>,
    required_set: ArtifactVerifierRequiredSlotSet,
) -> Result<(), ArtifactVerifierDeclarationError> {
    if set.is_empty() {
        return Err(ArtifactVerifierDeclarationError::EmptyDeclarationSlotSet { required_set });
    }
    Ok(())
}

impl ArtifactVerifierDeclaration {
    /// Validates every required slot set and verifier/bundle/provenance/OS/inheritance coherence rule.
    pub fn try_new(
        params: ArtifactVerifierDeclarationConstructorParams,
    ) -> ArtifactVerifierDeclarationReturn {
        require_non_empty_set(
            &params.accepted_bundle_forms,
            ArtifactVerifierRequiredSlotSet::AcceptedBundleForms,
        )?;
        require_non_empty_set(
            &params.accepted_provenance_forms,
            ArtifactVerifierRequiredSlotSet::AcceptedProvenanceForms,
        )?;
        require_non_empty_set(
            &params.accepted_target_oses,
            ArtifactVerifierRequiredSlotSet::AcceptedTargetOses,
        )?;
        require_non_empty_set(
            &params.accepted_target_architectures,
            ArtifactVerifierRequiredSlotSet::AcceptedTargetArchitectures,
        )?;
        require_non_empty_set(
            &params.accepted_artifact_roles,
            ArtifactVerifierRequiredSlotSet::AcceptedArtifactRoles,
        )?;
        require_non_empty_set(
            &params.accepted_update_channels,
            ArtifactVerifierRequiredSlotSet::AcceptedUpdateChannels,
        )?;
        require_non_empty_set(
            &params.accepted_compatibility_suite_forms,
            ArtifactVerifierRequiredSlotSet::AcceptedCompatibilitySuiteForms,
        )?;
        require_non_empty_set(
            &params.accepted_signer_commitment_forms,
            ArtifactVerifierRequiredSlotSet::AcceptedSignerCommitmentForms,
        )?;
        require_non_empty_set(
            &params.emitted_attestation_forms,
            ArtifactVerifierRequiredSlotSet::EmittedAttestationForms,
        )?;
        require_non_empty_set(
            &params.required_cross_slot_relations,
            ArtifactVerifierRequiredSlotSet::RequiredCrossSlotRelations,
        )?;

        for &bundle_form in &params.accepted_bundle_forms {
            if bundle_form.required_verifier() != params.identifier {
                return Err(
                    ArtifactVerifierDeclarationError::BundleFormBelongsToDifferentVerifier {
                        declared_verifier: params.identifier,
                        bundle_form,
                    },
                );
            }
        }
        for &provenance_form in &params.accepted_provenance_forms {
            let required_bundle_form = provenance_form.compatible_bundle_form();
            if !params.accepted_bundle_forms.contains(&required_bundle_form) {
                return Err(
                    ArtifactVerifierDeclarationError::ProvenanceFormLacksAcceptedBundleForm {
                        provenance_form,
                        required_bundle_form,
                    },
                );
            }
        }
        for &target_os in &params.accepted_target_oses {
            if !params.identifier.admits_target_os(target_os) {
                return Err(
                    ArtifactVerifierDeclarationError::TargetOsUnsupportedByVerifier {
                        verifier: params.identifier,
                        target_os,
                    },
                );
            }
        }
        if params.output_inheritance != VerifiedAttestationSlotInheritance::canonical() {
            return Err(ArtifactVerifierDeclarationError::NonCanonicalOutputInheritance);
        }

        Ok(Self {
            identifier: params.identifier,
            accepted_bundle_forms: params.accepted_bundle_forms,
            accepted_provenance_forms: params.accepted_provenance_forms,
            accepted_target_oses: params.accepted_target_oses,
            accepted_target_architectures: params.accepted_target_architectures,
            accepted_artifact_roles: params.accepted_artifact_roles,
            accepted_update_channels: params.accepted_update_channels,
            accepted_compatibility_suite_forms: params.accepted_compatibility_suite_forms,
            accepted_signer_commitment_forms: params.accepted_signer_commitment_forms,
            accepted_rotation_anchor_forms: params.accepted_rotation_anchor_forms,
            accepted_single_use_payload_kinds: params.accepted_single_use_payload_kinds,
            emitted_attestation_forms: params.emitted_attestation_forms,
            output_inheritance: params.output_inheritance,
            required_cross_slot_relations: params.required_cross_slot_relations,
            inner_selection_policy: params.inner_selection_policy,
            side_effect_declaration: params.side_effect_declaration,
        })
    }

    /// Infallibly constructs the canonical coherent [`ArtifactVerifierDeclaration`] for `params.identifier`.
    #[must_use]
    pub fn from_profile(params: CanonicalMemberDeclarationParams) -> Self {
        let (accepted_bundle_forms, accepted_provenance_forms, accepted_target_oses) =
            match params.identifier {
                ArtifactVerifierIdentifier::Sigstore => (
                    BTreeSet::from([SignedArtifactBundleFormDescriptor::SigstoreCosignBundle]),
                    BTreeSet::from([ArtifactProvenanceFormDescriptor::TransparencyLogAttestation]),
                    BTreeSet::from([
                        ArtifactTargetOs::Linux,
                        ArtifactTargetOs::Macos,
                        ArtifactTargetOs::Windows,
                    ]),
                ),
                ArtifactVerifierIdentifier::Authenticode => (
                    BTreeSet::from([SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary]),
                    BTreeSet::from([ArtifactProvenanceFormDescriptor::TimestampedCounterSignature]),
                    BTreeSet::from([ArtifactTargetOs::Windows]),
                ),
                ArtifactVerifierIdentifier::AppleNotarization => (
                    BTreeSet::from([SignedArtifactBundleFormDescriptor::AppleNotarizedTicket]),
                    BTreeSet::from([ArtifactProvenanceFormDescriptor::StapledNotarizationReceipt]),
                    BTreeSet::from([ArtifactTargetOs::Macos]),
                ),
            };
        Self {
            identifier: params.identifier,
            accepted_bundle_forms,
            accepted_provenance_forms,
            accepted_target_oses,
            accepted_target_architectures: ArtifactTargetArchitecture::ALL.into_iter().collect(),
            accepted_artifact_roles: NativeArtifactRole::ALL.into_iter().collect(),
            accepted_update_channels: ArtifactUpdateChannel::ALL.into_iter().collect(),
            accepted_compatibility_suite_forms: CompatibilitySuiteIdFormDescriptor::ALL
                .into_iter()
                .collect(),
            accepted_signer_commitment_forms: HandshakeKeyCommitmentFormDescriptor::ALL
                .into_iter()
                .collect(),
            accepted_rotation_anchor_forms: PqKeyCommitmentFormDescriptor::ALL
                .into_iter()
                .collect(),
            accepted_single_use_payload_kinds: SingleUsePayloadKind::ALL.into_iter().collect(),
            emitted_attestation_forms: VerifiedArtifactAttestationFormDescriptor::ALL
                .into_iter()
                .collect(),
            output_inheritance: VerifiedAttestationSlotInheritance::canonical(),
            required_cross_slot_relations: ArtifactVerifierCrossSlotRelation::ALL
                .into_iter()
                .collect(),
            inner_selection_policy: ArtifactVerifierInnerSelectionPolicy::ZeroInnerFamilies,
            side_effect_declaration:
                ArtifactVerifierSideEffectDeclaration::NonIrreversiblePreExecutionCheck,
        }
    }

    /// Closed verifier member identifier owning this declaration.
    #[must_use]
    pub const fn identifier(&self) -> ArtifactVerifierIdentifier {
        self.identifier
    }

    /// Accepted signed-artifact bundle form descriptors.
    #[must_use]
    pub const fn accepted_bundle_forms(&self) -> &BTreeSet<SignedArtifactBundleFormDescriptor> {
        &self.accepted_bundle_forms
    }

    /// Accepted provenance-bundle form descriptors.
    #[must_use]
    pub const fn accepted_provenance_forms(&self) -> &BTreeSet<ArtifactProvenanceFormDescriptor> {
        &self.accepted_provenance_forms
    }

    /// Accepted host target OS values.
    #[must_use]
    pub const fn accepted_target_oses(&self) -> &BTreeSet<ArtifactTargetOs> {
        &self.accepted_target_oses
    }

    /// Accepted host target CPU architectures.
    #[must_use]
    pub const fn accepted_target_architectures(&self) -> &BTreeSet<ArtifactTargetArchitecture> {
        &self.accepted_target_architectures
    }

    /// Accepted native artifact roles.
    #[must_use]
    pub const fn accepted_artifact_roles(&self) -> &BTreeSet<NativeArtifactRole> {
        &self.accepted_artifact_roles
    }

    /// Accepted release update channels.
    #[must_use]
    pub const fn accepted_update_channels(&self) -> &BTreeSet<ArtifactUpdateChannel> {
        &self.accepted_update_channels
    }

    /// Accepted compatibility-suite form descriptors.
    #[must_use]
    pub const fn accepted_compatibility_suite_forms(
        &self,
    ) -> &BTreeSet<CompatibilitySuiteIdFormDescriptor> {
        &self.accepted_compatibility_suite_forms
    }

    /// Accepted signer handshake key-commitment form descriptors.
    #[must_use]
    pub const fn accepted_signer_commitment_forms(
        &self,
    ) -> &BTreeSet<HandshakeKeyCommitmentFormDescriptor> {
        &self.accepted_signer_commitment_forms
    }

    /// Accepted optional post-quantum rotation-anchor form descriptors.
    #[must_use]
    pub const fn accepted_rotation_anchor_forms(&self) -> &BTreeSet<PqKeyCommitmentFormDescriptor> {
        &self.accepted_rotation_anchor_forms
    }

    /// Accepted optional single-use payload kinds.
    #[must_use]
    pub const fn accepted_single_use_payload_kinds(&self) -> &BTreeSet<SingleUsePayloadKind> {
        &self.accepted_single_use_payload_kinds
    }

    /// Emitted verified-attestation form descriptors.
    #[must_use]
    pub const fn emitted_attestation_forms(
        &self,
    ) -> &BTreeSet<VerifiedArtifactAttestationFormDescriptor> {
        &self.emitted_attestation_forms
    }

    /// Output slot-inheritance mapping.
    #[must_use]
    pub const fn output_inheritance(&self) -> VerifiedAttestationSlotInheritance {
        self.output_inheritance
    }

    /// Required cross-slot coherence relations.
    #[must_use]
    pub const fn required_cross_slot_relations(
        &self,
    ) -> &BTreeSet<ArtifactVerifierCrossSlotRelation> {
        &self.required_cross_slot_relations
    }

    /// Leaf inner-family selection policy.
    #[must_use]
    pub const fn inner_selection_policy(&self) -> ArtifactVerifierInnerSelectionPolicy {
        self.inner_selection_policy
    }

    /// Pre-execution side-effect profile declaration.
    #[must_use]
    pub const fn side_effect_declaration(&self) -> ArtifactVerifierSideEffectDeclaration {
        self.side_effect_declaration
    }
}
