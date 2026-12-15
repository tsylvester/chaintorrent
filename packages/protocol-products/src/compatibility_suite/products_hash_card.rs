//! Form encoder (`try_new`), pre-decode descriptor reader (`form_descriptor`), and standalone + `IC-09` release-admitted receipt-decoder conformance check (`decode_receipt`) for [`DeploymentHashCardProduct`].

use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use crate::credential_forms::IdentityScope;
use crate::deployment_identity::{
    ContentTermsFormDescriptor, DeploymentId, DeploymentIdConstructorParams,
    DeploymentIdFormDescriptor, DeploymentIdView, PrincipalIdFormDescriptor,
    SettlementTierIdentifier,
};
use crate::key_commitment::{
    InitialPqKeyCommitmentView, PqKeyCommitment, PqKeyCommitmentConstructorParams,
    PqKeyCommitmentFormDescriptor, PqKeyCommitmentView, SignatureSchemeId,
};
use crate::merkle_commitment::{
    CommitmentSchemeId, MerkleRoot, MerkleRootConstructorParams, PlaintextRootCommitment,
    PlaintextRootCommitmentConstructorParams, PlaintextRootDisclosureMode,
};
use crate::piece_geometry::CounterLayout;

use super::hash_card_attestation_and_terms::{
    validate_advisory_backlink, validate_upstream_attestation,
};
use super::hash_card_bundles::{validate_ciphertext_locators, validate_live_sidecars};
use super::hash_card_extensions::{
    decode_extensions_and_bindings_bundle, encode_extensions_and_bindings_bundle,
};
use super::hash_card_subframes::{
    decode_geometry_evm_subframe, decode_principal_wire_bytes, decode_statement_subframe,
    encode_geometry_evm_subframe, extract_deployment_id_bytes, extract_initial_pq_anchor_bytes,
    extract_principal_bytes,
};
use super::interface::{
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture,
    DeploymentHashCardFormDescriptor, InternalAdmissionReturn,
    MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS, MAX_DEPLOYMENT_HASH_CARD_ENCODED_BYTES,
    SuiteCanonicalCodecIdentifier, SuiteChainFormsIdentifier, SuiteExtentWireWidthIdentifier,
};
use super::interface_error::CompatibilitySuiteError;
use super::interface_hash_card::{
    DeploymentHashCardConstructorParams, DeploymentHashCardDecodeReceiptReturn,
    DeploymentHashCardProduct, DeploymentHashCardReceiptParams, DeploymentHashCardTryNewReturn,
    DeploymentHashCardView,
};
use super::interface_products::{
    AdmitCompatibilityStatementParams, CompatibilityStatementReceiptParams,
    CompatibilityStatementView, PayloadCipherIv, PayloadCipherIvConstructorParams,
};
use super::products_statement_and_release::{
    decode_evm_frame, encode_versioned_evm_frame, extract_v1_abi_slice,
};

fn validate_hash_card_posture_pricing_and_freshness(
    expected_form: DeploymentHashCardFormDescriptor,
    view: &DeploymentHashCardView,
) -> InternalAdmissionReturn<CompatibilityStatementView> {
    if expected_form != view.hash_card_form {
        return Err(CompatibilitySuiteError::DeploymentHashCardFormMismatch {
            expected_form,
            actual_form: view.hash_card_form,
        });
    }
    let expected_posture = expected_form.authority_posture();
    if view.authority_posture != expected_posture {
        return Err(CompatibilitySuiteError::AuthorityPostureMismatch {
            expected_posture,
            actual_posture: view.authority_posture,
        });
    }
    let disclosure_mode = view.plaintext_commitment.disclosure_mode();
    if !expected_form.admits_disclosure_mode(disclosure_mode) {
        return Err(
            CompatibilitySuiteError::DisclosureModeDisallowedForHashCardForm {
                form_descriptor: expected_form,
                actual_mode: disclosure_mode,
            },
        );
    }
    let terms_form = view.content_terms.form_descriptor();
    if !expected_form.admits_content_terms_form(terms_form) {
        return Err(
            CompatibilitySuiteError::ContentTermsFormDisallowedForHashCardForm {
                hash_card_form: expected_form,
                content_terms_form: terms_form,
            },
        );
    }

    let stmt_view =
        view.compatibility_statement
            .decode_receipt(CompatibilityStatementReceiptParams {
                accepted_form: view.compatibility_statement.form_descriptor(),
            })?;

    if expected_form == DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic {
        if stmt_view.identity_scope() != IdentityScope::Asset {
            return Err(
                CompatibilitySuiteError::FirstFinderEscrowRequiresAssetScope {
                    actual_scope: stmt_view.identity_scope(),
                },
            );
        }
        if view.is_priced {
            return Err(CompatibilitySuiteError::FirstFinderEscrowMustBeZeroPrice);
        }
    }

    let is_confidential = match disclosure_mode {
        PlaintextRootDisclosureMode::Keyed | PlaintextRootDisclosureMode::Absent => true,
        PlaintextRootDisclosureMode::Public => false,
    };
    if is_confidential
        && (stmt_view.chain_forms() != SuiteChainFormsIdentifier::ChainPq
            || !stmt_view.capability_choice().uses_lattice_algebra())
    {
        return Err(
            CompatibilitySuiteError::ConfidentialDisclosureRequiresPostQuantumChainAndLattice {
                actual_mode: disclosure_mode,
                chain_forms: stmt_view.chain_forms(),
                capability_choice: stmt_view.capability_choice(),
            },
        );
    }

    if !stmt_view.capability_choice().uses_lattice_algebra()
        && view.is_priced
        && terms_form != ContentTermsFormDescriptor::ProjectPackage
    {
        return Err(
            CompatibilitySuiteError::ClassicalBasePricedDeploymentRequiresProjectTerms {
                content_terms_form: terms_form,
            },
        );
    }

    let _ = view
        .min_settlement_tier
        .validate_for_deployment_pricing(view.is_priced)
        .map_err(CompatibilitySuiteError::DeploymentIdentity)?;

    Ok(stmt_view)
}

fn validate_freshness_window(window_seconds: u32) -> InternalAdmissionReturn<u32> {
    if !(1..=MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS).contains(&window_seconds) {
        return Err(CompatibilitySuiteError::AttemptFreshnessWindowOutOfBounds {
            window_seconds,
            max_seconds: MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS,
        });
    }
    Ok(window_seconds)
}

impl DeploymentHashCardProduct {
    /// Validates posture, First Finder escrow, confidentiality, pricing/tier/`LI-01`, IV/geometry/Option C1/freshness, chain principals, `InitialMlDsa87Anchor`, upstream attestation, advisory backlink, ciphertext locators, and live sidecars, and canonically ABI-encodes [`DeploymentHashCardProduct`].
    pub fn try_new(params: DeploymentHashCardConstructorParams) -> DeploymentHashCardTryNewReturn {
        let view = &params.view;
        let stmt_view =
            validate_hash_card_posture_pricing_and_freshness(params.form_descriptor, view)?;

        if view.initialization_vector.counter_layout() != view.counter_layout {
            return Err(CompatibilitySuiteError::CounterLayoutMismatch {
                expected_layout: view.counter_layout,
                actual_layout: view.initialization_vector.counter_layout(),
            });
        }
        let geom_evm_bytes =
            encode_geometry_evm_subframe(&view.piece_geometry, view.counter_layout)?;

        let stmt_scheme = stmt_view.commitment_scheme();
        if view.deployment_commitment_scheme != stmt_scheme {
            return Err(CompatibilitySuiteError::CommitmentSchemeMismatch {
                statement_scheme: stmt_scheme,
                actual_scheme: view.deployment_commitment_scheme,
            });
        }
        if view.ciphertext_root.scheme_id() != view.deployment_commitment_scheme {
            return Err(CompatibilitySuiteError::CommitmentSchemeMismatch {
                statement_scheme: stmt_scheme,
                actual_scheme: view.ciphertext_root.scheme_id(),
            });
        }
        let _ = PlaintextRootCommitment::try_new(PlaintextRootCommitmentConstructorParams {
            disclosure_mode: view.plaintext_commitment.disclosure_mode(),
            deployment_scheme_id: view.deployment_commitment_scheme,
            root_bytes: view.plaintext_commitment.wire_root_bytes(),
        })
        .map_err(CompatibilitySuiteError::MerkleCommitment)?;

        let tau_soft = validate_freshness_window(view.tau_soft_seconds)?;
        let tau_wallet = validate_freshness_window(view.tau_wallet_seconds)?;

        let dep_bytes = extract_deployment_id_bytes(&view.deployment_id)?;
        let expected_principal_form = stmt_view.chain_forms().principal_form();
        let registry_bytes =
            extract_principal_bytes(&view.registry_contract, expected_principal_form)?;
        let entitlement_bytes =
            extract_principal_bytes(&view.entitlement_contract, expected_principal_form)?;
        let authority_bytes =
            extract_principal_bytes(&view.authority_principal, expected_principal_form)?;
        let pq_anchor_bytes = extract_initial_pq_anchor_bytes(&view.authority_pq_key_commitment)?;

        validate_upstream_attestation(&view.upstream_attestation)?;
        validate_advisory_backlink(&view.advisory_backlink)?;
        validate_ciphertext_locators(
            &view.deployment_id,
            view.deployment_commitment_scheme,
            view.ciphertext_root,
            &view.ciphertext_locators,
        )?;
        validate_live_sidecars(
            &view.deployment_id,
            stmt_scheme,
            view.deployment_commitment_scheme,
            &view.live_sidecars,
        )?;

        let extensions_bundle = encode_extensions_and_bindings_bundle(
            &view.content_terms,
            &view.upstream_attestation,
            &view.advisory_backlink,
            &view.ciphertext_locators,
            &view.live_sidecars,
        )?;

        let geom_form = view.piece_geometry.form();
        let geom_wire_enc = SuiteCanonicalCodecIdentifier::from_piece_geometry_wire_encoding(
            geom_form.wire_encoding(),
        );
        let geom_extent_width =
            SuiteExtentWireWidthIdentifier::from_extent_wire_width(geom_form.extent_width());

        let outer_schema = params.form_descriptor.schema()?;
        let encoding = encode_versioned_evm_frame(
            outer_schema,
            MAX_DEPLOYMENT_HASH_CARD_ENCODED_BYTES,
            vec![
                FieldValue::Uint8(params.form_descriptor.wire_code()),
                FieldValue::Uint8(view.authority_posture.wire_code()),
                FieldValue::Bytes64(dep_bytes),
                FieldValue::Uint8(view.compatibility_statement.form_descriptor().wire_code()),
                FieldValue::Bytes(view.compatibility_statement.encoding.clone()),
                FieldValue::Uint8(view.counter_layout.wire_code()),
                FieldValue::Bytes(view.initialization_vector.as_bytes().to_vec()),
                FieldValue::Uint8(geom_wire_enc.wire_code()),
                FieldValue::Uint8(geom_extent_width.wire_code()),
                FieldValue::Bytes(geom_evm_bytes),
                FieldValue::Uint8(view.deployment_commitment_scheme.wire_code()),
                FieldValue::Bytes64(view.ciphertext_root.to_bytes()),
                FieldValue::Uint8(view.plaintext_commitment.disclosure_mode().wire_code()),
                FieldValue::Bytes64(view.plaintext_commitment.wire_root_bytes()),
                FieldValue::Uint32(tau_soft),
                FieldValue::Uint32(tau_wallet),
                FieldValue::Bool(view.is_priced),
                FieldValue::Uint8(view.min_settlement_tier.wire_code()),
                FieldValue::Uint8(expected_principal_form.wire_code()),
                FieldValue::Bytes(registry_bytes),
                FieldValue::Bytes(entitlement_bytes),
                FieldValue::Bytes(authority_bytes),
                FieldValue::Bytes64(pq_anchor_bytes),
                FieldValue::Bytes(extensions_bundle),
            ],
        )?;

        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Reads the closed [`DeploymentHashCardFormDescriptor`] without exposing private `encoding` bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> DeploymentHashCardFormDescriptor {
        self.form_descriptor
    }

    /// Receipt-decoder conformance check validating outer and embedded sub-frame canonical `EvmAbiCodec` encoding, pre-decapsulation manifest/statement/Option C1/locator/sidecar/`LI-01` invariants, and optional `IC-09` release admission.
    pub fn decode_receipt(
        &self,
        params: DeploymentHashCardReceiptParams<'_>,
    ) -> DeploymentHashCardDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(CompatibilitySuiteError::DeploymentHashCardFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let outer_abi = extract_v1_abi_slice(&self.encoding)?;
        let outer_schema = params.accepted_form.schema()?;
        let frame = decode_evm_frame(outer_schema, outer_abi)?;
        let [
            FieldValue::Uint8(raw_hc_form),
            FieldValue::Uint8(raw_posture),
            FieldValue::Bytes64(raw_dep_id),
            FieldValue::Uint8(raw_stmt_form),
            FieldValue::Bytes(raw_stmt_subframe),
            FieldValue::Uint8(raw_counter_layout),
            FieldValue::Bytes(raw_iv),
            FieldValue::Uint8(raw_geom_wire_enc),
            FieldValue::Uint8(raw_geom_extent_width),
            FieldValue::Bytes(raw_geom_subframe),
            FieldValue::Uint8(raw_scheme),
            FieldValue::Bytes64(raw_ciphertext_root),
            FieldValue::Uint8(raw_disclosure_mode),
            FieldValue::Bytes64(raw_plaintext_root),
            FieldValue::Uint32(raw_tau_soft),
            FieldValue::Uint32(raw_tau_wallet),
            FieldValue::Bool(raw_is_priced),
            FieldValue::Uint8(raw_min_tier),
            FieldValue::Uint8(raw_principal_form),
            FieldValue::Bytes(raw_registry),
            FieldValue::Bytes(raw_entitlement),
            FieldValue::Bytes(raw_authority),
            FieldValue::Bytes64(raw_pq_anchor),
            FieldValue::Bytes(raw_ext_bundle),
        ] = frame.fields()
        else {
            return Err(CompatibilitySuiteError::CanonicalCodec(
                CanonicalCodecError::FieldCountMismatch {
                    expected_fields: 24,
                    actual_fields: frame.field_count(),
                },
            ));
        };

        let wire_hc_form = DeploymentHashCardFormDescriptor::try_from_wire_code(*raw_hc_form)?;
        if wire_hc_form != params.accepted_form {
            return Err(CompatibilitySuiteError::DeploymentHashCardFormMismatch {
                expected_form: params.accepted_form,
                actual_form: wire_hc_form,
            });
        }
        let authority_posture = DeploymentAuthorityPosture::try_from_wire_code(*raw_posture)?;
        if authority_posture != params.accepted_form.authority_posture() {
            return Err(CompatibilitySuiteError::AuthorityPostureMismatch {
                expected_posture: params.accepted_form.authority_posture(),
                actual_posture: authority_posture,
            });
        }
        let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
            form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
            view: DeploymentIdView { bytes: *raw_dep_id },
        })
        .map_err(CompatibilitySuiteError::DeploymentIdentity)?;

        let stmt_form = CompatibilityStatementFormDescriptor::try_from_wire_code(*raw_stmt_form)?;
        let compatibility_statement = decode_statement_subframe(stmt_form, raw_stmt_subframe)?;
        let stmt_view =
            compatibility_statement.decode_receipt(CompatibilityStatementReceiptParams {
                accepted_form: stmt_form,
            })?;

        let counter_layout = CounterLayout::try_from_wire_code(*raw_counter_layout)
            .map_err(CompatibilitySuiteError::PieceGeometry)?;
        let initialization_vector = PayloadCipherIv::try_new(PayloadCipherIvConstructorParams {
            counter_layout,
            bytes: raw_iv,
        })?;
        let geom_wire_enc = SuiteCanonicalCodecIdentifier::try_from_wire_code(*raw_geom_wire_enc)?;
        let geom_extent_width =
            SuiteExtentWireWidthIdentifier::try_from_wire_code(*raw_geom_extent_width)?;
        let piece_geometry = decode_geometry_evm_subframe(
            geom_wire_enc.to_piece_geometry_wire_encoding(),
            geom_extent_width.to_extent_wire_width(),
            counter_layout,
            raw_geom_subframe,
        )?;

        let deployment_commitment_scheme = CommitmentSchemeId::try_from_wire_code(*raw_scheme)
            .map_err(CompatibilitySuiteError::MerkleCommitment)?;
        if deployment_commitment_scheme != stmt_view.commitment_scheme() {
            return Err(CompatibilitySuiteError::CommitmentSchemeMismatch {
                statement_scheme: stmt_view.commitment_scheme(),
                actual_scheme: deployment_commitment_scheme,
            });
        }
        let ciphertext_root = MerkleRoot::try_new(MerkleRootConstructorParams {
            scheme_id: deployment_commitment_scheme,
            bytes: *raw_ciphertext_root,
        })
        .map_err(CompatibilitySuiteError::MerkleCommitment)?;

        let disclosure_mode = PlaintextRootDisclosureMode::try_from_wire_code(*raw_disclosure_mode)
            .map_err(CompatibilitySuiteError::MerkleCommitment)?;
        if !params.accepted_form.admits_disclosure_mode(disclosure_mode) {
            return Err(
                CompatibilitySuiteError::DisclosureModeDisallowedForHashCardForm {
                    form_descriptor: params.accepted_form,
                    actual_mode: disclosure_mode,
                },
            );
        }
        let plaintext_commitment =
            PlaintextRootCommitment::try_new(PlaintextRootCommitmentConstructorParams {
                disclosure_mode,
                deployment_scheme_id: deployment_commitment_scheme,
                root_bytes: *raw_plaintext_root,
            })
            .map_err(CompatibilitySuiteError::MerkleCommitment)?;

        let tau_soft_seconds = validate_freshness_window(*raw_tau_soft)?;
        let tau_wallet_seconds = validate_freshness_window(*raw_tau_wallet)?;
        let min_settlement_tier = SettlementTierIdentifier::try_from_wire_code(*raw_min_tier)
            .map_err(CompatibilitySuiteError::DeploymentIdentity)?;

        let wire_principal_form =
            PrincipalIdFormDescriptor::try_from_wire_code(*raw_principal_form)
                .map_err(CompatibilitySuiteError::DeploymentIdentity)?;
        let expected_principal_form = stmt_view.chain_forms().principal_form();
        if wire_principal_form != expected_principal_form {
            return Err(CompatibilitySuiteError::PrincipalFormMismatch {
                expected_form: expected_principal_form,
                actual_form: wire_principal_form,
            });
        }
        let registry_contract = decode_principal_wire_bytes(wire_principal_form, raw_registry)?;
        let entitlement_contract =
            decode_principal_wire_bytes(wire_principal_form, raw_entitlement)?;
        let authority_principal = decode_principal_wire_bytes(wire_principal_form, raw_authority)?;
        let authority_pq_key_commitment =
            PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
                form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
                    scheme_id: SignatureSchemeId::MlDsa87,
                    commitment: *raw_pq_anchor,
                }),
            })
            .map_err(CompatibilitySuiteError::KeyCommitment)?;

        let ext = decode_extensions_and_bindings_bundle(raw_ext_bundle)?;

        let candidate_view = DeploymentHashCardView {
            hash_card_form: params.accepted_form,
            authority_posture,
            deployment_id,
            compatibility_statement,
            counter_layout,
            initialization_vector,
            piece_geometry,
            deployment_commitment_scheme,
            ciphertext_root,
            plaintext_commitment,
            tau_soft_seconds,
            tau_wallet_seconds,
            is_priced: *raw_is_priced,
            min_settlement_tier,
            registry_contract,
            entitlement_contract,
            authority_principal,
            authority_pq_key_commitment,
            content_terms: ext.content_terms,
            upstream_attestation: ext.upstream_attestation,
            advisory_backlink: ext.advisory_backlink,
            ciphertext_locators: ext.ciphertext_locators,
            live_sidecars: ext.live_sidecars,
        };

        let _ = validate_hash_card_posture_pricing_and_freshness(
            params.accepted_form,
            &candidate_view,
        )?;
        validate_ciphertext_locators(
            &candidate_view.deployment_id,
            candidate_view.deployment_commitment_scheme,
            candidate_view.ciphertext_root,
            &candidate_view.ciphertext_locators,
        )?;
        validate_live_sidecars(
            &candidate_view.deployment_id,
            stmt_view.commitment_scheme(),
            candidate_view.deployment_commitment_scheme,
            &candidate_view.live_sidecars,
        )?;

        let reencoded = Self::try_new(DeploymentHashCardConstructorParams {
            form_descriptor: params.accepted_form,
            view: candidate_view.clone(),
        })?;
        if reencoded.encoding != self.encoding {
            return Err(CompatibilitySuiteError::NonCanonicalEmbeddedSubframe);
        }

        if let Some(release_set) = params.admitted_release_set {
            let _ = release_set.admit_statement(AdmitCompatibilityStatementParams {
                statement: &candidate_view.compatibility_statement,
            })?;
        }

        Ok(candidate_view)
    }
}
