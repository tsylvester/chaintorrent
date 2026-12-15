//! Form encoder (`try_new`), pre-decode descriptor reader (`form_descriptor`), receipt-decoder conformance check (`decode_receipt`), and `IC-09` release-admission methods for [`ReleaseCompatibilitySetProduct`].

use canonical_codec::field_frame::{
    ByteLengthBounds, CanonicalCodecError, FieldDescriptor, FieldValue,
};

use crate::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use super::descriptors_and_views::build_schema;
use super::interface::{
    CompatibilityStatementFormDescriptor, CompatibilitySuiteSchemaReturn, InternalAdmissionReturn,
    MAX_RELEASE_ADMITTED_SUITES, MAX_RELEASE_COMPATIBILITY_SET_ENCODED_BYTES,
    MAX_RELEASE_STATEMENT_ENTRY_ENCODED_BYTES, MAX_RELEASE_STATEMENTS_BUNDLE_BYTES,
    MIN_RELEASE_STATEMENT_ENTRY_ENCODED_BYTES, PAIRING_COMPATIBILITY_STATEMENT_ENCODED_BYTES,
    PURE_PQ_COMPATIBILITY_STATEMENT_ENCODED_BYTES, ReleaseCompatibilitySetFormDescriptor,
    SuiteChainFormsIdentifier,
};
use super::interface_error::CompatibilitySuiteError;
use super::interface_hash_card::DeploymentHashCardReceiptParams;
use super::interface_products::{
    AdmitCompatibilityStatementParams, AdmitCompatibilityStatementReturn,
    AdmitDeploymentHashCardParams, AdmitDeploymentHashCardReturn,
    CompatibilityStatementConstructorParams, CompatibilityStatementProduct,
    CompatibilityStatementReceiptParams, ReleaseCompatibilitySetConstructorParams,
    ReleaseCompatibilitySetDecodeReceiptReturn, ReleaseCompatibilitySetProduct,
    ReleaseCompatibilitySetReceiptParams, ReleaseCompatibilitySetTryNewReturn,
    ReleaseCompatibilitySetView,
};
use super::products_statement_and_release::{
    decode_evm_frame, decode_statement_wire_bytes, decode_subframe_strict, encode_evm_frame,
    encode_versioned_evm_frame, expect_bytes_field, extract_suite_id_bytes, extract_v1_abi_slice,
};

fn release_entry_schema() -> CompatibilitySuiteSchemaReturn {
    build_schema(
        vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: PURE_PQ_COMPATIBILITY_STATEMENT_ENCODED_BYTES,
                max_bytes: PAIRING_COMPATIBILITY_STATEMENT_ENCODED_BYTES,
            }),
        ],
        MAX_RELEASE_STATEMENT_ENTRY_ENCODED_BYTES,
    )
}

fn release_bundle_schema(statement_count: usize) -> CompatibilitySuiteSchemaReturn {
    build_schema(
        vec![
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: MIN_RELEASE_STATEMENT_ENTRY_ENCODED_BYTES,
                max_bytes: MAX_RELEASE_STATEMENT_ENTRY_ENCODED_BYTES,
            });
            statement_count
        ],
        MAX_RELEASE_STATEMENTS_BUNDLE_BYTES,
    )
}

fn validate_release_entries_and_stage_coverage(
    release_form: ReleaseCompatibilitySetFormDescriptor,
    statements: &[CompatibilityStatementProduct],
) -> InternalAdmissionReturn<Vec<Vec<u8>>> {
    let actual_suites = statements.len();
    if !(1..=MAX_RELEASE_ADMITTED_SUITES).contains(&actual_suites) {
        return Err(CompatibilitySuiteError::ReleaseSuiteCountOutOfBounds {
            min_suites: 1,
            max_suites: MAX_RELEASE_ADMITTED_SUITES,
            actual_suites,
        });
    }

    let entry_schema = release_entry_schema()?;
    let mut entry_subframes = Vec::with_capacity(actual_suites);
    let mut suite_bytes_list = Vec::with_capacity(actual_suites);
    let mut has_classical_evm = false;
    let mut has_pq_chain = false;

    for entry in statements {
        let entry_form = entry.form_descriptor();
        let entry_view = entry.decode_receipt(CompatibilityStatementReceiptParams {
            accepted_form: entry_form,
        })?;
        let curr_bytes = extract_suite_id_bytes(entry_view.suite_id())?;
        suite_bytes_list.push((curr_bytes, entry_view.suite_id().clone()));

        if !release_form.admits_statement_form(entry_form) {
            return Err(
                CompatibilitySuiteError::ClassicalSuiteDisallowedInPostQuantumRelease {
                    suite_id: entry_view.suite_id().clone(),
                },
            );
        }

        if entry_form == CompatibilityStatementFormDescriptor::ClassicalPairingLaunch
            && entry_view.chain_forms() == SuiteChainFormsIdentifier::Evm
        {
            has_classical_evm = true;
        }
        if entry_form.uses_lattice_algebra()
            && entry_view.chain_forms() == SuiteChainFormsIdentifier::ChainPq
        {
            has_pq_chain = true;
        }

        let entry_bytes = encode_evm_frame(
            entry_schema.clone(),
            vec![
                FieldValue::Uint8(entry_form.wire_code()),
                FieldValue::Bytes(entry.encoding.clone()),
            ],
        )?;
        entry_subframes.push(entry_bytes);
    }

    let mut idx = 0_usize;
    while let Some(next_idx) = idx.checked_add(1) {
        let (Some((prev, _)), Some((curr, curr_id))) =
            (suite_bytes_list.get(idx), suite_bytes_list.get(next_idx))
        else {
            break;
        };
        if prev == curr {
            return Err(CompatibilitySuiteError::DuplicateSuiteIdInReleaseSet {
                suite_id: curr_id.clone(),
            });
        }
        if prev > curr {
            return Err(CompatibilitySuiteError::UnsortedReleaseCompatibilitySet);
        }
        idx = next_idx;
    }

    if release_form.requires_classical_and_pq_stage_coverage()
        && !(has_classical_evm && has_pq_chain)
    {
        return Err(
            CompatibilitySuiteError::ReleaseSetMissingRequiredStageCoverage { release_form },
        );
    }

    Ok(entry_subframes)
}

impl ReleaseCompatibilitySetProduct {
    /// Validates `IC-09@v2` non-zero digest, `1..=64` strictly ascending `suite_id` uniqueness, and stage-coverage rules and canonically ABI-encodes [`ReleaseCompatibilitySetProduct`] with leading [`super::CompatibilitySuiteEncodingVersion::V1`].
    pub fn try_new(
        params: ReleaseCompatibilitySetConstructorParams,
    ) -> ReleaseCompatibilitySetTryNewReturn {
        if params.form_descriptor != params.view.release_form {
            return Err(
                CompatibilitySuiteError::ReleaseCompatibilitySetFormMismatch {
                    expected_form: params.form_descriptor,
                    actual_form: params.view.release_form,
                },
            );
        }
        if params.view.release_set_digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(CompatibilitySuiteError::ZeroReleaseSetDigest);
        }

        let entry_subframes = validate_release_entries_and_stage_coverage(
            params.form_descriptor,
            &params.view.admitted_statements,
        )?;
        let count_usize = entry_subframes.len();
        let count_u16 = u16::try_from(count_usize).map_err(|_| {
            CompatibilitySuiteError::ReleaseSuiteCountOutOfBounds {
                min_suites: 1,
                max_suites: MAX_RELEASE_ADMITTED_SUITES,
                actual_suites: count_usize,
            }
        })?;
        let bundle_schema = release_bundle_schema(count_usize)?;
        let bundle_fields = entry_subframes.into_iter().map(FieldValue::Bytes).collect();
        let statements_bundle = encode_evm_frame(bundle_schema, bundle_fields)?;

        let outer_schema = params.form_descriptor.schema()?;
        let encoding = encode_versioned_evm_frame(
            outer_schema,
            MAX_RELEASE_COMPATIBILITY_SET_ENCODED_BYTES,
            vec![
                FieldValue::Uint8(params.form_descriptor.wire_code()),
                FieldValue::Bytes64(params.view.release_set_digest),
                FieldValue::Uint16(count_u16),
                FieldValue::Bytes(statements_bundle),
            ],
        )?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Reads the closed [`ReleaseCompatibilitySetFormDescriptor`] without exposing private `encoding` bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> ReleaseCompatibilitySetFormDescriptor {
        self.form_descriptor
    }

    /// Receipt-decoder conformance check enforcing leading [`super::CompatibilitySuiteEncodingVersion::V1`], outer and entry sub-frame canonical `EvmAbiCodec` encoding, ascending `suite_id` uniqueness, and `IC-09@v2` stage coverage.
    pub fn decode_receipt(
        &self,
        params: ReleaseCompatibilitySetReceiptParams,
    ) -> ReleaseCompatibilitySetDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(
                CompatibilitySuiteError::ReleaseCompatibilitySetFormMismatch {
                    expected_form: params.accepted_form,
                    actual_form: self.form_descriptor,
                },
            );
        }
        let outer_abi = extract_v1_abi_slice(&self.encoding)?;
        let outer_schema = params.accepted_form.schema()?;
        let outer_frame = decode_evm_frame(outer_schema, outer_abi)?;
        let [
            FieldValue::Uint8(raw_release_form),
            FieldValue::Bytes64(raw_digest),
            FieldValue::Uint16(raw_count),
            FieldValue::Bytes(raw_bundle),
        ] = outer_frame.fields()
        else {
            return Err(CompatibilitySuiteError::CanonicalCodec(
                CanonicalCodecError::FieldCountMismatch {
                    expected_fields: 4,
                    actual_fields: outer_frame.field_count(),
                },
            ));
        };

        let wire_form =
            ReleaseCompatibilitySetFormDescriptor::try_from_wire_code(*raw_release_form)?;
        if wire_form != params.accepted_form {
            return Err(
                CompatibilitySuiteError::ReleaseCompatibilitySetFormMismatch {
                    expected_form: params.accepted_form,
                    actual_form: wire_form,
                },
            );
        }
        if *raw_digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(CompatibilitySuiteError::ZeroReleaseSetDigest);
        }
        let statement_count = usize::from(*raw_count);
        if !(1..=MAX_RELEASE_ADMITTED_SUITES).contains(&statement_count) {
            return Err(CompatibilitySuiteError::ReleaseSuiteCountOutOfBounds {
                min_suites: 1,
                max_suites: MAX_RELEASE_ADMITTED_SUITES,
                actual_suites: statement_count,
            });
        }

        let bundle_schema = release_bundle_schema(statement_count)?;
        let bundle_frame = decode_subframe_strict(bundle_schema, raw_bundle)?;
        let entry_schema = release_entry_schema()?;

        let mut admitted_statements = Vec::with_capacity(statement_count);
        for field in bundle_frame.fields() {
            let raw_entry = expect_bytes_field(field)?;
            let entry_frame = decode_subframe_strict(entry_schema.clone(), raw_entry)?;
            let [
                FieldValue::Uint8(raw_stmt_form),
                FieldValue::Bytes(raw_stmt_bytes),
            ] = entry_frame.fields()
            else {
                return Err(CompatibilitySuiteError::NonCanonicalEmbeddedSubframe);
            };
            let stmt_form =
                CompatibilityStatementFormDescriptor::try_from_wire_code(*raw_stmt_form)?;
            let stmt_abi = extract_v1_abi_slice(raw_stmt_bytes)?;
            let stmt_view = decode_statement_wire_bytes(stmt_form, stmt_abi)?;
            let reconstructed =
                CompatibilityStatementProduct::try_new(CompatibilityStatementConstructorParams {
                    form_descriptor: stmt_form,
                    view: stmt_view,
                })?;
            if reconstructed.encoding.as_slice() != raw_stmt_bytes.as_slice() {
                return Err(CompatibilitySuiteError::NonCanonicalEmbeddedSubframe);
            }
            admitted_statements.push(reconstructed);
        }

        let _ = validate_release_entries_and_stage_coverage(
            params.accepted_form,
            &admitted_statements,
        )?;

        Ok(ReleaseCompatibilitySetView {
            release_form: params.accepted_form,
            release_set_digest: *raw_digest,
            admitted_statements,
        })
    }

    /// Validates `self` and `params.statement` and verifies that `params.statement` is admitted identically by this release set (`IC-09`).
    pub fn admit_statement(
        &self,
        params: AdmitCompatibilityStatementParams<'_>,
    ) -> AdmitCompatibilityStatementReturn {
        let release_view = self.decode_receipt(ReleaseCompatibilitySetReceiptParams {
            accepted_form: self.form_descriptor,
        })?;
        let candidate_form = params.statement.form_descriptor();
        let candidate_view =
            params
                .statement
                .decode_receipt(CompatibilityStatementReceiptParams {
                    accepted_form: candidate_form,
                })?;

        for admitted in &release_view.admitted_statements {
            let admitted_view = admitted.decode_receipt(CompatibilityStatementReceiptParams {
                accepted_form: admitted.form_descriptor(),
            })?;
            if admitted_view.suite_id() == candidate_view.suite_id() {
                if admitted.form_descriptor() == candidate_form && admitted_view == candidate_view {
                    return Ok(candidate_view);
                }
                return Err(CompatibilitySuiteError::ReleaseSetSuiteIdCollision {
                    rejected_suite_id: candidate_view.suite_id().clone(),
                    statement_form: candidate_form,
                });
            }
        }

        Err(CompatibilitySuiteError::StatementNotAdmittedByRelease {
            rejected_suite_id: candidate_view.suite_id().clone(),
            statement_form: candidate_form,
        })
    }

    /// Validates `self` and `params.hash_card` under `params.accepted_hash_card_form` and enforces `IC-09` release admission on the hash card's compatibility statement.
    pub fn admit_hash_card(
        &self,
        params: AdmitDeploymentHashCardParams<'_>,
    ) -> AdmitDeploymentHashCardReturn {
        let _ = self.decode_receipt(ReleaseCompatibilitySetReceiptParams {
            accepted_form: self.form_descriptor,
        })?;
        params
            .hash_card
            .decode_receipt(DeploymentHashCardReceiptParams {
                accepted_form: params.accepted_hash_card_form,
                admitted_release_set: Some(self),
            })
    }
}
