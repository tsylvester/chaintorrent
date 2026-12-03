Correct this producer to produce `ADMIT_PAIRING_COMPOSITION_DEPS`
**`pairing/admit_pairing_composition`** 
* `[✅]`   `adapters/pairing/src/admit_pairing_composition/interface.rs`, edited:
  * `[✅]`   The lookup import becomes `use crate::lookup_pairing_declaration::provides::{LookupPairingDeclarationFn, lookup_pairing_declaration};`.
  * `[✅]`   After `AdmitPairingCompositionDeps`, the file declares `pub const ADMIT_PAIRING_COMPOSITION_DEPS: AdmitPairingCompositionDeps = AdmitPairingCompositionDeps { lookup_pairing_declaration };`.
  * `[✅]`   Every other declaration stays as it is.
* `[✅]`   `adapters/pairing/src/admit_pairing_composition/integration_test.rs`, edited:
  * `[✅]`   The `super::provides` import names `ADMIT_PAIRING_COMPOSITION_DEPS` and drops `build_admit_pairing_composition_deps`.
  * `[✅]`   The `crate::lookup_pairing_declaration::provides::lookup_pairing_declaration` import is removed.
  * `[✅]`   No block binds a `deps` local.
  * `[✅]`   Every block's call is `admit_pairing_composition(&ADMIT_PAIRING_COMPOSITION_DEPS, params, payload)`.
* `[✅]`   `adapters/pairing/tests/admit_pairing_composition_integration_test.rs`, edited:
  * `[✅]`   The `pairing` import names `ADMIT_PAIRING_COMPOSITION_DEPS` and drops `build_admit_pairing_composition_deps`.
  * `[✅]`   `lookup_pairing_declaration` stays imported, because the blocks read required values from it.
  * `[✅]`   Every block passes `&ADMIT_PAIRING_COMPOSITION_DEPS` to `admit_pairing_composition`.


Then correct every test and mock that builds `AdmitPairingCompositionDeps` from the real `lookup_pairing_declaration` with default overrides to instead consume `ADMIT_PAIRING_COMPOSITION_DEPS`. 

Every site below passes `Default::default()` or `AdmitPairingCompositionDepsOverrides` as the overrides, and must be replaced with `ADMIT_PAIRING_COMPOSITION_DEPS`

## Tests

**`adapters/envelope/tests/possession_statement_integration_test.rs`**
* `[✅]`   `a_first_group_statement_survives_the_round_trip_through_its_fields`
* `[✅]`   `a_second_group_statement_survives_the_round_trip_through_its_fields`
* `[✅]`   `libraries_sharing_an_identifier_flatten_a_first_group_statement_to_the_same_fields`
* `[✅]`   `libraries_sharing_an_identifier_flatten_a_second_group_statement_to_the_same_fields`
* `[✅]`   `each_first_group_decoder_refuses_the_first_group_reference_encoding_where_one_exists`
* `[✅]`   `each_second_group_decoder_refuses_the_second_group_reference_encoding`

**`adapters/hash-to-scalar/src/factory/integration_test.rs`**
* `[✅]`   `every_admitted_selection_is_constructed_into_an_adapter_that_hashes`
* `[✅]`   `every_concrete_returns_the_sampling_bound_refusal_whole`
* `[✅]`   `every_concrete_declaring_the_keccak256_identifier_matches_the_oracle_for_the_reference_tag_and_message`
* `[✅]`   `every_concrete_declaring_the_keccak256_identifier_matches_the_oracle_for_the_empty_message`
* `[✅]`   `every_concrete_declaring_the_keccak256_identifier_binds_the_tag_length`
* `[✅]`   `every_concrete_declaring_the_keccak256_identifier_separates_domains`

**`adapters/hash-to-scalar/src/keccak256/integration_test.rs`**
* `[✅]`   `hash_to_scalar_matches_the_oracle_for_the_reference_tag_and_message`
* `[✅]`   `hash_to_scalar_matches_the_oracle_for_the_empty_message`
* `[✅]`   `hash_to_scalar_binds_the_tag_length`
* `[✅]`   `hash_to_scalar_separates_domains`

**`adapters/hash-to-scalar/tests/factory_integration_test.rs`**
* `[✅]`   `every_concrete_declaring_the_keccak256_identifier_hashes_the_reference_inputs_to_the_oracle`
* `[✅]`   `a_tag_read_back_through_the_crate_root_is_the_tag_the_factory_adapter_hashes`
* `[✅]`   `every_concrete_declaring_the_keccak256_identifier_hashes_the_context_the_encoding_factory_encodes_to_the_oracle`
* `[✅]`   `every_selection_the_admission_returns_is_constructed_by_the_factory`
* `[✅]`   `a_mock_selection_the_admission_returns_reaches_the_factory_with_its_failure_mode`

**`adapters/pairing/src/admit_pairing_composition/integration_test.rs`**
* `[✅]`   `a_bn254_member_is_admitted_against_bn254_requirements`
* `[✅]`   `a_bls12_381_member_is_admitted_against_bls12_381_requirements`
* `[✅]`   `a_bn254_member_is_refused_against_bls12_381_requirements`
* `[✅]`   `a_bls12_381_member_is_refused_against_bn254_requirements`
* `[✅]`   `the_mock_member_is_admitted_against_the_provisions_its_declaration_states`
* `[✅]`   `the_mock_member_is_refused_naming_its_identifier`

**`adapters/pairing/src/factory/integration_test.rs`**
* `[✅]`   `the_consumer_receives_the_concrete_the_params_name`
* `[✅]`   `a_sampled_scalar_encodes_through_secret`
* `[✅]`   `a_sampling_refusal_reaches_the_caller_unchanged`
* `[✅]`   `libraries_sharing_an_identifier_encode_the_pairing_product_to_the_same_bytes`
* `[✅]`   `libraries_sharing_an_identifier_return_the_same_scalar_field_order`
* `[✅]`   `libraries_sharing_an_identifier_return_the_same_first_group_reference_encoding`
* `[✅]`   `libraries_sharing_an_identifier_return_the_same_second_group_reference_encoding`
* `[✅]`   `each_second_group_decoder_refuses_the_second_group_reference_encoding`
* `[✅]`   `each_first_group_decoder_refuses_the_first_group_reference_encoding_where_one_exists`
* `[✅]`   `the_sample_scalar_wrong_length_mode_returns_the_sampling_refusal_whole`
* `[✅]`   `the_decode_g1_not_on_curve_mode_returns_the_curve_refusal_whole`
* `[✅]`   `the_decode_g1_not_in_subgroup_mode_returns_the_subgroup_refusal_whole`
* `[✅]`   `the_decode_g2_not_on_curve_mode_returns_the_curve_refusal_whole`
* `[✅]`   `the_g1_outside_subgroup_search_exhausted_mode_returns_the_search_refusal_whole`
* `[✅]`   `the_g2_outside_subgroup_search_exhausted_mode_returns_the_search_refusal_whole`
* `[✅]`   `a_concrete_whose_provisions_the_requirements_do_not_match_is_refused_whole_before_construction`
* `[✅]`   `a_single_disagreeing_provision_reaches_the_caller_whole`

**`adapters/pairing/tests/admit_pairing_composition_integration_test.rs`**
* `[✅]`   `admission_compares_the_provisions_of_the_member_named`
* `[✅]`   `admission_names_each_disagreeing_provision_for_each_declared_member`
* `[✅]`   `admission_names_every_disagreeing_provision_in_order_for_each_declared_member`
* `[✅]`   `mock_admission_compares_the_mock_declaration`

**`adapters/pairing/tests/factory_integration_test.rs`**
* `[✅]`   `the_consumer_receives_the_concrete_the_params_name`
* `[✅]`   `a_sampled_scalar_encodes_through_secret`
* `[✅]`   `a_sampling_refusal_reaches_the_caller_unchanged`
* `[✅]`   `libraries_sharing_an_identifier_encode_the_pairing_product_to_the_same_bytes`
* `[✅]`   `libraries_sharing_an_identifier_return_the_same_scalar_field_order`
* `[✅]`   `libraries_sharing_an_identifier_return_the_same_first_group_reference_encoding`
* `[✅]`   `libraries_sharing_an_identifier_return_the_same_second_group_reference_encoding`
* `[✅]`   `each_second_group_decoder_refuses_the_second_group_reference_encoding`
* `[✅]`   `each_first_group_decoder_refuses_the_first_group_reference_encoding_where_one_exists`
* `[✅]`   `a_concrete_whose_provisions_the_requirements_do_not_match_is_refused_whole_before_construction`
* `[✅]`   `a_single_disagreeing_provision_reaches_the_caller_whole`

**`adapters/proof/src/factory/test.rs`**
* `[✅]`   `wire_components_of_the_mint_relation_in_the_both_groups_form_convert_to_the_matching_variant`
* `[✅]`   `wire_components_of_the_mint_relation_in_the_first_group_only_form_convert_to_the_matching_variant`
* `[✅]`   `wire_components_of_the_transfer_relation_in_the_both_groups_form_convert_to_the_matching_variant`
* `[✅]`   `wire_components_of_the_transfer_relation_in_the_first_group_only_form_convert_to_the_matching_variant`
* `[✅]`   `wire_components_refuse_a_response_count_other_than_the_relations`
* `[✅]`   `wire_components_refuse_a_transfer_response_count_other_than_the_relations`
* `[✅]`   `wire_components_refuse_first_messages_the_both_groups_form_does_not_carry`
* `[✅]`   `wire_components_refuse_missing_first_messages_in_the_first_group_only_form`
* `[✅]`   `wire_components_check_the_response_count_before_the_first_message_count`

## Mocks that call the builder

* `[✅]`   **`adapters/kem/src/bb1_depth_one/mock.rs`**: `run_bb1_depth_one_case`
* `[✅]`   **`adapters/kem/src/factory/mock.rs`**: `run_create_kem_case`
* `[✅]`   **`adapters/proof/src/factory/mock.rs`**: `run_create_delivery_proof_case`
* `[✅]`   **`adapters/proof/src/mint_statement/mock.rs`**: `run_mint_statement_case`
* `[✅]`   **`adapters/proof/src/schnorr_fs/challenge/mock.rs`**: `run_challenge_case`
* `[✅]`   **`adapters/proof/src/schnorr_fs/mock.rs`**: `run_schnorr_fs_case`
* `[✅]`   **`adapters/proof/src/transfer_statement/mock.rs`**: `run_transfer_statement_case`
* `[✅]`   **`apps/harness-crypto/src/delivery/mint/mock.rs`**: `run_mint_case`
* `[✅]`   **`apps/harness-crypto/src/delivery/transfer/mock.rs`**: `run_transfer_case`
* `[✅]`   **`apps/harness-crypto/src/generate/solidity/constants/mock.rs`**: two sites, both passing `AdmitPairingCompositionDepsOverrides`:
  * `[✅]`   `run_constants_case`
  * `[✅]`   `CaseAtPairing::consume_pairing`, inside `impl IPairingConsumer for CaseAtPairing`
* `[✅]`   **`crates/workflows/src/sidecar/unwrap/mock.rs`**: `CaseAtKeyDerivation::consume_key_derivation`, inside `impl IKeyDerivationConsumer for CaseAtKeyDerivation`

## Mocks that build the deps as a struct literal

These two don't call the builder. They write `AdmitPairingCompositionDeps { lookup_pairing_declaration }` directly, which also reproduces the constant:
* `[✅]`   **`adapters/envelope/src/factory/mock.rs`**: `run_create_key_agreement_case`
* `[✅]`   **`adapters/envelope/src/pairing_elgamal/mock.rs`**: `run_pairing_elgamal_key_agreement_case`

## Sites that stay on the builder

These pass `mock_lookup_pairing_declaration`, so they keep using `build_admit_pairing_composition_deps`:
- `adapters/envelope/src/possession_statement/test_basic.rs`
- `adapters/envelope/src/possession_statement/test_error_decode.rs`
- `adapters/envelope/src/possession_statement/test_error_shape.rs`
- `adapters/hash-to-scalar/src/factory/test.rs`
- `adapters/pairing/src/admit_pairing_composition/test.rs`
- `adapters/pairing/src/factory/test.rs`
- `adapters/proof/src/schnorr_fs/test.rs`

In `adapters/pairing/src/admit_pairing_composition/mock.rs`, the match is the builder's own definition, not a call site.
