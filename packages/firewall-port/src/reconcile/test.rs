//! Unit test suite root for [`super`], partitioning closed-set identifiers, outcome codecs, collaborator deps, preconditions, store/query paths, and re-execution/error classification.

#[path = "test_deps_and_context.rs"]
mod test_deps_and_context;
#[path = "test_harness.rs"]
mod test_harness;
#[path = "test_identifiers_and_codec.rs"]
mod test_identifiers_and_codec;
#[path = "test_identifiers_and_errors.rs"]
mod test_identifiers_and_errors;
#[path = "test_reconcile_error_surface.rs"]
mod test_reconcile_error_surface;
#[path = "test_reconcile_host_query.rs"]
mod test_reconcile_host_query;
#[path = "test_reconcile_preconditions.rs"]
mod test_reconcile_preconditions;
#[path = "test_reconcile_reclaimed_custody.rs"]
mod test_reconcile_reclaimed_custody;
#[path = "test_reconcile_reexecute_and_errors.rs"]
mod test_reconcile_reexecute_and_errors;
#[path = "test_reconcile_reexecute_settlement.rs"]
mod test_reconcile_reexecute_settlement;
#[path = "test_reconcile_store_and_query.rs"]
mod test_reconcile_store_and_query;
#[path = "test_store_harness.rs"]
mod test_store_harness;
#[path = "test_telemetry_harness.rs"]
mod test_telemetry_harness;
