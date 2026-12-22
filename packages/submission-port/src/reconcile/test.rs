//! Unit test entrypoint wiring focused submodule suites for [`super`].

#[path = "test_custody_and_query_error.rs"]
mod custody_and_query_error;
#[path = "test_harness.rs"]
mod harness;
#[path = "test_identifiers_and_diagnostics.rs"]
mod identifiers_and_diagnostics;
#[path = "test_precheck_and_inputs.rs"]
mod precheck_and_inputs;
#[path = "test_query_and_rerun.rs"]
mod query_and_rerun;
#[path = "test_store_and_custody.rs"]
mod store_and_custody;
#[path = "test_tracing_harness.rs"]
mod tracing_harness;
