# Completion proof

Part of [Linting & Proof](../linting-proof.md).

Completion of a node folder requires a lint-clean and documentation-clean package **plus** GREEN test evidence and complete `Covers:` tag matching against every current requirement and branch tag in the folder's module documentation. Record the evidence in an interactive response (e.g. `"Lint & Docs: clean; Tests: not run per policy"`); an orchestrated run reports none, because the orchestrator has the checks run itself, by [run-checks](../../roles/orchestrators/run-checks.md) (see [orchestration](../../orchestration/reports.md)). Only the run-checks runs the [orchestrate role](../../roles/orchestrators/orchestrate.md) dispatches confirm tests; every other role's test evidence comes from the output the orchestrator or user provides (see [environment](../../environment.md)). Never assume success without proof.
