# research-walk

One role's declaration; the common rules of every declaration are in [roles](../../../roles.md).

- **Mode:** [Builder](../../../modes/builder.md).
- **Selection:** one research area with no research queue question and no run of a research role in flight for it, whose conclusion does not exist; a concluded area whose re-derivation is out of date; or a concluded area with a finding routed against its conclusion, handed with the finding.
- **Sources:** the area's requirements file, notebook, critical path, re-derivation where one exists, deferred requirements where they exist, captured texts, notebook and critical-path templates, and any finding it is handed; and [research](../../../../standards/planning/research.md).
- **Product:** the area's critical path; and, in its notebook, each new queue question, settled entry, excluded entry, and candidate entry, and the evidence entry of a current re-derivation it reconciles.
- **Report:** whether the walk changed anything; whether every step is closed or an accepted residual; each question added; each step met only under a limit the requirements file does not concede, and each open step no question can bridge; each deferred requirement whose seam a notebook entry rules out; and, where a re-derivation exists, whether the walk reconciled it or found it out of date.
- **Routes:**
  - questions added → [orchestrate-planning](../../orchestrators/orchestrate-planning.md);
  - entries changed and no question added → [research-walk](research-walk.md), for the area;
  - a step met only under a limit the requirements file does not concede, or an open step no question can bridge → the owner queue;
  - a stable walk with every step closed or an accepted residual, and no current re-derivation, or a re-derivation found out of date → [research-rederive](research-rederive.md), for the area;
  - a stable walk with every step closed or an accepted residual that reconciled the area's current re-derivation → [research-conclude](research-conclude.md), for the area.
