# A research area

Part of [Research](../research.md).

A research area holds one outcome the owner seeks and cannot say how to reach. The [interview](../../../process/roles/document/interview.md) role opens it; the [research roles](../../../process/roles.md#role-files) work it; its conclusion gates the one chain document, or the one milestone's [refine](../../../process/roles/planning/refine.md), its requirements file names. The gated document and the chain documents that read it read the conclusion ([authoring](../planning-documents/authoring.md)); a gated milestone's refine reads it.

An area is named by a kebab-case `<area>` and holds these files, each written from its template in `docs/templates/research/`:

| File | Template | Holds |
| --- | --- | --- |
| `docs/research/<area>-requirements.md` | `research_requirements.md` | the gated document or milestone, the objective, the requirements, the preferences, concessions and non-goals, and the open interpretations |
| `docs/research/<area>-research-notebook.md` | `research_notebook.md` | the area's working memory: settled reasoning, the backward chain, candidates, answered questions, exclusions, the research queue, and the evidence register |
| `docs/research/<area>-critical-path.md` | `research_critical_path.md` | the current best statement of the chain walk and the construction |
| `docs/research/<area>-conclusion.md` | `research_conclusion.md` | the construction the gated document adopts, with every requirement's disposition |
| `docs/research/<area>-deferred-requirements.md` | `research_deferred_requirements.md` | the requirements the conclusion defers, each with the seam that protects it |
| `docs/research/rederivation/<area>.md` | `research_rederivation.md` | the area derived again from its requirements alone, blind to its working record |
| `docs/research/scratch/<area>/<question>/` | none | one question's full working record |
| `docs/research/papers/` | none | captured primary-source texts, shared by every area |

The requirements file changes only by the owner's statement, through [interview](../../../process/roles/document/interview.md). The critical path states current belief; the notebook states how each belief is supported. [research-integrate](../../../process/roles/document/research/research-integrate.md) updates the step its question bridges in both, and [research-walk](../../../process/roles/document/research/research-walk.md) rewrites the critical path whole. A conclusion is written only by [research-conclude](../../../process/roles/document/research/research-conclude.md), from the notebook and critical path: a finding against it goes to the walk, never to the conclusion directly. Where they disagree, the critical path is authoritative for belief and the notebook for its support.
