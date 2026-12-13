# A research area

Part of [Research](../research.md).

A research area holds one outcome the owner seeks and cannot say how to reach. The [interview](../../../process/roles/document/interview.md) role opens it; the [research roles](../../../process/roles.md#role-files) work it; its conclusion gates the one planning document its requirements file names, and every later document reads it.

An area is named by a kebab-case `<area>` and holds these files, each written from its template in `docs/templates/research/`:

| File | Template | Holds |
| --- | --- | --- |
| `docs/research/<area>-requirements.md` | `research_requirements.md` | the gated document, the objective, the requirements, the preferences, concessions and non-goals, and the open interpretations |
| `docs/research/<area>-research-notebook.md` | `research_notebook.md` | the area's working memory: settled reasoning, the backward chain, candidates, answered questions, exclusions, the research queue, and the evidence register |
| `docs/research/<area>-critical-path.md` | `research_critical_path.md` | the current best statement of the chain walk and the construction |
| `docs/research/<area>-conclusion.md` | `research_conclusion.md` | the construction the gated document adopts, with every requirement's disposition |
| `docs/research/<area>-deferred-requirements.md` | `research_deferred_requirements.md` | the requirements the conclusion defers, each with the seam that protects it |
| `docs/research/rederivation/<area>.md` | `research_rederivation.md` | the area derived again from its requirements alone, blind to its working record |
| `docs/research/scratch/<area>/<question>/` | none | one question's full working record |
| `docs/research/papers/` | none | captured primary-source texts, shared by every area |

The requirements file changes only by the owner's statement, through [interview](../../../process/roles/document/interview.md). The critical path states current belief; the notebook states how each belief is supported. Where they disagree, the critical path is authoritative for belief and the notebook for its support.
