# Producing a reproducible security dataset

Scenar gives evaluators synthetic observations and a separate account of what the scenario intended to generate. Keeping those outputs separate lets a detector run on the observations alone.

## One operation

The [CLI](src/scenar/cli.py) selects the scenario and its inputs. The [generation code](src/scenar/generation.py) coordinates the backend. The resulting events pass through dataset checks before the selected export step.

```mermaid
flowchart TD
    S[Scenario and inputs] --> G[Generation backend]
    G --> A[Dataset audit]
    A --> E[Observation export]
    S --> T[Expected activity]
```

## State and failure handling

The [dataset tools](src/scenar/datasets) own the checks on generated records. The scenario and inputs define the intended activity. Exporters such as the [EVTX writer](src/scenar/evtx_export.py) own the output format.

An audit failure identifies a dataset that needs investigation before it can serve as evaluation input. The [dataset audit tests](tests/test_dataset_audit.py) cover those checks. [Export tests](tests/test_evtx_export.py) cover the separate format boundary.
