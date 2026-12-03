# OSHA

**AI-Driven Infrastructure Intelligence, Anomaly Detection, and Self-Healing Orchestration**

OSHA is an infrastructure intelligence and self-healing AI project designed to observe, understand, diagnose, and eventually assist in the remediation of problems across modern cloud and distributed computing environments.

The long-term goal of OSHA is to build an intelligent orchestration system capable of learning infrastructure behaviour from logs, metrics, events, topology, configuration, workload traces, security signals, and historical incidents.

OSHA is being developed as an independent platform rather than as a wrapper around an external AI agent. Its models, telemetry pipelines, correlation engine, policy controls, and orchestration components are intended to remain part of the OSHA architecture.

> **Project Status:** Active development. OSHA's local operations console, telemetry API and worker, persisted Linux metrics, Kubernetes inventory/topology, incident feeds, and API/worker observability feeds are implemented and running in the deployment shown below. Available data depends on collector permissions and configured integrations. Model readiness is not proof of model accuracy, detected incidents may be unconfirmed candidates, and automated remediation remains disabled.

## Project overview

OSHA brings infrastructure collection, operational dashboards, model-assisted
analysis, and operator-controlled response into one platform. Its working path
is:

```text
Linux / Kubernetes collectors
             |
             v
  telemetry API + PostgreSQL  -----> local JSONL collection archive
             |
             v
 normalization -> correlation -> intelligence -> incident candidates
             |
             v
 overview / infrastructure / incidents / observability dashboards
             |
             v
       human-reviewed, guarded response
```

The Compose worker collects Linux telemetry and processes newly collected
records. A separate read-only Kubernetes collector supplies live cluster
inventory to the Console when deployed in a cluster. The Console also exposes
real API access logs and measured local request traces, plus collected events
and framework-stage observations. Missing sources are shown as partial or
unavailable; OSHA does not fill gaps with synthetic readings.

The project is operational software under active development, not a claim of
fully autonomous or production-ready self-healing. Model-generated findings
remain candidates until independently confirmed. Loaded model versions show
readiness only, not accuracy. Remediation stays dry-run/approval-gated, and
live infrastructure actions are disabled by default.

## Operations console

Start the local Console and its API/worker dependencies with Docker Compose:

```bash
docker compose up --build -d api console worker
docker compose ps
docker compose logs -f worker
```

Open [http://localhost:5723](http://localhost:5723). The current local sign-in
screen is a **preview-only UI**, not authentication. Keep the Console and API
on a trusted local network and put a real authentication gateway in front of
them before any shared or production exposure. Do not expose the Kubernetes
collector publicly.

### Dashboards

The public [installation guide](http://localhost:5723/docs/installation) covers
Compose and frontend-only development. The [preview directory](http://localhost:5723/preview)
links to sample workspace screens; these are separate from the operational
routes below. The signup tour demonstrates email verification, organization
setup, and security enrollment without creating an account or enrolling credentials.

| Workspace | Route | What operators can inspect |
| --- | --- | --- |
| Operations overview | [`/app`](http://localhost:5723/app) | Recent persisted CPU, memory, storage, and network samples; resource gauges; model-family coverage; incidents and response-plan state. |
| Infrastructure | [`/infrastructure`](http://localhost:5723/infrastructure) | Kubernetes inventory and health, Linux reporting hosts, and configured infrastructure domains. Missing cloud, storage, or database integrations are labeled unavailable. |
| Topology | [`/infrastructure/topology`](http://localhost:5723/infrastructure/topology) | Expandable live cluster, namespace, workload, and pod hierarchy with search, health filters, and resource relationships. Links represent inventory relationships, not measured network traffic. |
| Incidents | [`/incidents`](http://localhost:5723/incidents) | Incident queue, severity, arrival-time charts, and loaded-model readiness. Arrival charts are not historical active-incident counts; findings may be unconfirmed. |
| Metrics | [`/observability/metrics`](http://localhost:5723/observability/metrics) | Persisted collector samples with metric, resource, source, aggregation, and time-range controls. Only series with available samples can be plotted. |
| Logs | [`/observability/logs`](http://localhost:5723/observability/logs) | Actual OSHA API access logs and collector log records when available, with time, source, resource, and environment filters. |
| Events | [`/observability/events`](http://localhost:5723/observability/events) | Collected events, collector issues, security observations, and completed framework stages. |
| Traces | [`/observability/traces`](http://localhost:5723/observability/traces) | Measured local OSHA API request spans, including route, status, and latency; these are not distributed cross-service traces. |

These screenshots were captured from the running local Console after each
workspace had rendered its available live data. Counts and readings are a
point-in-time snapshot and will change with the collectors and incident feed.

### Dashboard screenshots

**Operations overview**

![OSHA operations overview with live infrastructure readings and telemetry trends](docs/images/osha-overview.png)

**Infrastructure inventory and health**

![Infrastructure dashboard showing Kubernetes inventory, health, and available domains](docs/images/osha-infrastructure.png)

**Expandable Kubernetes topology**

![Live expandable cluster and namespace topology](docs/images/osha-topology.png)

**Incident queue and live arrival charts**

![Incidents dashboard with live arrival chart and model-readiness panel](docs/images/osha-incidents.png)

Incident detections can be unconfirmed model candidates; the screenshot's
incident count is not a count of independently verified outages.

**Live logs**

![OSHA access-log stream with real API requests](docs/images/osha-logs.png)

**Events**

![Collected events and framework-stage observations](docs/images/osha-events.png)

**Request traces**

![Measured OSHA API request traces](docs/images/osha-traces.png)

---

## 1. Vision

Modern infrastructure produces enormous amounts of operational information:

- system logs
- application logs
- CPU and memory metrics
- storage metrics
- network telemetry
- container and Kubernetes events
- cloud events
- GPU telemetry
- workload traces
- configuration changes
- service dependencies
- security findings
- incidents
- recovery actions

Traditional monitoring systems are excellent at collecting and visualizing this information, but infrastructure engineers are still responsible for correlating many independent signals and deciding what they mean.

OSHA aims to introduce an intelligence layer above those signals.

The long-term objective is to build a secure, auditable
operational-intelligence platform.

## Telemetry collector worker

The Compose telemetry worker runs the Linux collector every
`OSHA_COLLECTOR_INTERVAL_SECONDS` (30 seconds by default). It appends JSONL files
under `OSHA_DATA_DIR/live/<source>/<worker-id>.jsonl`. Kubernetes collection is
included when an in-cluster service-account token or an existing `KUBECONFIG`
file is available; set `OSHA_COLLECTOR_SOURCES=linux,kubernetes` to require
both sources. The worker runs the Linux (`src.collectors.lin`) and Kubernetes
(`src.collectors.kub`) collectors and writes their resources, relationships,
metrics, Linux logs, Kubernetes events, security observations, and collection
issues to JSONL. New records are also stored in the configured telemetry
database. The Linux adapter keeps all collection domains enabled, caps journal
records at 5,000 per cycle, and drops intermediate domain results after
normalization to keep worker memory bounded.
Framework processing batches JSON memory mutations into one atomic snapshot per
cycle instead of rewriting the full store for every record or access. Completed
mutations are still persisted if processing raises, and persistence failures
remain visible. This keeps collection from stalling behind repeated large writes.
Baseline processing also loads its lookup once per batch instead of repeatedly
cloning every stored baseline for each metric sample.

Run one collection cycle locally with:

```bash
OSHA_COLLECTOR_SOURCES=linux,kubernetes \
python3 -m src.workers.main --once
```

In Docker Compose, view worker output with `docker compose logs -f worker`.
The container's Linux collector sees the container environment, not the host.
Collecting Linux telemetry from the host or every Kubernetes node requires
running the worker in those host/node contexts with the appropriate
read-only access. Kubernetes telemetry collection is cluster-wide and requires
read access to the resource types enabled by the collector. The Kubernetes
worker does not mount an administrator kubeconfig or grant itself API access;
configure a dedicated read-only service account or a visible read-only
`KUBECONFIG` when enabling this source. Linux journal logs may contain
sensitive text; do not treat the JSONL output or telemetry database as
sanitized training data.

The Console topology is collected by a dedicated in-cluster
`osha-kubernetes-collector` Deployment. It connects through the Kubernetes
ServiceAccount token to the Kubernetes API server (not by SSHing to a control
plane node), refreshes namespaces, nodes, pods, deployments, services, and
ingresses every 30 seconds, and exposes only the projected topology snapshot to
the OSHA API over an internal ClusterIP Service. The collector's ClusterRole
grants only `get` and `list` on those resource types; it cannot read Secrets or
use write, watch, exec, or pod-log operations. Pod labels and selected
relationship fields are used internally, but raw labels, annotations, resource
specifications, and Secret data are not returned. The API ServiceAccount does
not receive a Kubernetes token. Helm enables discovery by default; set
`api.kubernetesDiscovery.enabled=false` to disable the collector, endpoint, and
RBAC. Keep the API behind the trusted authentication gateway because cluster
inventory is operationally sensitive.

When running the Console/API through Docker Compose outside Kubernetes, set
`OSHA_KUBERNETES_COLLECTOR_URL` to the collector's ClusterIP Service URL that
the Docker host can reach before restarting the API container. Do not mount an
administrator kubeconfig into the API container or expose the collector as a
public NodePort.

## PostgreSQL telemetry persistence

The API and runtime initialize the configured database during startup. The API
creates missing ORM tables without changing existing tables; the telemetry
worker initializes storage and persists each newly appended collector batch to
`osha_telemetry_records`. JSONL files remain available as a local collection
archive. PostgreSQL is configured with `OSHA_DATABASE_*` variables; the
password is resolved through the environment-backed secret provider and is not
stored in the repository or emitted in application status.

The Console reads persisted data through `GET /api/v1/telemetry/metrics` and
`GET /api/v1/telemetry/records`. Both endpoints are scoped to
`OSHA_DATABASE_ENVIRONMENT_ID` and require a bounded time range; record queries
allow at most 1,000 results, including optional metric-name filters for
dashboard summaries, and metric queries at most 2,000 samples. Sensitive record
fields are removed from API responses, and free-form log/event message content
is omitted. Kubernetes topology discovery remains independent from Kubernetes
telemetry: metric and event collection still requires an explicitly configured
read-only credential and RBAC.

## Live logs, events, and request traces

The Console Logs, Events, and Traces workspaces read
`GET /api/v1/observability/{logs|events|traces}` every 15 seconds, including
background tabs. Refresh, scope filters, search, detail drawers, and coverage
summaries operate on the loaded window (the newest 500 records within 24 hours).
Failures are displayed explicitly; previously fetched records remain visible
with a refresh-failed warning. Coverage and latency percentiles describe that
window, not the entire infrastructure.

The API persists genuine access logs and measured single-span server request
traces when API access logging is enabled. These contain matched route templates,
HTTP status, and timing, not request bodies, raw path parameters, query strings,
credentials, or headers. Feed polling itself is excluded to avoid generating
activity simply by viewing a feed. These are **local OSHA API traces**, not
cross-service distributed tracing or proof of external application coverage.

The telemetry worker publishes actual collected log/event records, collector
issues, security observations, and framework stage completions. Free-form
collector messages pass through the existing secret redactor and are bounded
to 8 KiB. Unavailable host journals, Kubernetes event access, or external
application instrumentation are not replaced with synthetic data. Worker events
arrive at the actual collection/processing cadence, which can exceed the
configured interval; browser polling does not accelerate detection.

Feeds persist independently in `osha_observability_records` in the configured
database, scoped to `OSHA_DATABASE_ENVIRONMENT_ID`, without adding application
traffic to model-training or collector metric inputs. The API/worker create the
indexed table at startup. Reads allow at most 1,000 records and a seven-day
window; writes prune records older than seven days at most hourly per process.
Worker stage events are drained only after a successful database commit.
Storage failures are logged or reported in the worker cycle result.

## Expandable infrastructure topology

The Console topology workspace uses an expandable Kubernetes hierarchy rather
than a flat resource grid. Namespaces and workloads start collapsed; expand
cards or use the resource navigator to reveal their branches. Search and
type/health filters retain ancestor cards for context. Health totals count
matching discovered resources, including resources inside collapsed branches.
The map preserves selection and expansion during its 30-second background
refresh and provides explicit overview and branch-focus controls.

Hierarchy links use actual containment or deployment-selector relationships;
a selector is not a claim of ownership. Scheduling, service selectors, and
ingress references appear as optional directed cross-links or when a connected
resource is selected. Resource inspection lists actual incoming/outgoing
relationships. No traffic volume, latency, or packet flow is inferred from
Kubernetes inventory.

## Integrated telemetry frameworks

The API, runtime, and telemetry worker compose the shared telemetry pipeline:
normalization and redaction, correlation, intelligence, memory, decisions,
orchestration, observability, and guarded self-healing. The API exposes
`GET /api/v1/frameworks/status` and `POST /api/v1/frameworks/analyze`; the
worker sends newly collected records through the same pipeline.

Memory snapshots are stored under
`$OSHA_DATA_DIR/memory/<process-role>.json`. Compose mounts this directory as
persistent data. Helm stores it persistently when `persistence.enabled` is
true and uses pod-local ephemeral storage otherwise. The integration framework
does not connect provider adapters automatically, and remediation remains
dry-run-only; registering integration code does not by itself make an external
provider operational.

## Model environment configuration

OSHA's six model families (`event`, `anomaly`, `incident_root_cause`,
`decision_policy_risk`, `remediation_recommendation`, and
`capacity_forecasting`) load promoted local artifacts from
`OSHA_AI_MODELS_DIRECTORY`. Model-serving settings for device selection,
loading, inference limits, family-specific inference, and routing are listed in
[.env.example](./.env.example). These local model artifacts do not require
external OpenAI, Anthropic, or Hugging Face API keys. If private model
downloads are introduced later, their provider credentials should be added
through a secret manager rather than committed to `.env.example`. The model
families are enabled by default; `OSHA_MODEL_FAMILIES_ENABLED` provides a
global switch and the `OSHA_*_MODEL_ENABLED` family switches can disable
individual families. Promoted models are discovered at startup and loaded on
demand, with unused models evicted when the serving cache is full.

## Capacity forecasting

Capacity forecasts are exposed at `POST /api/v1/forecasting/capacity`. Supply
timestamped percentage observations (0–100) for one resource and metric;
responses include forecast points, confidence, a threshold status, and an
estimated time to the critical threshold. The promoted
`osha-capacity-autoregressive` model forecasts CPU, memory, and disk. Network
utilization uses the explicit `linear-capacity-v1` fallback because the
available network traces are traffic rates, not utilization percentages. If
the promoted artifact is not installed, the endpoint also reports the baseline
model it used. It reports `insufficient_data` when the configured minimum
history is unavailable and does not execute remediation.

Example request:

```json
{
  "resource_id": "node-01",
  "metric": "memory",
  "history": [
    {"timestamp": "2026-11-25T18:00:00Z", "value": 62.0},
    {"timestamp": "2026-11-25T19:00:00Z", "value": 65.0},
    {"timestamp": "2026-11-25T20:00:00Z", "value": 68.0},
    {"timestamp": "2026-11-25T21:00:00Z", "value": 71.0}
  ],
  "horizon_hours": 12,
  "step_minutes": 60
}
```

## Console intelligence and operations

The Console connects anomaly submissions to `POST /api/v1/inference/anomalies`,
capacity forecasting to live CPU or memory samples, and model operations to the
serving-model API. Forecast samples are collected in the open browser session;
the Console does not present them as backend history. The anomaly endpoint
accepts an operator-supplied numeric feature vector and does not expose a
persisted anomaly feed.

Remediation plans are created from existing incidents and evaluated decisions.
The Console can approve or reject plans and request dry-run execution. Automation
rules are persisted as append-only audit events, evaluated on demand against
live accelerator telemetry, and can create high-risk dry-run plans that require
human approval. There is no background rule scheduler, and automation never
executes infrastructure actions.

Decision evaluation, plan creation, approval, and dry-run execution are enabled
by default for this guarded workflow. Live remediation remains disabled; keep
`OSHA_API_ENABLE_LIVE_REMEDIATION=false` unless a separately reviewed deployment
policy explicitly enables it. The API feature switches are listed in
[.env.example](./.env.example).

The Console is built into the shared `osha:latest` image and served on port
5723. For Docker Compose, build and start it with the API:

```bash
docker compose up --build -d api console
```

Open `http://localhost:5723`; the Console forwards its `/api` requests to the
internal API service by default. Set `OSHA_API_PROXY_TARGET` to another
reachable API URL when the Console should display a different environment.

The `/app` and `/overview` routes show operational data rather than demo security
figures: utilization gauges, CPU/memory/storage and network history, model-family
coverage, incident severity, and remediation plan states. Select a 1-, 6-, or
24-hour telemetry window or refresh on demand. Collector timestamps identify
historical samples; unavailable feeds and truncated responses are disclosed.
Missing readings are not zero, model coverage is not accuracy, and completed
plans do not imply successful live remediation.

The Infrastructure overview includes Linux hosts reporting metrics in the last
hour. The Metrics explorer applies the selected average, minimum, maximum, sum,
or interpolated percentile to samples sharing a collection timestamp. Family
shortcuts clear metric search before selecting their metric. Incident results
scroll horizontally inside their own keyboard-focusable region, not the page.
Unavailable ownership, response-time, and unsupported inventory fields remain
explicitly unavailable rather than showing invented values.

The Incidents dashboard polls real incident and model inventory readings every
30 seconds, including in background tabs. Its 1-, 6-, and 24-hour arrival charts
count creation timestamps, not reconstructed historical active counts. Successful empty feeds show zero
arrivals; unavailable feeds are not treated as zero. Chart range and queue
filters are independent; environment/service scope applies to both. The model
readiness gauge counts versions that are both loaded and ready, not accuracy.
Refresh errors retain cached readings with an explicit warning.

The Compose API eagerly loads all promoted model versions at startup and keeps
them resident, with a 16-version cache limit. This overrides lazy-loading values
from `.env` for the API only; other processes retain their own policies. Increase
`OSHA_AI_MAXIMUM_LOADED_MODELS` in the API service before exceeding that inventory.
Loading and cache-limit errors propagate rather than silently evicting models;
checksum verification remains enabled. Loading models does not enable automatic
live remediation or change promotion/evaluation qualifications.

The collector worker publishes detected incident memories into the same SQL
repository used by the incident queue. New candidates are labeled unconfirmed;
publication does not authorize remediation. Durable incident memory is marked
published only after the SQL write commits, and retries use a stable idempotency
key without resetting an operator's incident state. Publication failures degrade
the worker cycle and leave the memory pending for the next cycle, even if no new
telemetry arrives. This requires the API's ORM schema to have been installed.

Model loading is separate from detector integration. Legacy anomaly models use
16 incompatible numeric inputs; they are not used to score current telemetry.
Opt the worker into a compatible model with `OSHA_LIVE_DETECTION_MODEL`.
The telemetry novelty model uses named features and separately learned One-Class
SVM cohorts by environment, provider, resource type, signal name/type and unit.
It scores finite gauge values and observed severity/state, not cumulative
counters or arbitrary text. Unknown cohorts and stale samples are counted as
unscored, never filled with invented features. Model errors fail the intelligence
stage visibly. Findings retain model provenance and remain unconfirmed; they
cannot authorize remediation.

Train locally from real collector JSONL with
`python -m src.training.train_live_anomaly --input linux.jsonl kubernetes.jsonl --output models/anomaly/live-telemetry-novelty/VERSION`.
Training is CPU-based (libsvm); inference uses a safe tensor-only checkpoint.
Each cohort uses an earlier training interval and a disjoint later calibration
interval with a 99.5th-percentile novelty cutoff. This is not a labeled accuracy
test, and historical faults can be learned as normal. No accuracy or improvement
claim is made. Deployment of an unverified model requires the explicit
`--authorize-unverified-deployment` flag. The Compose API retains the legacy
default anomaly route; requests for the new contract must name
`live-telemetry-novelty` explicitly.

When `OSHA_KUBERNETES_COLLECTOR_URL` is set, the worker also ingests fresh,
non-truncated Kubernetes topology health snapshots without mounting cluster
credentials. These are resource-state observations, not Kubernetes usage metrics.
Worker framework output is summarized instead of repeatedly logging the entire
memory snapshot, so model scoring statistics remain practical to inspect.
Snapshots remain atomic but use compact encoding; `cycle_elapsed_seconds`
includes snapshot persistence and publication, unlike the framework-stage timer.

Run the focused aggregation tests with `npm --prefix console run test:dashboards`.
For a console-only image update, reuse an existing local application image:

```bash
npm --prefix console run build
docker build -f infra/docker/Dockerfile.console \
  -t osha-console:local console/dist
```

Set `OSHA_CONSOLE_IMAGE=osha-console:local` in `.env`, then use
`docker compose up -d --no-deps --no-build console`. This recreates only the
Console; it does not restart the API, collectors, or model services. The default
image remains `osha:latest` when this variable is unset.
`OSHA_API_IMAGE` and `OSHA_WORKER_IMAGE` can similarly pin API and worker images
independently without changing other services. To layer the collection fixes
onto an existing local worker image, run:

```bash
docker build -f infra/docker/Dockerfile.worker \
  --build-arg OSHA_WORKER_BASE_IMAGE=osha:latest \
  -t osha-worker:local .
```

Set `OSHA_WORKER_IMAGE=osha-worker:local` in `.env`, then recreate only the worker
with `docker compose up -d --no-deps --no-build worker`.

For Kubernetes, build the image into the cluster's image store, deploy the
Kustomize base or Helm chart, and forward the Console service:

```bash
docker build -t osha:latest .
kubectl apply -k infra/kubernetes/base
kubectl -n osha port-forward service/osha-console 5723:5723
```

With Helm, the Console is enabled by default:

```bash
helm upgrade --install osha infra/helm/osha \
  --namespace osha --create-namespace
kubectl -n osha port-forward service/osha-console 5723:5723
```

It can be disabled with `--set console.enabled=false`; the service and
deployment both use port 5723.

Train and evaluate all six model families through one entry point.
It runs the task-specific event, anomaly, and operational trainers, evaluates
each on its internal test split, and saves **candidates only** by default:

```bash
.venv/bin/python -m src.training.train_all \
  --data-root data \
  --version 1.0.1
```

`--version` can be omitted to generate a unique version. The suite expects
prepared event, anomaly, and 5-minute capacity data beneath `data/`, plus
operational training data in the same root. Empty operational inputs fail
instead of silently training on synthetic records. All checkpoints, evaluation
reports, candidate artifacts, and promoted model files use the configured
training paths. The capacity candidate is created only when its held-out MAE beats
the persistence baseline for every trained metric; network utilization remains
on the explicit linear fallback because available network records are traffic
rates, not percentage utilization.

Capacity fitting compares the existing ridge recipes with regularized median
regression, which directly optimizes absolute error. Estimator, lag count,
regularization, and persistence blending are selected on validation data only;
the chosen estimator is refitted on training plus validation data before the
temporal test evaluation. Evaluation clips forecasts to 0-100%, matching the
existing serving adapter. Both estimators serialize to the existing linear
coefficient artifact format; `estimator` and `regularization_alpha` identify
the fit method (the artifact type retains its legacy name for compatibility).

Some operational targets are derived heuristically rather than from verified
outcomes, so their internal scores do not establish remediation effectiveness.
Unlabeled collector records are not automatically assigned ground-truth labels.

Remediation training reads full lifecycle results from
`data/remediation/result.json` and `data/remediation/outcomes.jsonl`. Only
executed requests (`request.mode: "execute"`) with conclusive outcomes qualify:
success requires successful execution and explicitly passed recovery
verification; execution/verification failures and rolled-back actions are
negative examples. Dry runs, approvals, blocked/inconclusive actions, decision
documents, and individual audit events are **not** negative or positive labels.
Each qualifying record needs a stable request/remediation identity and the
pre-action `request`; features come only from that request, never from result
status or post-action evidence. Duplicate request outcomes are deduplicated;
conflicting labels fail for review. Malformed outcome JSONL fails explicitly.
The suite checks remediation outcome support before running any trainers.
If the available results are only dry runs, supply reviewed historical
executed outcomes; do not enable live remediation merely to generate labels.

### GPU training

The event and anomaly trainers support CUDA. Use `--no-cpu-fallback` to fail
explicitly if the requested GPU is unavailable, rather than silently training
on the CPU. Start with small batches on a shared or low-memory GPU:

```bash
export CUBLAS_WORKSPACE_CONFIG=:4096:8
export OSHA_TRAINING_CHECKPOINT_DIRECTORY=artifacts/gpu-candidates/checkpoints
export OSHA_TRAINING_ARTIFACT_DIRECTORY=artifacts/gpu-candidates/artifacts
export OSHA_TRAINING_MODEL_DIRECTORY=artifacts/gpu-candidates/models
export OSHA_TRAINING_LOG_DIRECTORY=artifacts/gpu-candidates/logs

.venv/bin/python -m src.training.train_events \
  --data data/processed/logs/events.jsonl \
  --output artifacts/gpu-candidates/event \
  --accelerator cuda --device-index 0 --no-cpu-fallback \
  --batch-size 16 --epochs 10 --num-workers 0 --pin-memory --mixed-precision

.venv/bin/python -m src.training.train_anomalies \
  --data data/processed/anomalies/records.jsonl \
  --output artifacts/gpu-candidates/anomaly \
  --accelerator cuda --device-index 0 --no-cpu-fallback \
  --batch-size 16 --epochs 10 --num-workers 0 --pin-memory
```

These commands run sequentially and produce training checkpoints, not promoted
models. The flags above do not impose a GPU memory or compute quota: reserve
adequate headroom and coordinate with other GPU users before starting.
Capacity ridge/median regression remains CPU-only. Operational neural trainers
also support CUDA, but GPU availability does not bypass their data requirements.
GPU acceleration does not itself establish improved accuracy; the same
independent comparison gate applies before deployment.

### Incumbent comparison and promotion

Promotion requires `--promote --comparison-manifest /path/to/manifest.json`.
Use an isolated output directory, not the live serving model volume:

```bash
.venv/bin/python -m src.training.train_all \
  --data-root data --version reviewed-release \
  --models artifacts/releases/reviewed-release \
  --comparison-manifest /secure/holdouts/manifest.json --promote
```

The manifest is JSON with `schema_version: "1"` and a `families` object covering
exactly `event`, `anomaly`, `incident_root_cause`, `decision_policy_risk`,
`remediation_recommendation`, and `capacity_forecasting`. Each family specifies:

- `data`: JSONL path relative to the manifest; `sha256`: its SHA-256 checksum.
- `reviewed_by`, `independence_review`, `redaction_review`: nonempty review
  references. Review must establish source/time separation from **both**
  models' training and model-selection data, including historical training.
- `incumbent`: `{ "artifact": "/snapshot/family/model/version/artifact.json",
  "model_id": "family:model:version", "sha256": "<model.pt SHA-256>" }`.
  Snapshot the model actually selected by each deployed service, not merely
  the newest local file. If Docker and Kubernetes serve different incumbents,
  run separate comparisons against both before either deployment.
- Explicit acceptance criteria: `minimum_samples` (at least 2),
  `minimum_sources` (at least 2), `minimum_per_class` (at least 1), and
  `minimum_improvement` (nonnegative, absolute loss reduction). These are
  schema lower bounds, **not recommended production sample sizes**; choose
  adequate support with a domain reviewer before viewing candidate results.
- `classes`: complete target-label lists for every classification head.
  Event heads are `source`, `component`, `event`; incident heads are `severity`,
  `root_cause`; risk uses `risk`; anomaly uses `anomalous`; remediation uses
  `outcome`. The latter two require string labels `"0"` and `"1"`.

Each JSONL record has unique `id`, independent `source_id`, `payload` (the AI
domain request), and `expected` (explicit reviewed targets). Event payloads use
`content`; anomaly/operational payloads use numeric `features`. Expected
classification targets are strings keyed by the heads above. Capacity payloads
contain `resource_id`, `metric`, timestamped `history`, `horizon_hours`, and
`step_minutes`; expected targets map exact forecast labels
(`cpu:<ISO timestamp>`, for example) to observed percentages. Forecast sources
must be independent of the training sources. A `source_id` is the correlated
source group (for example one host/incident), not an invented ID per row.

The gate checks file/model checksums, rejects duplicate inputs, missing labels,
insufficient class/source support, known overlapping training inputs, and
forecast fallback output. Holdouts must reside outside the training data root.
Automated overlap checks cannot establish historical or semantic independence:
the reviews above remain required, and noisy heuristic labels must not be
presented as verified outcomes.

Both artifacts run through the same CPU serving adapters on identical records.
Classification uses balanced error, remediation uses balanced Brier loss plus
a binary-classification guard, and forecasting uses MAE for each metric.
Primary heads (`event`, `anomalous`, `root_cause`, `risk`, `outcome`) and each
capacity metric must improve beyond the configured margin at the lower end
of a paired source-group bootstrap 95% interval (2,000 resamples, fixed seed).
No evaluated head/class may regress. This is measured benchmark evidence, not
a guarantee of perfect performance or safe autonomous remediation.

The suite saves candidates, a candidate-path manifest, and comparison evidence
before promotion. Any family failing the gate blocks the entire suite, retains
the evidence, and exits nonzero; serving artifacts are not replaced. To compare
an existing staged suite without retraining:

```bash
.venv/bin/python -m src.training.compare_models evaluate \
  --manifest /secure/holdouts/manifest.json \
  --candidates /path/to/training-runs/run-id/candidates.json \
  --report /path/to/comparison.json
```

The Docker image contains a read-only seed of the currently promoted models.
Compose and Helm copy that seed into their model volume on startup without
overwriting versions already present. To stage all six models in Compose:

```bash
docker compose --profile training run --rm trainer --version 1.0.2
```

The Compose trainer reads the workspace `./data` directory. It does not update
the serving model volume unless promotion is explicitly requested and passes
the comparison gate. Mount reviewed holdouts separately and read-only when
using `--comparison-manifest` in a container.

### Side-by-side Compose API rollout

Existing clients on ports 8088/5723 cannot transparently move to a new proxy
without changing their endpoint or using an existing external load balancer.
The optional gateway listens on **loopback** ports 18088/15723 and initially
routes to the unchanged `osha-api-1` / `osha-console-1` containers:

```bash
docker compose --env-file .env -f infra/docker/compose-rollout.yaml \
  up -d --wait gateway
```

Migrate clients or your existing TLS/authenticated ingress to those gateway
ports, verify access, and retain the original endpoints for rollback. Do not
expose this plain-HTTP gateway publicly. `OSHA_BLUE_NETWORK`, `OSHA_BLUE_API`,
`OSHA_BLUE_CONSOLE`, and `OSHA_BLUE_DATABASE_HOST` override existing targets.

Build a uniquely tagged image whose seed directory contains **only** the six
accepted promoted artifacts; otherwise version routing could select an older,
uncompared model:

```bash
docker build --build-arg MODEL_SEED_DIRECTORY=artifacts/releases/reviewed-release \
  -t osha:reviewed-release .
export OSHA_CANDIDATE_IMAGE=osha:reviewed-release
export OSHA_COMPARISON_REPORT=/absolute/path/to/training-runs/run-id/comparison.json
docker compose --env-file .env -f infra/docker/compose-rollout.yaml \
  --profile candidate up -d --wait model-seed green-api green-console
bash scripts/models/switch_traffic.sh green
# Roll back without stopping either stack:
bash scripts/models/switch_traffic.sh blue
```

The green API shares the existing database to avoid divergent state, inherits
the existing `.env` configuration (override `OSHA_CANDIDATE_ENV_FILE` if needed),
and preserves dry-run/approval requirements. Use this path only for
backward-compatible application/database changes; it is not a migration
strategy for incompatible schemas. Verify settings, authentication, sessions,
and data behavior before switching. No second runtime/worker is started.
`switch_traffic.sh green` verifies that all six models selected in the green
container match and load from the passing comparison report, checks readiness,
validates Nginx configuration, then gracefully reloads the gateway. Old
connections drain; neither stack is restarted. Keep blue running until they
have drained. This protects HTTP API/console traffic through the gateway,
not requests still using old endpoints or background collector/worker upgrades.
Do not replace an image tag in place or reuse a candidate model volume for
different model bytes. For subsequent releases, switch back to blue first and
let green requests drain. Choose a new image tag and a new
`OSHA_CANDIDATE_MODELS_VOLUME`, then recreate only the three candidate services.
Keep the gateway and the original blue services running.

For Helm, training is an opt-in Job. Put prepared training files under the
`data/` subpath of the release's shared storage, use a storage class that
supports `ReadWriteMany`, and set `persistence.enabled=true`,
`persistence.accessModes=[ReadWriteMany]`, `training.enabled=true`, and a new
`training.version`. The Job stages checkpoints, reports, and candidates on the
shared claim; it no longer automatically promotes or restarts serving workloads.
Run the reviewed comparison/promotion workflow before a separately planned
Kubernetes rollout. The Compose gateway is not a Kubernetes rollout mechanism.

Keep `training.enabled=false` for normal Helm upgrades after the Job finishes.

For an API-only model rollout, `api.modelExistingClaim` can name a pre-populated
PVC containing the complete serving model tree at its root. The API mounts it
read-only and skips image seeding; its rolling strategy keeps the old replica
until the replacement is ready. This does not change runtime/worker volumes or
restart those workloads. A 10-second API pre-stop delay allows Service endpoint
removal to propagate before graceful shutdown. Keep the claim name in the
release values so models survive pod replacement, and retain the previous
release/claim for rollback.
Provision compatible storage and verify all six selected model checksums before
upgrading. A manually authorized quality exception must remain recorded as
unverified; it does not satisfy or disable the automatic comparison gate.

`OSHA_FORECASTING_*` settings in `.env.example` control enablement, minimum
history, lookback window, default horizon, and forecast step.

For local Compose use, keep `.env` untracked, copy [.env.example](./.env.example)
to `.env`, and set a strong `OSHA_DATABASE_PASSWORD`. Compose injects `.env` into
the API, runtime, and worker containers; its explicit service settings continue
to take precedence. PostgreSQL uses a named data volume and is health-checked
before OSHA services start.

For Helm, create the chart's expected Secret in the release namespace before
installing/upgrading:

```bash
kubectl create secret generic osha-postgresql-credentials \
  --from-literal=password="$OSHA_DATABASE_PASSWORD" \
  --namespace osha
```

The chart uses that Secret for both PostgreSQL initialization and application
connections. Do not commit the password or place it in `values.yaml`. The
process-local memory backend remains available for unconfigured development,
but is not durable across restarts or processes.

Inspect stored Compose telemetry with:

```bash
docker compose exec postgres psql -U osha -d osha \
  -c "SELECT source, count(*) FROM osha_telemetry_records GROUP BY source ORDER BY source;"
```

## Security boundary integration

The security package exposes central integration points rather than adding
cryptography to each collector. The shared adapters live in
`src/security/integration.py`:

- Training sources can require a signed sidecar for every consumed dataset.
  The sidecar name is `<data-file>.osha-signed.json`; verification occurs
  before records are read.
- `ModelArtifactManager` can sign promoted model manifests. The AI registry
  and standalone runtime can verify those manifests before loading model
  bytes. A signature establishes integrity and trusted provenance, not model
  quality or qualification.
- `RemediationAuthorizationGate` evaluates authenticated workload identity,
  permissions, approval, risk, evidence, and rollback policy immediately
  before execute-mode adapter dispatch. Execute mode stays disabled by
  default and requires both this gate and signed execution auditing.
- `SecureTelemetryTransport` seals normalized records. Correlation loading
  can require and open those envelopes before records enter the pipeline.
  Receivers bind the expected collector identity to its trusted signing key.
- These boundaries use `SecurityAuditRecorder` for signed events and an
  integrity chain.

These controls are enabled by injecting trusted verifier/signer services into
the corresponding managers. The project does not generate production signing,
encryption, or workload-identity credentials. Provision trusted keys,
producer/pipeline allow-lists, workload authentication, and approval/resource
resolvers from the deployment's approved identity and key-management systems.
Unsigned legacy inputs remain supported unless the relevant `require_signed_*`
or `require_secure` option is enabled.

The current `IntegrityChain` is process-local and intended for development and
testing. Multi-process or multi-replica deployments need a durable backend
with atomic append semantics and external chain-head anchoring before signed
audit can be treated as durable production evidence.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).