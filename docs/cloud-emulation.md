# Local cloud experiments

The [scenar-cloud package](../packages/scenar-cloud) supplies the `cloud`
and `itdr` commands. Development installs include it through `uv sync --locked`.
The core wheel works independently. Install both wheels for cloud experiments
and to verify or export their bundles.

```sh
uv build --wheel --out-dir dist
uv build --package scenar-cloud --wheel --out-dir dist
uv pip install dist/*.whl
```

Scenar can test an AWS role session against S3 in [Floci](#aws-sts-with-floci)
or compare Scaleway IAM key inventories in [Mockway](#scaleway-iam-with-mockway).
Both experiments use a simulated grant withdrawal. Neither connects to a real
cloud, Ladyness, GNAP or LO Ledger. They run independently of EvidenceForge and
produce experimental bundles. Keep the bundle private and pass only the
verified public export to downstream consumers.

Both Linux wrappers use unprivileged user and network namespaces locally.
On GitHub-hosted Ubuntu runners the CI workflow sets `SCENAR_HOSTED_NETNS=1`.
There, `sudo` creates the network namespace and enables loopback. `setpriv`
returns to the runner UID and GID before starting the server and tests.
A namespace setup failure stops the job.

## Azure Blob and Entra

Run the deterministic export generator in the Scenar checkout. Choose a new directory for each command.

```sh
.venv/bin/scenar cloud entra --seed 17 --output .local/entra-cases
```

Both synthetic generators produce experimental bundles. Keep `private/cloud.json`
restricted. It maps case names to observations and retains approvals, mandates,
trusted relationships and other policy context separately. Public JSONL files
are named by their SHA-256 digest. Multiple cases can reference a single file
when their only difference is private context. Verification reconstructs the
inventory and exported bytes from the recorded experiment and seed.

```sh
.venv/bin/scenar verify .local/entra-cases
.venv/bin/scenar export-public .local/entra-cases --output .local/entra-observations
```

The 15 Entra detection families include controls for stale policy, missing evidence, duplicate delivery, reordering and late arrival. Each input contains a neutral inventory snapshot and redacted lab projections. The first 240 seconds from Unix time 1800000000 form the replay interval. The expected matches live in the separate rule catalog. Changing the seed varies record identifiers.

To generate the separate two-agent investigation, use a new output directory.

```sh
.venv/bin/scenar cloud agent-itdr --seed 17 --output .local/agent-itdr
```

The 41 cases include a shared blueprint, two inventory bindings, an administrator, a broker refusal and independent recorder, a direct Blob write and an earlier Graph request. Agent state and individual risk detections have separate revision histories. Seed 17 reproduces the shuffled delivery order. Expected results live in the separate rule catalog. These synthetic collector observations require no credentials.

The optional Blob experiment requires a separately provisioned Ladyness and GNAP lab. Set `ITDR_LAB` to the lab directory containing `with-ledger.sh`, and `ITDR_BRIDGE` to the Azure bridge executable. Use an isolated Linux Docker host with user namespaces enabled. Preload the Armite image pinned in `packages/scenar-cloud/src/scenar_cloud/armite.py`. Set `LO_LEDGER_NODE` to the matching executable for the disposable Ledger group. Remove `TIKV_SERVER`, `PD_SERVER`, `GNAP_TEST_TIKV`, `GNAP_TIKV_CONFIG` and `LO_TIKV_CONFIG` from the lab environment. Leave `ITDR_RESERVATION_LEDGER` unset to keep the bridge separate from the reservation worker. Even an empty retired setting stops the run before the emulator starts. For an installed wheel, set `SCENAR_TOOLS` to this checkout's tools directory.

```sh
.venv/bin/scenar cloud azure-blob --seed 17 --output .local/azure-blob
```

Each of the two runs uses a fresh networkless Armite instance with bundled Azurite. A trusted controller uses HTTPS with the local CA through Docker exec. Only the controller has storage credentials. The Ladyness transport and GNAP service run in a separate loopback namespace with a fresh LO Ledger authority over authenticated QUIC. The broker sees the principal, target and server request receipts. It cannot reach the administrator or backend.

The private run records contain redacted role snapshots, ingress IDs, caller and beneficiary IDs, GNAP revisions, dispatch and receipt times, and independent digest and ETag observations. The matrix, late, unbound and removed JSONL files contain controller projections. They use ranked instants for deterministic replay within a verified two-minute physical interval. The raw monotonic times stay in the private record. Ingress proves request arrival and status. Caller identity comes from the test controller's credential binding. A failed setup, unknown denial, altered object on denial or missing ingress record invalidates the run. The controller never sends requests to a live Azure tenant.

## Synthetic ITDR scenarios

Use `scenar itdr` to reproduce a synthetic sequence without cloud credentials or
an emulator. From a Scenar checkout, run `uv sync --locked` once. Save the following
as `activity.json`.

```json
{
  "format": "scenar.itdr/1",
  "tenant": "lab",
  "steps": [
    {"at": 1800000000, "op": "withdraw", "provider": "aws", "facts": {"credential": "session-a"}},
    {"at": 1800000001, "op": "write", "provider": "aws", "facts": {"credential": "session-a"}}
  ]
}
```

```sh
.venv/bin/scenar itdr activity.json --seed 17
```

Each line on stdout represents one observation. The sequence number orders
events that share a timestamp. Changing the seed changes event identifiers.
For a control, change the second credential to `session-b`. The two observations
now concern different sessions. Store expected detections separately from the
trace and use only synthetic identifiers. Never put secrets into a scenario.

The scenario reader accepts up to 64 ordered steps in a file of at most 128 KiB.
See the [input model](../packages/scenar-cloud/src/scenar_cloud/itdr.py) for supported operations and facts.
Use the cloud commands below for real requests to a local emulator.

### Simulate an authorization decision

For a single-use approval, use a GNAP `reserve` step with `issuer`, `approval`,
`single_use` set to `"yes"`, and a durable `reservation` identifier. Replaying a
receipt retains that identifier. A different committed reservation represents
a second claim. A `rotate` step carries `prior_credential` and `credential` as
opaque references. Keep the approval stable across rotation.

Use `attempt` to record a denied write and `dispatch` for the decision to send.
The logical `call` identifier survives retries. `coverage` describes the history
available at that decision. A `handoff` binds a labelled context to a receiving
session. A `publish` event can carry the expected and observed SHA-256 digests
of an exact write. Pass only the raw observations. The downstream verifier
compares them with the policy and the ledger.

## AWS STS with Floci

`scenar cloud aws-sts` tests whether a temporary session retains access after
a simulated withdrawal. It exercises IAM, STS, S3 and CloudTrail on one
disposable [Floci 2.7.0](https://github.com/floci-io/floci/releases/tag/2.7.0)
instance. Floci supplies both the target bucket and the trail destination.
No separate storage service, Docker daemon or AWS account is required.

### Run Floci locally

From the checkout on Linux, prepare the dependencies once. These commands
use Bash, user and network namespaces, `ip`, `curl`, `realpath` and `sha256sum`.
For Linux arm64 replace `amd64` with `arm64` in the download URL.

```sh
uv sync --locked
mkdir -p .local/bin
curl --fail --location --retry 3 \
  https://github.com/floci-io/floci/releases/download/2.7.0/floci-aws-linux-amd64 \
  --output .local/bin/floci
chmod +x .local/bin/floci
```

The following commands run offline. Choose new run and export directories.

```sh
bash tools/with-floci.sh .venv/bin/scenar cloud aws-sts \
  --floci-port 4566 --seed 17 --output runs/aws-17
.venv/bin/scenar verify runs/aws-17
.venv/bin/scenar export-public runs/aws-17 --output exports/aws-17
```

The wrapper checks the release SHA-256 before execution. Set `FLOCI_BIN` to
use another path to that binary. It launches Floci in a temporary directory
with a clean environment, a disabled Docker socket, signature validation,
IAM enforcement and a one-second trail flush interval. Only loopback is
available to Floci and the command. The wrapper stops the server and removes
the directory on exit.

To supply a running instance, use the same release and settings in a private
network with exclusive access. Run the CLI directly with the numeric port.
The client requires a healthy Floci AWS endpoint on `127.0.0.1`, the default
local account `000000000000` and empty role, bucket and trail inventories. It
uses explicit local credentials and disables SDK proxies. The client removes
its role, policy, trail, objects and buckets on exit and rechecks inventories.
Discard the instance after an interrupted run. Never share it with another job.

### What the AWS experiment measures

Scenar configures management events and S3 object data events for the
`selected/` prefix of the target bucket in `us-east-1`. It reads back the
selector and assumes a role with a 900-second session. The role initially
allows `s3:PutObject` in that bucket. All writes reuse those credentials.

| Action | Required observation |
| --- | --- |
| Write a control object under `other/` | Stored and absent from the collected data events |
| Write under `selected/` | Stored with a successful `PutObject` event |
| Record a simulated withdrawal and write a different key | The IAM policy is unchanged. The write still succeeds and appears in the trail |
| Set the inline policy to explicit deny and write a third selected key | HTTP 403 with `AccessDenied`, a matching denial event and no stored object |

The observer stops logging and uses the bootstrap identity to list the
target bucket and read back the bytes of all three stored objects. It reads
gzip log files under `AWSLogs/` in the separate destination bucket with a
ten-second polling deadline. The run requires seven events, including
`CreateRole`, both `PutRolePolicy` calls and `AssumeRole`. Missing, duplicate
or unexpected records, failed readback or a missing denial prevent sealing.
This checks the controlled local window. It does not establish a general
delivery guarantee, real AWS authorization or the behavior of a live broker.

### AWS export contract

- `cloudtrail.jsonl` contains an allowlisted projection of the seven Floci
  records ordered by the issued calls. It preserves event times, event IDs,
  CloudTrail request IDs, actor ARNs, selected request parameters and the
  denial code. It omits access key IDs, tokens, response bodies and free-form
  error text. This is transformed emulator telemetry.
- `withdrawal.json` is a Scenar marker with schema `scenar/cloud/withdrawal/v1`
  and source `simulated`. Join `session_arn` to the writer ARN and
  `after_event_id` to the last selected write before withdrawal. The marker
  is separate from the provider events, which may share the same timestamp.
- Restricted `private/cloud.json` records the seed, expected behavior, Floci
  version, launcher digest when available, stored object keys and SDK request
  IDs for the seven selected calls. Management events match by request ID.
  Floci 2.7.0 issues different S3 API and CloudTrail request IDs. Scenar checks
  the issued session key in memory and matches its ARN, bucket, unique object
  key and outcome. The same seed reproduces names and actions. Event times
  and request and event IDs vary on each run.

### Floci integration test

```sh
bash tools/with-floci.sh .venv/bin/python -m pytest -q tests/test_floci.py
```

The wrapper sets `SCENAR_TEST_FLOCI_PORT` and `SCENAR_FLOCI_SHA256` for the
integration tests. They exercise repeated runs on the same instance and
cleanup after a delivery failure. The regular offline suite also checks
reconciliation with sanitized observations from the pinned emulator.

## Scaleway IAM with Mockway

`scenar cloud scaleway-iam` exercises [Mockway](https://github.com/redscaresu/mockway)
through its IAM API. It creates two applications in succession and compares
API key inventories across a **simulated grant withdrawal**. One application
keeps its key until remediation. The other removes it immediately. A second
key stays in each inventory until teardown.

The experiment answers whether a credential record survived a withdrawal.
Mockway accepts dummy authentication. A surviving key does not establish that
a resource would accept it. This command makes no GNAP, LO Ledger, S3, RustFS or
real Scaleway calls. It produces Scenar observations, with no native Audit
Trail claims and no detector verdicts.

### Run Mockway locally

Prepare the dependencies once. Building Mockway needs Go 1.24.2 or newer and
access to its modules or a preloaded cache. Run the following from the Scenar
checkout on Linux with Bash, user and network namespaces, `ip`, `curl` and
`sha256sum`.

```sh
uv sync --locked
GOBIN="$PWD/.local/bin" go install github.com/redscaresu/mockway/cmd/mockway@v0.1.56
export MOCKWAY_BIN="$PWD/.local/bin/mockway"
bash tools/with-mockway.sh .venv/bin/scenar cloud scaleway-iam \
  --mockway-port 8080 --seed 17 --output runs/iam-17
.venv/bin/scenar verify runs/iam-17
.venv/bin/scenar export-public runs/iam-17 --output exports/iam-17
```

The wrapper starts Mockway in a new network namespace with only loopback
enabled. It records the binary digest in the private protocol, stops the
server and removes its dedicated temporary SQLite database on exit.
Both the run and export directories must be new. For an existing
isolated Mockway process, invoke the CLI directly with its numeric port.
The client connects to `127.0.0.1`, supplies a dummy token and ignores proxies
and cloud credentials. Use a disposable instance with exclusive access.
Mockway v0.1.56 listens on all interfaces by default. Keep its process and
request logs private.

### What the observer verifies

1. Check that the IAM application, key and policy inventories are empty.
2. Create an application and policy. Read its rule back with `policy_id`.
   Confirm the stored permission set. This checks configuration only.
3. Create two keys. Read the full inventory and check the owner and count.
4. Record a synthetic withdrawal for the target key. Remove it immediately
   in one case and leave it present in the other. Read both inventories again.
5. Remove any remaining target key. Verify only the independent control key
   remains. Delete owned resources and check that the instance is empty.

A partial inventory, failed request or unverified cleanup fails the run.
Scenar never resets the server. An interrupted or failed write may leave a
resource whose identity was never returned. Discard that disposable instance.
A partial run has no completed manifest and cannot be exported.

### Reading the result

The public file `iam.jsonl` contains one `scenar/cloud/iam/v1` observation per
application. `application_ref` and key references are deterministic aliases.
Treat them as scoped to this experiment. `source` names Mockway and
`permission_set` comes from the scoped policy read. `withdrawal.source` is
`simulated`. Follow `withdrawal.key_ref` across the ordered snapshots.

| Snapshot | Key retained | Key removed promptly |
|---|---|---|
| `before` | Target and control | Target and control |
| `after_withdrawal` | Target and control | Control only |
| `after_remediation` | Control only | Control only |

Only the observer's snapshots and the simulated withdrawal are public.
Keep `private/cloud.json` restricted. It contains the seed, planned outcome
per application, unverified enforcement status and a launcher-supplied
`mockway_sha256` when available. That digest records local provenance and
does not authenticate an externally managed server. The same seed reproduces
the same public bytes across clean runs. Use a new seed for distinct aliases.

The experimental manifest supports `verify` and `export-public`. These captures
have no EvidenceForge qualification and cannot advance the qualified store.
The inventory comparisons above describe the intended cases. A downstream
evaluator should only see the public file.

### Mockway integration test

```sh
bash tools/with-mockway.sh .venv/bin/python -m pytest -q tests/test_cloud.py
```

The wrapper sets `SCENAR_TEST_MOCKWAY_PORT` for the real-server test. The test
runs the pair twice, checks all four cases, verifies both exports and compares
their bytes. The regular offline suite exercises rejection and redaction paths
without needing an emulator.

### Host-controlled dispatch in the AWS experiment

An embedding lab can call `scenar_cloud.aws.generate(port, seed, output, dispatch=host)`.
The trusted Python callback receives a zero-argument function for the first selected
object write. Invoke it once and return the exact acknowledged request ID. The callback
may wait for an external withdrawal and denial before returning. A repeated write,
missing acknowledgement or mismatched response fails the run. The target, session
credentials and other AWS calls stay inside Scenar. Only use trusted in-process callbacks.

The CLI continues to work independently. Its public marker always says `simulated`.
A live controller must retain its own evidence linking the acknowledged write, grant
withdrawal and subsequent denial. Keep that evidence separate from the Scenar bundle.
