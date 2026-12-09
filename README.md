# tanium-drata

Pulls endpoint inventory and posture from Tanium and pushes it into a Drata **custom connection**
as a full snapshot, on a schedule you control (cron or serverless).

Each run: pull every endpoint from the Tanium Gateway (GraphQL), map each one to a device record,
check every record against the connection's JSON schema, upload the records to a Drata upload
session, and complete the session only if every record was accepted. Any failure cancels the
session and exits non-zero, leaving the live Drata data untouched.

Nothing in this tool creates or changes a connection, schema, API key or test in Drata. Those are
manual steps below.

## Set up in Drata first (manual, in order)

Steps 1 to 6 must be finished before the sync is scheduled. Steps 8 to 10 happen after the first
real data is loaded.

1. **Confirm the plan.** Custom Connections and Tests need the Advanced or Enterprise plan. Without
   it, Drata answers HTTP 402. Ask your Drata account manager.
2. **Prepare Tanium.** Create an API token (Console: Administration > Permissions > API Tokens)
   for a service user whose persona has the Gateway User role and the computer groups to report.
   Tokens expire (7 days by default), so set an expiry that suits your schedule and rotate it.
3. **Create the connection.** In Drata: Connections > Create connection. Enter a name,
   description and workspace. Paste the contents of `schema/device.schema.json` as the JSON
   schema, choose Validate, and set the display name field to `name`. Create it signed in as a real
   admin, not a throwaway account: the creator owns the generated evidence file. Nullable fields
   use type unions such as `["string", "null"]`. Drata documents these as valid draft-07, but how
   its test builder displays them is unconfirmed; if the wizard rejects the schema, stop and
   report which field it names.
4. **Create the API key.** In the wizard choose "Create an API key" (it carries the data scopes:
   Create Data, Create and Update Data, Delete Data). The sync also reads the connection, records
   and sessions, so confirm the key has "Custom Connections Management: List Custom Connections".
   The key is shown once; store it in your secrets manager.
5. **Record the connection ID** from the connection's page in Drata, and choose your region host
   (`DRATA_BASE_URL`). Put both, plus `DRATA_API_KEY`, in the environment.
6. **Read the resource ID and schema hash.** Run `tanium-drata bootstrap`. It only reads: the
   connection, plus each resource's record count and unfinished sessions, which also confirms the
   API key can list them. Copy `resources[].id` into `DRATA_RESOURCE_ID` and that resource's
   `schemaSha256` into `DRATA_EXPECTED_SCHEMA_HASH`.
7. **Check the first payload.** Run `tanium-drata sync --dry-run` and review the output.
8. **Run the first sync** (`tanium-drata sync`) and look at the records on the connection's Manage
   tab ("View Data"). Posture values are raw Tanium strings, so read real values before writing
   tests.
9. **Build the custom tests.** Monitoring > Create test. Set Category to Custom, Provider to this
   connection, choose the resource, and define the conditions (use the Advanced editor for nested
   or array fields). Run the draft, then publish it.
10. **Map the tests to controls.** Open the test, Control info > Map controls.

If the schema ever needs to change, a human edits it in the Drata UI, runs `bootstrap` again and
updates `DRATA_EXPECTED_SCHEMA_HASH`. A breaking schema change is safest as a new connection.

## Configuration

Everything comes from environment variables; `.env.example` lists them all. For a local shell:
`set -a; . ./.env; set +a`.

| Variable | Needed by | Meaning |
| --- | --- | --- |
| `TANIUM_URL` | sync, dry-run | Gateway origin, https, no path. Tanium Cloud uses the `-api` host. |
| `TANIUM_API_TOKEN` | sync, dry-run | Tanium API token, sent in the `session` header. |
| `TANIUM_PAGE_SIZE` | optional | Endpoints per page, 1 to 5000, default 100. |
| `TANIUM_SENSOR_*` | optional | Sensor name behind each posture field (see below). |
| `TANIUM_SKIP_FIELDS` | optional | Comma list of `isEncrypted`, `primaryUser`, `sentinel` to leave out of the Tanium query if your tenant rejects them. They publish as `null`. |
| `TANIUM_ALLOW_EMPTY_FIELDS` | optional | Comma list of posture fields that may be `null` on every endpoint (see below). |
| `DRATA_BASE_URL` | optional | Region host, no path. Default `https://public-api.drata.com`. |
| `DRATA_API_KEY` | sync, bootstrap | Drata API key. |
| `DRATA_CONNECTION_ID` | sync, bootstrap | Numeric connection ID. |
| `DRATA_RESOURCE_ID` | sync | Numeric resource ID from `bootstrap`. |
| `DRATA_EXPECTED_SCHEMA_HASH` | sync | Schema hash from `bootstrap`. |

Posture sources. Tanium has no standard sensor for the screen-lock timeout or the OS auto-update
setting, so `screenLockTimeout` and `osAutoUpdate` are `null` until you set
`TANIUM_SENSOR_SCREEN_LOCK_TIMEOUT` or `TANIUM_SENSOR_AUTO_UPDATE` to a sensor your Tanium admin
provides. Antivirus data covers Windows only, and no standard Linux disk-encryption sensor is
documented. Any value Tanium cannot supply is published as `null` and logged once per run with a
count. Nothing is guessed. Tanium's own "no result" and `TSE-Error` text becomes `null`; every
other value is kept exactly as Tanium returns it, and the Windows Defender block is present with
`null` fields on other platforms.

A posture field whose sensor is configured but comes back `null` on every endpoint (wrong name,
unlicensed, or not registered in Tanium Data Service) stops a real sync, so one bad sensor cannot
replace good evidence with empty values. List the field in `TANIUM_ALLOW_EMPTY_FIELDS` once you
confirm that is expected, for example `antivirusRegistered` on a fleet without Windows.

## Usage

```bash
pip install -e .
tanium-drata bootstrap            # read-only: connection, resource IDs, schema hash, record counts
tanium-drata sync --dry-run       # print the payload, send nothing to Drata
tanium-drata sync                 # full snapshot (also the default command)
python -m tanium_drata sync       # same, without the console script
```

`sync` options: `--dry-run`, `--accept-shrink`, `--schema PATH` (dry-run only), `-v`. The dry run
validates against `schema/device.schema.json` in the checkout; install with `-e` and run it from
there, or pass `--schema`. A real sync validates against the schema deployed in Drata instead.

Exit codes: `0` success, `1` failure, `2` configuration or usage error. Logs go to stderr, the
payload and `bootstrap` report go to stdout.

Safety rules the sync enforces:

* The deployed schema hash must equal `DRATA_EXPECTED_SCHEMA_HASH`, and every record must pass the
  deployed schema. A mismatch fails the run; payloads are never edited to fit.
* The whole inventory must be pulled first. An empty pull is always refused. A pull more than 10%
  smaller than the records already in Drata is refused unless you pass `--accept-shrink`.
* Every record in every batch is checked for acceptance by Drata (a 2xx status alone is not
  trusted), and the staged count must equal the pulled count.
* Every batch is built and size-checked before a session is opened, and a configured posture
  field that is `null` everywhere is refused (see Configuration).
* Only then is the session completed. Completing replaces the live dataset and hard-deletes
  everything not in the session, including devices that left Tanium. Records are never uploaded
  directly outside a session.
* On any failure, including SIGTERM, the session is canceled and the process exits non-zero. If the
  failure happens while completing (for example a lost response), the session may already have
  completed, so check the connection's data in Drata. A hard kill or a serverless timeout cannot
  cancel; the next run cancels the unfinished session it finds.

Do not run two syncs at once: a run cancels any unfinished session it finds that was started by
this tool. Schedule runs further apart than a run takes, and use a lock or reserved concurrency of
one.

### Cron

```bash
0 2 * * * cd /opt/tanium-drata && flock -n /tmp/tanium-drata.lock sh -c 'set -a; . ./.env; set +a; .venv/bin/tanium-drata sync' >> /var/log/tanium-drata.log 2>&1
```

### Serverless

Configuration is environment only and nothing is written to disk, so the sync is one call:

```python
import os

from tanium_drata.config import load_drata_config, load_drata_target, load_tanium_config
from tanium_drata.sync import run_sync


def handler(event, context):
    env = os.environ
    return run_sync(load_tanium_config(env), load_drata_config(env), load_drata_target(env))
```

An exception means the run failed and the invocation should be treated as failed.

## What Drata does with the data

* Records land in the connection's resource, keyed by `id` (the Tanium endpoint ID).
* Custom connection data is evaluated only by custom tests you publish and map to controls. It does
  not feed Drata's built-in device compliance, personnel or asset register.
* Drata runs published tests on its own daily schedule and keeps the evidence.
* Each sync is a full snapshot: a device that disappears from Tanium disappears from the dataset
  at the next sync.
* Re-uploading an unchanged record does not move its "last updated" date.

## Record fields a tester can target

Nested and array fields need the Advanced editor. `null` means Tanium supplied no value.

| Field | Type |
| --- | --- |
| `id`, `name` | text |
| `serialNumber`, `systemUUID`, `computerID`, `domainName` | text or null |
| `manufacturer`, `model`, `chassisType`, `isVirtual` | text or null (`isVirtual` boolean) |
| `ipAddress` | text or null |
| `macAddresses` | list of text or null |
| `eidFirstSeen`, `eidLastSeen` | ISO date text or null |
| `lastLoggedInUser`, `primaryUser.name`, `primaryUser.email` | text or null |
| `os.name`, `os.platform`, `os.generation` | text or null |
| `isEncrypted` | boolean or null |
| `diskEncryptionStatus`, `firewallStatus`, `screenSaverActive` | list of text or null |
| `screenLockTimeout`, `osAutoUpdate`, `antivirusRegistered` | list of text or null |
| `sentinel.windowsDefender.installed`, `.antivirusEnabled`, `.antiSpywareEnabled`, `.healthy` | text or null |
| `sentinel.windowsDefender.antivirusSignatureUpdateAge`, `.clientVersion`, `.processEnabled`, `.quickScanAge` | text or null |

## Development

```bash
python3.11 -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
pytest
ruff check . && ruff format --check .
mypy
```

Tests are offline and fixture-driven. Fixtures use fake data only.
