# tanium-drata

Pulls endpoint inventory and posture from Tanium and pushes it into a Drata **custom connection**
as a full snapshot, on a schedule you control (cron or serverless).

Each run: pull every endpoint from the Tanium Gateway (GraphQL), map each one to a device record,
check every record against the connection's JSON schema, upload the records to a Drata upload
session, and complete the session only if every record was accepted. Any failure cancels the
session and exits non-zero, leaving the live Drata data untouched.

Optional modules add software inventory, Tanium Comply findings, vulnerability findings and Tanium
Patch status to each record, as evidence for CIS Controls v8.1 (see "CIS Controls v8.1 evidence").

Nothing in this tool creates or changes a connection, schema, API key or test in Drata. Those are
manual steps below.

## Set up (manual, in order)

Steps 1 to 7 must be finished before the sync is scheduled. Steps 9 and 10 happen after the first
real data is loaded.

1. **Confirm the Drata plan.** Custom Connections and Tests need the Advanced or Enterprise plan.
   Without it, Drata answers HTTP 402. Ask your Drata account manager.
2. **Prepare Tanium.** Create an API token (Console: Administration > Permissions > API Tokens)
   for a service user whose persona has the Gateway User role, the computer groups to report
   (Tanium only returns endpoints in the persona's groups) and read access to the content sets that
   hold the sensors below. Tokens expire (7 days by default), so set an expiry that suits your
   schedule and rotate it. Each sensor must be registered in Tanium Data Service (Interact >
   Settings > Registration and Collection) or it returns no data.
3. **Check the Tanium side first.** Set `TANIUM_URL` and `TANIUM_API_TOKEN` (see Configuration) and
   run `tanium-drata probe`, then `tanium-drata sync --dry-run`. Neither needs Drata setup. The
   probe prints the real field names, values, date formats, Patch sensor output and response sizes
   on your tenant; the dry run prints the real records. Fix sensor names, finding field names and
   modules, use `TANIUM_SKIP_FIELDS` if the tenant rejects a field, and note any mapping error now,
   because the schema cannot be changed through Drata's API once the connection exists.
4. **Create the connection.** In Drata: Connections > Create connection. Enter a name,
   description and workspace. Paste the contents of `schema/device.schema.json` as the JSON
   schema, choose Validate, and set the display name field to `name`. Create it signed in as a real
   admin, not a throwaway account: the creator owns the generated evidence file. Nullable fields
   use type unions such as `["string", "null"]`. Drata documents these as valid draft-07, but how
   its test builder displays them is unconfirmed; if the wizard rejects the schema, stop and
   report which field it names.
5. **Create the API key.** In the wizard choose "Create an API key" (it carries the data scopes:
   Create Data, Create and Update Data, Delete Data). The sync also reads the connection, records
   and sessions, so confirm the key has "Custom Connections Management: List Custom Connections".
   The key is shown once; store it in your secrets manager.
6. **Record the connection ID** from the connection's page in Drata, and choose your region host
   (`DRATA_BASE_URL`). Put both, plus `DRATA_API_KEY`, in the environment.
7. **Read the resource ID and schema hash.** Run `tanium-drata bootstrap`. It only reads: the
   connection, plus each resource's record count and unfinished sessions, which also confirms the
   API key can list them. Copy `resources[].id` into `DRATA_RESOURCE_ID` and that resource's
   `schemaSha256` into `DRATA_EXPECTED_SCHEMA_HASH`.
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
| `TANIUM_URL` | sync, dry-run, probe | Gateway origin, https, no path. Tanium Cloud uses the `-api` host. |
| `TANIUM_API_TOKEN` | sync, dry-run, probe | Tanium API token, sent in the `session` header. |
| `TANIUM_PAGE_SIZE` | optional | Endpoints per page, 1 to 5000, default 100. |
| `TANIUM_SENSOR_*` | optional | Sensor name behind each posture field (see below). |
| `TANIUM_SKIP_FIELDS` | optional | Comma list of `isEncrypted`, `primaryUser`, `sentinel` to leave out of the Tanium query if your tenant rejects them. They publish as `null`. |
| `TANIUM_ALLOW_EMPTY_FIELDS` | optional | Comma list of fields that may have no data on every endpoint (see below). |
| `TANIUM_MODULES` | optional | Comma list of `software`, `comply`, `vulnerabilities`, `patch`. Default none. |
| `TANIUM_SOFTWARE_PAGE_SIZE`, `TANIUM_COMPLY_PAGE_SIZE` | optional | Endpoints per page for those passes, 1 to 5000, defaults 50 and 25. |
| `TANIUM_SENSOR_PATCH_COUNT`, `_AGED`, `_COMPLIANCE` | optional | Patch sensor names, used with the `patch` module. |
| `TANIUM_FINDING_FIELDS` | optional | JSON object renaming Comply and CVE finding fields, or setting an optional one to `null` to leave it out. |
| `TANIUM_COMPLY_FAIL_STATE`, `TANIUM_COMPLY_ERROR_CATEGORY` | optional | Values that count as a failure and as an error, default `fail` and `Error`. |
| `TANIUM_SOFTWARE_GROUPS_FILE`, `TANIUM_RULE_GROUPS_FILE` | optional | JSON files of match groups (see below). |
| `DRATA_BASE_URL` | optional | Region host, no path. Default `https://public-api.drata.com`. |
| `DRATA_API_KEY` | sync, bootstrap | Drata API key. |
| `DRATA_CONNECTION_ID` | sync, bootstrap | Numeric connection ID. |
| `DRATA_RESOURCE_ID` | sync | Numeric resource ID from `bootstrap`. |
| `DRATA_EXPECTED_SCHEMA_HASH` | sync | Schema hash from `bootstrap`. |

Posture sources. Tanium has no standard sensor for the screen-lock timeout or the OS auto-update
setting, so `screenLockTimeout` and `osAutoUpdate` are `null` until you set
`TANIUM_SENSOR_SCREEN_LOCK_TIMEOUT` or `TANIUM_SENSOR_AUTO_UPDATE` to a sensor your Tanium admin
provides. A sensor variable set to an empty value turns that sensor off. Antivirus data covers
Windows only, and no standard Linux disk-encryption sensor is documented. Any value Tanium cannot
supply is published as `null` and logged once per run with a count. Nothing is guessed. Tanium's
own "no result" and `TSE-Error` text becomes `null`; every other value is kept exactly as Tanium
returns it, and the Windows Defender block is present with `null` fields on other platforms.

Empty-data guard. A real sync stops if a sensor field you configured, an enabled module's main
fields, or `isEncrypted`, `primaryUser` or `sentinel` (unless skipped), has no data on every endpoint (for the software count, zero applications everywhere counts as no data): a wrong or unlicensed
sensor, or one not registered in Tanium Data Service, would otherwise replace good evidence with
empty values. List the field in `TANIUM_ALLOW_EMPTY_FIELDS` once you confirm that is expected, for
example `antivirusRegistered` and `sentinel` on a fleet without Windows.

## CIS Controls v8.1 evidence (optional modules)

Off by default. Tanium holds the raw data, this tool moves and summarizes it, and Drata tests judge
it. Nothing here decides pass or fail, so every threshold (scan age, remediation days, tolerances)
lives in a Drata test and can change without a code change. A disabled module leaves its fields
`null`. The software module has its own pull from Tanium, `comply` and `vulnerabilities` share one,
and `patch` reads the Patch sensors in the inventory pull.

| Module | Needs | Adds to each record |
| --- | --- | --- |
| `software` | Tanium Core inventory | installed software and its count; optional match groups |
| `comply` | Tanium Comply | standards and profiles, last scan, finding, failure and error counts, failed rule IDs, state and category distributions; optional rule groups |
| `vulnerabilities` | Tanium Comply | last scan, finding count, counts and distribution by severity, oldest first-found date by severity, critical and high findings with their dates |
| `patch` | Tanium Patch | raw Patch sensor values, plus a parsed applicable count and aged flag |

Pulls run one after another, never in parallel. The inventory pass uses `TANIUM_PAGE_SIZE`; the
software and Comply passes use smaller pages because their responses are large. If Tanium answers
"response too large", that pass restarts from its first page with half the page size, down to
one endpoint per page, and then fails naming the pass.

What is summarized, and how:

* Lists are sorted and counts are exact, so an unchanged endpoint produces an identical record.
* Dates are passed through in Tanium's own text. "Latest" and "oldest" are chosen by parsed ISO
  date; a value that is not an ISO date stops the run and shows the value, because the age basis
  must never be guessed.
* Counts are finding rows, not distinct items: the same CVE on two packages counts twice, and the
  ID lists are distinct. Severity is matched case-insensitively, ignoring surrounding spaces, to
  critical, high, medium and low; anything else is counted in `vulnOtherCount`. Oldest first-found
  uses the `cveFirstFound` field (default `absoluteFirstFoundDate`).
* The record also carries the raw distributions (`complyStateCounts`, `complyCategoryCounts`,
  `vulnSeverityCounts`: each distinct value and how many rows have it), so a wrong vocabulary is
  visible in the evidence. `complyFailCount` counts findings whose state equals
  `TANIUM_COMPLY_FAIL_STATE`; `complyErrorCount` counts findings whose category equals
  `TANIUM_COMPLY_ERROR_CATEGORY`. A run warns when no finding has the configured fail state, or
  when severities fall into `vulnOtherCount`, and lists the values it saw.
* No Comply findings at all for an endpoint means no evidence: its Comply fields are `null`, not
  zero, so an endpoint that was never scanned cannot pass a "zero failures" test. Zero CVE rows is
  different: a clean endpoint gets zero counts and `vulnLastScan` stays `null`, because scan time is
  read from the rows. If your Comply exposes an endpoint-level scan time, name its field with
  `endpointComplianceScan` or `endpointVulnerabilityScan` in `TANIUM_FINDING_FIELDS` (the probe's
  introspection lists the candidates) and it is used as well.
* A vulnerability row without a first-found date, or with the zero time `0001-01-01`, makes the
  oldest date for its severity `null` rather than understate the age; `vulnCriticalHighFindings`
  lists each critical and high finding with its date (`null` if unknown).
* An endpoint a pull does not return gets `null` and is logged once.
* Match groups turn long lists into short evidence. Point `TANIUM_SOFTWARE_GROUPS_FILE` or
  `TANIUM_RULE_GROUPS_FILE` at JSON such as `{"unauthorized": ["^torrent", "p2p"]}`: each group is
  a list of case-insensitive regular expressions. Software patterns are searched in the text
  `name version`; rule patterns in the IDs of failed rules. The record carries each group's name,
  how many items matched (`count`), how many items the group's patterns applied to (`evaluated`,
  so a rule that was never evaluated is distinguishable from one that passed) and the matched
  items; no list ships with this tool.
* Comply and CVE field names come from Tanium documentation and are unconfirmed on a live tenant.
  Run `probe` to see the real ones, rename them in `TANIUM_FINDING_FIELDS`, or set an optional one
  (`standard`, `standardVersion`, `profile`, `category`, the date fields, `cveId`) to `null` to
  leave it out; its dependent field then becomes `null`, not zero. `state`, `ruleId` and
  `severity` cannot be left out.

Evidence areas and the CIS Controls v8.1 safeguards they typically support, with the fields a test
would target (confirm the mapping against your own crosswalk):

| Evidence area | Safeguards | Fields |
| --- | --- | --- |
| Asset inventory | 1.1, 3.2 | `serialNumber`, `primaryUser.email`, `eidLastSeen` |
| Software inventory | 2.4 | `installedSoftware`, `installedSoftwareCount` |
| Unauthorized software (detection) | 2.2, 2.3, 2.5 | `softwareGroups` |
| Secure configuration baseline | 4.1, 4.2, 16.7, 16.10 | `complyStandards`, `complyLastScan`, `complyFindingCount`, `complyFailCount`, `complyErrorCount` |
| Default accounts, command-line audit logging | 4.7, 8.8 | `complyRuleGroups`, `complyFailedRuleIds` |
| Vulnerability scanning | 7.5 | `vulnLastScan` |
| Vulnerability remediation | 7.7, 16.2 | `vuln*Count`, `vuln*OldestFirstFound`, `vulnCriticalHighFindings`, `vulnSeverityCounts` |
| Patching | 7.3, 7.4, 12.1 | `patchApplicableCount`, `patchHasAged`, `patchApplicablePatchCount`, `patchHasAgedApplicablePatches` |
| Endpoint posture | 13.5 | the fields above |

Limits: this is evidence, not enforcement. Software restriction (2.5) and the access decision in
13.5 need a tool that enforces; the data here shows state only.

## Usage

```bash
pip install -e .
tanium-drata bootstrap            # read-only: connection, resource IDs, schema hash, record counts
tanium-drata probe                # read-only: sample Tanium, print real fields, values and sizes
tanium-drata sync --dry-run       # print the payload, send nothing to Drata
tanium-drata sync                 # full snapshot (also the default command)
python -m tanium_drata sync       # same, without the console script
```

`sync` options: `--dry-run`, `--accept-shrink`, `--schema PATH` (dry-run only), `-v` (debug log).
`probe` takes `--sample N` (endpoints per pass, default 25, at most 200); it queries every module
whether or not `TANIUM_MODULES` lists it, and prints counts, field names, distinct values and date
samples, never endpoint names, users or addresses.
The dry run validates against `schema/device.schema.json` in the checkout; install with `-e` and
run it from there, or pass `--schema`. A real sync validates against the schema deployed in Drata
instead.

Exit codes: `0` success, `1` failure, `2` configuration or usage error. Logs go to stderr, the
payload and `bootstrap` report go to stdout.

Safety rules the sync enforces:

* The deployed schema hash must equal `DRATA_EXPECTED_SCHEMA_HASH`, and every record must pass the
  deployed schema. A mismatch fails the run; payloads are never edited to fit.
* The whole inventory must be pulled first. An empty pull is always refused. A pull more than 10%
  smaller than the records already in Drata is refused unless you pass `--accept-shrink`.
* Every record in every batch is checked for acceptance by Drata (a 2xx status alone is not
  trusted), and the staged count must equal the pulled count.
* Every batch is built and size-checked before a session is opened, and the empty-data guard above
  applies.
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

## Troubleshooting

| You see | Do this |
| --- | --- |
| `Tanium rejected the API token (HTTP 401)` | Check the token, its expiry and its trusted IP addresses. |
| `Tanium denied access (HTTP 403)` | Give the persona the Gateway User role and Token - Use. |
| `body that is not JSON` from Tanium | `TANIUM_URL` is the console host; use the `-api` host. |
| `Tanium returned no endpoints` | Assign computer groups to the token's persona. |
| `sensor(s) [...] rejected` | The named sensor does not exist on the tenant; fix `TANIUM_SENSOR_*`. |
| `Cannot query field` | Set `TANIUM_SKIP_FIELDS` to the groups the tenant does not expose. |
| `expected true or false` or `expected text` | A field has a type the mapper does not know; report it, or skip the group. |
| `no data for ... on all N endpoints` | Check the sensor name, licence and Data Service registration, or acknowledge in `TANIUM_ALLOW_EMPTY_FIELDS`. |
| `no finding has state '...'` | `TANIUM_COMPLY_FAIL_STATE` does not match any state Tanium returned; the warning lists the states seen. |
| `severities counted as other` | Tanium uses severity names other than critical, high, medium, low; the warning lists them. |
| `unrecognized date` | A finding date is not ISO text; run `probe` to see the format. |
| `response too large ... retried down to page size 1` | One endpoint's data exceeds Tanium's limit; leave that module out. |
| `Cannot query field` on the findings pass | Rename the field in `TANIUM_FINDING_FIELDS`, or set an optional one to `null`. |
| `also returned column(s)` | The sensor has several columns; only one named like the sensor is read. Report the layout. |
| `deployed schema hash ... differs` | A human reviews the schema change in Drata, then updates `DRATA_EXPECTED_SCHEMA_HASH`. |
| `HTTP 402`, `403`, `404` from Drata | Plan lacks Custom Connections; key lacks a permission; wrong connection or resource ID. |
| `list response has no ...` | Drata's list response differs from the shape assumed below; report the keys shown. |
| `canceled after a failed completion` | Check the connection's data in Drata before rerunning. |

## Assumptions to confirm on the first live run

These were built from public documentation only. Each lives in one named place and fails loudly if
wrong, before any write unless noted.

* Drata list responses use `data` (items with `sessionId`) and a top-level `totalCount`
  (`bootstrap` probes both read-only). A batch upload returns one result per record, and a
  completion returns `status` `ACTIVE` (checked only if present). The upload and completion shapes
  can only be confirmed by a real sync.
* Tanium: the `session` header carries the token, sensor values come back as lists of text, a
  single-column sensor names its column like the sensor, and `isEncrypted`, `isVirtual`,
  `macAddresses`, `manufacturer`, `model` and the `eid` dates have the types listed below.
* Nullable type unions are accepted by Drata's schema wizard and test builder.
* The Comply and CVE finding field names and their values (`state`, `category`, severity names,
  date formats, which timestamp is the vulnerability's age) and the Patch sensors' columns and
  values. `probe` shows them; wrong names fail loudly before anything is written.

## What Drata does with the data

* Records land in the connection's resource, keyed by `id` (the Tanium endpoint ID).
* Custom connection data is evaluated only by custom tests you publish and map to controls. It does
  not feed Drata's built-in device compliance, personnel or asset register.
* Drata runs published tests on its own daily schedule and keeps the evidence.
* Each sync is a full snapshot: a device that disappears from Tanium disappears from the dataset
  at the next sync.
* Re-uploading an unchanged record does not move its "last updated" date.

## Record fields a tester can target

Nested and array fields need the Advanced editor. `null` means Tanium supplied no value. Types
marked * come from Tanium documentation and are unconfirmed on a live tenant; the dry run shows
the real values.

| Field | Type |
| --- | --- |
| `id`, `name` | text |
| `serialNumber`, `systemUUID`, `computerID`, `domainName` | text or null |
| `manufacturer`*, `model`*, `chassisType`, `isVirtual`* | text or null (`isVirtual` boolean) |
| `ipAddress` | text or null |
| `macAddresses`* | list of text or null |
| `eidFirstSeen`*, `eidLastSeen`* | date text or null |
| `lastLoggedInUser`, `primaryUser.name`, `primaryUser.email` | text or null |
| `os.name`, `os.platform`, `os.generation` | text or null |
| `isEncrypted`* | boolean or null |
| `diskEncryptionStatus`, `firewallStatus`, `screenSaverActive` | list of text or null |
| `screenLockTimeout`, `osAutoUpdate`, `antivirusRegistered` | list of text or null |
| `installedSoftware` (`name`, `version`), `softwareGroups` (`group`, `count`, `evaluated`, `items`) | list of objects or null |
| `installedSoftwareCount`, `complyFindingCount`, `vulnFindingCount` | number or null |
| `complyStandards` (`standard`, `standardVersion`, `profile`) | list of objects or null |
| `complyRuleGroups` (`group`, `count`, `evaluated`, `items`) | list of objects or null |
| `complyStateCounts`, `complyCategoryCounts`, `vulnSeverityCounts` (`value`, `count`) | list of objects or null |
| `vulnCriticalHighFindings` (`cveId`, `severity`, `firstFound`) | list of objects or null |
| `complyLastScan`, `vulnLastScan` | date text or null |
| `complyFailCount`, `complyErrorCount` | number or null |
| `complyFailedRuleIds` | list of text or null |
| `vulnCriticalCount`, `vulnHighCount`, `vulnMediumCount`, `vulnLowCount`, `vulnOtherCount` | number or null |
| `vulnOldestCriticalFirstFound`, `vulnOldestHighFirstFound`, `vulnOldestMediumFirstFound`, `vulnOldestLowFirstFound` | date text or null |
| `patchApplicablePatchCount`, `patchHasAgedApplicablePatches`, `patchListCompliance` | list of text or null |
| `patchApplicableCount` | number or null |
| `patchHasAged` | boolean or null |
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
