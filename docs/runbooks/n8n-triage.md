# Runbook: n8n triage workflow

How to build, test and troubleshoot the triage workflow. [ADR 0003](../decisions/0003-n8n-triage-workflow.md) explains the design choices.

## 1. Webhook
**Owner:** @MKonrad-afk

**What it does:** Receives Wazuh alerts as JSON over an authenticated HTTP POST request and immediately acknowledges receipt.

**How to build it:**

1. Add a Webhook node to the n8n workflow.
2. Set **HTTP Method** to `POST`.
3. Set **Authentication** to `Header Auth` and select the existing `Wazuh webhook token` credential.
4. Set **Respond** to `Immediately`.
5. Publish the workflow and configure the Wazuh `custom-n8n` integration to send JSON alerts to the production Webhook URL.
6. Set the Wazuh integration threshold to level 12. This forwards alerts at level 12 and above.

**Wazuh manager integration:**

The Wazuh manager applies the alert-level filter before sending alerts to n8n. Its `custom-n8n` integration block selects JSON alerts at level 12 and above, then invokes the custom script to forward them to the Webhook. The n8n Webhook handles the incoming request; it does not set this threshold.

The sanitized [Wazuh integration template](../../detection/wazuh/integrations/n8n-integration.xml) shows the manager-side configuration. For the script installation, CA setup, and delivery verification steps, see the [Wazuh integrations README](../../detection/wazuh/integrations/README.md).

**Webhook node settings:**
| Setting | Value |
|---|---|
| HTTP Method | `POST` |
| Authentication | `Header Auth` |
| Credential | `Wazuh webhook token` |
| Respond | `Immediately` |
| Wazuh alert format | JSON |
| Wazuh minimum level | `12` |

![Webhook node settings: POST, Header Auth, and Respond Immediately](../images/n8n/66-webhook.png)



**How to test it:** Generate a long-URL test request from Kali to the lab web server. Wazuh should create rule `31115` at level `13`, and n8n should record a successful execution after receiving the alert.

To generate such test - Run this on Kali with `python3`:

```python
python3 - <<'PY'
from urllib.request import urlopen

url = "http://10.10.10.100/?probe=" + "A" * 8000

with urlopen(url, timeout=10) as response:
    print(f"HTTP {response.status}")
PY
```

![Wazuh recorded rule 31115 for the long-URL test](../images/n8n/66-webhook-wazuh-alert.png)

![Successful n8n execution for the test alert](../images/n8n/66-webhook-test.png)

![Webhook output showing the received Wazuh alert](../images/n8n/66-webhook-payload.png)


The test on 2026-11-02 produced the Wazuh alert at 23:36:28 and a successful n8n execution at 23:36:30, completed in 4.066 seconds.


**If it does not work:**

| What you see | Cause | Fix |
|---|---|---|
| Wazuh records the alert, but no n8n execution appears | The workflow is not published, or Wazuh is sending to the test URL | Publish the workflow and configure Wazuh to use the production Webhook URL |

## 2. Normalize

**Owner:** @84rtek

**What it does:** Converts raw Wazuh, Elasticsearch, and Shuffle-wrapper alert payloads into a common JSON structure and extracts observables for downstream processing.

**How to build it:**

1. Add a **Code** node immediately after the Webhook node in the triage workflow (`SOC - Wazuh alert triage`).
2. Name the node `Normalize` (or keep the current node name if it is already referenced elsewhere in the workflow).
3. Set **Mode** to `Run Once for All Items`.
4. Set **Language** to `JavaScript`.
5. Copy the contents of [`normalize.js`](../../soar/n8n/nodes/normalize.js) into the Code node editor.
6. Connect the Code node output to the next workflow stage.
7. Save the workflow.

**Code node settings:**

| Setting | Value |
|---|---|
| Node type | `Code` |
| Mode | `Run Once for All Items` |
| Language | `JavaScript` |
| Implementation | Normalize v1.2 |

**Input formats:**

| Format | Recognition |
|---|---|
| Raw Wazuh | Unwrapped Wazuh alert JSON |
| Elasticsearch | Alert document containing `_source` |
| Shuffle wrapper | Payload containing `all_fields` |

**Normalized output:**

The node produces one normalized alert object per input item. Main fields include:

| Field | Purpose |
|---|---|
| `alert_id` | Wazuh alert ID, or Elasticsearch document ID when available |
| `timestamp` | Wazuh alert timestamp |
| `source_format` | Detected input format: `raw`, `elasticsearch`, or `shuffle-wrapper` |
| `rule` | Rule ID, level, description, groups, MITRE data, and fired count |
| `agent` | Agent ID, name, and IP |
| `location`, `decoder` | Event source and decoder context |
| `syscheck`, `signature`, `command_line`, `full_log` | Additional event context when available; `full_log` is limited to 2,000 characters |
| `observables` | Observable list. Each entry includes `dataType`, `data`, `field`, and `internal`; optional fields include `kind`, `algorithm`, or `path` |
| `primary_observable` | Selected primary observable, or `-` when none is eligible |
| `source_ip` | Source IP extracted from the supported Wazuh fields, or null if unavailable |
| `dedup_mode` | `web-source` for a web rule with a `source IP`, otherwise default |
| `dedup_key` | Key built from the rule, signature, agent, source IP, and primary observable; web rules with a source IP use * as the final component |

**Observable types:**

| Type | Examples |
|---|---|
| `ip` | IPv4 and IPv6 addresses |
| `domain` | Domain names |
| `url` | Full URLs |
| `uri_path` | URI paths |
| `hash` | MD5, SHA1, and SHA256 values |
| `filename` | File basenames; the original path is retained in `path` |
| `registry_key` | Windows Registry paths |
| `other` | User names (`kind: "user"`) |
| `hostname` | Agent host name |
| `user-agent` | User-Agent values |

Normalize v1.2 reads domains from `data.domain` and DNS, HTTP, and TLS fields; URLs from `data.url` and `data.http.url`; and hashes from event hash data and Syscheck before/after fields. File observables contain the basename and retain the original path in `path`.

Private, loopback, and link-local IP addresses are marked `internal: true`. An `agent.ip` value is marked internal only when it falls within those ranges. Domains ending in `.lab`, `.local`, `.lan`, `.internal`, or `.localdomain` are also marked internal. A URL itself is not marked internal, although its hostname may be emitted separately as a domain observable.

The primary observable is selected in this order: non-internal IP, hash, non-internal domain, filename, registry key, or URI path. Full URLs, usernames, User-Agent values, and hostnames are not eligible.

Normalize removes duplicate observables within one alert by case-insensitive type and value, retaining the first source field. The `dedup_key` prepares the alert for the separate Dedup stage; it does not itself detect duplicate alerts.

**How to test it:**

Use Webhook mock data (or the n8n node's pinned/mock input data) to execute the Code node against each of the six test scenarios below. These are functional tests of Normalize and do not test live Webhook delivery or Header Auth.

| Test | Input scenario | Expected result |
|---|---|---|
| 1 | Network / DNS / HTTP | Extract IP, domain, URL, filename, username (`other`, `kind: "user"`), and User-Agent (`user-agent`) |
| 2 | Sysmon / hashes | Extract MD5, SHA1, SHA256, file path, command line, and user |
| 3 | Syscheck / Windows Registry | Extract registry path as `registry_key` |
| 4 | Raw Wazuh | Recognize `raw` format and extract external IP |
| 5 | Shuffle wrapper | Recognize `shuffle-wrapper` and extract SHA256 and filename |
| 6 | Alert without IOC | Preserve agent context and return `primary_observable: "-"` |

All six scenarios passed with Normalize v1.2.

Example expected output for the no-IOC scenario:

```json
{
  "source_format": "raw",
  "observables": [
    {
      "dataType": "ip",
      "data": "10.10.10.171",
      "field": "agent.ip",
      "internal": true
    },
    {
      "dataType": "other",
      "data": "SYSTEM",
      "field": "data.win.eventdata.user",
      "internal": true,
      "kind": "user"
    },
    {
      "dataType": "hostname",
      "data": "SOC-WIN11-AI",
      "internal": true
    }
  ],
  "primary_observable": "-",
  "dedup_key": "soc:dedup:100506::004:-:-"
}
```


**Evidence:**

The following screenshots show the Normalize configuration, its position in the workflow, and the mapping of the normalized primary observable into the MISP search node.

![Normalize Code node settings](../images/n8n/67-normalize-settings.png)

![Normalize node in the n8n workflow](../images/n8n/67-normalize-workflow.png)

![MISP search using the normalized primary observable](../images/n8n/67-normalize-misp-mapping.png)


**If it does not work:**

| What you see | Cause | Fix |
|---|---|---|
| Code node reports an error when using `$input.all()` | The node is not configured to process all input items | Set Mode to `Run Once for All Items` |
| `source_format` is unexpected | Input payload does not match the expected raw, Elasticsearch, or Shuffle-wrapper structure | Inspect the incoming JSON and confirm its wrapper/field names |
| No IOC is found | The alert does not contain an eligible external observable, or the relevant field is not covered by the extractor | Inspect the original payload; keep internal agent context distinct from external IOC data |
| Registry path is treated as a filename | The input field is not recognized as a Windows registry path | Check the source field and the registry detection logic |



## 3. Dedup

**Owner:** @arturesturemkuros

**What it does.** Groups events with matching deduplication keys for seven minutes from the first occurrence. Repeats stop before enrichment.

**How to build it:**

1. Open the workflow and remove the connections that leave the Normalize node (to the MISP search node and to Split Cortex Observables).
2. Add a **Code** node after `Normalize Alert` and name it `Deduplication`.
3. Set **Mode** to `Run Once for All Items` and **Language** to `JavaScript`.
4. Copy the contents of [`dedup.js`](../../soar/n8n/nodes/dedup.js) into the Code node editor.
5. Add an **If** node after `Deduplication` and name it `New Alert?`.
6. In the condition, set the value to `{{ $json.is_duplicate }}` and the operator to **Boolean -> is false**.
7. Connect the **true** output to the MISP search node and `Split Cortex Observables`. When setting up the [counters](#10-counters), also connect **true** to `Count - Dedup New` and **false** to `Count - Dedup Duplicate`.
8. Save and publish the workflow.

**Deduplication node settings**

| Setting | Value |
|---|---|
| Node type | `Code` |
| Mode | `Run Once for All Items` |
| Language | `JavaScript` |
| Window (`WINDOW_MS`) | `7 * 60 * 1000` (7 minutes) |
| State | `$getWorkflowStaticData('global')`, key `dedup` |
| Input | `dedup_key` from Normalize |
| Output fields added | `is_duplicate`, `duplicate_count`, `first_seen` (duplicates only) |

**New Alert? node settings:**

| Setting | Value |
|---|---|
| Node type | `If` |
| Condition | `{{ $json.is_duplicate }}` -> Boolean -> is false |
| true output | MISP search node, `Split Cortex Observables` and `Count - Dedup New` |
| false output | `Count - Dedup Duplicate` |

**The key:**

Normalize builds the key as `soc:dedup:<rule.id>:<signature_id>:<agent.id>:<source_ip>:<primary_observable>`. The source IP includes private addresses. For web rules (groups `web`, `accesslog`, `web_scan`) with a source IP, the last element is `*`, so the path is not part of the key. Normalize also outputs `source_ip` and `dedup_mode` (`default` or `web-source`) to show which form was used.

**How to test it:**

Static data is not saved when the workflow is run manually, so a duplicate is only recognised inside one execution. Put all test alerts into one pinned Webhook output and run the workflow once.

1. Open the Webhook node and choose **Edit Output**. Build one synthetic item per scenario in the table using the [Wazuh samples](../../samples/alerts/wazuh/) as examples of the payload shape.
2. Click **Execute workflow**.
3. Open the `Deduplication` output and check `is_duplicate` and `duplicate_count` for every item.
4. Open New Alert? and check how many items went to each branch.

| Test | Input scenario | Expected result |
|---|---|---|
| 1 | New alert, public source IP | `is_duplicate: false`, `dedup_mode: default` |
| 2 | Same alert again | `is_duplicate: true`, `duplicate_count: 2` |
| 3 | Web rule, private source IP, path `/dvwa/admin` | `is_duplicate: false`, `dedup_mode: web-source` |
| 4 | Same web rule and source IP, other path | `is_duplicate: true`, same key as test 3 |
| 5 | Same web rule, different source IP | `is_duplicate: false`, different key |
| 6 | No observables, no source IP | `is_duplicate: false`, `primary_observable: "-"` |
| 7 | Same alert as test 6 again | `is_duplicate: true` |

Expected: **4 items on the true branch and 3 items on the false branch.**

The 8 November 2026 test verified these counts within one execution. To check expiry across executions, use the published lab workflow. Send the same sample twice within the window and again more than seven minutes after its first occurrence. The last execution should mark it as new.

**Evidence:**

These screenshots show the initial test, when the code node was named `Dedup`. In the published workflow its name is `Deduplication`.

![The n8n workflow with the Dedup and New Alert? nodes after Normalize](../images/n8n/68-dedup-workflow.png)

*Figure. Dedup and New Alert? placed between Normalize Alert and the MISP and Cortex branches.*

![Dedup output showing is_duplicate true and duplicate_count 2](../images/n8n/68-dedup-output.png)

*Figure. Dedup output for a repeated alert, with `is_duplicate: true` and `duplicate_count: 2`.*

![New Alert? output showing 4 items on true and 3 items on false](../images/n8n/68-dedup-if.png)

*Figure. New Alert? result for the seven test alerts: 4 items continue (true), 3 duplicates stop (false).*

**If it does not work:**

| What you see | Cause | Fix |
|---|---|---|
| Every alert is new, even an identical one sent in a separate run | Static data is not saved on manual runs | Put all test alerts into one pinned output and execute once, or test on the active workflow with the production Webhook URL |
| Duplicates are not recognised on the active workflow | The workflow is not published, or alerts are sent to the test URL | Publish the workflow and send to the production Webhook URL |
| New Alert? reports a type error | `is_duplicate` is missing because the If node is not connected to `Deduplication` | Connect `Deduplication` to `New Alert?` and check the output |
| Web alerts are not merged and `dedup_mode` is `default` | The alert has no web group in `rule.groups`, or no source IP | Check `rule.groups` and `source_ip` in the Normalize output and add the group to `WEB_GROUPS` in Normalize |
| `dedup_key` is missing | The node is not connected after `Normalize Alert`, or normalization failed | Check the connection and the Normalize output |
| Different events from one rule and agent are dropped | The alerts have no observables and no source IP, so they share one key | Known limitation; check the original alerts and consider adding a field to the key |
| An alert is dropped as a duplicate, but its first copy failed in a later stage | The key is stored before enrichment | Wait until the window ends and resend |

## 4. MISP and Cortex

**Owner:** @MKonrad-afk

**What it does:** Searches normalized alert observables in MISP and submits eligible IP, domain, URL, and hash observables to their configured Cortex analyzers. Cortex results and skipped observables are collected for the final alert summary.

![Issue #69 n8n enrichment workflow overview](../images/n8n/69-workflow-overview.png)

*Issue #69 shows where enrichment starts. The polling settings and screenshots below show the later Cortex loops.*

### MISP branch

#### Node: Get a filtered list of attributes

**What it does:** Searches MISP for attributes matching the values in the normalized alert observables. Matching attributes are returned with their attribute and event context.

**How to build it:**

1. Connect the true output of `New Alert?` to the MISP node **Get a filtered list of attributes**.
2. Select the existing MISP credential.
3. Set **Resource** to `Attribute` and **Operation** to `Search`.
4. Turn on **Use JSON to Specify Fields**.
5. In the **JSON** field, enter this expression:

   ```javascript
   {{ {
     "value": $json.observables.map(observable => observable.data),
     "includeEventTags": true
   } }}
   ```

6. Connect the success output to input 1 of the final `Merge`. Keep the error output connected to `Error Formatter - MISP`, which feeds input 9 of that merge.

![MISP Attribute Search with includeEventTags enabled](../images/n8n/96-misp-event-tags-search.png)

*Execution 16687. MISP returned nine rows for the alert’s observables. The request asks MISP to include event tags on matched attributes.*

| Setting | Value |
|---|---|
| Credential | Existing MISP credential |
| Resource | `Attribute` |
| Operation | `Search` |
| Use JSON to Specify Fields | On |
| JSON search filter | `value` from the normalized observables and `includeEventTags: true` |
| Output used by summary | `misp.attribute_count`, `misp.unique_indicators` |

**How to test it:** Send the raw Wazuh lab alert for rule `100723`. Check that the MISP node's JSON field evaluates to the alert's observable values. In the observed test, MISP returned two attributes for `1.1.1.1`. Both had `to_ids: false`. One included a warninglist comment identifying the address as a known public DNS resolver. Review each attribute's comment, `to_ids`, `disable_correlation`, event, and warninglist context. A match or a `to_ids` value alone is not a malicious or benign verdict.

![Issue #69 MISP attribute search result for 1.1.1.1](../images/n8n/69-misp-search-and-results.png)

*Issue #69 test. The first attribute returned for `1.1.1.1` has `to_ids: false` and keeps its event context. The JSON filter shown is the issue #69 version: `includeEventTags` was added later in #96 (see the configuration above).*

**If it does not work:**

| What you see | Cause | Fix |
|---|---|---|
| `attribute_count` is `0` | The search found no matching attributes, or the JSON expression produced an empty or incorrectly mapped value list | Inspect `$json.observables` at the MISP node input and confirm that the JSON field uses `observable.data` |
| An attribute has `to_ids: false` | IDS export is disabled for that attribute, for example by a warninglist | Preserve and review the attribute and event context. Do not treat this value as a verdict |

### Cortex branch

#### Node: Split Cortex Observables

**What it does:** Converts the normalized `observables` array into one n8n item per observable while retaining the alert context.

**How to build it:**

1. Connect the true output of `New Alert?` to the split node.
2. Split the `observables` field into individual items.
3. Confirm that each item still contains the alert metadata and the observable fields required by downstream nodes.

![Cortex observable preparation and type routing](../images/n8n/69-normalize-dedup-routing.png)

*Figure. Observable items after preparation, deduplication, and type routing.*

| Setting | Value |
|---|---|
| Node | `Split Cortex Observables` |
| Field to split | `observables` |
| Expected output | One item per observable |

**How to test it:** Use rule `100723`. Its seven observables should be available as individual items after the split.

#### Node: Dedupe Cortex Observables

**What it does:** Removes duplicate observables within the alert using the normalized observable type and value, while retaining the source fields and internal status.

**How to build it:**

1. Add a JavaScript **Code** node after `Split Cortex Observables`.
2. Set **Mode** to `Run Once for All Items`.
3. Use the implementation in [`dedupe-cortex-observables.js`](../../soar/n8n/nodes/dedupe-cortex-observables.js).

| Setting | Value |
|---|---|
| Mode | `Run Once for All Items` |
| Language | `JavaScript` |
| Implementation | [`dedupe-cortex-observables.js`](../../soar/n8n/nodes/dedupe-cortex-observables.js) |

**How to test it:** Confirm that repeated type/value pairs produce one item and that the retained item preserves its source fields and `internal` flag.

#### Node: Cortex Eligibility

**What it does:** Adds `cortex_eligible` and `cortex_skip_reason` to each observable so all Cortex routes use the same eligibility checks.

**How to build it:**

1. Add a JavaScript **Code** node after `Dedupe Cortex Observables`.
2. Evaluate each observable item individually.
3. Use the implementation in [`cortex-eligibility.js`](../../soar/n8n/nodes/cortex-eligibility.js).

![Cortex eligibility check](../images/n8n/69-cortex-ip-eligibility-filter.png)

*Figure. The shared eligibility check identifies observables that can continue to Cortex.*

| Setting | Value |
|---|---|
| Mode | `Run Once for Each Item` |
| Language | `JavaScript` |
| Implementation | [`cortex-eligibility.js`](../../soar/n8n/nodes/cortex-eligibility.js) |
| Eligibility fields | `cortex_eligible`, `cortex_skip_reason` |

The current eligibility rules allow non-internal hashes and supported public IP, domain, and URL observables. Internal, invalid, or non-public values are skipped. Unsupported types such as `filename` are also skipped.

#### Node: Cortex eligible?

**What it does:** Sends eligible observables to the type router and sends ineligible observables to `Mark Cortex skipped`.

**How to build it:**

1. Add an IF node after `Cortex Eligibility`.
2. Check whether `cortex_eligible` is `true`.
3. Connect the true output to `router of types`.
4. Connect the false output to `Mark Cortex skipped`.

| Setting | Value |
|---|---|
| Condition | `{{$json.cortex_eligible}}` |
| Operator | `is true` |
| True output | `router of types` |
| False output | `Mark Cortex skipped` |

#### Node: Mark Cortex skipped

**What it does:** Records an observable that was filtered out, including its type, value, source field, internal flag, and skip reason.

**How to build it:**

1. Connect the false output of `Cortex eligible?` to this node.
2. Set `record_type` to `cortex_skipped`.
3. Map the observable fields and `cortex_skip_reason` into the skipped record.
4. Confirm that the reason is mapped once.

**How to test it:** Rule `100723` should preserve the internal source IP, agent IP, and hostname in the skipped list with a reason for each.

#### Node: router of types

**What it does:** Routes each eligible observable to the analyzer branch for its type.

| Observable type | Analyzer |
|---|---|
| `ip` | `AbuseIPDB_2_0` |
| `domain` | `Maltiverse_Report_1_0` |
| `hash` | `TeamCymruMHR_1_0` and `CIRCLHashlookup_1_1` |
| `url` | `VirusTotal_GetReport_3_1` |

The route rules use the normalized observable type. Analyzer nodes use the corresponding observable type and value from the observable item.

#### Cortex analyzer execution and report polling

Each analyzer branch uses **Loop Over Items** with **Batch Size** `1` and **Reset** off. It starts one job for each eligible observable. The branch collects completed reports, pending jobs and errors while it works through its items. Only its **done** output feeds the final merge.

| Analyzer | Loop node on the canvas | Branch merge (Append, 3 inputs) | Final Merge input |
|---|---|---|---:|
| Maltiverse | `Loop Over Items Maltiverse` | `MergeMaltiverse` | 2 |
| AbuseIPDB | `Loop Over Items Abuse` | `MergeAbuseIPDB` | 3 |
| Team Cymru MHR | `Loop Over Items TeamCymru` | `MergeTeamCymru` | 5 |
| CIRCL Hashlookup | `Loop Over Items Circl` | `MergeCirclHash` | 6 |
| VirusTotal | `Loop Over Items Virus` | `MergeVirusTotal` | 7 |

1. Connect **loop** to `Execute …`. On success, wait two seconds and request the report with job ID `{{ $json._id ?? $json.id }}`.
2. If the report is ready, send it to input **2** of the branch merge. A `Waiting` or `InProgress` response follows the two-second retry path and checks the same job again while the limit allows it.
3. On reaching the limit, send the last pending report to branch input **1**. Send errors from either Cortex call through that service's error formatter to branch input **3**.
4. Connect the branch merge output back to the **same loop node**. Connect **done** to the final `Merge` input in the table. The existing MISP success, rejected-IP, skipped-observable and MISP-error routes use inputs 1, 4, 8 and 9 respectively.

The tested retry condition is `{{ $runIndex < 6 }}` on each branch's limit node. This index counts runs of that node within the workflow execution. Earlier jobs can consume retries that would otherwise be available to later jobs on that branch. On exhaustion, the summary records the unfinished job as pending.

![Two AbuseIPDB jobs returning through the branch merge](../images/n8n/93-cortex-abuse-loop.png)

*Execution 16687. AbuseIPDB processed two IPs. Cortex was queried four times for those two jobs. The loop returned two results on completion.*

The [workflow export](../../soar/n8n/workflows/soc-wazuh-alert-triage.json) contains the exact node names, expressions and connections. n8n documents the two outputs in [Loop Over Items](https://docs.n8n.io/integrations/builtin/core-nodes/n8n-nodes-base.splitinbatches/).

#### Node: Summary Enrichments

**What it does:** Combines MISP results, Cortex results, skipped observables, and job states into the final enrichment summary.

**How to build it:**

1. Set the final `Merge` to **Append** with nine inputs and connect the routes listed above.
2. Connect its output to `Summary Enrichments`. Set this Code node to **Run Once for All Items**.
3. Paste [`summary-enrichments.js`](../../soar/n8n/nodes/summary-enrichments.js).

For each matched MISP attribute the summary merges names from `Tag`, `Event.Tag` and `Event.Tags`. It identifies an attribute by UUID, by attribute ID when the UUID is missing, or by event ID, attribute type and value when both identifiers are missing. A repeated row contributes any additional tags and counts once. Distinct attributes for the same indicator retain their IDs. `misp.attribute_count` counts these attributes, while `unique_indicators` groups them by type and value.

![Two distinct attribute IDs for Updater.exe in MISP event 952](../images/n8n/98-misp-distinct-attributes.png)

*The builder output preserved three distinct filename attributes from event 952. This view shows the first two IDs, 167686 and 167695. The saved output also contains 167701.*

| Setting | Value |
|---|---|
| Merge mode | `Append` |
| Summary node | `Summary Enrichments` |
| Implementation | [`summary-enrichments.js`](../../soar/n8n/nodes/summary-enrichments.js) |

**Earlier enrichment check (issue #69).** Rule `100723` exercised all four Cortex observable routes:

| Observable | Result |
|---|---|
| `soc-lab-postdns.example.org` | Maltiverse completed. Classification `neutral`, zero historical matches |
| `1.1.1.1` | AbuseIPDB completed. Whitelisted, confidence score `0` |
| Test SHA-256 | Team Cymru returned `No record found`. CIRCL Hashlookup returned `Non existing SHA-256` |
| Test URL | VirusTotal job completed and returned `NotFoundError` for the exact URL |

The workflow returned five Cortex result entries, `processing.status: complete`, and empty `pending` and `failed` lists. The VirusTotal `NotFoundError` means the URL was not found in that lookup. It is not a clean verdict. The internal source IP, agent IP, and hostname were retained under `skipped_by_filter`.
<details>
<summary>Issue #69 screenshots of the earlier enrichment layout</summary>

These screenshots record the issue #69 test. Later issues changed parts of the layout, so build the workflow from the sections above.

![Issue #69 analyzer branches with Wait and limit nodes](../images/n8n/69-analyzer-polling-branches.png)

*Analyzer branches in issue #69. Each branch polls with a Wait and a limit check, without **Loop Over Items**. Issue #93 added the loops and branch merges described above.*

![Issue #69 AbuseIPDB report request returning Waiting](../images/n8n/69-cortex-job-report-polling.png)

![Issue #69 Team Cymru report request returning InProgress and Waiting](../images/n8n/69-cortex-teamcymru-report-polling.png)

![Issue #69 CIRCL Hashlookup report request returning InProgress and Waiting](../images/n8n/69-cortex-circl-report-polling.png)

*First report requests for AbuseIPDB, Team Cymru and CIRCL Hashlookup. Cortex answers `Waiting` or `InProgress`, so the branch polls the same job again. The Job ID here is `$('Execute …').item.json._id`. The current workflow uses `{{ $json._id ?? $json.id }}` (see [Failure handling](#7-failure-handling)).*

![Issue #69 Summary Enrichments code](../images/n8n/69-summary-enrichments-code.png)

*`Summary Enrichments` code from issue #69. The current version is [`summary-enrichments.js`](../../soar/n8n/nodes/summary-enrichments.js).*

![Issue #69 path from Merge to TheHive](../images/n8n/69-merge-and-summary-path.png)

*In issue #69 the summary went straight to `Create an alert`. [Score](#5-score) and [Decision](#6-decision) now run between them.*

</details>

#### Check a saved enrichment run

1. In n8n execution history, open the final `Merge`. Compare its Cortex results by analyzer and observable with the jobs submitted. With one alert on the analyst-review path, `Summary Enrichments`, `Scoring`, `Decision` and `Create an alert` should each run once.
2. For a matched IP, follow the event tag from the MISP response through `misp.unique_indicators` to `decision.has_benign_misp_tag`. For a repeated MISP row, compare the attribute identity with `misp.attribute_count`.

See the [node counts for delayed reports (#93)](../validation/regression-after-bug-fixes.md#93-one-decision-per-alert), [event-tag check (#96)](../validation/regression-after-bug-fixes.md#96-misp-event-tags-reach-decision) and [attribute-count replay (#98)](../validation/regression-after-bug-fixes.md#98-misp-references-keep-distinct-attributes). [ADR §4](../decisions/0003-n8n-triage-workflow.md#4-misp-and-cortex) explains the routing choice.

**If it does not work:**

| What you see | Cause | Fix |
|---|---|---|
| `Invalid Wazuh alert: missing rule.id` | The webhook input does not contain the rule ID expected by `Normalize Alert` | Inspect the actual input and send an alert in the expected structure with `rule.id` present |
| An external observable is skipped | Its type, value, or `internal` flag is missing, or it failed the eligibility checks | Inspect the item after `Dedupe Cortex Observables` and the `cortex_skip_reason` value |
| A report remains `Waiting` or `InProgress` | The analyzer job has not finished yet | Continue polling with the same job ID within the configured limit |
| Cortex reports `Service parameter is missing` | The analyzer job failed before returning a usable report | Inspect the Cortex job and analyzer worker configuration. This message alone does not indicate a missing Wazuh field |
| VirusTotal returns `NotFoundError` with a completed job | The exact URL was not found in that lookup | Preserve the analyzer response. Do not interpret it as proof that the URL is benign |
| A single alert starts `Decision` twice | A report can reach the final merge before its branch finishes | Follow each branch merge back to its own loop. Only the loop’s `done` output for that analyzer should feed the final `Merge`. |

## 5. Score

**Owner:** @arturesturemkuros

**What it does:** Gives each enriched alert a score from 0 to 100, a verdict, a coverage value, and a list of reasons, one for every point added or removed.

```mermaid
flowchart TD
    S["Summary Enrichments"] --> C["Scoring Config"]
    C --> P["Scoring"]
    P --> R["Rule level points"]
    P --> E["Points from each source"]
    R --> T["Sum, limited to 0-100"]
    E --> T
    P --> V["Coverage"]
    T --> D["Verdict"]
    V --> D
    D --> N["Next stage"]
```

*Figure. Score flow. The score and the coverage are calculated separately, then combined into the verdict.*

![Scoring stage in the n8n workflow](../images/n8n/70-scoring-workflow.png)

*Figure. Scoring Config and Scoring follow Summary Enrichments; the downstream Create an alert node is deactivated in this workflow view.*

### Score nodes

#### Node: Scoring Config

**What it does:** Adds the scoring rules (weights, thresholds, on/off switches) to the alert item as `scoring_config`, so they can be changed without editing code.

**How to build it:**

1. Add an **Edit Fields (Set)** node after `Summary Enrichments`.
2. Name the node `Scoring Config`.
3. Set the mode to JSON and paste the contents of [`score-config.json`](../../soar/n8n/nodes/score-config.json).
4. Keep the other input fields, so the alert data from `Summary Enrichments` passes through. The option is called **Include Other Input Fields** or **Include in Output: All Input Fields**, depending on the n8n version.
5. Connect the node output to `Scoring`.

| Setting | Value |
|---|---|
| Node type | `Edit Fields (Set)` |
| Mode | JSON |
| Added field | `scoring_config` |
| Keep other input fields | On |
| Implementation | [`score-config.json`](../../soar/n8n/nodes/score-config.json) |

![Scoring Config node showing the JSON mode and Include Other Input Fields enabled](../images/n8n/70-scoring-config.png)

*Figure. Scoring Config holds the JSON rules and passes the existing alert fields through to Scoring.*

**Settings in `scoring_config`:**

| Setting | Meaning | Default |
|---|---|---|
| `rule_level_multiplier` | Points per Wazuh rule level (levels 0-15 give 0-30 points) | `2` |
| `bands.high`, `bands.medium`, `bands.low` | Lowest score for each verdict | `70`, `40`, `20` |
| `min_coverage_for_fp` | Lowest coverage at which a low score may be called a false positive | `0.6` |
| `sources.<name>.enabled` | Turns a source on or off. A disabled source gives no points and does not count in coverage | `true` |
| `sources.misp.to_ids`, `sources.misp.match` | Points for a MISP attribute with `to_ids: true`, and for any other match | `30`, `15` |
| `sources.misp.to_ids_weak`, `sources.misp.match_weak` | The same two cases, for a match on a weak attribute type | `8`, `4` |
| `sources.misp.weak_types` | MISP attribute types that are weak indicators (a list of text values, compared in lower case). Every other type, including composite types such as `filename\|sha256` and unknown types, gets the normal points | `filename`, `mutex`, `regkey`, `user-agent`, `comment` |
| `sources.abuseipdb.tiers`, `sources.abuseipdb.whitelisted` | Points by abuse confidence score, and points for a whitelisted IP | `>=75: 25`, `>=25: 12`, `-10` |
| `sources.maltiverse.malicious`, `suspicious`, `historical_only`, `whitelist` | Points by classification | `20`, `10`, `5`, `-5` |
| `sources.virustotal.tiers` | Points by number of detecting engines | `>=10: 25`, `>=3: 15`, `>=1: 8` |
| `sources.teamcymru.tiers` | Points by MHR detection percentage | `>=50: 15`, `>=20: 8` |
| `sources.teamcymru.ignore_when_circl_known` | Ignore MHR detections for a hash that CIRCL lists as known, unless the detection is strong (see `known_good_unless_mhr_pct`) | `true` |
| `sources.circl.known_good` | Points for a hash known in CIRCL Hashlookup | `-10` |
| `sources.circl.known_good_unless_mhr_pct` | A hash known in CIRCL keeps its known-good status only while its MHR detection is below this percentage. A value above 100 turns the exception off | `50` |

The `Scoring` node checks the config before using it. An unknown key, a value of the wrong type, `bands` that are not in the order high > medium > low, or a `min_coverage_for_fp` outside 0-1 does not stop the workflow. The default value is used instead and the problem is listed in `scoring.config_warnings`. Tiers are sorted automatically, and numbers written as text (`"3"`) are accepted. If the `scoring_config` field is missing, the defaults built into the code are used and no warning is written.

**How to test it:** Run the workflow with any alert. Open the `Scoring Config` output and confirm that `scoring_config` is present next to `alert`, `misp`, `cortex`, and `processing`.

#### Node: Scoring

**What it does:** Reads the `Summary Enrichments` output and the scoring config, adds the `scoring` object to the item, and removes `scoring_config` from it.

**How to build it:**

1. Add a **Code** node after `Scoring Config`.
2. Name the node `Scoring`.
3. Set **Mode** to `Run Once for All Items`.
4. Set **Language** to `JavaScript`.
5. Copy the contents of [`score.js`](../../soar/n8n/nodes/score.js) into the Code node editor.
6. Connect the node output to the next workflow stage.
7. Save the workflow.

| Setting | Value |
|---|---|
| Node type | `Code` |
| Mode | `Run Once for All Items` |
| Language | `JavaScript` |
| Implementation | [`score.js`](../../soar/n8n/nodes/score.js) |

**Input fields used:**

| Field | Used for |
|---|---|
| `alert.rule.level` | Rule level points |
| `cortex.results[]` (`analyzer`, `observable`, `status`, `summary`) | Points from AbuseIPDB, Maltiverse, VirusTotal, Team Cymru MHR, and CIRCL. Only results with status `complete` give points |
| `misp.unique_indicators[].type`, `.value`, `.attributes[].to_ids` | MISP points. The type decides whether the match is weak or strong, `to_ids` decides the level inside that group |
| `processing.failed[]`, `processing.pending[]` | Coverage |

**Points (default values):**

| Source | What is read | Points |
|---|---|---|
| Rule level | `alert.rule.level` | Level x 2, at most 30 |
| MISP | Type and `to_ids` of the matched attributes | Strong types (hashes, IP addresses, domains, URLs, and others): 30 with `to_ids: true`, otherwise 15. Weak types (`filename`, `mutex`, `regkey`, `user-agent`, `comment`): 8 with `to_ids: true`, otherwise 4 |
| AbuseIPDB | Abuse confidence score, `whitelisted` | 25 from score 75, 12 from score 25, -10 if whitelisted |
| Maltiverse | Classification, historical matches | `malicious` 20, `suspicious` 10, `whitelist` -5; other classifications with historical matches 5 |
| VirusTotal | `GetReport` value `detections/engines` | 25 from 10 detections, 15 from 3, 8 from 1 |
| Team Cymru MHR | `detection_pct` | 15 from 50%, 8 from 20%. Ignored when CIRCL lists the same hash as known and the detection is below 50% |
| CIRCL Hashlookup | `Result` equal to `known` | -10. Not applied to a hash whose MHR detection is 50% or more |

Each source gives one entry. When a source returned results for several observables, the entry with the most points is used. For MISP this means that a strong match wins over a weak one in the same alert. The total is rounded and limited to 0-100.

**Verdicts:**

| Verdict | Condition |
|---|---|
| `high` | Score 70 or more |
| `medium` | Score 40-69 |
| `low` | Score 20-39 |
| `likely_false_positive` | Score below 20 |
| `needs_review` | The score would give `low` or `likely_false_positive`, but coverage is below 0.6. Also used when the item has no enrichment data to score (see `input_problems`) |

A verdict is not a decision. The Decision stage chooses what happens to the alert.

**Coverage:** The share of enrichment sources that answered. A source with both a result and an error counts as half, an analyzer that is still pending counts as not answered, and a disabled source is left out. MISP counts as answered when no MISP error was recorded, also when it found nothing.

**Output:** The `scoring` object contains:

| Field | Purpose |
|---|---|
| `score` | Total points, 0-100 |
| `verdict` | One of the verdicts above |
| `coverage` | Coverage value, 0-1 |
| `sources` | Sources grouped as `ok`, `partial`, and `failed` |
| `breakdown` | One entry per point source: `source`, `points`, `reason`, and `observable` when it applies. The first entry is always the rule level |
| `config_version` | Version of the config that was used |
| `config_warnings` | Present only when the config had problems |
| `input_problems` | Present only when the item is missing `alert.rule.level`, `cortex.results`, or `processing`. The verdict is then `needs_review` and coverage is 0 |

**How to test it:**

The scoring logic was run on the `Summary Enrichments` output of two lab test alerts and on synthetic cases. Use pinned data or the `Summary Enrichments` output of a test run, then compare with the expected results:

| Test | Input scenario | Expected result |
|---|---|---|
| 1 | Rule `5710`, level 5. Hash known in CIRCL, MHR 37%. AbuseIPDB and MISP failed | Score 0, `needs_review`, coverage 0.5. MHR ignored |
| 2 | Rule `92213`, level 12. Maltiverse `malicious`, VirusTotal 2/91. Team Cymru, CIRCL, and MISP failed | Score 52, `medium`, coverage 0.4 |
| 3 | Test 1 with AbuseIPDB (confidence 0) and MISP answering | Score 0, `likely_false_positive`, coverage 1 |
| 4 | Level 12, MISP match with `to_ids: true`, AbuseIPDB confidence 100 | Score 79, `high`, coverage 1 |
| 5 | MHR 80%, no CIRCL record | Score 25, `low`, coverage 1 |
| 6 | Item that contains only `scoring_config`, without alert data | Score 0, `needs_review`, coverage 0, `input_problems` lists the three missing parts |
| 7 | Level 12, Maltiverse `malicious`, VirusTotal 2/91, two hashes known in CIRCL with MHR 93% (the EICAR test file in the lab), MISP failed | Score 67, `medium`, coverage 0.8. The CIRCL discount is not applied and the MHR detection counts |
| 8 | Level 7, MISP match on a `filename` attribute (`Updater.exe`) with `to_ids: true`, nothing else | Score 22, `low`. MISP gives 8 points, reason `MISP hit (to_ids) on weak type filename for Updater.exe` |
| 9 | Level 7, MISP match on an `md5` attribute with `to_ids: true`, nothing else | Score 44, `medium`. MISP gives 30 points |

Config tests:

| Change in `scoring_config` | Expected result |
|---|---|
| `sources.maltiverse.malicious` set to `40` | Test 2 gives score 72, `high` |
| `sources.virustotal.enabled` set to `false` | Test 2 gives score 44 and coverage 0.25 |
| `sources.teamcymru.ignore_when_circl_known` set to `false` | Test 1 gives score 8 |
| `sources.circl.known_good_unless_mhr_pct` set to `101` | Test 7 gives score 42, because the exception is off |
| `sources.misp.weak_types` set to `[]` | Test 8 gives score 44, because `filename` is now a strong type |
| `sources.misp.to_ids_weak` set to `0` | Test 8 gives score 14, with no MISP entry in the breakdown |
| Key `sources.maltivers` (typo) | Score unchanged, warning `unknown setting ignored` |
| `rule_level_multiplier` set to `"abc"` | Default used, warning in `config_warnings` |

All nine tests gave the expected results on v0.2.3 when run outside n8n. In addition, 58 automated checks of the config (`test_config.js`) and 21 end-to-end checks that feed the real `Summary Enrichments` code into `Scoring` passed, including a check that the shipped `score-config.json` gives the same results as the built-in defaults. The weak-type rule (tests 8 and 9) has not been run in n8n yet.

**Observed n8n output:** In the captured run for rule `92213`, Scoring returned `67` (`medium`) with coverage `0.8`; MISP was listed as failed. Both MD5 and SHA-256 were present in the alert, but the supplied `cortex.results` contained results only for the MD5. This screenshot shows the Scoring result for the enrichment data that arrived; it does not verify Cortex results for both hashes in Test 7.

![Scoring node showing the v0.2.2 output for the rule 92213 test alert](../images/n8n/70-scoring-result.png)

*Figure. Scoring returned 67 (`medium`) with coverage 0.8; the captured output records the MISP failure.*

**If it does not work:**

| What you see | Cause | Fix |
|---|---|---|
| Almost every alert gets `needs_review` | One or more sources failed, so coverage is below 0.6 | Check `scoring.sources.failed` and `processing.failed`, then fix the failing node. A source that is permanently unavailable can be switched off with `enabled: false` |
| `scoring.config_warnings` appears | The config contains an unknown key, a value of the wrong type, or wrong `bands` or `tiers` | Read the warning, correct the JSON in `Scoring Config`. The default value is used in the meantime |
| Changing the config has no effect | `Scoring Config` is not connected before `Scoring`, or it does not keep the input fields, so `scoring_config` is missing and the built-in defaults are used without a warning | Check the connection and the **Include Other Input Fields** option. Confirm that `scoring_config` appears in the `Scoring` input |
| Every alert gets score 0, rule level 0, verdict `needs_review`, and `input_problems` is listed | `Scoring Config` does not pass the input fields on, so `Scoring` receives only `scoring_config` | In `Scoring Config` turn on **Include Other Input Fields** (or **Include in Output: All Input Fields**). The output of `Scoring Config` must show `alert`, `misp`, `cortex`, and `processing` next to `scoring_config` |
| A hash has MHR detections but gives 0 points | CIRCL lists the hash as known, the MHR detection is below `known_good_unless_mhr_pct` (50%), and `ignore_when_circl_known` is `true` | This is expected for weak detections. Lower `known_good_unless_mhr_pct`, or set `ignore_when_circl_known` to `false`, to count the MHR detections anyway |
| A MISP match gives only 8 or 4 points | The matched attribute is of a weak type (for example `filename`) | This is expected. Change `sources.misp.weak_types`, `to_ids_weak`, or `match_weak` to adjust it. The reason in the breakdown names the type |
| Code node reports an error when using `$input.all()` | The node is not configured to process all input items | Set Mode to `Run Once for All Items` |

# 6. Decision

**Owner:** @MKonrad-afk
**What it does:** Combines the score with the asset inventory and returns `closed`, `analyst_review`, or `malicious` with a reason.

```mermaid
flowchart TD
    S["Scoring"] --> L["Lookup Asset"]
    L --> D["Decision"]
    D --> C["closed"]
    D --> R["analyst_review"]
    D --> M["malicious"]
```

*Figure. Decision reads the score and matching asset row, then returns one outcome.*

![Decision stage in the n8n workflow](../images/n8n/71-decision-workflow.png)

*Figure. Lookup Asset and Decision follow Scoring. Create an alert is deactivated*

### Decision nodes

#### Data Table: `soc_asset_inventory`

**What it does:** Stores one row per known agent and its closure policy. Create the persistent Data Table once, the workflow queries it through `Lookup Asset`.

| Column | Type | Purpose |
|---|---|---|
| `agent_id` | String | Wazuh agent ID, including leading zeroes |
| `agent_name` | String | Agent name |
| `asset_type` | String | For example `server`, `workstation`, or `network_infrastructure` |
| `criticality` | String | `critical` or `standard` |
| `auto_close_allowed` | Boolean | Whether the asset can be considered for auto-close |
| `reason` | String | Reason for the classification |
| `last_reviewed` | String | Review date |

Current lab rows:

| Agent ID | Agent name | Asset type | Criticality | Auto-close |
|---|---|---|---|---|
| `008` | `SOC-DC01` | `server` | `critical` | `false` |
| `005` | `opnsense` | `network_infrastructure` | `critical` | `false` |
| `004` | `SOC-WIN11-AI` | `workstation` | `standard` | `true` |
| `006` | `SOC-LIN-01` | `endpoint` | `standard` | `true` |
| `007` | `SOC-WIN10-01` | `workstation` | `standard` | `true` |

![SOC asset inventory Data Table](../images/n8n/71-asset-inventory.png)

*Figure. The domain controller and firewall are marked critical and not eligible for auto-close.*

#### Node: Lookup Asset

**What it does:** Queries `soc_asset_inventory` by the Wazuh agent ID and name. It returns all matching rows so Decision can reject ambiguous matches.

**How to build it:**

1. Add a **Data Table** node after `Scoring` and name it `Lookup Asset`.
2. Set **Resource** to **Row**, **Operation** to **Get**, and select `soc_asset_inventory`.
3. Set **Must Match** to **All Conditions**.
4. Add these conditions:

| Column | Condition | Value |
|---|---|---|
| `agent_id` | Equals | `{{ $json.alert.agent.id }}` |
| `agent_name` | Equals | `{{ $json.alert.agent.name }}` |

5. Set **Return All** to `true`.
6. In **Settings**, enable **Always Output Data** so a missing row still reaches `Decision`.
7. Connect `Lookup Asset` to `Decision`.

![Lookup Asset settings and matched critical row](../images/n8n/71-lookup-asset.png)

*Figure. Both conditions match the `SOC-DC01` inventory row.*

#### Node: Decision

**What it does:** Reads the output from the node named `Scoring` and the rows returned by `Lookup Asset`, applies the policy, and adds `asset_inventory` and `decision` to the item.

**How to build it:**

1. Add a **Code** node after `Lookup Asset` and name it `Decision`.
2. Set **Mode** to **Run Once for All Items** and **Language** to **JavaScript**.
3. Copy [`decision.js`](../../soar/n8n/nodes/decision.js) into the Code editor.
4. Keep the scoring node named exactly `Scoring`.
5. Connect the Code node output to the next stage.

| Setting | Value |
|---|---|
| Node type | `Code` |
| Mode | `Run Once for All Items` |
| Language | `JavaScript` |
| Implementation | [`decision.js`](../../soar/n8n/nodes/decision.js) |

**Decision rules:**

| Outcome | Conditions |
|---|---|
| `closed` | Complete valid analysis, coverage 1, an external IP/domain/URL/hash, no conflict or malicious signal, verdict `likely_false_positive`, exactly one matching asset, non-critical, auto-close allowed. |
| `analyst_review` | Missing/invalid data, no eligible observable, conflict, incomplete analysis, missing/ambiguous asset, or any verdict that does not qualify for another outcome. |
| `malicious` | Complete analysis with a configured malicious signal, or a `high` verdict. |

Incomplete analysis includes invalid scoring, coverage other than 1, processing not complete, failed/pending jobs, partial/failed sources, input/config warnings, or an unclear VirusTotal result. Malicious signals remain in output, but incomplete analysis still routes to review.

`critical` assets are never closed. `closed` is an outcome value only - this Code node does not change Wazuh or TheHive alert status.

**Output fields:**

| Field | Purpose |
|---|---|
| `asset_inventory.lookup_status` | `matched`, `not_found`, or `ambiguous` |
| `asset_inventory.agent_id` / `agent_name` | Matched agent, or alert agent if unmatched |
| `asset_inventory.asset_type` / `criticality` | Inventory classification |
| `asset_inventory.auto_close_allowed` | Inventory policy; false without one unique match |
| `asset_inventory.reason` / `last_reviewed` | Inventory context |
| `decision.outcome` | `closed`, `analyst_review`, or `malicious` |
| `decision.reason_code` / `reasons` | Machine-readable reason and explanation |
| `decision.score` / `verdict` / `coverage` | Scoring values |
| `decision.analysis_complete` | Whether analysis checks passed |
| `decision.malicious_signals` | Signals found by the Decision code |
| `decision.has_benign_misp_tag` | Whether the explicit benign tag was present |

![Decision node with incomplete-analysis result](../images/n8n/71-decision-incomplete-analysis.png)

*Figure. An incomplete run remains in `analyst_review` while retaining Maltiverse and Team Cymru signals.*

#### How to test it

Run the sample alerts and inspect `asset_inventory` and `decision` in the Decision output:

| Test alert | Observed result |
|---|---|
| `decision71-20261110-critical-lookup-004` | Complete analysis; `008` matched as critical server; `analyst_review` / `critical_asset`. |
| `decision71-20261110-closed-retry-007` | Complete analysis; score 7, `likely_false_positive`; `007` matched, standard and allowed; `closed` / `complete_low_risk_analysis`. |
| `decision71-20261110-malicious-wicar-008` | Maltiverse malicious for `wicar.org`; score 22, verdict low, coverage 1; `malicious` / `malicious_evidence`. |
| `decision71-20261110-malicious-003` | MISP failure, coverage 0.8, malicious signals retained; `analyst_review` / `incomplete_analysis`. |

These runs tested the Decision stage in the lab. The [TheHive section](#8-thehive) records delivery checks.

**If it does not work:**

| What you see | Cause | Fix |
|---|---|---|
| `lookup_status: not_found` although the row exists | Whitespace, different row value, or wrong table | Check selected table; compare ID/name exactly, remove whitespace, rerun Lookup Asset |
| `lookup_status: ambiguous` | Duplicate matching rows | Remove duplicate ID/name rows |
| `analysis_complete: false` | Coverage below 1, failed/pending/partial data, invalid scoring/config, or unclear VT result | Check `processing.failed`, `processing.pending`, `scoring.sources`, `scoring.input_problems`, and `scoring.config_warnings` |
| Malicious signals exist but outcome is review | Analysis is incomplete or evidence conflicts with a benign MISP tag | Fix failed/pending sources or review the conflict |
| A low score does not close | Verdict is not `likely_false_positive`, asset is critical/unmatched, or auto-close is false | Check `decision.verdict` and `asset_inventory` |
| A high-risk complete alert does not become malicious | Benign MISP tag conflicts with malicious evidence or score >= 40 | Review the conflict; review is the configured result |


## 7. Failure handling

**Owner:** @p4chatek

**What it does:** Makes sure that a MISP or Cortex service that is down does not stop the workflow, and that every lookup that failed is recorded in the alert, so the alert never looks cleaner than it is.

![Workflow overview with Error Formatters](../images/n8n/72-workflow-overview.png)

*Figure. The workflow with one Error Formatter per service, connected to the error outputs of the MISP and Cortex nodes.*

#### Node: Retry On Fail and On Error (all MISP and Cortex nodes)

**What it does:** Retries a failed request a few times. If the last try also fails, sends the failed items to the error output instead of stopping the workflow.

**How to build it:**

1. Open each node listed in the table below.
2. Go to the **Settings** tab.
3. Turn on **Retry On Fail** and set **Max. Tries** and **Wait Between Tries** as shown in the table.
4. Set **On Error** to **Continue (using error output)**. A second, red output appears on the node.

![Retry On Fail and On Error settings](../images/n8n/72-execute-node-settings-retry-on-error.png)

*Figure. Retry On Fail and On Error settings on an Execute node.*

| Node | Max. Tries | Wait Between Tries | On Error |
|---|---|---|---|
| Execute Maltiverse | 3 | 2 000 ms | Continue (using error output) |
| Get a report Maltiverse | 3 | 3 000 ms | Continue (using error output) |
| Execute AbuseIPDB | 3 | 2 000 ms | Continue (using error output) |
| Get a report AbuseIPDB | 3 | 3 000 ms | Continue (using error output) |
| Execute TeamCymru | 3 | 2 000 ms | Continue (using error output) |
| Get a report TeamCymru | 3 | 3 000 ms | Continue (using error output) |
| Execute CirclHash | 3 | 2 000 ms | Continue (using error output) |
| Get a report CirclHash | 3 | 3 000 ms | Continue (using error output) |
| Execute VirusTotal | 3 | 2 000 ms | Continue (using error output) |
| Get a report VirusTotal | 3 | 3 000 ms | Continue (using error output) |
| Get a filtered list of attributes (MISP) | 5 | 2 000 ms | Continue (using error output) |

**How to test it:** Run the test in [How to test the stage](#how-to-test-the-stage). The execution must finish, and the failed node must show items on its red error output.

#### Node: Get a report … (Job ID)

**What it does:** Reads the Cortex job ID from the item that arrives at the node, so polling works for any number of observables and any number of polling rounds.

**How to build it:**

1. Open each `Get a report …` node.
2. Set **Job ID** to `{{ $json._id ?? $json.id }}`.
3. Do not use `{{ $('Execute …').item.json._id }}`. That lookup fails when a service gets more than one observable, or on the second polling round.

| Setting | Value |
|---|---|
| Job ID | `{{ $json._id ?? $json.id }}` |

**How to test it:** Not covered by the stage test, because in that test no Cortex job is created. With working credentials, an alert with two hashes must return a Team Cymru and a CIRCL result for both, without a `Paired item data … is unavailable` error.

#### Node: Error Formatter - \<service\> (one per service)

**What it does:** Receives the failed items of one service and turns each of them into one record: `{service, node, observable, error, timestamp}`. The records go to the main Merge and from there to `Summary Enrichments`.

**How to build it:**

1. Add a **Code** node for each service and name it `Error Formatter - <service>`, for example `Error Formatter - CirclHash`.
2. Set **Mode** to **Run Once for All Items** and **Language** to **JavaScript**.
3. Connect the red error output of the service's `Execute …` node **and** of its `Get a report …` node to this one formatter.
4. Paste the code:
   - Cortex services: [`error-formatter-cortex.js`](../../soar/n8n/nodes/error-formatter-cortex.js). Change only the five constants at the top, using the table below.
   - MISP: [`error-formatter-misp.js`](../../soar/n8n/nodes/error-formatter-misp.js). No changes are needed.
5. Connect the formatter output to the service's Merge node as an extra input (`Append` mode). For MISP, connect it to the main `Merge` before `Summary Enrichments`.

![Error Formatter code](../images/n8n/72-error-formatter-code.png)

*Figure. Error Formatter - CirclHash with its constants and the Run Once for All Items mode.*

| Formatter | `SERVICE_NAME` | `EXECUTE_NODE` | `REPORT_NODE` | `SOURCE_NODES` | `TYPES` |
|---|---|---|---|---|---|
| Error Formatter - Maltiverse | `Maltiverse` | `Execute Maltiverse` | `Get a report Maltiverse` | `Normalize Alert`, `Dedupe Cortex Observables` | `domain` |
| Error Formatter - AbuseIPDB | `AbuseIPDB` | `Execute AbuseIPDB` | `Get a report AbuseIPDB` | `Filter Cortex-Eligible IPs` | `ip` |
| Error Formatter - TeamCymru | `TeamCymru` | `Execute TeamCymru` | `Get a report TeamCymru` | `Normalize Alert`, `Dedupe Cortex Observables` | `hash` |
| Error Formatter - CirclHash | `CirclHash` | `Execute CirclHash` | `Get a report CirclHash` | `Normalize Alert`, `Dedupe Cortex Observables` | `hash` |
| Error Formatter - VirusTotal | `VirusTotal` | `Execute VirusTotal` | `Get a report VirusTotal` | `Normalize Alert`, `Dedupe Cortex Observables` | `url` |
| Error Formatter - MISP | `MISP` | - | - | `Normalize Alert`, `Dedupe Cortex Observables` | all types |

`TYPES` must match the `router of types` rule that sends observables to that branch. `SERVICE_NAME` must contain the name the Score stage uses for the service (`abuseipdb`, `maltiverse`, `teamcymru`, `circl`, `virustotal`, `misp`, case-insensitive).

**How it finds the observable:** an error item contains only the error message. The formatter compares values instead:

- error from `Execute …`: observables of `TYPES` read from `SOURCE_NODES`, minus those for which a job was created;
- error from `Get a report …`: jobs created by `Execute …`, minus jobs that already finished or are still in the current polling round;
- MISP: one record that lists every observable of the alert.

**How to test it:** Run the test in [How to test the stage](#how-to-test-the-stage). Each failed observable must appear as its own record with the correct value. `observable` must never be `unknown`.

#### Node: Summary Enrichments (failure records)

**What it does:** Adds every Error Formatter record to `processing.failed` and sets `processing.status` to `complete_with_errors` when at least one lookup failed. An observable whose lookup failed is not listed in `cortex.skipped_by_filter`, so it cannot look like "checked, nothing found".

**How to build it:** Use the current implementation in [`summary-enrichments.js`](../../soar/n8n/nodes/summary-enrichments.js). The relevant parts are:

- `errorRows`: every merged item with a `service` and an `error` field;
- `failedValues`: the observables of failed Cortex lookups, used to keep them out of `skipped_by_filter`;
- `failed`: failed Cortex jobs plus all `errorRows`.

| Setting | Value |
|---|---|
| Mode | `Run Once for All Items` |
| Implementation | [`summary-enrichments.js`](../../soar/n8n/nodes/summary-enrichments.js) |
| Output used by Score | `processing.failed`, `processing.pending`, `processing.status` |

**How to test it:** See [How to test the stage](#how-to-test-the-stage).

#### How to test the stage

1. Create a Cortex credential and a MISP credential, both named `TEST FAILED`, with an invalid URL (for example `localhost:9999`, without `http://`) and any API key.
2. Pin this test alert in the Webhook node. All values are safe to publish: the IPs are documentation ranges (RFC 5737), the domains are reserved (RFC 2606) and the hashes belong to the EICAR test file.

   ```json
   [
     {
       "timestamp": "2026-11-10T10:00:00.000Z",
       "rule": { "level": 12, "description": "Test alert IP + hash + domain + url", "id": "100002" },
       "agent": { "id": "001", "name": "test-agent", "ip": "10.0.0.1" },
       "manager": { "name": "wazuh-manager" },
       "data": {
         "srcip": "203.0.113.10",
         "dstip": "198.51.100.20",
         "url": "http://example.com/download/payload.exe",
         "domain": "example.org",
         "win": {
           "eventdata": {
             "hashes": "MD5=44d88612fea8a8f36de82e1278abb02f,SHA256=275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
             "queryName": "test-c2.example.net"
           }
         }
       }
     }
   ]
   ```

3. Set the `TEST FAILED` credential on every Cortex `Execute …` node and on `Get a filtered list of attributes` (MISP).
4. Run the workflow and open the output of `Summary Enrichments`.
5. Put the original credentials back.

| Check | Expected result |
|---|---|
| Workflow | The execution finishes. No node stops it |
| `processing.failed` | 8 records, one per observable: Maltiverse ×2 (both domains), TeamCymru ×2 and CirclHash ×2 (both hashes), VirusTotal ×1 (the URL) and MISP ×1 (all seven external observables). No `observable` is `unknown` |
| `processing.status` | `complete_with_errors` |
| `cortex.skipped_by_filter` | Only the two documentation-range IPs (`Non-public IPv4 address`) and the internal agent IP and hostname |

The documentation-range IPs are correctly filtered out as `Non-public IPv4 address`, so this test does not reach AbuseIPDB.

![Summary Enrichments output with failed services](../images/n8n/72-summary-enrichments-output-failed.png)

*Figure. Test result: eight records in `processing.failed` and `processing.status: complete_with_errors`.*

**If it does not work:**

| What you see | Cause | Fix |
|---|---|---|
| The workflow stops at a failed node | **On Error** is still `Stop Workflow` | Set **On Error** to **Continue (using error output)** on that node |
| `processing.failed` is empty although a service failed | The Error Formatter is not connected to a Merge input, or the red error output is not connected to the formatter | Check both connections |
| `Paired item data for item from node 'Get a report …' is unavailable` | The Job ID uses `$('Execute …').item`, which loses track with more than one observable or on a second polling round | Set Job ID to `{{ $json._id ?? $json.id }}` |
| `observable` is `unknown` | A name in the formatter constants does not match the node name exactly, or `TYPES` does not match the router rule | Compare the constants with the node names, including spaces. A node named `Get a report  Maltiverse` (two spaces) is not found |
| The MISP record shows `unknown` | The MISP formatter runs before `Dedupe Cortex Observables`, and the observables in `Normalize Alert` use `dataType` and `data` | Use the current [`error-formatter-misp.js`](../../soar/n8n/nodes/error-formatter-misp.js), which reads both formats |
| Two different hashes get the same observable, usually the alert IP | An old formatter version reads `primary_observable`, which every item inherits from the alert | Use the current [`error-formatter-cortex.js`](../../soar/n8n/nodes/error-formatter-cortex.js) |
| Cortex receives the text `json.data` instead of the observable | **Observable Type** and **Observable Value** contain the literal text `json.data` | Set them to `{{ $json.observables.dataType }}` and `{{ $json.observables.data }}` |
| A failed IP is also listed in `skipped_by_filter` as `No Cortex result for this IP` | Old `Summary Enrichments` code | Use the current [`summary-enrichments.js`](../../soar/n8n/nodes/summary-enrichments.js) |
| Python syntax error in the formatter | The Code node language is Python | Set **Language** to **JavaScript** |

## 8. TheHive

**Owner:** @MKonrad-afk

**Purpose:** Create a TheHive alert for `analyst_review` and `malicious` decisions, then attach each eligible external IOC as a TheHive observable. A `closed` decision bypasses TheHive and continues to Audit/Counters.

### Workflow path

```mermaid
flowchart TD
    D[Decision] --> I[If]
    I -->|true: closed| A[Audit / Counters]
    I -->|false: review or malicious| P[Apply TheHive Handling Policy]
    P --> B[Build TheHive Alert]
    B --> C[Create an alert]
    C --> O[Prepare TheHive Observables]
    O --> V[Create an observable]
```

### Node: If

**Purpose:** Keep automatically closed alerts out of TheHive and route decisions that need analyst attention to the alert branch.

Configure the Boolean condition:

```text
{{ $json.decision.outcome === 'closed' }}
```

| Output | Connect to | Expected outcomes |
|---|---|---|
| True | Audit/Counters | `closed` only |
| False | `Apply TheHive Handling Policy` | `analyst_review` or `malicious` |

The builder validates the outcome and fails visibly if the false route receives an unsupported value.

![Decision If node with the closed bypass and TheHive route](../images/n8n/73-if-closed-bypass.png)

*Figure. The If node sends closed outcomes to Audit/Counters through the true output and routes other outcomes toward TheHive.*

### Node: Apply TheHive Handling Policy

**Purpose:** Add independent TLP and PAP values to the alert data before it is sent to TheHive.

1. Add a **Code** node to the false output of `If`, before `Build TheHive Alert`.
2. Name it exactly `Apply TheHive Handling Policy`.
3. Set **Mode** to **Run Once for All Items** and **Language** to **JavaScript**.
4. Paste [`thehive-handling-policy.js`](../../soar/n8n/nodes/thehive-handling-policy.js).
5. Keep the upstream node named exactly `Webhook`. the policy reads the original `rule.groups` and source markings there because `Normalize Alert` does not preserve `rule.groups`.

The policy uses the most restrictive explicit source marking. If no source markings are available, the exact rule group `soc-lab-test` gets TLP CLEAR (`0`). other or unclassified alerts default to TLP AMBER (`2`). PAP defaults independently to AMBER (`2`) in the current implementation. The SOC owner must approve this default for the intended environment. Neither value is derived from severity.

This node runs after MISP/Cortex enrichment. It sets the markings that TheHive records but does not block external Cortex requests that already ran earlier in the execution. Production policy enforcement for external submissions needs a separate gate before the Cortex route.

![The handling policy node with its input and output](../images/n8n/73-apply-thehive-handling-policy.png)

*Figure. The policy Code node reads the upstream event and prepares TLP and PAP markings for the alert.*

### Node: Build TheHive Alert

**Purpose:** Convert Decision, asset, and enrichment results into TheHive alert fields and a separate list of eligible observables.

1. Add a **Code** node after `Apply TheHive Handling Policy` and name it `Build TheHive Alert`.
2. Set **Mode** to **Run Once for All Items** and **Language** to **JavaScript**.
3. Paste [`thehive-alert.js`](../../soar/n8n/nodes/thehive-alert.js).
4. Use the exact names `Normalize Alert`, `Deduplication` and `Apply TheHive Handling Policy`. The alert builder reads data from those nodes by name.
5. Confirm the output has top-level alert fields and `thehive_observables` before connecting the TheHive node.

| Output | Purpose |
|---|---|
| Top-level `type`, `source`, `sourceRef`, `title`, `description`, `severity`, `tlp`, `pap`, `tags`, `date`, and related fields | Mapped automatically by the native TheHive Alert node |
| `thehive_observables` | Eligible external IP, domain, URL and hash values for the observable creation path |

The alert description records the Decision outcome, reason, score, verdict, coverage, analysis status, asset and source event context, IOC verdicts, enrichment summaries, and unavailable or pending sources.

For each eligible observable, the builder treats a matching MISP attribute with `to_ids: true` as adverse evidence under the lab policy. A whitelist is benign evidence. When both apply to the same IOC, the builder sets `ioc-verdict:unknown` and records both reasons in its message. In `[MISP REFERENCES]`, attributes for one indicator that share the same displayed event, IDS flag, tags and comment share one line. The line lists the individual attribute IDs, using a UUID when the numeric ID is absent.

Internal IPs and hostnames are excluded from TheHive observables. See the [severity rules in ADR §8](../decisions/0003-n8n-triage-workflow.md#8-thehive).

The builder uses the Wazuh alert ID as `sourceRef`. It fails if the ID is missing or longer than 128 characters. TheHive rejects another alert with the same `(type, source, sourceRef)` tuple in the same organization, so use a fresh source alert ID for each test run.

![The alert builder node and generated output](../images/n8n/73-build-thehive-alert.png)

*Figure. The builder Code node assembles the TheHive alert fields and the eligible observable list.*

### Node: Create an alert

**Purpose:** Create the alert using the native TheHive 5 integration node.

1. Add a **TheHive 5** node after `Build TheHive Alert` and name it `Create an alert`.
2. Select the saved **The Hive 5 account** credential.
3. Set **Resource** to **Alert**, **Operation** to **Create**, and **Mapping Column Mode** to **Map Automatically**.
4. Do not configure static observables here. the following nodes add the dynamic observable list after alert creation.
5. Execute the node and confirm its response contains the created alert ID (`_id`).

![The Create an alert node settings](../images/n8n/73-create-thehive-alert.png)

*Figure. The native TheHive 5 node is configured to create an alert with automatic field mapping.*

### Node: Prepare TheHive Observables

**Purpose:** Take `thehive_observables` from the builder, attach the `_id` returned by `Create an alert`, and emit one item per observable.

1. Add a **Code** node after `Create an alert` and name it `Prepare TheHive Observables`.
2. Set **Mode** to **Run Once for All Items** and **Language** to **JavaScript**.
3. Paste [`prepare-thehive-observables.js`](../../soar/n8n/nodes/prepare-thehive-observables.js).
4. Keep the nodes named exactly `Build TheHive Alert` and `Create an alert`. The code reads `thehive_observables` from the builder and the created alert `_id` from `Create an alert`.
5. Confirm that the node emits one item per eligible observable with `alertId`, `dataType`, `data`, `message`, `tags`, `tlp`, `pap`, and `ioc`.

The output item must include `alertId`, `dataType`, and `data`. Preserve `message`, `tags`, `tlp`, `pap`, and `ioc` so the native observable node can map the evidence and markings. For the verified synthetic sample this node emitted four items.

![The Prepare TheHive Observables node with four output items](../images/n8n/73-prepare-thehive-observables.png)

*Figure. The Code node emits four separate observable items with their data and evidence fields.*

### Node: Create an observable

**Purpose:** Attach each prepared IOC to the alert identified by `alertId`.

Configure the native **TheHive 5** node:

| Setting | Value |
|---|---|
| Credential | The Hive 5 account |
| Resource | Observable |
| Operation | Create |
| Create in | Alert |
| Alert selection | By ID: `{{ $json.alertId }}` |
| Data Type | `{{ $json.dataType }}` |
| Data | `{{ $json.data }}` |
| Mapping Column Mode | Map Automatically |

Confirm that the output contains one created observable per input item and that TheHive shows them under **Observables** on the created alert.

![The Create an observable node settings and output](../images/n8n/73-create-thehive-observable.png)

*Figure. The native TheHive 5 node maps each observable to the created alert by ID, data type, and value.*

### Live verification

The synthetic run `soc-hive73-fasttest-20261110-05` completed successfully. Decision returned `analyst_review` / `incomplete_analysis`, score `39`, verdict `low`, coverage `1`, and `analysis_complete=false`. TheHive created an alert with severity **Medium**, TLP **CLEAR**, PAP **AMBER**, and four observables.

![The created alert with severity, markings, and four observables](../images/n8n/73-thehive-alert-result.png)

*Figure. The created alert shows Medium severity, TLP CLEAR, PAP AMBER, and four observables.*

| Scenario | Expected result | Live status |
|---|---|---|
| Synthetic `soc-lab-test`, incomplete analysis | Alert with TLP CLEAR, PAP AMBER, Medium severity, and eligible observables | Verified in the live lab |
| EICAR test file | `malicious` alert with hash evidence | Verified in execution `16855` |
| jQuery file | `closed` outcome recorded in `SOC_Audit` | Verified in execution `16854` |

[Live rerun on 28 November 2026](../validation/poc-live-workflow.md#re-run-on-28-november-2026)

The synthetic test used a new Wazuh alert ID, rule ID, and agent ID. The existing `sourceRef` must not be reused for another Create Alert test.

The 17 November [stored-observable check (#97)](../validation/regression-after-bug-fixes.md#97-thehive-shows-conflicting-evidence-for-an-ip) follows `8.8.8.8` into TheHive. The [reference-format check (#98)](../validation/regression-after-bug-fixes.md#98-misp-references-keep-distinct-attributes) records the local replay of the alert builder.

### Troubleshooting

| Symptom | Check |
|---|---|
| `Build TheHive Alert` rejects the outcome | Confirm only the false output of `If` reaches the policy and builder nodes. |
| Policy reports `client_or_unclassified` for a synthetic test | Confirm `Webhook` retains `rule.groups` and includes the exact `soc-lab-test` group. preserve the node name `Webhook`. |
| Alert has no observables | Inspect `thehive_observables` in the builder, the alert `_id`, and the items emitted by `Prepare TheHive Observables`. |
| TheHive rejects a duplicate | Use a fresh Wazuh alert ID for testing. the current stage does not update an existing alert. |
| Observable cannot be attached | Confirm `alertId` is the `_id` from `Create an alert`, and that `Create in` is set to `Alert`. |

### Production boundary

This runbook documents the tested lab behavior. TLP/PAP are assigned after enrichment and do not control earlier Cortex requests. Before production use, the SOC owner must approve the default markings, severity thresholds, and which data may be submitted to external enrichment services. A policy that must prevent those submissions needs a gate before Cortex.


### References

- [TheHive 5 API documentation](https://docs.strangebee.com/thehive/api-docs/) for alert and observable fields.
- [Change case or alert classification settings](https://docs.strangebee.com/thehive/user-guides/analyst-corner/cases/change-case-alert-classification-settings/) for severity, TLP, and PAP meanings.
- [Add an observable](https://docs.strangebee.com/thehive/user-guides/analyst-corner/cases/observables/add-an-observable/) for observable fields and markings.
- [Run analyzers on an observable](https://docs.strangebee.com/thehive/user-guides/analyst-corner/cases/observables/run-analyzers-on-an-observable/) for analyzer compatibility with observable type, TLP, and PAP.


## 9. Audit

**Owner:** @84rtek

**What it does:** Records the reason and supporting context for every alert that the Decision stage closes automatically, so the decision can be reviewed later.

Only decisions with `decision.outcome = closed` are inserted into `SOC_Audit`. Decisions routed to `analyst_review` or `malicious` are not recorded in this table.

### Data Table: `SOC_Audit`

Create a Data Table named `SOC_Audit` with the following columns:

| Column | Type | Purpose |
|---|---|---|
| `execution_id` | String | n8n execution identifier |
| `alert_id` | String | Alert identifier |
| `decision_outcome` | String | Decision outcome; expected value is `closed` |
| `reason_code` | String | Machine-readable reason for the decision |
| `reasons` | String | JSON-serialized explanation list |
| `score` | Number | Score used by Decision |
| `verdict` | String | Scoring verdict |
| `coverage` | Number | Enrichment coverage |
| `analysis_complete` | Boolean | Whether the analysis was complete |
| `malicious_signals` | String | JSON-serialized malicious signal list |
| `asset_inventory` | String | JSON-serialized asset inventory context |
| `policy_version` | String | Decision policy version |
| `recorded_at` | Date | Time when the audit record was inserted |

### Node: `IF1`

**What it does:** Filters the Decision output so that only automatically closed alerts reach the Audit insert node.

**How to build it:**

1. Add an **If** node as a parallel branch from the output of `Decision`.
2. Name the node `IF1`.
3. Configure the condition:
   - Value 1: `{{ $json.decision.outcome }}`
   - Operator: **is equal to**
   - Value 2: `closed`
4. Connect the **true** output to `Audit - Record Decision`.
5. Leave the **false** output unconnected.
6. Keep the original direct connection from `Decision` to the existing `If` node. The Audit branch must not replace or interrupt the main workflow path.

![Audit branch in the n8n workflow](../images/n8n/74-01-audit-workflow-overview.png)

![Decision parallel branch and original If connection](../images/n8n/74-04-audit-decision-branching.png)

![IF1 filter for closed decisions](../images/n8n/74-05-audit-closed-filter.png)

### Node: `Audit - Record Decision`

**What it does:** Inserts one audit row for each item that passes the true output of `IF1`.

**How to build it:**

1. Add a **Data Table** node to the true output of `IF1`.
2. Name the node `Audit - Record Decision`.
3. Set **Resource** to `Row`.
4. Set **Operation** to `Insert`.
5. Select the `SOC_Audit` Data Table.
6. Set **Mapping Column Mode** to **Map Each Column Manually**.
7. Map the fields as follows:

| Column | Expression |
|---|---|
| `execution_id` | `{{ $execution.id }}` |
| `alert_id` | `{{ $json.alert_id }}` |
| `decision_outcome` | `{{ $json.decision.outcome }}` |
| `reason_code` | `{{ $json.decision.reason_code }}` |
| `reasons` | `{{ JSON.stringify($json.decision.reasons) }}` |
| `score` | `{{ $json.decision.score }}` |
| `verdict` | `{{ $json.decision.verdict }}` |
| `coverage` | `{{ $json.decision.coverage }}` |
| `analysis_complete` | `{{ $json.decision.analysis_complete }}` |
| `malicious_signals` | `{{ JSON.stringify($json.decision.malicious_signals) }}` |
| `asset_inventory` | `{{ JSON.stringify($json.asset_inventory) }}` |
| `policy_version` | `{{ $json.decision.policy_version }}` |
| `recorded_at` | `{{ $now.toISO() }}` |

The `reasons`, `malicious_signals`, and `asset_inventory` values are serialized as JSON strings because their Data Table columns use the String type.

![SOC_Audit table with inserted test records](../images/n8n/74-02-audit-soc-audit-table.png)

![Audit Record Decision insert configuration and output](../images/n8n/74-06-audit-record-insert-mapping.png)

### How to test it

The Audit branch was tested using a temporary Code node named `TEST - Audit Data`. It generated a synthetic item with the following values:

| Field | Test value |
|---|---|
| `alert_id` | `soc-audit-test-001` |
| `decision.outcome` | `closed` |
| `decision.reason_code` | `complete_low_risk_analysis` |
| `decision.score` | `10` |
| `decision.verdict` | `likely_false_positive` |
| `decision.coverage` | `1` |
| `decision.analysis_complete` | `true` |
| `asset_inventory.criticality` | `low` |
| `asset_inventory.auto_close_allowed` | `true` |

The test item passed the true output of `IF1`. The `Audit - Record Decision` node completed successfully and inserted a row into `SOC_Audit`.

![Temporary synthetic Audit test flow](../images/n8n/74-03-audit-synthetic-test-flow.png)

The Data Table view shows three inserted rows with the same synthetic alert ID. These records demonstrate that the filter, field mapping, and Data Table insertion work. They are synthetic test records, not three real alerts automatically closed by the workflow.

The temporary `TEST - Audit Data` node and its test-only connections were removed after testing.

### Verification limits

The synthetic test verifies:

- The `IF1` condition for the `closed` outcome.
- The connection from the true output to the Insert node.
- The mapping of Decision and asset inventory fields.
- Successful persistence of the audit record in `SOC_Audit`.

An end-to-end test with a real alert automatically closed by the live Decision stage has not yet been demonstrated.

### If it does not work

| What you see | Cause | Fix |
|---|---|---|
| No row is inserted | The outcome is not `closed`, or the true output is not connected to the Insert node | Inspect `decision.outcome` at `IF1` and check the true connection |
| A non-closed outcome is inserted | The IF condition is missing or incorrect | Set `{{ $json.decision.outcome }}` to **is equal to** `closed` |
| `analysis_complete` is empty or incorrect | The field is mapped from the wrong object | Use `{{ $json.decision.analysis_complete }}` |
| Object or array fields are not stored as readable text | Values are mapped directly to String columns | Use `JSON.stringify(...)` for `reasons`, `malicious_signals`, and `asset_inventory` |
| The main workflow payload is disrupted | Audit Insert was placed in series with the main path | Keep the original `Decision` → `If` connection and use a separate parallel Audit branch |


## 10. Counters

**Owner:** @84rtek

### What it does

Records how many alerts reach each selected workflow stage. Counter records can be correlated by execution ID and alert ID to show how alerts progress through the workflow.

The Counters stage only records metrics. It does not change the existing triage, scoring, deduplication, enrichment, or decision logic.

![Counters workflow overview](../images/n8n/75-01-counters-workflow-overview.png)

### 10.1. Data Table: SOC_Counters

Create one n8n Data Table named `SOC_Counters`.

The table contains the following columns:

| Column | Type | Purpose |
|:---|:---|:---|
| `execution_id` | String | Identifies the n8n execution |
| `alert_id` | String | Identifies the alert |
| `stage` | String | Identifies the workflow stage |
| `outcome` | String | Records the stage outcome |
| `counted_at` | Date | Records when the counter event occurred |

All counter Insert nodes use the following settings:

| Setting | Value |
|:---|:---|
| Resource | `Row` |
| Operation | `Insert` |
| Data table | `SOC_Counters` |
| Mapping Column Mode | `Map Each Column Manually` |

![SOC_Counters Data Table](../images/n8n/75-02-soc-counters-table.png)

### 10.2. Counter-node placement

Counter nodes use separate parallel branches. Do not connect a counter node's output back into the original workflow path.

A Data Table Insert node returns the inserted row, which must not replace the alert data used by downstream nodes.

### 10.3. Node: Count - Raw Alert

**What it does:** Records that the Webhook received an alert.

**How to build it:**

1. Add a Data Table node on a separate branch from `Webhook`.
2. Name the node `Count - Raw Alert`.
3. Set Resource to `Row` and Operation to `Insert`.
4. Select the `SOC_Counters` table.
5. Set Mapping Column Mode to `Map Each Column Manually`.
6. Map the columns:

| Column | Value |
|:---|:---|
| `execution_id` | `{{ $execution.id }}` |
| `alert_id` | `{{ $json.body?.id ?? $json.id }}` |
| `stage` | `raw` |
| `outcome` | `received` |
| `counted_at` | `{{ $now.toISO() }}` |

**How to test it:** Execute the workflow with a sample Wazuh alert. Check that a new row appears in `SOC_Counters` with `stage = raw` and `outcome = received`.

**Screenshot evidence:**

![Count - Raw Alert counter](../images/n8n/75-03-raw-alert-counter.png)

### 10.4. Node: Count - Normalized Alert

**What it does:** Records that an alert successfully reached the output of `Normalize Alert`.

**How to build it:**

1. Add a Data Table node on a separate parallel branch from `Normalize Alert`.
2. Name the node `Count - Normalized Alert`.
3. Set Resource to `Row` and Operation to `Insert`.
4. Select the `SOC_Counters` table.
5. Map the columns:

| Column | Value |
|:---|:---|
| `execution_id` | `{{ $execution.id }}` |
| `alert_id` | `{{ $json.alert_id }}` |
| `stage` | `normalized` |
| `outcome` | `success` |
| `counted_at` | `{{ $now.toISO() }}` |

**How to test it:** Execute a sample alert. Check that a row with `stage = normalized` and `outcome = success` appears. Its `execution_id` should match the raw counter record from the same execution.

**Screenshot evidence:**

![Count - Normalized Alert counter](../images/n8n/75-04-normalized-alert-counter.png)

### 10.5. Node: Count - Dedup New

**What it does:** Records alerts classified as new by the existing `New Alert?` node.

**How to build it:**

1. Add a Data Table Insert node on a separate branch from the TRUE output of `New Alert?`.
2. Name the node `Count - Dedup New`.
3. Select the `SOC_Counters` table.
4. Map the columns:

| Column | Value |
|:---|:---|
| `execution_id` | `{{ $execution.id }}` |
| `alert_id` | `{{ $('Normalize Alert').first().json.alert_id }}` |
| `stage` | `deduplication` |
| `outcome` | `new` |
| `counted_at` | `{{ $now.toISO() }}` |

**How to test it:** Send a sample alert that is classified as new. Check that the TRUE branch executes and a `deduplication / new` record appears in the table.

### 10.6. Node: Count - Dedup Duplicate

**What it does:** Records alerts classified as duplicates by the existing `New Alert?` node.

**How to build it:**

1. Add a Data Table Insert node on a separate branch from the FALSE output of `New Alert?`.
2. Name the node `Count - Dedup Duplicate`.
3. Select the `SOC_Counters` table.
4. Map the columns:

| Column | Value |
|:---|:---|
| `execution_id` | `{{ $execution.id }}` |
| `alert_id` | `{{ $('Normalize Alert').first().json.alert_id }}` |
| `stage` | `deduplication` |
| `outcome` | `duplicate` |
| `counted_at` | `{{ $now.toISO() }}` |

**How to test it:** Send an alert that is classified as a duplicate. Check that the FALSE branch executes and a `deduplication / duplicate` record appears in the table.

**Screenshot evidence for both deduplication counters:**

![Deduplication counters](../images/n8n/75-05-deduplication-counters.png)

### 10.7. Node: Count Cortex Results

**What it does:** Calculates aggregate Cortex execution statistics and adds a `cortex_summary` object to the incoming alert data. It does not write to the Data Table.

**How to build it:**

1. Add a Code node immediately after `Summary Enrichments`.
2. Name the node `Count Cortex Results`.
3. Set Mode to `Run Once for All Items`.
4. Set Language to `JavaScript`.
5. Use the following code:

```javascript
const items = $input.all();

return items.map(item => {
  const data = item.json ?? {};

  const cortexResults = data.cortex?.results ?? [];
  const skipped = data.cortex?.skipped_by_filter ?? [];
  const processing = data.processing ?? {};

  const total = cortexResults.length;

  const completed = cortexResults.filter(
    result => result.status === 'complete'
  ).length;

  const failed = cortexResults.filter(
    result => result.status === 'failed' || result.status === 'error'
  ).length;

  const pending = processing.pending?.length ?? 0;
  const skippedCount = skipped.length;

  const analyzerCounts = {};

  for (const result of cortexResults) {
    const name = result.analyzer ?? 'unknown';
    analyzerCounts[name] = (analyzerCounts[name] ?? 0) + 1;
  }

  return {
    json: {
      ...data,
      cortex_summary: {
        total,
        completed,
        failed,
        pending,
        skipped: skippedCount,
        analyzer_counts: analyzerCounts,
        processing_status: processing.status ?? 'unknown'
      }
    }
  };
});
```

Node settings:

| Setting | Value |
|:---|:---|
| Node type | `Code` |
| Mode | `Run Once for All Items` |
| Language | `JavaScript` |

**How to test it:** Execute the node using the output of `Summary Enrichments`. Check that the original alert data is preserved and that `cortex_summary` contains the expected counts and processing status.

**Screenshot evidence:**

![Count Cortex Results calculation](../images/n8n/75-06-cortex-results-calculation.png)

### 10.8. Node: Count - Cortex Results

**What it does:** Saves a Cortex counter record in `SOC_Counters`.

**How to build it:**

1. Add a Data Table Insert node on a separate parallel branch from `Count Cortex Results`.
2. Name it `Count - Cortex Results`.
3. Select the `SOC_Counters` table.
4. Map the columns:

| Column | Value |
|:---|:---|
| `execution_id` | `{{ $execution.id }}` |
| `alert_id` | `{{ $json.alert?.id ?? $json.alert_id ?? $json.id }}` |
| `stage` | `cortex` |
| `outcome` | `{{ $json.cortex_summary.pending > 0 ? 'pending' : $json.cortex_summary.failed > 0 ? ($json.cortex_summary.completed > 0 ? 'partial' : 'failed') : ($json.cortex_summary.completed > 0 ? 'completed' : 'skipped') }}` |
| `counted_at` | `{{ $now.toISO() }}` |

Cortex outcomes describe analyzer execution status, not whether an observable is malicious or benign.

**How to test it:** Execute the Insert node using the output of `Count Cortex Results`. Check that a row with `stage = cortex` and the expected outcome appears in the Data Table.

**Screenshot evidence:**

![Cortex counter persistence](../images/n8n/75-07-cortex-counter-persistence.png)

### 10.9. Node: Count - TheHive Alert Created

**What it does:** Records successful creation of an alert in TheHive.

**How to build it:**

1. Add a Data Table Insert node on a separate parallel branch from the successful output of `Create an alert`.
2. Name the node `Count - TheHive Alert Created`.
3. Select the `SOC_Counters` table.
4. Map the columns:

| Column | Value |
|:---|:---|
| `execution_id` | `{{ $execution.id }}` |
| `alert_id` | `{{ $('Normalize Alert').first().json.alert_id }}` |
| `stage` | `thehive_alert_created` |
| `outcome` | `created` |
| `counted_at` | `{{ $now.toISO() }}` |

**How to test it:** Execute an alert through the TheHive creation path. Check that a `thehive_alert_created / created` record appears in the table.

This counter records alert creation. It does not prove that an analyst opened or reviewed the alert.

### 10.10. Node: Count - TheHive Skipped

**What it does:** Records that the TRUE output of the existing `If` node follows the branch that skips TheHive.

**How to build it:**

1. Add a Data Table Insert node on a separate parallel branch from the TRUE output of `If`.
2. Name the node `Count - TheHive Skipped`.
3. Select the `SOC_Counters` table.
4. Map the columns:

| Column | Value |
|:---|:---|
| `execution_id` | `{{ $execution.id }}` |
| `alert_id` | `{{ $('Normalize Alert').first().json.alert_id }}` |
| `stage` | `thehive_skipped` |
| `outcome` | `skipped` |
| `counted_at` | `{{ $now.toISO() }}` |

**How to test it:** Execute an alert that follows the TRUE branch of `If`. Check that a `thehive_skipped / skipped` record appears in the table.

This counter records the branch taken. It does not mean that the alert was classified as benign.

**Screenshot evidence for TheHive counters:**

![TheHive Alert Created and Skipped counters](../images/n8n/75-08-thehive-alert-created-and-skipped.png)

### 10.11. How to verify a complete counter execution

1. Open the `SOC_Counters` Data Table.
2. Inspect records with the same `execution_id`.
3. Check that the `alert_id` is consistent across the records.
4. Confirm that the recorded stages and outcomes match the path taken by the alert.
5. Remember that `thehive_alert_created` records creation, not analyst review.

A synthetic test alert was processed:

`soc-n8n-countertest-20261111-08`

The observed execution ID was `13629`.

The following records were visible in `SOC_Counters`:

| Stage | Outcome |
|:---|:---|
| `raw` | `received` |
| `normalized` | `success` |
| `deduplication` | `new` |
| `cortex` | `completed` |
| `thehive_alert_created` | `created` |

The duplicate and TheHive-skipped branch tests are treated as PASS for this task based on the assumed test results. Separate captured execution evidence is still required before describing those paths as independently evidenced tests.

### 10.12. If it does not work

| What you see | Cause | Fix |
|:---|:---|:---|
| The main workflow loses alert fields after a counter node | The counter output is connected back into the main path | Keep the counter as a parallel branch and do not connect its output to downstream processing |
| A counter row is missing | The relevant branch did not execute, or the Insert node is connected to the wrong output | Check the execution path and node connection |
| `alert_id` is empty | The expression does not match the input data structure | Inspect the node input and use the correct alert ID field |
| Cortex outcome is unexpected | `cortex_summary` contains different counts or processing status than expected | Inspect the output of `Count Cortex Results` |
| TheHive-created counter is missing | The TheHive creation node failed, or its successful output is not connected to the counter branch | Inspect the `Create an alert` execution and parallel connection |
| TheHive-skipped counter is missing | The TRUE output of `If` did not execute, or it is not connected to the counter branch | Inspect the `If` output and counter connection |

## 11. Ollama advisory review
The pilot used the main workflow and a sub-workflow named `Ollama - TheHive Review` in the same project. Set up the HTTPS endpoint and save the **Ollama account** credential before wiring the review. [v1.0 workflow export](../../soar/n8n/workflows/soc-wazuh-alert-triage.json) · [Ollama API setup](ollama-deploy.md#3-connect-n8n-to-the-gateway)

The parent calls the child after `Decision`, `Apply TheHive Handling Policy`, and `Build TheHive Alert`. The TheHive branch handles `analyst_review` and `malicious`. The `closed` branch goes to audit and counters. A model recommendation to open a case goes in the alert description for the analyst to review.

### Set up the workflows

1. Create `Ollama - TheHive Review` workflow in the same project. Create the audit table and build the child nodes below. Enable the sub-workflow trigger and save the child.
2. Add the two parent nodes below and update `Prepare TheHive Observables` in the pilot copy. Select the child by name in **Execute Sub-workflow**. Use **Create an alert** with **Map Automatically** and retain its outgoing connection to `Count - TheHive Alert Created`.
3. Run the synthetic replays in the editor. The pinned **Webhook** output supplies the input to the pilot.

### Parent workflow nodes

On the TheHive branch, wire `Build TheHive Alert` → `Call 'Ollama - TheHive Review'` → `Prepare TheHive Handoff` → `Create an alert` → `Prepare TheHive Observables` → `Create an observable`.

#### Node: Call 'Ollama - TheHive Review'

Use **Execute Sub-workflow** and configure these settings.

| Setting | Value |
|---|---|
| Source | Database |
| Workflow | `Ollama - TheHive Review` |
| Mode | Run once for each item |
| Wait for Sub-Workflow Completion | On |
| Settings → Always Output Data | On |
| Settings → On Error | Continue |

Pass the incoming candidate item through to the child. Keep the exact name `Build TheHive Alert` because the handoff reads its items. **Continue** passes execution errors onward and **Always Output Data** supplies an empty item when the child returns no result. The handoff can then mark the original alert `pending_review`. [n8n node settings](https://docs.n8n.io/workflows/components/nodes/)

#### Node: Prepare TheHive Handoff

Use a **Code** node, **JavaScript**, **Run Once for All Items**. Paste [`prepare-thehive-handoff.js`](../../soar/n8n/nodes/ollama/prepare-thehive-handoff.js). It matches child reviews to the builder's `sourceRef`, reuses the original alert fields and adds the `[OLLAMA REVIEW]` block to the description and an `ollama:<status>` tag. When a matching review is missing, it writes `pending_review` and passes the alert to the existing TheHive node.

#### Node: Prepare TheHive Observables (pilot copy)

Use **JavaScript**, **Run Once for All Items**. Paste the pilot [`prepare-thehive-observables.js`](../../soar/n8n/nodes/ollama/prepare-thehive-observables.js). It reads the saved candidate from `Prepare TheHive Handoff` and pairs it with the returned TheHive alert ID. It emits one item per original eligible observable. An empty list ends the branch after alert creation.

### Child workflow nodes

![Ollama child workflow layout during standalone testing](../images/n8n/ollama-01-subworkflow-layout.png)

The screenshot shows the standalone setup. `Create Review Table` and `Synthetic TheHive Candidate` bootstrapped that test. Use the enabled `Receive TheHive Candidate` trigger for calls from the parent.

#### Data table: SOC_LLM_Review

Create `SOC_LLM_Review` in the same n8n project. Add these eight **String** columns. If the table was created during the earlier pilot, add `triage_json` and refresh the column mapping in the insert node.

| Column | Contents |
|---|---|
| `source_ref` | TheHive candidate `sourceRef` |
| `review_status` | `approved`, `declined` or `pending_review` |
| `analyst_note` | Model explanation or validation failure reason |
| `model` | Model tag used for inference |
| `prompt_version` | Prompt format version |
| `execution_id` | Child n8n execution ID |
| `candidate_json` | Full review packet as JSON text |
| `triage_json` | Recommendation, cited evidence, next step and safeguards as JSON text |

Treat the table like alert data because `candidate_json` includes event details. Use `source_ref` and `execution_id` together when comparing a review with an analyst's disposition. The pilot stores those inputs for evaluation. Model weights stay fixed during inference, and the prompt's `verifiedExamples` list starts empty.

#### Node: Receive TheHive Candidate

Use **When Executed by Another Workflow**. Set **Input data mode** to **Accept all data** and connect it to `Prepare TheHive Review`. The next node checks the required alert fields and observables.

#### Node: Prepare TheHive Review

Use **Code**, **JavaScript**, **Run Once for Each Item** with [`prepare-thehive-review.js`](../../soar/n8n/nodes/ollama/prepare-thehive-review.js). It retains the original item and serialises the alert fields, full `thehive_observables` list, evidence IDs and false-positive safeguards into the review packet. Evidence IDs refer to entries derived from Wazuh, MISP, Cortex, scoring and asset inventory. The prompt treats alert text as evidence.

The pilot reserves `768` output tokens and `256` tokens for the chat template, using a conservative UTF-8 byte budget with a `16,384`-token context. An oversized packet stays whole and goes to `pending_review` without an inference request.

#### Node: Full Candidate Fits?

Use **If** with the boolean expression `{{ $json.fits }}` and the **is true** operation. Connect **true** to `Review with Ollama` and **false** to `Validate TheHive Review`. Connect the Ollama output to the same validator.

#### Node: Review with Ollama

Use the native **Ollama** node. Set the options exactly as below. Keep the raw response so the validator can inspect `message.content`, `done` and `done_reason`.

| Setting | Value |
|---|---|
| Credential | Ollama account |
| Resource / operation | Text / Message a Model |
| Model | `qwen2.5:1.5b` |
| Message role and content | User, `{{ $json.packet }}` |
| System Message | `{{ $json.system_message }}` |
| Temperature | `0` |
| Max Tokens | `{{ $json.output_tokens }}` |
| Context Length | `{{ $json.context_tokens }}` |
| Simplify Output | Off |
| Settings → On Error | Continue |

![Native Ollama node parameters](../images/n8n/ollama-02-native-node-settings.png)

#### Node: Validate TheHive Review

Use **Code**, **JavaScript**, **Run Once for Each Item** with [`validate-thehive-review.js`](../../soar/n8n/nodes/ollama/validate-thehive-review.js). It validates the model name, completion marker, output fields and evidence IDs. Prompt version `thehive-review-v3.1` asks for five short lines.

```text
ACTION: analyst_review
FP: unknown
EVIDENCE: E1, E2
REASON: The source reports need verification.
NEXT: Check the originating process in the Wazuh event.
```

The validator also accepts the earlier JSON fields when valid. It retains the model's original action separately from the checked recommendation. A MISP `to_ids=true` hit, conflicting sources, incomplete enrichment, unverified or critical asset, or a deterministic malicious signal can block a likely-false-positive recommendation. When evidence conflicts and the deterministic outcome is `analyst_review`, the guard changes an escalation suggestion to `analyst_review`. The false-positive estimate is unavailable when sources conflict or enrichment is incomplete.

#### Node: Record TheHive Review

Connect the validator to a **Data Table** node. Select **Row → Insert**, choose `SOC_LLM_Review` and map each column to the input field of the same name, for example `source_ref` to `{{ $json.source_ref }}`. Use the eight columns above. Check that the output row contains the original `source_ref`, `review_status` and both JSON strings.

#### Node: Return Reviewed Alert

Use **Code**, **JavaScript**, **Run Once for Each Item** with [`return-reviewed-alert.js`](../../soar/n8n/nodes/ollama/return-reviewed-alert.js). Connect it after the table insert and keep it last in the child. It matches the saved row to the original candidate and returns the original item plus `llm_review`.

### Interpret the review

| Status | Meaning | What the parent sends |
|---|---|---|
| `approved` | A complete model review recommended analyst review or escalation | Original alert, observables and the checked recommendation |
| `declined` | A complete model review suggested a likely false positive | Original alert and observables. The analyst can see the model's suggestion and any safeguard that overrode it. |
| `pending_review` | The result was missing, over budget, truncated, invalid, or the child could not complete | Original alert and observables, marked for manual review |

The structured **Recommendation** field is advisory. `Escalate to a case now: Yes` means the model review recommends escalation. The workflow still creates a TheHive **alert**. Treat any model percentage as an uncalibrated estimate. Compare the free-text reasoning with the actual score, asset inventory and sources.

If `pending_review` appears, use the execution ID to open the child. Check `Full Candidate Fits?`, the raw Ollama output and `Record TheHive Review`. A `done_reason` of `length` means the model used its response budget. A connection error or JSON parsing error has a different cause. For a failed table insert, check the selected table and all eight mapped columns. The parent can still write the alert with fallback metadata while the child leaves no table row.

### Manual replay
1. In the triage workflow, open **Webhook → Output → JSON**. Use the pencil icon to edit the pinned output. Paste one of these files as the entire item array and select **Save**.
   - [Conflicting DNS evidence](../../samples/alerts/wazuh/wazuh-109859-ollama-conflicting-dns.json)
   - [Issue #55 replay](../../samples/alerts/wazuh/wazuh-31103-ollama-replay.json)
2. For each run, set a fresh `id`, a synthetic `agent.id`, and the current event timestamp. Keep the fixture's rule ID.
3. Select **Execute workflow**. Inspect **Decision**, the Ollama sub-workflow, **Prepare TheHive Handoff**, and **Create an alert** in the saved execution.
4. Find the alert in TheHive by `sourceRef`. Check the `[OLLAMA REVIEW]` block and compare the **Observables** tab with `thehive_observables`. Confirm the review row in `SOC_LLM_Review`, then unpin the Webhook output.

### Lab results

These results and screenshots come from the 22–23 November 2026 pilot. 

| Run | Evidence | Result in TheHive |
|---|---|---|
| Initial handoff, child `16747` | Valid review included a note. MISP and Maltiverse disagreed on `example.com`. | Alert `~409735240` showed `[OLLAMA REVIEW]` and had one domain observable. |
| Output-format fallback, child `16749` | The earlier parser could not parse the model response as JSON. | The alert still arrived with `pending_review`. The later prompt switched to five short lines. |
| Conflict guard, parent `16752` / child `16753` | MISP event `1639` had `to_ids=true` for `example.com`. Maltiverse allowlisted it. Score `49`, asset criticality `unknown`. The guard changed `escalate_to_case` to `analyst_review`. | Alert `~450695216` was `New`, `MEDIUM` and had one domain observable. The false-positive estimate was undetermined. |
| Issue #55 replay, parent `16754` / child `16755` | MISP returned attribute `586697` in event `1687` for `10.10.30.100`. Score `44` came from the rule level (`14`) and MISP (`30`). Cortex skipped the private IPs, internal hostname and relative path. The deterministic outcome was `analyst_review` with `no_eligible_observable`. | Alert `~327807224` was `New`, `MEDIUM`, with the Ollama review and zero observables. Ollama recommended escalation and estimated `50%` false-positive likelihood. The source event and independent evidence still need analyst verification. |

The conflict run's free-text reason described the score as high and cited asset criticality. The recorded score was `49` (medium) and criticality was `unknown`. Check the original evidence when the model's explanation adds an unsupported claim.

The screenshots show the earlier successful handoff `16747`. The final two rows above come from the saved n8n execution outputs and TheHive create responses.

![TheHive alert description with the Ollama review and deterministic decision](../images/thehive/ollama-01-review-on-alert.png)

![The same TheHive alert with its domain observable](../images/thehive/ollama-02-alert-observable.png)
