# Sending to a SIEM

Fletch can tell Splunk, Elastic and Wazuh what its tools do, within seconds: every call, refusal, approval, undo and
verdict. It reads them from the audit log, which already holds every call Fletch makes, so a new tool needs nothing extra.

```bash
fletch siem test       # one harmless event to each destination
fletch siem status     # what was sent, and what is failing
fletch siem send       # send what is new now, then stop (for cron)
fletch siem follow     # keep sending, as a separate process
```

`fletch run`, `watch`, `queue` and `case` send on their own while they run. Use `follow` as well if a killed run should
still be reported: two senders never send at the same time. When a SIEM is down nothing is lost and no run waits: the
events go out once it is back. An event a SIEM will never accept is kept in `state/siem/NAME.refused.jsonl` and the rest
go on.

## Setting up

Remove the `#` from a block in `operator/siem.toml`. It never holds a token, only the name of the environment variable
that does. Plain `http` is refused except to this machine.

**Splunk.** Create an HTTP Event Collector token without indexer acknowledgement. Events have the sourcetype
`fletch:audit`.

**Elastic.** Create an API key that can do no more than add documents, and use its `encoded` form:

```
POST /_security/api_key
{"name": "fletch", "role_descriptors": {"w": {"indices": [
  {"names": ["logs-fletch.*"], "privileges": ["auto_configure", "create_doc"]}]}}}
```

Events follow the Elastic Common Schema, with everything Fletch knows under `fletch.`. Each has a fixed id, so one that
is sent twice is kept once.

**Wazuh.** Fletch appends to a file that the Wazuh agent on the same machine reads. On the agent, in `ossec.conf`:

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/fletch-siem.json</location>
</localfile>
```

On the manager, copy `fletch/data/siem/wazuh_fletch_rules.xml` to `/var/ossec/etc/rules/` and restart it. Without the
rules Wazuh reads the events and shows none.

## What to alert on

| Watch for | Splunk (`sourcetype=fletch:audit`) | Elastic (KQL) | Wazuh rule |
|---|---|---|---|
| A tool changed something | `kind=tool risk!=read status=ok` | `fletch.kind:tool and not fletch.risk:read and event.outcome:success` | 117502, 117503, 117506 |
| A tool was aimed outside its scope | `status=scope_violation` | `fletch.status:scope_violation` | 117505 |
| Something waits for approval | `kind=unattended_queued` | `fletch.kind:unattended_queued` | 117502 |
| An undo failed | `kind=pursue_undo ok=false` | `fletch.kind:pursue_undo and fletch.ok:false` | 117503 |
| The audit log was changed | `kind=audit_broken` | `fletch.kind:audit_broken` | 117504 |
| The watcher went silent | no `kind=unattended_heartbeat` for an hour | the same | |

`severity` is `info`, `low` (reads), `medium` (changes, refusals, approvals), `high` (disruptive actions, scope violations,
malicious verdicts, failed undos) or `critical` (the log was changed).

## What it does and does not see

- **A changed log is reported.** Each audit line carries the hash of the one before it, and the sender checks that as it
  reads: a log that was cut, replaced or edited ahead of the sender raises `audit_broken`. A line edited *after* it was
  sent is not noticed here; the SIEM has the original, and `fletch audit verify` finds the change.
- **Calls are reported when they finish.** One that is killed halfway leaves no line, though an announced one was
  reported as a `notice`.
- **Only what Fletch runs.** Someone who starts `scripts/host.py` by hand is not seen.
- **Stand-in tools look real.** The starter's `block_*` and `isolate_host` only print, and are still reported as `ok`.
- Tool output is never sent. Arguments are, so host names, account names and paths leave the machine. The model's own
  words are sent only with `"narrative"` in `send`.
- Splunk may hold an event twice if a connection broke at the wrong moment: `| dedup id`.
