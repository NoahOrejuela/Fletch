# Tools for real hosts

The starter `tools.toml` can look at, and act on, real Windows, Linux and macOS machines. The tools have the same names
everywhere and use only what ships with the system: `scripts/host.py` runs `windows.ps1` (PowerShell 5.1 or later) or
`posix.py` (Python 3.8 or later).

## Evidence

Offered in the `ir-malware-host` skill; add them to the `tools` of any other that should have them. Where a rule in code finds something that stands out, the line says `FINDING` and why; whether
it matters is still for the skill to decide. A source that is missing or cannot be read is said so in words.

| Tool | Shows |
|---|---|
| `host_events` | Logons, sudo, account changes, services, tasks, Sysmon and PowerShell, antivirus ... by kind, from the system's own logs |
| `host_processes` | Path, command line, parent, user, start time |
| `host_connections` | Open connections and listeners right now, and the program behind each |
| `audit_connections` | The same, watched for up to 90 seconds: shells and script interpreters talking to the internet, repeated new connections, programs deleted from disk, unsigned (Windows) or run from odd folders |
| `host_persistence` | Services, scheduled jobs, run keys, launch agents, WMI subscriptions, start-up files and hooks |
| `host_file` | Hash, signer or package, owner, times. Never the content |
| `host_iam` | Accounts, administrators, sudo rules, SSH keys, sessions, and their weak spots |
| `host_protection` | Antivirus, firewall, logging and security agents: on or off, exclusions, detections |

Two more look beyond one host. Add them to the `tools` of a skill that should have them:

| Tool | Needs |
|---|---|
| `iam_directory` | A Windows host joined to Active Directory. Kerberoastable accounts, accounts without pre-authentication or password, unconstrained delegation, stale and privileged accounts |
| `iam_aws` | The `aws` command line tool and a profile with the `SecurityAudit` policy. Missing MFA, old and unused keys, root use, administrators, roles any account may assume |

## Responses

| Tool | Undone by |
|---|---|
| `stop_process` | nothing |
| `quarantine_file` | `restore_file` (the file is moved, never deleted) |
| `disable_service` | `enable_service` |
| `disable_task` (Windows) | `enable_task` |
| `disable_account` (local accounts) | `enable_account` |

No starter skill lists these, so no model is offered them until you add them to a skill, for example in
`skills/ir-malware-host/SKILL.md`:

```
tools: [host_events, ..., block_destination, isolate_host, stop_process, quarantine_file, disable_service, disable_account]
```

At `medium` each one then asks first. **At `high` they run without asking.** In unattended runs they also need a rule.
The scripts refuse what the system or its security depends on, the account Fletch runs as, the last administrator, and
anything already in the state asked for.

Disabling an account stops new logins, by password and SSH key. Programs it already runs are listed, not stopped.

**The older response tools are still stand-ins** that print what they would do. To make `collect_triage`,
`block_destination`, `block_source`, their undos and `check_blocked` real, change `scripts/respond.py` to
`scripts/host.py` in those six entries. A block uses the Windows firewall, nftables, or macOS's packet filter; on Linux
and macOS it ends at a restart. Host isolation is left to your EDR.

## Setting up

- **Run Fletch elevated**, or with `sudo`. Without that much evidence is out of reach, and every change is.
- **This machine:** put its name in `scope.toml`, or use `127.0.0.1`, which the starter already has in scope.
- **Other machines:** list them in `hosts.toml`, by SSH (Linux, macOS) or WinRM (Windows to Windows). A host that is not
  listed is never contacted, whatever an alert or a model calls it. Nothing is installed on the other side.

## Investigating a live machine

```bash
sudo -E fletch run --start ir-malware-host "127.0.0.1 has been slow and makes odd connections. Investigate the live host."
```

Starting at `ir-malware-host` matters: the router hands off on a line in a log, and here there is no log yet. Tool output
is dense, so give `--context-chars` about twice your server's context in tokens (26000 worked for a 12k context).

## What is tested

CI runs `tests/live_host_tools.py` on fresh Windows, Linux and macOS machines. It creates a process, file, service,
task, account and connection, contains each one through Fletch, checks from outside that the block or lockout really
holds, and undoes it. Do not run it on a machine you care about. `iam_directory` has not been run against a real domain,
`iam_aws` only against a simulated account, and WinRM to a second machine not at all.
