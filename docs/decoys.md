# Decoys (Lebel)

Lebel runs decoy services you own: HTTP APIs, Redis, FTP and other line-based services, and SSH. Each mimics an
internal service from a profile you write, serves only static bait carrying a canary id, records every touch, and
autoscuttles when fingerprinted. Nothing legitimate uses a decoy, so any touch is a lead; a canary id coming back
means someone used bait they took.

```bash
fletch lebel new --list                      # templates: internal-api, iam-cache, kube-api, redis, ftp, ssh
fletch lebel new redis -o operator/lebel     # write a profile, then shape it to your estate
fletch lebel lint operator/lebel             # refuses private keys and live-looking credentials
fletch lebel run operator/lebel              # foreground; or start / status / stop for a detached hive
fletch lebel report operator/sample_logs/lebel.jsonl
```

Every line records more than the request. Each connection has an id, and a `session` line gives its duration, bytes
and the gaps between requests (and records a connection that sent nothing parseable). HTTP clients are fingerprinted
by header order, and a browser user agent on a script's order is flagged (`ua_mismatch`). A TLS ClientHello sent to
any decoy, TLS or not, is recorded as its JA4 with the SNI and ALPN it asked for. URLs, addresses and domains in
query strings, bodies and commands are extracted, after URL and base64 decoding. On Linux the first line carries the
handshake RTT and TCP traits. With `--intel` (or `intel` in hive.toml) lines are tagged with framework indicators as
they are written. Use `{trace}` in stealable bait: it is the canary id plus a code for that decoy and route, so a
value that comes back says which bait was taken and whether it was used at another decoy. Every line is hash-chained
to the one before; `fletch lebel verify` checks it and the report prints the head. `[capture] raw_bytes` keeps the
first bytes of each connection verbatim (it requires `secrets = "plain"`).

In a run, the `deception` skill (medium temperament and above) drives the same through five tools: `lebel_lint`,
`lebel_deploy`, `lebel_status`, `lebel_report` and `lebel_stop`. Deploying is a change: approval follows the
temperament, and the bind address is checked against `scope.toml`. Telemetry goes to `sample_logs/lebel.jsonl`,
where `read_log`, incident reports and framework fingerprinting read it (an agent's user agent or SSH HASSH can match
a known framework).

A hive runs in one process on one event loop: no thread per decoy or connection, about 11,500 plain HTTP requests a
second on two cores (about 6,000 when every request carries a payload to extract), and hundreds of simultaneous
connections answered rather than dropped. Profiles: `fletch lebel new hive`
for every setting, and the comments in each template.
