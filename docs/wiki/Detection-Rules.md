# Detection Rules

![Detection rules](images/12-detection-rules.webp)

Detection is deterministic — no AI decides whether something is a finding. Each rule has an ID (e.g. `VGL-AUTH-001`),
provider scope (`any`, `gcp`, `aws`, `azure`), severity, MITRE ATT&CK techniques, version, approval status, finding
count, owner and an enabled switch. A built-in rule set (`vigil-content`) is installed for every organization.

- **Run detection (last 24h)** re-runs all enabled rules over recent events; **Recent detection runs** shows each run's
  window, rule count, findings and status.
- **Import Sigma rule** accepts the JSON form of a Sigma rule (field maps with `|contains`, `|startswith`,
  `|endswith`, `|re`, list values, and simple `and` / `or` / `and not` conditions). Anything else is rejected rather
  than approximated.
- Rules proposed by agents stay **disabled until a human approves them**.

**Behavioural rules** (`VGL-BHV-*`, kind `behavior`) look at everything one actor — an IP, an identity, a client
fingerprint or a credential — did in a time window and measure *how* it behaved: request rate, machine-regular
timing, sequential-id enumeration, 404/403 ratios, retrying with a changed request after being denied, cloud API
breadth, permission probing, secret reads, IAM exploration, never-seen endpoints and several actors working through
the same targets. A rule fires when enough of its conditions match; conditions are fixed thresholds or "unusual for
this organization" compared with a 14-day baseline. They describe behaviour only and never claim which tool or AI
model is behind it. The seven built-in behavioural rules ship **disabled** until tuned; enable them per rule.

Changing rules needs the admin or owner role. Check changes against the replay suite in [[Evaluation and Performance]].
