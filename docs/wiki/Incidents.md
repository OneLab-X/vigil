# Incidents

Detections are correlated into incidents (cases) by entity — for example a source IP or a cloud principal — so
repeated findings attach to one open case instead of creating new ones. With campaign correlation
(`VIGIL_CORRELATION_MODE=campaign`), activity spread across rotating IPs, identities and keys is joined into one
**campaign** incident, and every link records why it was made.

## Incident list

![Incident list](images/03-incidents.webp)

Filter by status, kind (campaign / single actor) and severity. **Stage** is the furthest kill-chain stage the case
reached with a successful event ("tried …" when it was only attempted).

## Incident workspace

![Incident detail](images/04-incident-detail.webp)

Top bar: severity, status, primary entity and time span, plus actions — move to a new status, change severity, assign,
and **Run AI investigation** (masked by default; *Run unmasked* needs admin and is audited).

- **AI investigation result** — verdict, severity and confidence, a summary, a timeline whose entries link to the
  original events, impact assessment, and **contradictory findings** the agent had to report.
- **Recommended actions** — proposed by the agent, approved or rejected by a human. Vigil never executes them;
  record the ticket reference and the final action taken.
- **Detections** — the rules that fired, with MITRE technique and rule version.
- **Related entities**, **Analyst notes**, and **Feedback → knowledge proposal** (see [[Security Knowledge]]).

![Campaign overview](images/30-campaign-overview.webp)

**Campaign / Activity overview** (top of the workspace) — a stage bar (solid = achieved with a successful event,
faded = only attempted), actor counts (IPs, identities, keys), networks, client fingerprints, events succeeded vs
failed/denied, detections, duration, top targets and the strongest behavioural signals. Everything here is computed
from stored data; nothing is AI-generated. Reaching **credential access** or **discovery** raises severity to at least
*high*, **lateral movement** or later to *critical*, and sends an "Attack progressed to a new stage" alert.

The lower panel has these tabs:

| Tab | Shows |
|---|---|
| Timeline | One swim lane per actor; dots coloured by kill-chain stage, filled when the event succeeded. Click a dot for the event. A list view is under the chart |
| Graph | Actors and infrastructure → detections → targets. Accent lines are the entities that caused a detection to be linked. Select a node to highlight its connections; switch to **List** for a table view |
| Why linked | Each detection with how it joined (founding, attach, bridge, analyst merge/split) and its scored reasons. Analysts can **Reject link** (optionally marking the linking entity as shared infrastructure so it never links again), **Split out** a detection, or **Merge** another open incident in. The decision history is kept |
| Attack paths | What the incident's identities could reach next per the latest cloud configuration inventory, the next plausible stage and the control that cuts it |
| Response | A response plan drafted from playbooks, attack-path cut points and AI recommendations. Analysts accept, reject, edit or add steps and submit; an admin or owner approves (two different people, not the submitter, for critical incidents). Steps carry copy-ready commands that **you** run — Vigil never executes them. After you mark a step done, Vigil verifies it from logs (no further activity) or a fresh configuration inventory, and completes the plan when every step is verified |

### Campaign views

![Timeline: one lane per actor, coloured by kill-chain stage](images/31-campaign-timeline.webp)
![Graph: actors and infrastructure → detections → targets](images/32-campaign-graph.webp)
![Why linked: scored reasons per detection, with reject / split / merge](images/33-campaign-why-linked.webp)
![Attack paths: what the identities could reach next and the control that cuts it](images/34-campaign-attack-paths.webp)
![Response plan with copy-ready commands you run yourself](images/36-campaign-response.webp)
![Campaign graph in dark mode](images/38-dark-campaign-graph.webp)

### Investigation result (observed / hypothesised / unknown)

For campaign cases the AI result separates **Observed** facts (each citing retrieved events), **Hypothesised**
inferences (with confidence, supporting events or correlation links, and what would confirm or refute them) and
**Unknown** questions, plus the likely objective, whether the activity is coordinated, a behaviour-only automation
assessment (never a guess at which model or tool) and ATT&CK techniques backed by evidence.

![AI investigation result with observed, hypothesised and unknown columns](images/35-campaign-verdict-v2.webp)
| Evidence | Every claim in the verdict with the event it cites; each is checked against stored evidence (*verified*) |
| Supporting events | The events correlated into this case |
| AI reasoning trace | Every tool call the agents made, with arguments and results |
| Audit history | Every change to the case, by whom and when |

![Supporting events](images/05-incident-events.webp)
![AI reasoning trace](images/06-incident-ai-trace.webp)
![Audit history](images/07-incident-audit.webp)

![Incident detail in dark mode](images/28-dark-incident-detail.webp)
