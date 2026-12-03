# Exposure

![Exposure](images/37-exposure.webp)

What identities in your clouds **could** reach, computed from a read-only configuration inventory — who holds which
permissions, who can act as whom, and which resources are public. It is configuration, not activity, and no AI is
involved.

Turn it on per cloud connection under [[Connections]] (**Inventory → Turn on**). Vigil then reads IAM policies, role
assignments and resource metadata once a day (and on **Run now**) through list/search APIs only, and never changes
anything. The read-only roles to grant are in the
[self-hosting guide](https://github.com/OneLab-X/vigil/blob/main/docs/SELF_HOSTING.md#exposure-inventory-optional).

For each account the page shows:

- **Public exposure** — resources readable by anyone (for example a bucket granted to `allUsers`).
- **Who can administer the account** — directly, or **indirectly** by acting as another identity first.
- **Who can read secrets**, and through how many hops.
- **Indirect paths** — privilege escalation through impersonation, group membership or key creation.

Every path says "reachable per configuration as of <time>". Anything Vigil cannot evaluate (IAM conditions, deny
statements, AWS SCPs and permission boundaries, organization policies, Azure deny assignments) marks a path
**uncertain**; the limitations of each inventory are listed at the bottom. Tag a resource `crown-jewel=true` to treat
it as a sensitive target.

Inside an incident, the **Attack paths** tab applies the same analysis to the identities that incident used and shows
the next plausible stage and the control that cuts it — see [[Incidents]].
