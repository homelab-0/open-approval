# Declarative per-Tenant Policy where the most restrictive value wins

Each Tenant's Policy is a declarative document, mounted as a file and loaded into Postgres as immutable versions identified by content hash. There's no admin API or UI for editing it. Every rule that matches an Invocation applies, and for each setting the most restrictive value wins: a deny rule beats any allow, the narrowest Grant shape and lowest ceiling win, and the shortest lifetime wins. An Invocation that matches no rule is denied. An approval service has to be easy to audit, so we chose a file that can be diffed and reviewed and a combination rule where adding a rule can only tighten access. We gave up the ability to make a narrow exception that loosens a broad rule: admins write a permissive base and tighten it.

## Considered Options

- **First match in file order wins** (firewall style): reordering rules silently changes access, and a broad rule placed early shadows a tighter one.
- **Most specific rule wins**: ties between rules that are equally specific on different fields have no obvious answer, and a narrow rule can quietly loosen a broad one.
- **Policy edited through an admin API or UI**: needs its own authorization model and audit for edits to policy, and it can't be reviewed as a diff. Out of scope for the MVP, and it could be added later as a writer of the same versioned documents.

## Consequences

Policy is evaluated against the Invocation being authorized, not against the Grant's pattern. So a broad lease never authorizes an action that a tighter rule limits to a narrower shape.
