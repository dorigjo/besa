# n8n Development Dependency Audit

Snapshot: 2026-12-06, from `npm ci --include=dev` and `npm audit --json` in
`n8n-nodes-besa/`. The package lock resolved `n8n-workflow@2.50.5`,
`@n8n/eslint-plugin-community-nodes@1.5.0`,
`@typescript-eslint/typescript-estree@8.70.0`, and `minimatch@10.2.6` in the
affected nested path. The root `minimatch@11.0.10` is already outside the two
reported vulnerable ranges.

## Findings

The seven npm audit package entries are dependency-path aggregations, not
seven distinct vulnerabilities. This snapshot contains three underlying
advisories:

| Advisory | Locked path | Scope | Assessment |
| --- | --- | --- | --- |
| [GHSA-g3hv-75wg-m249](https://github.com/advisories/GHSA-g3hv-75wg-m249) | n8n ESLint plugin -> `@typescript-eslint/typescript-estree@8.70.0` -> `minimatch@10.2.6` | Development | Affected. The only published patched line reported by the advisory is minimatch 11. That release is ESM; the locked TypeScript-ESTree package is CommonJS and declares support back to Node 20.9, while unflagged `require(esm)` support is only available from Node 20.19. A blanket override can break supported lint/test environments. Do not apply without a compatible upstream package and verified Node matrix. |
| [GHSA-c859-jr93-m5j4](https://github.com/advisories/GHSA-c859-jr93-m5j4) | Same nested `minimatch@10.2.6` path | Development | Affected. The advisory's patched version is 11.0.8; the same module-format and declared-runtime constraint applies. |
| [GHSA-mrhx-c7xc-m3w5](https://github.com/advisories/GHSA-mrhx-c7xc-m3w5) | `n8n-workflow@2.50.5` -> `@n8n/expression-runtime@0.41.4` -> `zod@3.25.76` | Development | The current npm advisory range flags this version. The available fix is Zod 4.6.6+, while the n8n dependency path pins Zod 3.25.76. Forcing Zod 4 across that boundary is an unsupported major replacement; await a compatible upstream n8n dependency update or validate a supported n8n release. |

The remaining npm audit entries are aggregate findings on
`@n8n/eslint-plugin-community-nodes`, `@typescript-eslint/typescript-estree`,
`@typescript-eslint/utils`, `@n8n/expression-runtime`, `n8n-workflow`, and
`minimatch`. They do not represent additional advisory identities in this
snapshot. The audit reported 3 moderate and 4 high package entries, 0 critical.

## Exposure and Limits

These are development dependencies used for linting, type checking, builds,
and CI. They are not dependencies in the published `n8n-nodes-besa` runtime
artifact. This reduces production reachability but does not make the CI or
developer-toolchain exposure zero. No arbitrary untrusted glob pattern is
passed by BESA runtime code to the affected minimatch instance; reachability
of the reported minimatch denial-of-service condition is conditional on
attacker-controlled patterns reaching the affected optimization path.

`npm ci --include=dev` completed successfully. `npm audit --omit=dev` is the
relevant package-runtime check. Keep these findings visible; do not dismiss,
override, or describe the n8n development tree as vulnerability-free. Recheck
only when an upstream package, supported Node floor, or lockfile changes.

## Resolution Gate

Remediate when an upstream release provides a compatible dependency graph,
or when BESA explicitly raises its supported n8n/Node minimum and the complete
Node 20/22/24 build, lint, package, and integration matrix passes. Until then,
keep the exposure classified as development/CI risk and avoid unreviewed
major overrides.

## Registry Recheck: 2026-12-06

The audit was rerun on the current lockfile using `NODE_OPTIONS=--use-system-ca`
so npm could validate the registry certificate against the host trust store.
`npm audit --json` returned the same seven dependency-path entries, three
underlying advisories (the two minimatch advisories and the Zod advisory), and
0 critical findings. `npm audit --omit=dev --json` returned 0 findings.

Registry metadata confirms that published
`@n8n/eslint-plugin-community-nodes` versions 0.40.1, 0.41.0, 0.42.0 and
1.5.0 all pin `@typescript-eslint/typescript-estree@8.70.0`; those releases do
not resolve the minimatch findings. npm's proposed 0.32.0 downgrade permits a
patched parser, but is a major downgrade and its recommended lint-rule set is
weaker than the current upstream configuration. It was tested in isolation and
not accepted as a security fix.

The current registry `n8n-workflow@3.4.2` depends on
`@n8n/expression-runtime@1.4.2`, which still pins `zod@3.25.76`. The audit's
suggested `n8n-workflow@1.75.1` remediation is a major downgrade from the
supported 2.x integration baseline. Neither path is a compatible Zod fix.
Revisit only when n8n publishes a supported dependency graph using patched
parser/Zod versions without dropping the community-node lint protections.
