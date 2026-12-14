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
| [GHSA-g3hv-75wg-m249](https://github.com/advisories/GHSA-g3hv-75wg-m249) | n8n ESLint plugin -> `@typescript-eslint/typescript-estree@8.70.0` -> `minimatch@10.2.6` | Development | `10.2.6` is in the advisory range; its documented amplification requires `optimizationLevel >= 2`. The current parser call supplies only `{ dot: true }`, whose minimatch default is level 1. See the 2026-12-07 reachability test below. A compatible upstream graph is still preferred over an unreviewed override. |
| [GHSA-c859-jr93-m5j4](https://github.com/advisories/GHSA-c859-jr93-m5j4) | Same nested `minimatch@10.2.6` path | Development | `10.2.6` is in the advisory range. This advisory concerns incorrect `minimatch.escape()` output; the current TypeScript-ESTree/parser path does not call `escape()`. See the 2026-12-07 reachability test below. |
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
when an upstream package, supported Node floor, lint configuration, or
lockfile changes.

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

## Runtime Reachability Recheck: 2026-12-07

On current `main` commit `5577baaeb7b9266e0fd63d6228075fd7dc102a26`,
`npm ci --include=dev --ignore-scripts` succeeded. A fresh
`npm audit --json` reported 7 aggregate package entries (0 critical, 4 high,
3 moderate) covering the same three advisory identities; `npm audit
--omit=dev --json` reported 0. The dependency path remains the one listed
above.

Source inspection found that the nested parser imports `minimatch` from
`useProgramFromProjectService.js` and calls it only from
`filePathMatchedBy(...allowDefaultProject)`, with `{ dot: true }`. The
effective ESLint configuration for `nodes/Besa/Besa.node.ts` has empty
`parserOptions` and does not enable `projectService`. A runtime wrapper around
that exact nested matcher observed **0 calls** during `ESLint.lintFiles(["."])`;
the run had 0 errors and the same 2 existing warnings. The ordinary lint path
therefore did not exercise the affected matcher. The parser does not call
`minimatch.escape()`. The advisories remain in the installed development tree,
so this is a scoped reachability result, not a dismissal or a claim that every
future lint configuration is safe.

The compiled community-node package externalizes `n8n-workflow`; its pack
contains 9 runtime/documentation files and no Zod or minimatch dependency.
`npm test` passed 33/33 and `npm run pack:check` passed on the unchanged main
lockfile. This describes the BESA package surface, not the security of an
operator's installed n8n host.

An isolated candidate overrode the plugin's `@typescript-eslint` parser and
utils from 8.70.0 to 8.74.0. `npm ci` and `npm ls` resolved that graph without
minimatch 10, using the already-used minimatch 11.0.10. The candidate's lint
run failed on the existing
`@n8n/community-nodes/no-overrides-field` rule. No tests were weakened; the
candidate was discarded, and no package files changed. The rule is not
bypassed. npm metadata still reports plugin 1.5.0 as latest stable, pinning
8.70.0; versions 0.42.0 and 1.4.1 have the same pins.

Registry recheck also confirmed `n8n-workflow@2.50.6` still pins
`@n8n/expression-runtime@0.41.5` -> `zod@3.25.76`; current `n8n-workflow@3.4.2`
uses expression-runtime 1.4.2, which also pins Zod 3.25.76. Neither provides
a compatible remediation for the Zod advisory. The remaining alerts stay
visible; no incompatible override or major n8n migration was accepted.

## Registry Recheck: 2026-12-11

On the current `n8n-nodes-besa/package-lock.json`, `npm audit --prefix
n8n-nodes-besa --json` reported 9 aggregate vulnerable package entries (4
high, 5 moderate, 0 critical), representing 6 unique GHSA advisories. The
root `npm audit --omit=dev --json` returned 0 production findings. The audit
used npm 11.18.0 / Node 24.22.2 with `NODE_OPTIONS=--use-system-ca`; TLS
verification remained enabled. The n8n lockfile remains at
`n8n-workflow@2.50.9`, `@n8n/eslint-plugin-community-nodes@1.6.1`,
`@typescript-eslint/typescript-estree@8.70.0`, `minimatch@10.2.6`,
`css-select@6.0.0`, `css-what@7.0.0`, `@n8n/expression-runtime@0.41.8`, and
`zod@3.25.76`.

The six advisory identities are the two minimatch advisories
(`GHSA-g3hv-75wg-m249`, `GHSA-c859-jr93-m5j4`), three css-what advisories
(`GHSA-4x64-245j-54h4`, `GHSA-2xp8-p559-r942`, `GHSA-9j36-46c5-8qff`), and
the Zod advisory (`GHSA-mrhx-c7xc-m3w5`). npm aggregates these across nine
package nodes: the community lint plugin, its nested TypeScript-ESLint parser
and utils, css-select/css-what, n8n-workflow, expression-runtime, zod, and
minimatch. The parser path is
`@n8n/eslint-plugin-community-nodes@1.6.1` ->
`@typescript-eslint/typescript-estree@8.70.0` -> `minimatch@10.2.6`; the CSS
path is the same lint plugin -> `css-select@6.0.0` -> `css-what@7.0.0`; the
Zod path is `n8n-workflow@2.50.9` ->
`@n8n/expression-runtime@0.41.8` -> `zod@3.25.76`.

Registry metadata on this date reports `@n8n/eslint-plugin-community-nodes@1.6.1`
as latest and it pins the affected 8.70.0 parser/utils plus `css-select ^6`.
`n8n-workflow@3.5.3` is the current registry version checked; it still depends
on `@n8n/expression-runtime@1.5.3`, whose metadata still pins `zod@3.25.76`.
Thus neither a compatible plugin update nor upgrading the workflow package
within the current n8n 2.x/3.x peer contract removes these findings. npm's
suggested `n8n-workflow@1.75.1` is an incompatible major downgrade. The
patched minimatch and css-what versions are outside the respective locked
dependency ranges; forcing them would be an unverified major replacement.

The affected paths remain development/CI dependencies and are not bundled in
the published n8n node runtime package. That limits production exposure, but
does not make the CI dependency risk zero. No compatible, coverage-preserving
remediation was verified in this recheck. Do not remove the n8n community
lint preset, downgrade it, or add an override to make the audit green. Recheck
when n8n publishes compatible parser, CSS parser, or Zod dependency updates.

## Registry and Dependabot Recheck: 2026-12-12

The authorized GitHub API reports open default-branch alerts #69
(`GHSA-g3hv-75wg-m249`) and #72 (`GHSA-c859-jr93-m5j4`) against
`n8n-nodes-besa/package-lock.json`. Both resolve to the nested
`minimatch@10.2.6` above. GitHub lists first patched versions `11.0.1` and
`11.0.8`, respectively; the actual parent dependency range is
`^10.2.2`, so those patches are not semver-compatible with the parser pinned
by the latest published community lint plugin.

With TLS verification enabled and the host system CA enabled, the current
registry still reports `@n8n/eslint-plugin-community-nodes@1.6.1` as latest,
and `n8n-workflow@3.5.3` as the current workflow package. The minimatch 10.x
registry line still ends at `10.2.6`; the separate `minimatch@11.0.10` already
used by another dependency does not replace the nested 10.x copy. A fresh
`npm audit --json --prefix n8n-nodes-besa` again reports 9 aggregate entries
(4 high, 5 moderate, 0 critical; 6 unique advisories). No compatible,
coverage-preserving update was identified; do not force the major replacement,
add an override, or dismiss the two alerts.

## Registry Recheck: 2026-12-13

The audit was repeated against the current `n8n-nodes-besa/package-lock.json`
with Node's system CA trust enabled. `npm audit --json --prefix
n8n-nodes-besa` again reported 9 aggregate vulnerable package nodes (4 high,
5 moderate, 0 critical; 6 unique GHSA identities). The root production audit
(`npm audit --omit=dev --json`) reported 0 findings. The affected packages
remain confined to the n8n development and CI toolchain and are not included
in the packed community-node runtime artifact; this does not remove CI supply-
chain risk.

Current registry metadata still provides no compatible, coverage-preserving
update for the pinned minimatch, css-what, and Zod dependency paths described
above. The compatible n8n community lint plugin remains pinned to the affected
TypeScript-ESLint and CSS parser ranges; upgrading to an incompatible major,
using an npm override, or removing the lint preset would not be an acceptable
remediation. The advisories are therefore externally blocked on upstream
compatible releases. Recheck after upstream dependency metadata changes; keep
the findings visible and do not weaken lint, TLS, or audit gates.

## Registry Recheck: 2026-12-14

On PR #101 candidate `888f757efe495b7a4a65ef43b0111bfee506b599`,
`npm audit --json --prefix n8n-nodes-besa` returned 9 aggregate vulnerable
package nodes (4 high, 5 moderate, 0 critical) across the same six advisory
identities. `npm ls --all --prefix n8n-nodes-besa` confirmed the installed
paths: community lint plugin 1.6.1 -> TypeScript-ESTree 8.70.0 -> minimatch
10.2.6; community lint plugin 1.6.1 -> css-select 6.0.0 -> css-what 7.0.0;
and n8n-workflow 2.50.9 -> expression-runtime 0.41.8 -> Zod 3.25.76.
The directly declared TypeScript-ESLint 8.74.0/minimatch 11.0.10 copy does not
replace the plugin's exact nested 8.70.0/minimatch 10.2.6 path.

`npm audit --omit=dev --json --prefix n8n-nodes-besa` and the root
`npm audit --omit=dev --json` both returned zero findings. Registry metadata
under Node system CA trust still reports community lint plugin 1.6.1 as
`latest`; it pins TypeScript-ESLint 8.70.0 and requires css-select `^6.0.0`.
The current stable n8n-workflow is 3.5.3 and the `release-v2` tag is 2.50.9;
their expression-runtime 1.5.3/0.41.8 metadata both pins Zod 3.25.76. No
compatible upstream release was available in this recheck.

The official advisory records list minimatch fixes at 11.0.1 and 11.0.8,
css-what at 8.1.0, and Zod at 4.6.6: [GHSA-g3hv-75wg-m249](https://github.com/advisories/GHSA-g3hv-75wg-m249),
[GHSA-c859-jr93-m5j4](https://github.com/advisories/GHSA-c859-jr93-m5j4),
[GHSA-4x64-245j-54h4](https://github.com/advisories/GHSA-4x64-245j-54h4),
[GHSA-2xp8-p559-r942](https://github.com/advisories/GHSA-2xp8-p559-r942),
[GHSA-9j36-46c5-8qff](https://github.com/advisories/GHSA-9j36-46c5-8qff), and
[GHSA-mrhx-c7xc-m3w5](https://github.com/advisories/GHSA-mrhx-c7xc-m3w5).
Those fixed lines remain outside the actual parent ranges or replace a pinned
Zod major. Do not force them through overrides, remove lint rules, or reduce
coverage. Classification remains upstream-blocked development/CI risk, not
zero risk and not production dependency exposure.
