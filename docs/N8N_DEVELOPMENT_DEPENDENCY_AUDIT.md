# n8n Development Dependency Audit

## 2026-12-15 recheck

The current full n8n audit reports 9 aggregate entries (3 high, 6 moderate)
covering 6 advisory identities. Production-only audit reports zero. GitHub
reports open development alerts #69, #72 (minimatch) and #76 (css-what).

Additional path: `@n8n/eslint-plugin-community-nodes@1.5.0` ->
`css-select@6.0.0` -> `css-what@7.0.0`. The plugin's icon contrast rule
uses css-select on SVG selectors. Advisories
[GHSA-4x64-245j-54h4](https://github.com/advisories/GHSA-4x64-245j-54h4),
[GHSA-2xp8-p559-r942](https://github.com/advisories/GHSA-2xp8-p559-r942)
and [GHSA-9j36-46c5-8qff](https://github.com/advisories/GHSA-9j36-46c5-8qff)
cover structural delimiters and deeply nested selectors. Treat untrusted SVG
lint input as a potential CI denial-of-service surface. No runtime exposure
through the published BESA package was found in the production dependency audit.

The latest plugin 1.7.0 still requests css-select ^6; css-select 6 requests
css-what ^7. The patched css-what 8.1.0 is outside that range. Do not silently
force the major override or remove the icon contrast rule. Requalify when a
compatible upstream graph is available. The previously documented minimatch
and Zod findings remain open.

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

## Registry recheck: 2026-12-15

On the unchanged n8n lockfile, `npm audit --omit=dev --json` returned zero
findings. The full audit returned nine aggregate entries (four high, five
moderate, zero critical), covering six underlying advisories. In addition to
the previously listed minimatch and Zod advisories, `css-what` 7.0.0 is affected
by [GHSA-4x64-245j-54h4](https://github.com/advisories/GHSA-4x64-245j-54h4),
[GHSA-2xp8-p559-r942](https://github.com/advisories/GHSA-2xp8-p559-r942), and
[GHSA-9j36-46c5-8qff](https://github.com/advisories/GHSA-9j36-46c5-8qff).
These concern CSS selector serialization/injection and recursive parser or
serializer exhaustion; reachability in BESA's published runtime was not found.
They remain relevant to development tooling handling untrusted selectors.

The locked path is `@n8n/eslint-plugin-community-nodes@1.5.0 -> css-select@6.0.0
-> css-what@7.0.0`. Registry metadata for the latest plugin, 1.6.1, still
requires `css-select ^6.0.0`, which requires `css-what ^7.0.0`; the patched
`css-what` is 8.1.0. `css-select` 7 requires Node >=20.19.0. A compatible
upstream plugin update is needed before adopting that major change without
overrides or changing the supported Node floor. No override was applied.
The GitHub default-branch Dependabot list showed only the two minimatch alerts;
the local audit covers a broader graph and must not be equated to that list.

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
