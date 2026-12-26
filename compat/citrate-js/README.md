---
created: 2026-12-26T23:16:00Z
branch: feat/tok1b-sdk-20261226
author: Citrate SDK maintainers and Codex
status: candidate
sprint: SDK-TOK1B
---

# @citratelabs/citrate-js (deprecated)

This scoped compatibility package re-exports the matching version of
[`@citratelabs/sdk`](https://github.com/CitrateNetwork/citrate-sdk-js) for one migration
cycle. Replace imports of `@citratelabs/citrate-js` with `@citratelabs/sdk` and remove
the shim after checking your application. The unscoped `citrate-js` name is reserved.

This preview pins `@citratelabs/sdk@0.6.0-rc.1`. Until publication, install both local
tarballs together if you need to test existing imports. See the [migration notes](https://github.com/CitrateNetwork/citrate-sdk-js/blob/feat/tok1b-sdk-20261226/CHANGELOG.md).
