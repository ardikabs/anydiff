# Changelog

## [0.2.0](https://github.com/ardikabs/anydiff/compare/v0.1.1...v0.2.0) (2026-11-30)


### ⚠ BREAKING CHANGES

* the pre_analyze and post_analyze hook stages are removed and are rejected as unknown stages; the default pipeline has 9 stages. Hooks no longer emit anomalies: HookResponse.Anomalies/Glossary, StageOutcome.Anomalies/Glossary, the expr hook `emit_anomaly` block and config.HookAnomalyConfig are gone. Use a `rules:` entry instead. `excluded_from_heuristics` moves from pre_analyze to post_classify.

### chore

* release as minor bump ([67fe8a5](https://github.com/ardikabs/anydiff/commit/67fe8a5d81316b0175e8170c9aefa28e28729e6d))


### Features

* new pipeline format with rules as the only source of findings and add table output ([#5](https://github.com/ardikabs/anydiff/issues/5)) ([b6528d2](https://github.com/ardikabs/anydiff/commit/b6528d2eb36fdfa8cb825129446ae00c7c8eecf8))

## [0.1.1](https://github.com/ardikabs/anydiff/compare/v0.1.0...v0.1.1) (2026-11-29)


### Bug Fixes

* **terraform:** filter provider-managed and null-to-empty noise in out-of-band drift detection ([#2](https://github.com/ardikabs/anydiff/issues/2)) ([8ef955a](https://github.com/ardikabs/anydiff/commit/8ef955a187252aba8d00807c74c8ceaa81cb649f))

## 0.1.0 (2026-11-29)


### Features

* initial release ([a284276](https://github.com/ardikabs/anydiff/commit/a284276ba8639672663189d468948d6352ead410))
