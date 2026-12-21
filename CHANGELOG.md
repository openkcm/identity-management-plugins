# Changelog

## 0.7.0 (2026-12-14)

## What's Changed
* fix(deps): bump actions/create-github-app-token from 3.3.0 to 3.4.0 in the actions-group group across 1 directory by @dependabot[bot] in https://github.com/openkcm/identity-management-plugins/pull/140
* fix(deps): bump the gomod-group group across 1 directory with 2 updates by @dependabot[bot] in https://github.com/openkcm/identity-management-plugins/pull/141
* chore: add CODEOWNERS file by @bkieling in https://github.com/openkcm/identity-management-plugins/pull/143
* fix(deps): bump the gomod-group group across 1 directory with 2 updates by @dependabot[bot] in https://github.com/openkcm/identity-management-plugins/pull/144
* security: validate SCIM host against allowlist (HASI2026375-4890) by @petersbingham in https://github.com/openkcm/identity-management-plugins/pull/142
* feat: add SCIM 429 retry, backoff and OTEL metrics via commonhttp by @niazkhansap in https://github.com/openkcm/identity-management-plugins/pull/139


**Full Changelog**: https://github.com/openkcm/identity-management-plugins/compare/v0.6.2...v0.7.0

## 0.6.2 (2026-11-17)

## What's Changed
* fix(deps): bump the gomod-group group across 1 directory with 3 updates by @dependabot[bot] in https://github.com/openkcm/identity-management-plugins/pull/135


**Full Changelog**: https://github.com/openkcm/identity-management-plugins/compare/v0.6.1...v0.6.2

## [0.6.1](https://github.com/openkcm/identity-management-plugins/compare/v0.6.0...v0.6.1) (2026-10-20)


### Bug Fixes

* update the go version ([#132](https://github.com/openkcm/identity-management-plugins/issues/132)) ([6101316](https://github.com/openkcm/identity-management-plugins/commit/6101316ad02fec040eae2bcaff7ecd669725c6d3))

## [0.6.0](https://github.com/openkcm/identity-management-plugins/compare/v0.5.5...v0.6.0) (2026-10-13)


### Features

* add new plugin scim static allow to serve users and groups from static data. ([#129](https://github.com/openkcm/identity-management-plugins/issues/129)) ([9f504a4](https://github.com/openkcm/identity-management-plugins/commit/9f504a4d6cf893a4c082bbbc81aef70518a8d36e))


### Bug Fixes

* include the scim-static as component in Taskfile.yaml ([29e8651](https://github.com/openkcm/identity-management-plugins/commit/29e8651de1fcf5a5984f6fb38fe9af1064095453))
* returning error before log ([#130](https://github.com/openkcm/identity-management-plugins/issues/130)) ([5c3b7c1](https://github.com/openkcm/identity-management-plugins/commit/5c3b7c17d9113daaab14aace606aad01ae52b24f))

## [0.5.5](https://github.com/openkcm/identity-management-plugins/compare/v0.5.4...v0.5.5) (2026-10-01)


### Bug Fixes

* **deps:** bump deps ([#126](https://github.com/openkcm/identity-management-plugins/issues/126)) ([a6c7472](https://github.com/openkcm/identity-management-plugins/commit/a6c74721badaa09ec67e51a1fc49cf1faf64ef8b))

## [0.5.4](https://github.com/openkcm/identity-management-plugins/compare/v0.5.3...v0.5.4) (2026-09-21)


### Bug Fixes

* **deps:** bump the gomod-group group with 2 updates ([#123](https://github.com/openkcm/identity-management-plugins/issues/123)) ([533ad32](https://github.com/openkcm/identity-management-plugins/commit/533ad329da6471a46566e4604e50d7fd53f970a5))

## [0.5.3](https://github.com/openkcm/identity-management-plugins/compare/v0.5.2...v0.5.3) (2026-09-17)


### Bug Fixes

* **deps:** bump golang.org/x/text to v0.42.0 and golang.org/x/net to v0.59.0 ([#121](https://github.com/openkcm/identity-management-plugins/issues/121)) ([584d18a](https://github.com/openkcm/identity-management-plugins/commit/584d18ac701004b4f7b39437092639d53f2f42e5))
* **deps:** bump google.golang.org/grpc from 1.83.1 to 1.83.2 in the gomod-group group ([#119](https://github.com/openkcm/identity-management-plugins/issues/119)) ([182a04c](https://github.com/openkcm/identity-management-plugins/commit/182a04ca74927ed804ed5abc4ede94b670bbc7be))
* **deps:** bump the gomod-group group with 4 updates ([#117](https://github.com/openkcm/identity-management-plugins/issues/117)) ([dcc3339](https://github.com/openkcm/identity-management-plugins/commit/dcc3339add3b3144f0f4539bc5ee27cbc114e579))

## [0.5.2](https://github.com/openkcm/identity-management-plugins/compare/v0.5.1...v0.5.2) (2026-08-26)


### Bug Fixes

* **deps:** bump github.com/stretchr/testify from 1.11.1 to 1.12.0 in the gomod-group group ([#114](https://github.com/openkcm/identity-management-plugins/issues/114)) ([7626c06](https://github.com/openkcm/identity-management-plugins/commit/7626c06fa317889035d9b7ade547b7efdca6a630))

## [0.5.1](https://github.com/openkcm/identity-management-plugins/compare/v0.5.0...v0.5.1) (2026-08-17)


### Bug Fixes

* **deps:** bump github.com/google/cel-go from 0.28.0 to 0.29.0 ([#112](https://github.com/openkcm/identity-management-plugins/issues/112)) ([61538b8](https://github.com/openkcm/identity-management-plugins/commit/61538b8a19b619753d1a9d61601ef5c569e9f8f6))
* **deps:** bump the gomod-group group across 1 directory with 2 updates ([#111](https://github.com/openkcm/identity-management-plugins/issues/111)) ([17aca76](https://github.com/openkcm/identity-management-plugins/commit/17aca767472ad7486151b1e9bb516c582b113168))

## [0.5.0](https://github.com/openkcm/identity-management-plugins/compare/v0.4.3...v0.5.0) (2026-07-22)


### Features

* return grpc not found on missing user ([#106](https://github.com/openkcm/identity-management-plugins/issues/106)) ([1375f86](https://github.com/openkcm/identity-management-plugins/commit/1375f86ffd1717cc7b6e315ed9e842883e0a255c))


### Bug Fixes

* **deps:** bump go tool chain version ([#107](https://github.com/openkcm/identity-management-plugins/issues/107)) ([832943a](https://github.com/openkcm/identity-management-plugins/commit/832943ad956f503c756feedfd1c2f479f616b94d))
* **deps:** bump the gomod-group group across 1 directory with 4 updates ([#105](https://github.com/openkcm/identity-management-plugins/issues/105)) ([1f06b8b](https://github.com/openkcm/identity-management-plugins/commit/1f06b8bc8cf160270e660c2178d57de463fefe32))

## [0.4.3](https://github.com/openkcm/identity-management-plugins/compare/v0.4.2...v0.4.3) (2026-06-24)


### Bug Fixes

* **deps:** bump go tool chain version ([#101](https://github.com/openkcm/identity-management-plugins/issues/101)) ([363b4f1](https://github.com/openkcm/identity-management-plugins/commit/363b4f1475b95cc37e54b0847ae543219af9406b))

## [0.4.2](https://github.com/openkcm/identity-management-plugins/compare/v0.4.1...v0.4.2) (2026-06-24)


### Bug Fixes

* **deps:** bump the gomod-group group across 1 directory with 4 updates ([#97](https://github.com/openkcm/identity-management-plugins/issues/97)) ([ab6050f](https://github.com/openkcm/identity-management-plugins/commit/ab6050f8d0748d2ccfffdd6703cfe38812fba3fa))

## [0.4.1](https://github.com/openkcm/identity-management-plugins/compare/v0.4.0...v0.4.1) (2026-05-28)


### Bug Fixes

* **deps:** bump x/net and x/sys ([#96](https://github.com/openkcm/identity-management-plugins/issues/96)) ([543f6d4](https://github.com/openkcm/identity-management-plugins/commit/543f6d45b38d1d09097afd606077de864076f2f7))

## [0.4.0](https://github.com/openkcm/identity-management-plugins/compare/v0.3.1...v0.4.0) (2026-05-20)


### Features

* remove slog2hclog package ([#93](https://github.com/openkcm/identity-management-plugins/issues/93)) ([195a24c](https://github.com/openkcm/identity-management-plugins/commit/195a24c7d28d05f1055578bf1550738198eb55c7))

## [0.3.1](https://github.com/openkcm/identity-management-plugins/compare/v0.3.0...v0.3.1) (2026-05-14)


### Bug Fixes

* **deps:** bump the gomod-group group across 1 directory with 3 updates ([#91](https://github.com/openkcm/identity-management-plugins/issues/91)) ([ae6da1d](https://github.com/openkcm/identity-management-plugins/commit/ae6da1df9c8ce716c33cb5eacbb81abe9c33c563))
* update toolchain to go 1.26.3 ([#90](https://github.com/openkcm/identity-management-plugins/issues/90)) ([72ef81c](https://github.com/openkcm/identity-management-plugins/commit/72ef81c1190963f728903dc460a6db68b70ba0b9))

## [0.3.0](https://github.com/openkcm/identity-management-plugins/compare/v0.2.2...v0.3.0) (2026-05-13)


### Features

* expose GetUser grpc method ([#87](https://github.com/openkcm/identity-management-plugins/issues/87)) ([18d12d8](https://github.com/openkcm/identity-management-plugins/commit/18d12d8b272345ae86b6cf5c66406999ec0a6a3d))

## [0.2.2](https://github.com/openkcm/identity-management-plugins/compare/v0.2.1...v0.2.2) (2026-03-24)


### Bug Fixes

* **deps:** bump the gomod-group group with 3 updates ([#79](https://github.com/openkcm/identity-management-plugins/issues/79)) ([70fd2bd](https://github.com/openkcm/identity-management-plugins/commit/70fd2bdfc21c8ed949526c554a6a5ad2d66081f0))
* update common-sdk ([#83](https://github.com/openkcm/identity-management-plugins/issues/83)) ([9aee647](https://github.com/openkcm/identity-management-plugins/commit/9aee6477a8b138471b18acf4f126ea99c7493f63))
* Update Go toolchain ([#80](https://github.com/openkcm/identity-management-plugins/issues/80)) ([ec1ae94](https://github.com/openkcm/identity-management-plugins/commit/ec1ae94d1a2ace36dd5de311ab073732b0e2a6c9))

## [0.2.1](https://github.com/openkcm/identity-management-plugins/compare/v0.2.0...v0.2.1) (2026-03-12)


### Bug Fixes

* Change dependabot config ([#76](https://github.com/openkcm/identity-management-plugins/issues/76)) ([a76572f](https://github.com/openkcm/identity-management-plugins/commit/a76572f62d4d697fa9165a4cb5738aa21678bf95))

## [0.2.0](https://github.com/openkcm/identity-management-plugins/compare/v0.1.0...v0.2.0) (2026-03-05)


### Features

* add auth context to SCIM requests ([#43](https://github.com/openkcm/identity-management-plugins/issues/43)) ([f4d0cbf](https://github.com/openkcm/identity-management-plugins/commit/f4d0cbf271ebfac79a6c68f84698cf0c7917c522))
* show plugin buildinfo in cmk version endpoint ([#49](https://github.com/openkcm/identity-management-plugins/issues/49)) ([e04de74](https://github.com/openkcm/identity-management-plugins/commit/e04de748ca668312d45814981b38b502e0b9929d))


### Bug Fixes

* Fix linter error ([#51](https://github.com/openkcm/identity-management-plugins/issues/51)) ([de100dd](https://github.com/openkcm/identity-management-plugins/commit/de100dd004ddac1aa7761b904bc99817443bfe82))
* Fix test cover dir ([#55](https://github.com/openkcm/identity-management-plugins/issues/55)) ([fe418e4](https://github.com/openkcm/identity-management-plugins/commit/fe418e4b20b42bd05f4a7cd453492aab3ab38d49))
* include changes into the publish.yaml workflow and Taskfile.yaml ([#68](https://github.com/openkcm/identity-management-plugins/issues/68)) ([5202e71](https://github.com/openkcm/identity-management-plugins/commit/5202e71a8c47bbcac0159da83322f67da74f877d))
* Remove invalid golangci-lint config ([#50](https://github.com/openkcm/identity-management-plugins/issues/50)) ([a11b1bb](https://github.com/openkcm/identity-management-plugins/commit/a11b1bb094177276e204b6fdbd2fffb4821747ef))

## 0.1.0 (2025-10-27)


### Features

* Add GetAllGroups to the scim identity management plugin ([#6](https://github.com/openkcm/identity-management-plugins/issues/6)) ([17bbea5](https://github.com/openkcm/identity-management-plugins/commit/17bbea5340abed6f9ee74390afa9b093b4f97cdb))
* Add identity management plugin with scim implementation ([#4](https://github.com/openkcm/identity-management-plugins/issues/4)) ([8770272](https://github.com/openkcm/identity-management-plugins/commit/8770272c4677de16a8e9508b3130b596bf022f28))
* Impl GetGroup function ([#28](https://github.com/openkcm/identity-management-plugins/issues/28)) ([5b6e272](https://github.com/openkcm/identity-management-plugins/commit/5b6e2727d87c711db424f3c77bb7c19cfb1b210b))


### Bug Fixes

* adjust the container created that will include the plugins ([#33](https://github.com/openkcm/identity-management-plugins/issues/33)) ([899aef9](https://github.com/openkcm/identity-management-plugins/commit/899aef9abd2ed27c008bd5d9b1814fdf3b091d5d))
* **deps:** bump distroless/static from `a9f88e0` to `e8a4044` ([#18](https://github.com/openkcm/identity-management-plugins/issues/18)) ([9a0cbf4](https://github.com/openkcm/identity-management-plugins/commit/9a0cbf42b418f6f634a5eb18c15e3c949402824d))
* **deps:** bump github.com/openkcm/common-sdk from 1.4.5 to 1.4.7 ([#30](https://github.com/openkcm/identity-management-plugins/issues/30)) ([18a5a73](https://github.com/openkcm/identity-management-plugins/commit/18a5a735585b937587ab4dae54b13d56f9f47065))
* labeler permissions ([#9](https://github.com/openkcm/identity-management-plugins/issues/9)) ([d45043f](https://github.com/openkcm/identity-management-plugins/commit/d45043fd632ebd223680ca3f88f10f9a71c0b418))
* **refactor:** Rationalise scim configuration ([#31](https://github.com/openkcm/identity-management-plugins/issues/31)) ([653ea42](https://github.com/openkcm/identity-management-plugins/commit/653ea42b02685487288293b5b4a5a39fcef947e2))


### Miscellaneous Chores

* reset version to 0.1.0 ([43a58b9](https://github.com/openkcm/identity-management-plugins/commit/43a58b950627036828e9b66c732a71ac7920c579))
