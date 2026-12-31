# Changelog

## [0.4.0](https://github.com/rshade/tsacl/compare/v0.3.0...v0.4.0) (2026-12-31)


### Features

* **policycore:** accept autogroup:internet as an ipset member ([#117](https://github.com/rshade/tsacl/issues/117)) ([6566ff3](https://github.com/rshade/tsacl/commit/6566ff32859378dad9702319c1edfb17735602af)), refs [#96](https://github.com/rshade/tsacl/issues/96)
* **policycore:** share one selector classifier in sanitize ([87a9f4a](https://github.com/rshade/tsacl/commit/87a9f4ac744b91ff735fc0dbeb46b4e6e90487f0))
* **tsacl:** accept cross-tailnet selectors on grant add ([#122](https://github.com/rshade/tsacl/issues/122)) ([9d66c93](https://github.com/rshade/tsacl/commit/9d66c93daccddfa18d72b0f6a5e40dd527253acf)), refs [#24](https://github.com/rshade/tsacl/issues/24)
* **tsacl:** lint unused external tailnet aliases ([#131](https://github.com/rshade/tsacl/issues/131)) ([d233a6a](https://github.com/rshade/tsacl/commit/d233a6aa0fbdb45e523b0616ccb27c8a0e8650cf)), refs [#27](https://github.com/rshade/tsacl/issues/27)
* **tsacl:** strict sanitize spells svc: placeholders svc- ([87a9f4a](https://github.com/rshade/tsacl/commit/87a9f4ac744b91ff735fc0dbeb46b4e6e90487f0))


### Bug Fixes

* **deps:** update module tailscale.com to v1.106.8 ([#124](https://github.com/rshade/tsacl/issues/124)) ([f73654a](https://github.com/rshade/tsacl/commit/f73654a98f1fc5d2ce61e8382a294473a494774b))
* **tsacl:** bound --dry-run reads by --max-policy-bytes ([#115](https://github.com/rshade/tsacl/issues/115)) ([92d512f](https://github.com/rshade/tsacl/commit/92d512fec49502fae82152abe194da02ce0978b0)), refs [#88](https://github.com/rshade/tsacl/issues/88)

## [0.3.0](https://github.com/rshade/tsacl/compare/v0.2.0...v0.3.0) (2026-12-17)


### Features

* **tsacl:** manage default source postures ([#111](https://github.com/rshade/tsacl/issues/111)) ([8713872](https://github.com/rshade/tsacl/commit/8713872e2d6a178b9daf3beb8910e0d32705bd08))
* **tsacl:** support service auto-approvers ([#112](https://github.com/rshade/tsacl/issues/112)) ([f1e599d](https://github.com/rshade/tsacl/commit/f1e599d26d37dd4aa04218f72585048f7436f84b))


### Bug Fixes

* **deps:** bump Go to 1.27.5 and golang.org/x/net to v0.64.0 ([#107](https://github.com/rshade/tsacl/issues/107)) ([dd64b95](https://github.com/rshade/tsacl/commit/dd64b953a616d06fcebe147106bcb683484b849c))
* **deps:** update github.com/tailscale/hujson digest to 8cf2fc3 ([#93](https://github.com/rshade/tsacl/issues/93)) ([1667ea2](https://github.com/rshade/tsacl/commit/1667ea2aaae463cc83e25ad88551aa7ca97f7159))
* **deps:** update module github.com/itchyny/gojq to v0.12.21 ([#104](https://github.com/rshade/tsacl/issues/104)) ([61a46bc](https://github.com/rshade/tsacl/commit/61a46bcc339699a1d24d2d9b8fe92696f3328f34))
* **deps:** update module golang.org/x/sys to v0.51.0 ([#105](https://github.com/rshade/tsacl/issues/105)) ([1111fc5](https://github.com/rshade/tsacl/commit/1111fc5f403974c425d0d23ce6a615719ac43510))
* **deps:** update module golang.org/x/term to v0.49.0 ([#109](https://github.com/rshade/tsacl/issues/109)) ([7089acd](https://github.com/rshade/tsacl/commit/7089acda25ccd7c4db3224c6012aa8417029c80f))
* **deps:** update module tailscale.com to v1.106.7 ([#94](https://github.com/rshade/tsacl/issues/94)) ([37277b1](https://github.com/rshade/tsacl/commit/37277b112b5408ea7d8c41c0f7cc91341e4415a4))
* **deps:** update module tailscale.com/client/tailscale/v2 to v2.13.0 ([#110](https://github.com/rshade/tsacl/issues/110)) ([d94a1f5](https://github.com/rshade/tsacl/commit/d94a1f511e8160288f5ab5bf9c7922f4020e954d))

## [0.2.0](https://github.com/rshade/tsacl/compare/v0.1.0...v0.2.0) (2026-11-25)


### ⚠ BREAKING CHANGES

* add --dry-run and an upload approval gate ([#63](https://github.com/rshade/tsacl/issues/63))
* run on the ax-go CLI runtime ([#62](https://github.com/rshade/tsacl/issues/62))

### Features

* add --dry-run and an upload approval gate ([#63](https://github.com/rshade/tsacl/issues/63)) ([9651ef5](https://github.com/rshade/tsacl/commit/9651ef5b7197a9f294247aae59f0145f096cd85d))
* adopt ax-go error contracts and bound HuJSON reads ([#89](https://github.com/rshade/tsacl/issues/89)) ([043c268](https://github.com/rshade/tsacl/commit/043c268e31809bd86c3f8d4170a00ce163daba44))
* **policycore:** convert 4via6 prefixes in addrspace ([#90](https://github.com/rshade/tsacl/issues/90)) ([8f7275c](https://github.com/rshade/tsacl/commit/8f7275c58b323f8c6083723eae382910de9dd66e))
* run on the ax-go CLI runtime ([#62](https://github.com/rshade/tsacl/issues/62)) ([b26e911](https://github.com/rshade/tsacl/commit/b26e91155a2e48bc1cb98c7542bdae7a630022ed))
* serve the command tree over MCP and document the runtime ([#64](https://github.com/rshade/tsacl/issues/64)) ([3936662](https://github.com/rshade/tsacl/commit/39366627d7a36c7471340aae0e9b43ae1d9e39bd)), closes [#37](https://github.com/rshade/tsacl/issues/37)


### Bug Fixes

* allowlist the gitleaks placeholder by value ([#78](https://github.com/rshade/tsacl/issues/78)) ([730595e](https://github.com/rshade/tsacl/commit/730595ea72655e641bba8158b095df5bf9912e1e))
* **deps:** update module golang.org/x/oauth2 to v0.38.0 ([#69](https://github.com/rshade/tsacl/issues/69)) ([945ed0b](https://github.com/rshade/tsacl/commit/945ed0b23aefcb0ca44072c749604cfe4b192e50))
* **deps:** update module golang.org/x/term to v0.48.0 ([#71](https://github.com/rshade/tsacl/issues/71)) ([3108fc0](https://github.com/rshade/tsacl/commit/3108fc0cb442b2c3432125bab6f9d18a49c48966))
* **deps:** update module tailscale.com to v1.104.7 ([#74](https://github.com/rshade/tsacl/issues/74)) ([0361165](https://github.com/rshade/tsacl/commit/0361165caab4a9ce8bfc05bb9d67c48b70a13f7e))
* **deps:** update module tailscale.com to v1.106.1 ([#86](https://github.com/rshade/tsacl/issues/86)) ([21de108](https://github.com/rshade/tsacl/commit/21de108621f183d680f028535e2815126f17c9b5))
* report the module version for go install builds ([#60](https://github.com/rshade/tsacl/issues/60)) ([9402812](https://github.com/rshade/tsacl/commit/9402812dea7b77edb086db4197c8d29a7db2ff52))

## 0.1.0 (2026-11-07)


### ⚠ BREAKING CHANGES

* the `hujson-merge` and `acl-upload` binaries are no longer built.

### Features

* start the tsacl release line at 0.1.0 ([#49](https://github.com/rshade/tsacl/issues/49)) ([d94b8ca](https://github.com/rshade/tsacl/commit/d94b8caaa69b7359bf763bc6d3ef187f7cfbf1de))


### Bug Fixes

* **deps:** update module github.com/spf13/pflag to v1.1.0 ([#53](https://github.com/rshade/tsacl/issues/53)) ([baa9cb2](https://github.com/rshade/tsacl/commit/baa9cb2e30e023dfb123daaf23ec8153248921e8))
* harden against tailnet and identity leaks ([#55](https://github.com/rshade/tsacl/issues/55)) ([f02197d](https://github.com/rshade/tsacl/commit/f02197d68f3135190ffe8ac6ca30b7eca676eed7))
* stop the vocabulary probe at the client's ; suffix ([#50](https://github.com/rshade/tsacl/issues/50)) ([751e41f](https://github.com/rshade/tsacl/commit/751e41f010b2e70e270d75e79dc8f66cf3767d39))


### Code Refactoring

* fold hujson-merge and acl-upload into tsacl ([#54](https://github.com/rshade/tsacl/issues/54)) ([428eace](https://github.com/rshade/tsacl/commit/428eacecc0943da2c650c91e0705abdb5ea337d9))

## Changelog
