# Changelog

## [0.5.0](https://github.com/stuft2/knok/compare/v0.4.0...v0.5.0) (2026-12-03)


### Features

* **cli:** add HTTP failure flags ([#16](https://github.com/stuft2/knok/issues/16)) ([163e254](https://github.com/stuft2/knok/commit/163e2545c20cdc7738218b559afd3399bc1da828))

## [0.4.0](https://github.com/stuft2/knok/compare/v0.3.0...v0.4.0) (2026-12-02)


### ⚠ BREAKING CHANGES

* **auth:** configuration version 1 and literal, environment, and command credential sources are no longer accepted. Migrate to version 2 and use piped login or ephemeral credentials.

### Features

* **auth:** add OAuth login and encrypted credential storage ([#15](https://github.com/stuft2/knok/issues/15)) ([c8f0cb3](https://github.com/stuft2/knok/commit/c8f0cb3025076983b337c53923f770c926f2424d))

## [0.3.0](https://github.com/stuft2/knok/compare/v0.2.0...v0.3.0) (2026-11-06)


### Features

* **auth:** support header-based API keys ([#11](https://github.com/stuft2/knok/issues/11)) ([a23d4c7](https://github.com/stuft2/knok/commit/a23d4c7da5ce0c58d5aba7c57da587bbb88141c5))

## [0.2.0](https://github.com/stuft2/knok/compare/v0.1.0...v0.2.0) (2026-10-30)


### ⚠ BREAKING CHANGES

* rename httpp to knok ([#9](https://github.com/stuft2/knok/issues/9))

### Code Refactoring

* rename httpp to knok ([#9](https://github.com/stuft2/knok/issues/9)) ([c6da8e2](https://github.com/stuft2/knok/commit/c6da8e25c176c36929caa1762e39adaa86c65862))

## 0.1.0 (2026-10-27)


### Features

* implement knok v0 with host-based authentication ([#3](https://github.com/stuft2/knok/issues/3)) ([998092d](https://github.com/stuft2/knok/commit/998092d90f2a6ee8b9d93ce9364eaf6cf58bc109))
* support literal and sourced credential values ([#4](https://github.com/stuft2/knok/issues/4)) ([d4763d8](https://github.com/stuft2/knok/commit/d4763d8b2cbfe4de0abfff2b524db2f279689b7f))
