<!-- header goes here -->
## [2.5.4](https://github.com/kristof-mattei/wsdd-rs/compare/v2.5.3..v2.5.4) - 2027-01-01

### 🐛 Bug Fixes

- *(ci)* Retry the inspection of new remote tags by [Kristof Mattei](https://github.com/kristof-mattei) in [#3030](https://github.com/kristof-mattei/wsdd-rs/pull/3030) ([`712f4d3`](https://github.com/kristof-mattei/wsdd-rs/commit/712f4d3e46698527fcced092501af640b82979a1))
- *(deps)* Update rust crate libc to v0.2.192 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2980](https://github.com/kristof-mattei/wsdd-rs/pull/2980) ([`54e2981`](https://github.com/kristof-mattei/wsdd-rs/commit/54e2981a9d0fc1d098ed7acbab0c9f5ff70cc0ba))
- *(deps)* Update rust crate tokio to v1.55.1 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#3011](https://github.com/kristof-mattei/wsdd-rs/pull/3011) ([`094fa52`](https://github.com/kristof-mattei/wsdd-rs/commit/094fa5298b552b7f15ae3ccade24506da76b4354))
- *(deps)* Update rust crate hyper-util to v0.1.23 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#3021](https://github.com/kristof-mattei/wsdd-rs/pull/3021) ([`3fd484b`](https://github.com/kristof-mattei/wsdd-rs/commit/3fd484b7bc8db812094199cdbdd3ebe0ebfd64a8))
- *(deps)* Update rust crate reqwest to v0.13.6 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#3024](https://github.com/kristof-mattei/wsdd-rs/pull/3024) ([`63ae855`](https://github.com/kristof-mattei/wsdd-rs/commit/63ae8552a5aa0b72335918c9025823ed5f72aac0))
- *(deps)* Update rust crate bitflags to v2.13.4 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#3027](https://github.com/kristof-mattei/wsdd-rs/pull/3027) ([`ebb4c5f`](https://github.com/kristof-mattei/wsdd-rs/commit/ebb4c5f92e7103065d82e0eeadfd3aaf01c00fa6))
- *(deps)* Update rust crate uuid to v1.30.1 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#3032](https://github.com/kristof-mattei/wsdd-rs/pull/3032) ([`1ad9a5c`](https://github.com/kristof-mattei/wsdd-rs/commit/1ad9a5cf576394fe9457ad8a61588fa8865e9b37))
- *(deps)* Update rust crate jiff to v1.2.0 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#3034](https://github.com/kristof-mattei/wsdd-rs/pull/3034) ([`e0c59a1`](https://github.com/kristof-mattei/wsdd-rs/commit/e0c59a180be9b5d4a22d301fa578c23d427b3657))
- *(deps)* Update rust crate thiserror to v2.0.31 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#3036](https://github.com/kristof-mattei/wsdd-rs/pull/3036) ([`e6dfc54`](https://github.com/kristof-mattei/wsdd-rs/commit/e6dfc5419f07151b8cda8fb69dcff33dd81573a9))

### 🚜 Refactor

- *(ci)* Replace the manual retry loops with `retry` by [Kristof Mattei](https://github.com/kristof-mattei) in [#3030](https://github.com/kristof-mattei/wsdd-rs/pull/3030) ([`a6bf9db`](https://github.com/kristof-mattei/wsdd-rs/commit/a6bf9db9b647f33fcac344d8e2b3302dc91ac8ad))
- Replace the Windows `receive` function with a `#[cfg]` branch in `select!` by [Kristof Mattei](https://github.com/kristof-mattei) in [#3023](https://github.com/kristof-mattei/wsdd-rs/pull/3023) ([`297e8ab`](https://github.com/kristof-mattei/wsdd-rs/commit/297e8ab28c4c9fa28a4867c6b0793395fe0d27cc))

### 🧪 Testing

- Use `predicate::eq` for the `index_of` arguments by [Kristof Mattei](https://github.com/kristof-mattei) in [#2982](https://github.com/kristof-mattei/wsdd-rs/pull/2982) ([`8e28f51`](https://github.com/kristof-mattei/wsdd-rs/commit/8e28f51c90d2e18430daa207c8b9caa31129b7a4))

### ⚙️ Miscellaneous Tasks

- Let Renovate update the Miri nightly by [Kristof Mattei](https://github.com/kristof-mattei) in [#2966](https://github.com/kristof-mattei/wsdd-rs/pull/2966) ([`5e71980`](https://github.com/kristof-mattei/wsdd-rs/commit/5e719809e0871b10c82d380a87d74d92ba2f87c0))
- Let Renovate update the rustfmt nightly by [Kristof Mattei](https://github.com/kristof-mattei) in [#2972](https://github.com/kristof-mattei/wsdd-rs/pull/2972) ([`e9ec860`](https://github.com/kristof-mattei/wsdd-rs/commit/e9ec860c9b94accafd7f38da33dc0eda74d5eaf0))
- Document the `matchStrings` constraint on `TOOLCHAIN` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2972](https://github.com/kristof-mattei/wsdd-rs/pull/2972) ([`48a6a65`](https://github.com/kristof-mattei/wsdd-rs/commit/48a6a655a936173069595cde54723c3d2538cbbf))
- Check the dependency licenses with `cargo-deny` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2973](https://github.com/kristof-mattei/wsdd-rs/pull/2973) ([`c64e821`](https://github.com/kristof-mattei/wsdd-rs/commit/c64e821ebfb2c4df617a67070bb6ac6ba0425179))
- Remove the `cargo-deny` license check by [Kristof Mattei](https://github.com/kristof-mattei) in [#2975](https://github.com/kristof-mattei/wsdd-rs/pull/2975) ([`1d1c4b7`](https://github.com/kristof-mattei/wsdd-rs/commit/1d1c4b74756612ed2ec4499837839cecc86d9306))
- Len -> length by [Kristof Mattei](https://github.com/kristof-mattei) in [#2981](https://github.com/kristof-mattei/wsdd-rs/pull/2981) ([`649a7e7`](https://github.com/kristof-mattei/wsdd-rs/commit/649a7e726b32dab253d6e60a2cefbac2d07e238d))
- Update attribute, inside macro `allow` is now always allowed by [Kristof Mattei](https://github.com/kristof-mattei) in [#3013](https://github.com/kristof-mattei/wsdd-rs/pull/3013) ([`f4a01d4`](https://github.com/kristof-mattei/wsdd-rs/commit/f4a01d445e61c1a8dba6b0f317feb79bf91c66b2))
- Format double quotes in toml by [Kristof Mattei](https://github.com/kristof-mattei) in [#3018](https://github.com/kristof-mattei/wsdd-rs/pull/3018) ([`9185ebe`](https://github.com/kristof-mattei/wsdd-rs/commit/9185ebe6a0bf25b939039e24e187cb1a1d1dbba0))
- Set `trim-paths` for release builds by [Kristof Mattei](https://github.com/kristof-mattei) in [#3020](https://github.com/kristof-mattei/wsdd-rs/pull/3020) ([`54c623d`](https://github.com/kristof-mattei/wsdd-rs/commit/54c623d0c67d2e84c419c8bf35ca89985b93e640))
- Move `trim-paths` to `.cargo/config.toml` by [Kristof Mattei](https://github.com/kristof-mattei) in [#3020](https://github.com/kristof-mattei/wsdd-rs/pull/3020) ([`1a5c28d`](https://github.com/kristof-mattei/wsdd-rs/commit/1a5c28d01b7fec2ab12ba3b8a9ceb85e53be3a9a))
- Format double quotes in toml by [Kristof Mattei](https://github.com/kristof-mattei) in [#3020](https://github.com/kristof-mattei/wsdd-rs/pull/3020) ([`355af0f`](https://github.com/kristof-mattei/wsdd-rs/commit/355af0f7e095a8c668d1038f5174fa0a2228896f))
## [2.5.3](https://github.com/kristof-mattei/wsdd-rs/compare/v2.5.2..v2.5.3) - 2026-12-16

### 🐛 Bug Fixes

- *(deps)* Update rust crate socket2 to v0.6.7 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2944](https://github.com/kristof-mattei/wsdd-rs/pull/2944) ([`9ee7687`](https://github.com/kristof-mattei/wsdd-rs/commit/9ee7687141093702679f56a8329e9d7e18c3141f))
- *(deps)* Update rust crate tokio to v1.54.2 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2945](https://github.com/kristof-mattei/wsdd-rs/pull/2945) ([`2f295b1`](https://github.com/kristof-mattei/wsdd-rs/commit/2f295b1e419660565f4fdb79fbf237ad9ef2bcdd))
- *(deps)* Update rust crate ringmap to v0.2.9 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2947](https://github.com/kristof-mattei/wsdd-rs/pull/2947) ([`a117c98`](https://github.com/kristof-mattei/wsdd-rs/commit/a117c98d0c9ce5bdd0aa3da473e6f22a5c62d298))
- *(deps)* Update tokio-tracing monorepo by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2952](https://github.com/kristof-mattei/wsdd-rs/pull/2952) ([`81c5fdb`](https://github.com/kristof-mattei/wsdd-rs/commit/81c5fdbf955679e2944eeb676ad9bd0aee8ebfac))
- Await holding invalid tracing types by [Kristof Mattei](https://github.com/kristof-mattei) in [#2956](https://github.com/kristof-mattei/wsdd-rs/pull/2956) ([`9117bbc`](https://github.com/kristof-mattei/wsdd-rs/commit/9117bbc5dd38f6a5fedb71d8cef033dd3aad7cc3))

### ⚙️ Miscellaneous Tasks

- Replace "hold" with "contain" in the workflow comments by [Kristof Mattei](https://github.com/kristof-mattei) in [#2957](https://github.com/kristof-mattei/wsdd-rs/pull/2957) ([`d255ec6`](https://github.com/kristof-mattei/wsdd-rs/commit/d255ec67af6e62c325332945f8bf755da4f6a469))
## [2.5.2](https://github.com/kristof-mattei/wsdd-rs/compare/v2.5.1..v2.5.2) - 2026-12-10

### 🐛 Bug Fixes

- *(deps)* Update rust crate hyper-util to v0.1.22 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2932](https://github.com/kristof-mattei/wsdd-rs/pull/2932) ([`fad786d`](https://github.com/kristof-mattei/wsdd-rs/commit/fad786d9d879170fe52eaedcdc9880eb5333f981))
- *(deps)* Update rust crate rand to v0.10.5 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2934](https://github.com/kristof-mattei/wsdd-rs/pull/2934) ([`b7c5141`](https://github.com/kristof-mattei/wsdd-rs/commit/b7c5141b9ed61609bda2ec998a3ab82c903d13e6))
- *(deps)* Update rust crate jiff to v1.1.1 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2933](https://github.com/kristof-mattei/wsdd-rs/pull/2933) ([`f855663`](https://github.com/kristof-mattei/wsdd-rs/commit/f8556636a0739025d5d456107310c80458874a0f))
- *(deps)* Replace `mimalloc` with `mimalloc3` for mimalloc v3.7.2 by [Kristof Mattei](https://github.com/kristof-mattei) in [#2928](https://github.com/kristof-mattei/wsdd-rs/pull/2928) ([`5d30aa7`](https://github.com/kristof-mattei/wsdd-rs/commit/5d30aa7fd402d0a444607aec3e1ce92bd0910494))

### ⚙️ Miscellaneous Tasks

- *(release)* Link the PR of each changelog and ballot entry by [Kristof Mattei](https://github.com/kristof-mattei) in [#2940](https://github.com/kristof-mattei/wsdd-rs/pull/2940) ([`b78e86e`](https://github.com/kristof-mattei/wsdd-rs/commit/b78e86ebb16c5a85983e409c85feea6013321731))
- *(release)* Request only the PR number of each commit by [Kristof Mattei](https://github.com/kristof-mattei) in [#2941](https://github.com/kristof-mattei/wsdd-rs/pull/2941) ([`45ea4f0`](https://github.com/kristof-mattei/wsdd-rs/commit/45ea4f095cdb715e6eca49f173054c6b7e15073c))
- *(release)* Batch the PR number lookups with `xargs` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2941](https://github.com/kristof-mattei/wsdd-rs/pull/2941) ([`babe4b5`](https://github.com/kristof-mattei/wsdd-rs/commit/babe4b544bd67bda439d527d1bcf5fa1708e877f))
- Newline by [Kristof Mattei](https://github.com/kristof-mattei) in [#2928](https://github.com/kristof-mattei/wsdd-rs/pull/2928) ([`0e7aa25`](https://github.com/kristof-mattei/wsdd-rs/commit/0e7aa257aeeb56d3ca4701c243b7f42ae7110444))
- Use the `tar` v8 option name `onEntry` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2941](https://github.com/kristof-mattei/wsdd-rs/pull/2941) ([`40cfd7c`](https://github.com/kristof-mattei/wsdd-rs/commit/40cfd7c2c783c122271107bc5f8980681a2b1b47))
## [2.5.1](https://github.com/kristof-mattei/wsdd-rs/compare/v2.5.0..v2.5.1) - 2026-12-08

### 🐛 Bug Fixes

- *(deps)* Update rust crate jiff to v1.1.0 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2907](https://github.com/kristof-mattei/wsdd-rs/pull/2907) ([`ca731d5`](https://github.com/kristof-mattei/wsdd-rs/commit/ca731d50e119f28a581c6cfc6383e6554a1432cb))
## [2.5.0](https://github.com/kristof-mattei/wsdd-rs/compare/v2.4.0..v2.5.0) - 2026-12-02

### 🚀 Features

- Forget the devices of an interface without handlers by [Kristof Mattei](https://github.com/kristof-mattei) in [#2852](https://github.com/kristof-mattei/wsdd-rs/pull/2852) ([`70a355c`](https://github.com/kristof-mattei/wsdd-rs/commit/70a355ca77f741cb92703a581929774e46afd66a))

### 🐛 Bug Fixes

- *(deps)* Update rust crate rand to v0.10.4 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2841](https://github.com/kristof-mattei/wsdd-rs/pull/2841) ([`e888f1e`](https://github.com/kristof-mattei/wsdd-rs/commit/e888f1ebc86d1f11bf19ed18f33b7b9e9ef4c986))
- *(deps)* Update rust crate uuid to v1.29.3 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2849](https://github.com/kristof-mattei/wsdd-rs/pull/2849) ([`df87738`](https://github.com/kristof-mattei/wsdd-rs/commit/df877387446dd8cee7486578f4739b623e166b97))
- *(deps)* Update rust crate bytes to v1.12.2 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2854](https://github.com/kristof-mattei/wsdd-rs/pull/2854) ([`51506b3`](https://github.com/kristof-mattei/wsdd-rs/commit/51506b392df57d03ef182c978dd5a1689387ecd5))
- *(deps)* Update rust crate pin-project to v1.2.0 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2861](https://github.com/kristof-mattei/wsdd-rs/pull/2861) ([`4e5e6a6`](https://github.com/kristof-mattei/wsdd-rs/commit/4e5e6a6d13f7bbf2ae37aaddc27841717bbc4d8b))
- *(deps)* Update rust crate url to v2.5.9 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2864](https://github.com/kristof-mattei/wsdd-rs/pull/2864) ([`233db13`](https://github.com/kristof-mattei/wsdd-rs/commit/233db13ad0680c0a5094f435aa428d9550893222))
- *(deps)* Update rust crate hashbrown to v0.17.2 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2870](https://github.com/kristof-mattei/wsdd-rs/pull/2870) ([`55190a7`](https://github.com/kristof-mattei/wsdd-rs/commit/55190a7b04916b950ded3238c980ece812796a2e))
- *(deps)* Update rust crate clap to v4.6.10 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2883](https://github.com/kristof-mattei/wsdd-rs/pull/2883) ([`bc2ea74`](https://github.com/kristof-mattei/wsdd-rs/commit/bc2ea746941db6912025c466a17779558989cdc5))
- *(deps)* Update rust crate jiff to v1.0.3 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2887](https://github.com/kristof-mattei/wsdd-rs/pull/2887) ([`e58c0f9`](https://github.com/kristof-mattei/wsdd-rs/commit/e58c0f90f37a721353aaf3150b68804f22e647ec))
- *(deps)* Update rust crate ipnet to v2.12.3 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2892](https://github.com/kristof-mattei/wsdd-rs/pull/2892) ([`25bc2c5`](https://github.com/kristof-mattei/wsdd-rs/commit/25bc2c5e14d719c696e2de48d395b79fe83839db))
- *(deps)* Update rust crate http to v1.6.0 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2906](https://github.com/kristof-mattei/wsdd-rs/pull/2906) ([`ea3f95b`](https://github.com/kristof-mattei/wsdd-rs/commit/ea3f95ba044a8a7106148f8b63ece06160f36db7))
- Use never type by [Kristof Mattei](https://github.com/kristof-mattei) in [#2875](https://github.com/kristof-mattei/wsdd-rs/pull/2875) ([`6c5804e`](https://github.com/kristof-mattei/wsdd-rs/commit/6c5804eacf5e294777fb0e397d55a6c44901012e))
- Remove lint exception that no longer fires by [Kristof Mattei](https://github.com/kristof-mattei) in [#2881](https://github.com/kristof-mattei/wsdd-rs/pull/2881) ([`85ff5cd`](https://github.com/kristof-mattei/wsdd-rs/commit/85ff5cdf878d360b1a21608b8bbec606e541c445))

### 🚜 Refactor

- Parse `wsa:Action` once into an `Action` enum by [Kristof Mattei](https://github.com/kristof-mattei) in [#2843](https://github.com/kristof-mattei/wsdd-rs/pull/2843) ([`beb1c57`](https://github.com/kristof-mattei/wsdd-rs/commit/beb1c57bd7734e5522cc96b74a676b53a276b14c))

### ⚙️ Miscellaneous Tasks

- Replace `time` with `jiff` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2848](https://github.com/kristof-mattei/wsdd-rs/pull/2848) ([`f33d9ad`](https://github.com/kristof-mattei/wsdd-rs/commit/f33d9ada864ea2009d63a443a87ef180219adf1d))
- Lock actions by [Kristof Mattei](https://github.com/kristof-mattei) in [#2894](https://github.com/kristof-mattei/wsdd-rs/pull/2894) ([`c1b5320`](https://github.com/kristof-mattei/wsdd-rs/commit/c1b53203d6d5f90e004b49b5172f674409d0b7f0))
- Reword the `artipacked` ignore and zizmor token comments by [Kristof Mattei](https://github.com/kristof-mattei) in [#2894](https://github.com/kristof-mattei/wsdd-rs/pull/2894) ([`23ec59d`](https://github.com/kristof-mattei/wsdd-rs/commit/23ec59d54df5c7b9ff49dd4f4233803427b94d71))
## [2.4.0](https://github.com/kristof-mattei/wsdd-rs/compare/v2.3.0..v2.4.0) - 2026-11-14

### 🚀 Features

- Set `PrivateDevices=yes` and `ProtectHome=yes` in the systemd units by [Kristof Mattei](https://github.com/kristof-mattei) in [#2829](https://github.com/kristof-mattei/wsdd-rs/pull/2829) ([`468d5e6`](https://github.com/kristof-mattei/wsdd-rs/commit/468d5e6055206bec4ca11cf5fc92722036cfc14c))

### 🐛 Bug Fixes

- Define empty parameter defaults in the systemd units by [Kristof Mattei](https://github.com/kristof-mattei) in [#2830](https://github.com/kristof-mattei/wsdd-rs/pull/2830) ([`570b97d`](https://github.com/kristof-mattei/wsdd-rs/commit/570b97daabb5807cf650cab13d8fade081b7ff98))
- Drop `--chroot` from the systemd units by [Kristof Mattei](https://github.com/kristof-mattei) in [#2832](https://github.com/kristof-mattei/wsdd-rs/pull/2832) ([`329bb0d`](https://github.com/kristof-mattei/wsdd-rs/commit/329bb0dca56d79dbccee43fb0a520712ff74e802))

### 📚 Documentation

- Note that host names in XAddrs do not resolve after `--chroot` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2832](https://github.com/kristof-mattei/wsdd-rs/pull/2832) ([`493cbe1`](https://github.com/kristof-mattei/wsdd-rs/commit/493cbe1abd2b49b3f74bf67339d4b00bc44f4bfc))
- Show how to resolve host names in XAddrs with `--chroot` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2833](https://github.com/kristof-mattei/wsdd-rs/pull/2833) ([`adb6cee`](https://github.com/kristof-mattei/wsdd-rs/commit/adb6cee3cd2a6be14eab2505a00a1059b320e5a5))
## [2.3.0](https://github.com/kristof-mattei/wsdd-rs/compare/v2.2.0..v2.3.0) - 2026-11-13

### 🚀 Features

- Handle each `RelationshipType` of `wsa:RelatesTo` as FDResPub does by [Kristof Mattei](https://github.com/kristof-mattei) in [#2823](https://github.com/kristof-mattei/wsdd-rs/pull/2823) ([`bb6982d`](https://github.com/kristof-mattei/wsdd-rs/commit/bb6982d833b9474b871e9648a4071ab134748169))
- Answer invalid HTTP requests with SOAP faults by [Kristof Mattei](https://github.com/kristof-mattei) in [#2816](https://github.com/kristof-mattei/wsdd-rs/pull/2816) ([`325f430`](https://github.com/kristof-mattei/wsdd-rs/commit/325f430365555ec352deb8d58f99c51298e9ee50))
- Log a user-supplied UUID at INFO by [Kristof Mattei](https://github.com/kristof-mattei) in [#2825](https://github.com/kristof-mattei/wsdd-rs/pull/2825) ([`a77cd66`](https://github.com/kristof-mattei/wsdd-rs/commit/a77cd66cb01e4c1d2d32d58296bd36554251429a))

### 🐛 Bug Fixes

- Answer 415 for a request with another media type by [Kristof Mattei](https://github.com/kristof-mattei) in [#2817](https://github.com/kristof-mattei/wsdd-rs/pull/2817) ([`fec93d0`](https://github.com/kristof-mattei/wsdd-rs/commit/fec93d0778b135cc26c40ff3a98e263e81333854))
- Compare the `Content-Type` prefix in any case by [Kristof Mattei](https://github.com/kristof-mattei) in [#2819](https://github.com/kristof-mattei/wsdd-rs/pull/2819) ([`8d1d863`](https://github.com/kristof-mattei/wsdd-rs/commit/8d1d86307e9bb4b02ece1ec4b5fd30b51a132317))
- Remove the device for a Bye with `wsa:RelatesTo` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2818](https://github.com/kristof-mattei/wsdd-rs/pull/2818) ([`f2c3780`](https://github.com/kristof-mattei/wsdd-rs/commit/f2c37809e8ba12b7802234ffe3423afdc579381d))

### 🚜 Refactor

- Use the `http::header` constants for header names by [Kristof Mattei](https://github.com/kristof-mattei) in [#2820](https://github.com/kristof-mattei/wsdd-rs/pull/2820) ([`8b69696`](https://github.com/kristof-mattei/wsdd-rs/commit/8b696968ca3c2727d4c8c44a44e5f3b011422fae))
## [2.2.0](https://github.com/kristof-mattei/wsdd-rs/compare/v2.1.4..v2.2.0) - 2026-11-11

### 🚀 Features

- *(cli)* Make `random` the `--source-port` default by [Kristof Mattei](https://github.com/kristof-mattei) in [#2786](https://github.com/kristof-mattei/wsdd-rs/pull/2786) ([`a6c7654`](https://github.com/kristof-mattei/wsdd-rs/commit/a6c7654154f9f69bad53c5a122030f0c856b12a5))

### 🐛 Bug Fixes

- Use the DPWS Appendix I timing constants by [Kristof Mattei](https://github.com/kristof-mattei) in [#2789](https://github.com/kristof-mattei/wsdd-rs/pull/2789) ([`be1ccce`](https://github.com/kristof-mattei/wsdd-rs/commit/be1ccce620d6b7b4dd41c0fbafbaee8d618214e8))
- Wait before sending a Probe Match by [Kristof Mattei](https://github.com/kristof-mattei) in [#2790](https://github.com/kristof-mattei/wsdd-rs/pull/2790) ([`a0815dd`](https://github.com/kristof-mattei/wsdd-rs/commit/a0815dd076aad7766c9f3acb9753fcfe9d42efcf))
- Reject `wsa:RelatesTo` in a Hello by [Kristof Mattei](https://github.com/kristof-mattei) in [#2792](https://github.com/kristof-mattei/wsdd-rs/pull/2792) ([`512eccf`](https://github.com/kristof-mattei/wsdd-rs/commit/512eccf79ac4fa84548624346fdebdaa9b75aeb6))
- Don't answer Probes with Scopes by [Kristof Mattei](https://github.com/kristof-mattei) in [#2791](https://github.com/kristof-mattei/wsdd-rs/pull/2791) ([`61f72e2`](https://github.com/kristof-mattei/wsdd-rs/commit/61f72e25b868834c6f312947ec0861e2e278915b))
- Reject a repeated `wsa:To`, `wsa:Action`, `wsa:MessageID` or `wsa:RelatesTo` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2794](https://github.com/kristof-mattei/wsdd-rs/pull/2794) ([`908715c`](https://github.com/kristof-mattei/wsdd-rs/commit/908715c6bcc6661fc427a05d3ff780fd810aec95))
- Return 202 for an HTTP request with a repeated `wsa` header block by [Kristof Mattei](https://github.com/kristof-mattei) in [#2802](https://github.com/kristof-mattei/wsdd-rs/pull/2802) ([`7c7fe61`](https://github.com/kristof-mattei/wsdd-rs/commit/7c7fe61ca1510d9a57e40082131927a80e888ffc))
- Reject a Bye with `wsa:RelatesTo` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2801](https://github.com/kristof-mattei/wsdd-rs/pull/2801) ([`5d617ca`](https://github.com/kristof-mattei/wsdd-rs/commit/5d617ca113e0d8a4dff47de325e0728754561b36))
- Clear actionlint exceptions by [Kristof Mattei](https://github.com/kristof-mattei) in [#2806](https://github.com/kristof-mattei/wsdd-rs/pull/2806) ([`8096d68`](https://github.com/kristof-mattei/wsdd-rs/commit/8096d686465dc00cb4c7f2fa47455d616afbe1cf))

### 📚 Documentation

- Correct the duplicate detection citation and the socket descriptions by [Kristof Mattei](https://github.com/kristof-mattei) in [#2785](https://github.com/kristof-mattei/wsdd-rs/pull/2785) ([`1ae4d72`](https://github.com/kristof-mattei/wsdd-rs/commit/1ae4d72075543a0d79bb2bf561a58bb5f20f2e29))
- Document the host's deviations from WS-Discovery by [Kristof Mattei](https://github.com/kristof-mattei) in [#2793](https://github.com/kristof-mattei/wsdd-rs/pull/2793) ([`44d136d`](https://github.com/kristof-mattei/wsdd-rs/commit/44d136d449e682bef521f28697324c08b5900ec6))
- Cite `documentation/ws-discovery.pdf` in spec comments by [Kristof Mattei](https://github.com/kristof-mattei) in [#2795](https://github.com/kristof-mattei/wsdd-rs/pull/2795) ([`6a37c2c`](https://github.com/kristof-mattei/wsdd-rs/commit/6a37c2cea3dcdf4334cf97e94d1f0e944fb30f6f))
- Cite the vendored PDFs in the remaining spec comments by [Kristof Mattei](https://github.com/kristof-mattei) in [#2796](https://github.com/kristof-mattei/wsdd-rs/pull/2796) ([`0606de7`](https://github.com/kristof-mattei/wsdd-rs/commit/0606de7b51a0863a8df621fca192381a6324fb65))
- Put the citations last in the `wsa:RelatesTo` comment by [Kristof Mattei](https://github.com/kristof-mattei) in [#2797](https://github.com/kristof-mattei/wsdd-rs/pull/2797) ([`be9af5c`](https://github.com/kristof-mattei/wsdd-rs/commit/be9af5c17373b019994093d6c4dc21dd9d741136))
- Split the `wsa:RelatesTo` reasons and put the citations last in `parse_header` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2800](https://github.com/kristof-mattei/wsdd-rs/pull/2800) ([`59506c9`](https://github.com/kristof-mattei/wsdd-rs/commit/59506c9ff2853cfd13d7683fbd01dfd86ebfcc2f))

### 🚜 Refactor

- Inline single-use type aliases and move `TaskResult` and `HostProps` to the top of their files by [Kristof Mattei](https://github.com/kristof-mattei) in [#2788](https://github.com/kristof-mattei/wsdd-rs/pull/2788) ([`1fe3649`](https://github.com/kristof-mattei/wsdd-rs/commit/1fe3649972aa5ea437d7832e385fccbc0aed8416))

### 🧪 Testing

- Apply the `AppSequence` of a ProbeMatches to every match by [Kristof Mattei](https://github.com/kristof-mattei) in [#2784](https://github.com/kristof-mattei/wsdd-rs/pull/2784) ([`0283ae5`](https://github.com/kristof-mattei/wsdd-rs/commit/0283ae556f06830afd4622733744374eeac20abe))
## [2.1.4](https://github.com/kristof-mattei/wsdd-rs/compare/v2.1.3..v2.1.4) - 2026-11-08

### 🐛 Bug Fixes

- Use a comma instead of a dash in the startup header by [Kristof Mattei](https://github.com/kristof-mattei) in [#2782](https://github.com/kristof-mattei/wsdd-rs/pull/2782) ([`f762952`](https://github.com/kristof-mattei/wsdd-rs/commit/f762952fdafa00f0a09d3e4f27b954da439436c0))
## [2.1.3](https://github.com/kristof-mattei/wsdd-rs/compare/v2.1.2..v2.1.3) - 2026-11-08

### 🐛 Bug Fixes

- Stop logging a Resolve for another endpoint as invalid by [Kristof Mattei](https://github.com/kristof-mattei) in [#2778](https://github.com/kristof-mattei/wsdd-rs/pull/2778) ([`204ba98`](https://github.com/kristof-mattei/wsdd-rs/commit/204ba983122460dc222e085a65598c1a4972f8a2))
## [2.1.2](https://github.com/kristof-mattei/wsdd-rs/compare/v2.1.1..v2.1.2) - 2026-11-08

### ⚙️ Miscellaneous Tasks

- *(release)* Show the author's full name in changelog entries by [Kristof Mattei](https://github.com/kristof-mattei) in [#2776](https://github.com/kristof-mattei/wsdd-rs/pull/2776) ([`b10d44c`](https://github.com/kristof-mattei/wsdd-rs/commit/b10d44c0a2c2532cd14906055a86f446be0783b8))
- *(release)* Show the author's name on commits without a GitHub account by [Kristof Mattei](https://github.com/kristof-mattei) in [#2776](https://github.com/kristof-mattei/wsdd-rs/pull/2776) ([`5f04f16`](https://github.com/kristof-mattei/wsdd-rs/commit/5f04f16dc10a83945789cb1a54bb23bf6e5cd866))
- *(release)* Escape Markdown in changelog author names by [Kristof Mattei](https://github.com/kristof-mattei) in [#2776](https://github.com/kristof-mattei/wsdd-rs/pull/2776) ([`f0a0080`](https://github.com/kristof-mattei/wsdd-rs/commit/f0a00802c78ed7dd2cf95324e35790aae9f3f822))
## [2.1.1](https://github.com/kristof-mattei/wsdd-rs/compare/v2.1.0..v2.1.1) - 2026-11-07

### 🐛 Bug Fixes

- *(deps)* Update rust crate uuid to v1.29.1 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2763](https://github.com/kristof-mattei/wsdd-rs/pull/2763) ([`ccb2f1b`](https://github.com/kristof-mattei/wsdd-rs/commit/ccb2f1bb8c66bdb9e522edd07f8d86d4fa8a4c0b))
- *(docker)* Restore `docker-clean` and clear the apt lists in build stages by [Kristof Mattei](https://github.com/kristof-mattei) in [#2762](https://github.com/kristof-mattei/wsdd-rs/pull/2762) ([`ef0a0a4`](https://github.com/kristof-mattei/wsdd-rs/commit/ef0a0a42bb7090fe532f65183fe115ee0ba00a1f))
- Add context to socket setup, netlink, and user lookup errors by [Kristof Mattei](https://github.com/kristof-mattei) in [#2774](https://github.com/kristof-mattei/wsdd-rs/pull/2774) ([`0631516`](https://github.com/kristof-mattei/wsdd-rs/commit/06315163cd958c9e320d6c48d6f90967e8c6dbfe))

### 📚 Documentation

- Rewrite narrating and hard-wrapped comments by [Kristof Mattei](https://github.com/kristof-mattei) in [#2757](https://github.com/kristof-mattei/wsdd-rs/pull/2757) ([`4c4488c`](https://github.com/kristof-mattei/wsdd-rs/commit/4c4488c9bd01ee491a771f582c493fcae855204b))

### ⚡ Performance

- Allocate the receive buffer once in `socket_rx_forever` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2766](https://github.com/kristof-mattei/wsdd-rs/pull/2766) ([`9ee966e`](https://github.com/kristof-mattei/wsdd-rs/commit/9ee966e2fefffa32aeaaf4ca1ecefdaa00734c4f))

### 🚜 Refactor

- Remove the no-op `.cast()` in `if_nametoindex` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2768](https://github.com/kristof-mattei/wsdd-rs/pull/2768) ([`f9d23c6`](https://github.com/kristof-mattei/wsdd-rs/commit/f9d23c66636d393352d8cc956ef13a10220d8bfd))
- Convert the `setsockopt` payload with `ptr::from_ref` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2769](https://github.com/kristof-mattei/wsdd-rs/pull/2769) ([`ea59582`](https://github.com/kristof-mattei/wsdd-rs/commit/ea59582f0aa19c8682a062a0ee80c3ca4fe87b0e))
- Build `netlink_address` with `SockAddrStorage::view_as` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2770](https://github.com/kristof-mattei/wsdd-rs/pull/2770) ([`dd474c8`](https://github.com/kristof-mattei/wsdd-rs/commit/dd474c8f24015b969960fc92bfead41fdc09c36e))
- Check `sigemptyset` for `0` to match the `assume_init` safety comment by [Kristof Mattei](https://github.com/kristof-mattei) in [#2773](https://github.com/kristof-mattei/wsdd-rs/pull/2773) ([`cd4a162`](https://github.com/kristof-mattei/wsdd-rs/commit/cd4a162e3f15715baa750fa45f17683f33878e69))

### 🎨 Styling

- *(docker)* Quote `${TARGET}` and `${APPLICATION_NAME}` in `RUN` instructions by [Kristof Mattei](https://github.com/kristof-mattei) in [#2762](https://github.com/kristof-mattei/wsdd-rs/pull/2762) ([`11eab77`](https://github.com/kristof-mattei/wsdd-rs/commit/11eab77be3ab09c087d326f937540367eb751748))

### ⚙️ Miscellaneous Tasks

- Use the shared Qlty source from `qlty-config` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2764](https://github.com/kristof-mattei/wsdd-rs/pull/2764) ([`222c681`](https://github.com/kristof-mattei/wsdd-rs/commit/222c68110b2e908f821d3b40b76b88c3d050e643))
- Record nightly-only `implicit_provenance_casts` lint by [Kristof Mattei](https://github.com/kristof-mattei) in [#2771](https://github.com/kristof-mattei/wsdd-rs/pull/2771) ([`a051591`](https://github.com/kristof-mattei/wsdd-rs/commit/a051591df2161a987760a081cbc77254f341ad2c))

### 💼 Other

- *(docker)* Declare `ARG TARGET` in `rust-cargo-build` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2764](https://github.com/kristof-mattei/wsdd-rs/pull/2764) ([`39704b1`](https://github.com/kristof-mattei/wsdd-rs/commit/39704b141237d7c46d5270cdf9c07594ed8b97e1))
## [2.1.0](https://github.com/kristof-mattei/wsdd-rs/compare/v2.0.1..v2.1.0) - 2026-11-05

### 🚀 Features

- Add `SECURITY.md` to explain our policy by [Kristof Mattei](https://github.com/kristof-mattei) in [#2748](https://github.com/kristof-mattei/wsdd-rs/pull/2748) ([`487ce02`](https://github.com/kristof-mattei/wsdd-rs/commit/487ce02028b314877b2826c577cc845058ae97de))

### 🐛 Bug Fixes

- *(ci)* Re-enable zizmore ref-pin, now that zizmor supports actions-lock by [Kristof Mattei](https://github.com/kristof-mattei) in [#2743](https://github.com/kristof-mattei/wsdd-rs/pull/2743) ([`471d815`](https://github.com/kristof-mattei/wsdd-rs/commit/471d815fe58c37310aabf030769ccbbb4a48d631))

### 📚 Documentation

- Correct stale comments and remove narrating ones by [Kristof Mattei](https://github.com/kristof-mattei) in [#2751](https://github.com/kristof-mattei/wsdd-rs/pull/2751) ([`b89ff50`](https://github.com/kristof-mattei/wsdd-rs/commit/b89ff5085d74f91dd5fa63ab3704902f58eac264))

### ⚙️ Miscellaneous Tasks

- Use `map_or_default` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2742](https://github.com/kristof-mattei/wsdd-rs/pull/2742) ([`0ea287c`](https://github.com/kristof-mattei/wsdd-rs/commit/0ea287c64dd8f11d12a7b73e83cd6f64de55d5e5))
## [2.0.1](https://github.com/kristof-mattei/wsdd-rs/compare/v2.0.0..v2.0.1) - 2026-11-03

### ⚙️ Miscellaneous Tasks

- Report container layer sizes to Codecov bundle analysis by [Kristof Mattei](https://github.com/kristof-mattei) in [#2728](https://github.com/kristof-mattei/wsdd-rs/pull/2728) ([`dd9a929`](https://github.com/kristof-mattei/wsdd-rs/commit/dd9a929b110c40a34242f2e12b6c54ae49fd9782))
- Make `report-container-size.js` pass oxlint by [Kristof Mattei](https://github.com/kristof-mattei) in [#2730](https://github.com/kristof-mattei/wsdd-rs/pull/2730) ([`f704727`](https://github.com/kristof-mattei/wsdd-rs/commit/f704727f63c6ac16ed7cff7dfa8ba91af1440549))
- Drop duplicate fork checks from `docker-attest` and rewrite job condition comments by [Kristof Mattei](https://github.com/kristof-mattei) in [#2730](https://github.com/kristof-mattei/wsdd-rs/pull/2730) ([`8e57c97`](https://github.com/kristof-mattei/wsdd-rs/commit/8e57c97652f7409476f84c885c6ab52b074d064e))
## [2.0.0](https://github.com/kristof-mattei/wsdd-rs/compare/v1.1.4..v2.0.0) - 2026-10-30

### ⚠️ Breaking Changes

- Prefix the environment file variables with `WSDD_RS_` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2721](https://github.com/kristof-mattei/wsdd-rs/pull/2721) ([`e2b1eca`](https://github.com/kristof-mattei/wsdd-rs/commit/e2b1ecaa75f99815b960ed57233f27c024fe71e8))
- Parse durations with humantime by [Kristof Mattei](https://github.com/kristof-mattei) in [#2722](https://github.com/kristof-mattei/wsdd-rs/pull/2722) ([`75f4fe6`](https://github.com/kristof-mattei/wsdd-rs/commit/75f4fe617c94e83f3aa117b31ca09d984790ec58))

### 📚 Documentation

- *(cli)* Capitalize the help texts by [Kristof Mattei](https://github.com/kristof-mattei) in [#2723](https://github.com/kristof-mattei/wsdd-rs/pull/2723) ([`f7f8d59`](https://github.com/kristof-mattei/wsdd-rs/commit/f7f8d595037b31b19957c143f7e6e0f63a981fb5))

### ⚡ Performance

- Remove the redundant workspace build from `Dockerfile` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2720](https://github.com/kristof-mattei/wsdd-rs/pull/2720) ([`23c6dc3`](https://github.com/kristof-mattei/wsdd-rs/commit/23c6dc32e5e06e82e0129b22eb99221233fd73cb))
## [1.1.4](https://github.com/kristof-mattei/wsdd-rs/compare/v1.1.3..v1.1.4) - 2026-10-29

### 🐛 Bug Fixes

- Replace misspelled `rerun-if-changed-env` build script directives by [Kristof Mattei](https://github.com/kristof-mattei) in [#2717](https://github.com/kristof-mattei/wsdd-rs/pull/2717) ([`e23e057`](https://github.com/kristof-mattei/wsdd-rs/commit/e23e057297597154b6281adcc4e399ac428df530))

### 🚜 Refactor

- Return `Result<Infallible, Shutdown>` from `start_tasks` so startup failures propagate with `?` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2632](https://github.com/kristof-mattei/wsdd-rs/pull/2632) ([`ef52846`](https://github.com/kristof-mattei/wsdd-rs/commit/ef528465e91a75002376d0b6e1cc5eba572e254a))
## [1.1.3](https://github.com/kristof-mattei/wsdd-rs/compare/v1.1.2..v1.1.3) - 2026-10-24

### 🐛 Bug Fixes

- *(deps)* Update rust crate tokio to v1.54.1 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2680](https://github.com/kristof-mattei/wsdd-rs/pull/2680) ([`ff276d1`](https://github.com/kristof-mattei/wsdd-rs/commit/ff276d15e112f4ee618ff2c88631b724eaed0be8))
- *(deps)* Update rust crate parking_lot to v0.13.0 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2681](https://github.com/kristof-mattei/wsdd-rs/pull/2681) ([`b9fe872`](https://github.com/kristof-mattei/wsdd-rs/commit/b9fe872937759f9c213d19f25d3cba8fec3a372a))
- *(deps)* Update rust crate uuid to v1.29.0 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2695](https://github.com/kristof-mattei/wsdd-rs/pull/2695) ([`1687118`](https://github.com/kristof-mattei/wsdd-rs/commit/1687118af2c3c04daca417af066db6f8b09201d1))

### 🚜 Refactor

- Remove the unused `From<XAddr>` impl for `Url` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2692](https://github.com/kristof-mattei/wsdd-rs/pull/2692) ([`10bc473`](https://github.com/kristof-mattei/wsdd-rs/commit/10bc4736ffed48fcf22b281cf20d2f75c916c824))

### ⚙️ Miscellaneous Tasks

- *(lint)* Enforce `unreachable_pub` lint by [Kristof Mattei](https://github.com/kristof-mattei) in [#2691](https://github.com/kristof-mattei/wsdd-rs/pull/2691) ([`00e6c14`](https://github.com/kristof-mattei/wsdd-rs/commit/00e6c144f419c0564c528f31e3f5cdbba3a43925))
- *(lint)* Address new lints by [Kristof Mattei](https://github.com/kristof-mattei) in [#2693](https://github.com/kristof-mattei/wsdd-rs/pull/2693) ([`ac98e46`](https://github.com/kristof-mattei/wsdd-rs/commit/ac98e4602f46784eba050000e5bb40bd60b75afc))
- *(release)* Render the breaking change description as a paragraph, not a list item by [Kristof Mattei](https://github.com/kristof-mattei) in [#2690](https://github.com/kristof-mattei/wsdd-rs/pull/2690) ([`639bae2`](https://github.com/kristof-mattei/wsdd-rs/commit/639bae2d5d5fbeec2a97b950b044af86bbbe8ff6))
- Deny allow-by-default `rustc` lints without a `clippy` equivalent by [Kristof Mattei](https://github.com/kristof-mattei) in [#2693](https://github.com/kristof-mattei/wsdd-rs/pull/2693) ([`94b0f18`](https://github.com/kristof-mattei/wsdd-rs/commit/94b0f1828518c3aa3d64b75dded6c80c0d505f2e))
- Track Clippy 1.97 and 1.99 restriction lints, deny `inline_modules` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2693](https://github.com/kristof-mattei/wsdd-rs/pull/2693) ([`c06adf7`](https://github.com/kristof-mattei/wsdd-rs/commit/c06adf7d6eb1c68e64c9de790e50c159c562e3f2))
- Move the next-version calculation into `calculate-next-version` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2693](https://github.com/kristof-mattei/wsdd-rs/pull/2693) ([`2afb59c`](https://github.com/kristof-mattei/wsdd-rs/commit/2afb59c01fdbb35748fdab8de0715c3e40b27001))
- Check the public API against the latest release with `cargo semver-checks` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2693](https://github.com/kristof-mattei/wsdd-rs/pull/2693) ([`b72d110`](https://github.com/kristof-mattei/wsdd-rs/commit/b72d1106cf6c65384f63a6277ffc2c2eecb63af3))
- Stop denying `unused_results`, too noisy by [Kristof Mattei](https://github.com/kristof-mattei) in [#2693](https://github.com/kristof-mattei/wsdd-rs/pull/2693) ([`ea0ba8d`](https://github.com/kristof-mattei/wsdd-rs/commit/ea0ba8d39e52203f388338255ebc1e2f52c582c6))
- Set up sccache before installing `cargo-edit` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2694](https://github.com/kristof-mattei/wsdd-rs/pull/2694) ([`f6bdb23`](https://github.com/kristof-mattei/wsdd-rs/commit/f6bdb23a4d4a441d85d77c70e5450461fd129415))
## [1.1.2](https://github.com/kristof-mattei/wsdd-rs/compare/v1.1.1..v1.1.2) - 2026-10-21

### ⚙️ Miscellaneous Tasks

- *(ci)* Github Actions lockfile by [Kristof Mattei](https://github.com/kristof-mattei) in [#2678](https://github.com/kristof-mattei/wsdd-rs/pull/2678) ([`b558e44`](https://github.com/kristof-mattei/wsdd-rs/commit/b558e4470ae4f1e1bed56797bfb658f0648ee8b1))
- *(ci)* Github Actions lockfile by [Kristof Mattei](https://github.com/kristof-mattei) in [#2678](https://github.com/kristof-mattei/wsdd-rs/pull/2678) ([`cbb2c25`](https://github.com/kristof-mattei/wsdd-rs/commit/cbb2c25d049203198a0d136334cf72546363c1e6))
- *(ci)* Allow ref-pinned actions in `zizmor` since `actions.lock` pins them by [Kristof Mattei](https://github.com/kristof-mattei) in [#2678](https://github.com/kristof-mattei/wsdd-rs/pull/2678) ([`7b78db9`](https://github.com/kristof-mattei/wsdd-rs/commit/7b78db9c9c257e04524ad83949334b7bc1af6ecc))
## [1.1.1](https://github.com/kristof-mattei/wsdd-rs/compare/v1.1.0..v1.1.1) - 2026-10-21

### 🐛 Bug Fixes

- Build the CA bundle in an uncached `certs` stage by [Kristof Mattei](https://github.com/kristof-mattei) in [#2672](https://github.com/kristof-mattei/wsdd-rs/pull/2672) ([`02bffad`](https://github.com/kristof-mattei/wsdd-rs/commit/02bffad9f957ab24083fbb56c56cbccdcb17283e))
## [1.1.0](https://github.com/kristof-mattei/wsdd-rs/compare/v1.0.1..v1.1.0) - 2026-10-21

### 🚀 Features

- Nest netlink trace events in `netlink` and `address` spans by [Kristof Mattei](https://github.com/kristof-mattei) in [#2668](https://github.com/kristof-mattei/wsdd-rs/pull/2668) ([`79a58f1`](https://github.com/kristof-mattei/wsdd-rs/commit/79a58f1f5052c6e7d296cbf36f3e9bfc401887c0))
- Trace `ifa_family` and `ifa_scope` by their constant names by [Kristof Mattei](https://github.com/kristof-mattei) in [#2669](https://github.com/kristof-mattei/wsdd-rs/pull/2669) ([`0c87cdf`](https://github.com/kristof-mattei/wsdd-rs/commit/0c87cdf11663f8a536032c00993965259a2f3a04))

### 🐛 Bug Fixes

- Log the netlink attribute `label` without quotes by [Kristof Mattei](https://github.com/kristof-mattei) in [#2667](https://github.com/kristof-mattei/wsdd-rs/pull/2667) ([`b6812d3`](https://github.com/kristof-mattei/wsdd-rs/commit/b6812d359dc0f4f6c68a772e7c70787769cfd83e))
## [1.0.1](https://github.com/kristof-mattei/wsdd-rs/compare/v1.0.0..v1.0.1) - 2026-10-20

### 🐛 Bug Fixes

- *(deps)* Update rust crate tokio to v1.54.0 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2661](https://github.com/kristof-mattei/wsdd-rs/pull/2661) ([`55ec954`](https://github.com/kristof-mattei/wsdd-rs/commit/55ec95420589b5d9e34c38941f3948e6bff6e7a7))

### 🚜 Refactor

- Start exchanges and depart through the `Current` that `Devices::observe` returns by [Kristof Mattei](https://github.com/kristof-mattei) in [#2650](https://github.com/kristof-mattei/wsdd-rs/pull/2650) ([`6e06667`](https://github.com/kristof-mattei/wsdd-rs/commit/6e06667c5e2746f10a50c7d7b7f7b46587c81d72))
- Wrap `InstanceId` and `MessageNumber` in types of their own by [Kristof Mattei](https://github.com/kristof-mattei) in [#2653](https://github.com/kristof-mattei/wsdd-rs/pull/2653) ([`120839b`](https://github.com/kristof-mattei/wsdd-rs/commit/120839ba48999f5292d96d6b6418762ae57b4870))
- Write empty match arms as `{}` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2655](https://github.com/kristof-mattei/wsdd-rs/pull/2655) ([`c696efb`](https://github.com/kristof-mattei/wsdd-rs/commit/c696efb1e43fda512ae30d5b0cd1b889c9ce1dcf))
- Hold the usable XAddrs in a `Vec1` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2658](https://github.com/kristof-mattei/wsdd-rs/pull/2658) ([`754e1db`](https://github.com/kristof-mattei/wsdd-rs/commit/754e1dbe69533c962618dfb06421127ad53cbd2f))
- Move `RelatesTo` and `AppSequence` out of `Header` into the messages that require them by [Kristof Mattei](https://github.com/kristof-mattei) in [#2663](https://github.com/kristof-mattei/wsdd-rs/pull/2663) ([`19f4069`](https://github.com/kristof-mattei/wsdd-rs/commit/19f4069d3aa6c91618fa37e05f590d1216d5d5e9))
- Let `Exchange` hold its endpoint by [Kristof Mattei](https://github.com/kristof-mattei) in [#2657](https://github.com/kristof-mattei/wsdd-rs/pull/2657) ([`ed82b60`](https://github.com/kristof-mattei/wsdd-rs/commit/ed82b60582aa561ed86339be2663c81d7ef9e0d6))
- Let the client loop own `probes` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2660](https://github.com/kristof-mattei/wsdd-rs/pull/2660) ([`0f940da`](https://github.com/kristof-mattei/wsdd-rs/commit/0f940da9780ba28e11ee7b3a3aae45c2a3ea281c))
- Move the loop handlers to the clients by [Kristof Mattei](https://github.com/kristof-mattei) in [#2662](https://github.com/kristof-mattei/wsdd-rs/pull/2662) ([`92eed4c`](https://github.com/kristof-mattei/wsdd-rs/commit/92eed4ca503a8121daf71a3f4207274a6467b0ff))
- Guard `Devices` with a `parking_lot::RwLock` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2659](https://github.com/kristof-mattei/wsdd-rs/pull/2659) ([`9434d33`](https://github.com/kristof-mattei/wsdd-rs/commit/9434d330060466a66d416075bce8ab82d5d4f464))
- Write and match the advertised Types from one list by [Kristof Mattei](https://github.com/kristof-mattei) in [#2656](https://github.com/kristof-mattei/wsdd-rs/pull/2656) ([`850677f`](https://github.com/kristof-mattei/wsdd-rs/commit/850677ff52b69de6508c07e5db192ac6324e8a88))

### 🧪 Testing

- Count the older entries when a second newer instance arrives by [Kristof Mattei](https://github.com/kristof-mattei) in [#2651](https://github.com/kristof-mattei/wsdd-rs/pull/2651) ([`6dfea71`](https://github.com/kristof-mattei/wsdd-rs/commit/6dfea71a723d02745842115405f7242103d04330))
- Replace the removed `Observation::Stale` in `second_newer_instance_counts_every_older_entry` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2652](https://github.com/kristof-mattei/wsdd-rs/pull/2652) ([`8574124`](https://github.com/kristof-mattei/wsdd-rs/commit/8574124d7b14038dc34f1d54d880f70ef00b51cc))

### ⚙️ Miscellaneous Tasks

- *(release)* List breaking changes in a section of their own by [Kristof Mattei](https://github.com/kristof-mattei) in [#2664](https://github.com/kristof-mattei/wsdd-rs/pull/2664) ([`e2a4a21`](https://github.com/kristof-mattei/wsdd-rs/commit/e2a4a2167f6921d49bc2b7d43b62b3c13a9d1e11))
- Shorten the retag run wait below the `ubuntu-slim` 15-minute job limit by [Kristof Mattei](https://github.com/kristof-mattei) in [#2664](https://github.com/kristof-mattei/wsdd-rs/pull/2664) ([`e847e26`](https://github.com/kristof-mattei/wsdd-rs/commit/e847e266d79c0a7e97558b09659652cc2a58aed9))
## [1.0.0](https://github.com/kristof-mattei/wsdd-rs/compare/v0.9.3..v1.0.0) - 2026-10-18

### ⚠️ Breaking Changes

- Use clap's built-in `--help` and `--version` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2608](https://github.com/kristof-mattei/wsdd-rs/pull/2608) ([`d6b7f85`](https://github.com/kristof-mattei/wsdd-rs/commit/d6b7f8579442d8a578c80b632fd09415e11c3339))
- Validate `--interface` while parsing the command line by [Kristof Mattei](https://github.com/kristof-mattei) in [#2610](https://github.com/kristof-mattei/wsdd-rs/pull/2610) ([`3d1d143`](https://github.com/kristof-mattei/wsdd-rs/commit/3d1d143287298ff3ea44e21e4c002e23b7f20e95))

  An invalid `--interface` value exits with code 2 instead of 1
- Graduate to stable by [Kristof Mattei](https://github.com/kristof-mattei) in [#2648](https://github.com/kristof-mattei/wsdd-rs/pull/2648) ([`0466736`](https://github.com/kristof-mattei/wsdd-rs/commit/0466736b4ec11096559e1d45cb83e265d43f7bfb))

### 🚀 Features

- Log the error that ends the process through tracing by [Kristof Mattei](https://github.com/kristof-mattei) in [#2621](https://github.com/kristof-mattei/wsdd-rs/pull/2621) ([`0113011`](https://github.com/kristof-mattei/wsdd-rs/commit/0113011fe6483a6786b0a4e96f445ebf0823e3c5))
- Accept scoped IPv6 addresses in `--interface` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2628](https://github.com/kristof-mattei/wsdd-rs/pull/2628) ([`f093683`](https://github.com/kristof-mattei/wsdd-rs/commit/f093683fdd1fb840d8d81cf2449027eae2206386))
- Warn when an `--interface` filter matches no handled address by [Kristof Mattei](https://github.com/kristof-mattei) in [#2631](https://github.com/kristof-mattei/wsdd-rs/pull/2631) ([`c19305a`](https://github.com/kristof-mattei/wsdd-rs/commit/c19305a698995f6c5782238a270409edb03191f5))

### 🐛 Bug Fixes

- *(deps)* Update rust crate tokio to v1.53.3 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2596](https://github.com/kristof-mattei/wsdd-rs/pull/2596) ([`aa20185`](https://github.com/kristof-mattei/wsdd-rs/commit/aa2018516508744eecf4aaa7235c3622813b7258))
- Flush stdout before re-raising the signal by [Kristof Mattei](https://github.com/kristof-mattei) in [#2601](https://github.com/kristof-mattei/wsdd-rs/pull/2601) ([`78534d5`](https://github.com/kristof-mattei/wsdd-rs/commit/78534d5aa8b13e61b02819dcc7ca78469d7aa6c7))
- Report an invalid `RUST_LOG` as an operational failure by [Kristof Mattei](https://github.com/kristof-mattei) in [#2603](https://github.com/kristof-mattei/wsdd-rs/pull/2603) ([`8a56c81`](https://github.com/kristof-mattei/wsdd-rs/commit/8a56c81de4d09209510fa82b5e46a9c90f50de55))
- Include the chroot error in the operational failure by [Kristof Mattei](https://github.com/kristof-mattei) in [#2604](https://github.com/kristof-mattei/wsdd-rs/pull/2604) ([`ce423bf`](https://github.com/kristof-mattei/wsdd-rs/commit/ce423bf37431310fce69915f64a2435b677b8427))
- Separate `error=true` from the `skip` list in the Dockerfile `check` directive by [Kristof Mattei](https://github.com/kristof-mattei) in [#2612](https://github.com/kristof-mattei/wsdd-rs/pull/2612) ([`a2d3c17`](https://github.com/kristof-mattei/wsdd-rs/commit/a2d3c17ccf0b8155d91fb1861f92a09056706246))
- Register signal listeners before startup by [Kristof Mattei](https://github.com/kristof-mattei) in [#2613](https://github.com/kristof-mattei/wsdd-rs/pull/2613) ([`1a92783`](https://github.com/kristof-mattei/wsdd-rs/commit/1a92783f66bfeb5cbed8573bcfff8c476531a822))
- Log the full error chain in `wrap_and_report!` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2621](https://github.com/kristof-mattei/wsdd-rs/pull/2621) ([`837f7a3`](https://github.com/kristof-mattei/wsdd-rs/commit/837f7a32f699211046f572a53f4c486b971ced0c))
- Report the `Shutdown::from` caller as the error's location by [Kristof Mattei](https://github.com/kristof-mattei) in [#2621](https://github.com/kristof-mattei/wsdd-rs/pull/2621) ([`baeb2d6`](https://github.com/kristof-mattei/wsdd-rs/commit/baeb2d63681011acacac1133bdae72a21a9f206f))
- Show the alias-label hint only for alias labels by [Kristof Mattei](https://github.com/kristof-mattei) in [#2625](https://github.com/kristof-mattei/wsdd-rs/pull/2625) ([`47da77c`](https://github.com/kristof-mattei/wsdd-rs/commit/47da77c3dc9e8ad1e9a4fe5c6d6b38ccf8917d94))
- Match the kernel's validation of interface names by [Kristof Mattei](https://github.com/kristof-mattei) in [#2626](https://github.com/kristof-mattei/wsdd-rs/pull/2626) ([`a00f11d`](https://github.com/kristof-mattei/wsdd-rs/commit/a00f11dc327cf6a4d6cf7196504c8dcbda660596))
- Include the drop-privileges error in the operational failure by [Kristof Mattei](https://github.com/kristof-mattei) in [#2627](https://github.com/kristof-mattei/wsdd-rs/pull/2627) ([`bb8cb1f`](https://github.com/kristof-mattei/wsdd-rs/commit/bb8cb1f68d4158c4bb07a0f19f774eb306973d48))
- Reject `%` in interface names by [Kristof Mattei](https://github.com/kristof-mattei) in [#2628](https://github.com/kristof-mattei/wsdd-rs/pull/2628) ([`4390502`](https://github.com/kristof-mattei/wsdd-rs/commit/43905021685c0cb03f35f80390995f9819075694))
- Reject a zone on a non-link-local address in `--interface` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2629](https://github.com/kristof-mattei/wsdd-rs/pull/2629) ([`15056d1`](https://github.com/kristof-mattei/wsdd-rs/commit/15056d174417e901769fc164408210394a211cfb))
- Keep the host metadata when a Relationship section has no `wsdp:Host` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2638](https://github.com/kristof-mattei/wsdd-rs/pull/2638) ([`1c2f320`](https://github.com/kristof-mattei/wsdd-rs/commit/1c2f320fb68b3132d3f05f4f18c48d3e031ba66a))
- Bind IPv4 handler sockets and the HTTP listener to their interface by [Kristof Mattei](https://github.com/kristof-mattei) in [#2640](https://github.com/kristof-mattei/wsdd-rs/pull/2640) ([`b80a338`](https://github.com/kristof-mattei/wsdd-rs/commit/b80a338a8d4fa1320e13c726fbd3080a5bbc58dc))
- Require a SOAP 1.2 `Envelope` root with `Header` and `Body` as its direct children by [Kristof Mattei](https://github.com/kristof-mattei) in [#2641](https://github.com/kristof-mattei/wsdd-rs/pull/2641) ([`5bc872c`](https://github.com/kristof-mattei/wsdd-rs/commit/5bc872cd79e0759f6eff83139497d2433dc72a93))
- Reject an element after `soap:Body` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2642](https://github.com/kristof-mattei/wsdd-rs/pull/2642) ([`c266d12`](https://github.com/kristof-mattei/wsdd-rs/commit/c266d121a0a737faa68a0c049441a3ea372c1c40))
- Reject a document type declaration by [Kristof Mattei](https://github.com/kristof-mattei) in [#2643](https://github.com/kristof-mattei/wsdd-rs/pull/2643) ([`c4a14d6`](https://github.com/kristof-mattei/wsdd-rs/commit/c4a14d65317165cad19172adc2e6d4b5fcbb4d4c))
- Run metadata exchanges off the client loop by [Kristof Mattei](https://github.com/kristof-mattei) in [#2645](https://github.com/kristof-mattei/wsdd-rs/pull/2645) ([`d756d55`](https://github.com/kristof-mattei/wsdd-rs/commit/d756d55752762717a227302aabe62f16f3efe64a))
- Raise the default `--metadata-timeout` to 30 s by [Kristof Mattei](https://github.com/kristof-mattei) in [#2646](https://github.com/kristof-mattei/wsdd-rs/pull/2646) ([`8e430c4`](https://github.com/kristof-mattei/wsdd-rs/commit/8e430c4829a9117e72f3ccd72397b56c521eaad4))

### 🚜 Refactor

- Remove the unused `Display` impl for `Shutdown` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2600](https://github.com/kristof-mattei/wsdd-rs/pull/2600) ([`959c169`](https://github.com/kristof-mattei/wsdd-rs/commit/959c169d763c57c1cd77f0c58b52a077af07e898))
- Return `Shutdown` from `main` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2602](https://github.com/kristof-mattei/wsdd-rs/pull/2602) ([`868341b`](https://github.com/kristof-mattei/wsdd-rs/commit/868341bfa616df884e783f502ddabcd483f20bc7))
- Rename `CliArgs` to `Cli` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2607](https://github.com/kristof-mattei/wsdd-rs/pull/2607) ([`578e9b9`](https://github.com/kristof-mattei/wsdd-rs/commit/578e9b9eb69478f37ce89b99f535a8d4dad113ab))
- Parse the command line with `Cli::parse` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2609](https://github.com/kristof-mattei/wsdd-rs/pull/2609) ([`6c206ef`](https://github.com/kristof-mattei/wsdd-rs/commit/6c206ef4f1d5ab7f9af20a2c725dd50778801434))
- Pass `Config` to `start_tasks` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2611](https://github.com/kristof-mattei/wsdd-rs/pull/2611) ([`e5c3e7b`](https://github.com/kristof-mattei/wsdd-rs/commit/e5c3e7b2e800a8cac2a40290724a0daff221279a))
- Move `set_up_handler` into its own module by [Kristof Mattei](https://github.com/kristof-mattei) in [#2622](https://github.com/kristof-mattei/wsdd-rs/pull/2622) ([`f762a06`](https://github.com/kristof-mattei/wsdd-rs/commit/f762a0637f4079312c330954ef9f05016ed117eb))
- Build the signal handlers on Windows by [Kristof Mattei](https://github.com/kristof-mattei) in [#2622](https://github.com/kristof-mattei/wsdd-rs/pull/2622) ([`d92a8d8`](https://github.com/kristof-mattei/wsdd-rs/commit/d92a8d8efe646935a7d5aba8fae67fe7ab9e370a))
- Use constants for the signal numbers by [Kristof Mattei](https://github.com/kristof-mattei) in [#2622](https://github.com/kristof-mattei/wsdd-rs/pull/2622) ([`197c35e`](https://github.com/kristof-mattei/wsdd-rs/commit/197c35ede04e19e48bd352f87e9cff59fde85ad4))
- Move `flatten_shutdown_handle` into `utils` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2622](https://github.com/kristof-mattei/wsdd-rs/pull/2622) ([`94b3b6a`](https://github.com/kristof-mattei/wsdd-rs/commit/94b3b6ab836491310c96d559ce161d33bb78790b))
- Handle each command in its own function by [Kristof Mattei](https://github.com/kristof-mattei) in [#2631](https://github.com/kristof-mattei/wsdd-rs/pull/2631) ([`d84d1b3`](https://github.com/kristof-mattei/wsdd-rs/commit/d84d1b3ece018f8cbae9ed425681087361d092c7))
- Match one interface filter in its own function by [Kristof Mattei](https://github.com/kristof-mattei) in [#2631](https://github.com/kristof-mattei/wsdd-rs/pull/2631) ([`990c426`](https://github.com/kristof-mattei/wsdd-rs/commit/990c42696f326151e4bc2c85f9fadda907b74867))
- Send netlink commands through one function by [Kristof Mattei](https://github.com/kristof-mattei) in [#2631](https://github.com/kristof-mattei/wsdd-rs/pull/2631) ([`1b2c2e5`](https://github.com/kristof-mattei/wsdd-rs/commit/1b2c2e50eb383d7879a9711aa2a91860cc37de0e))
- Read only the first `wsdp:Relationship` of a section by [Kristof Mattei](https://github.com/kristof-mattei) in [#2639](https://github.com/kristof-mattei/wsdd-rs/pull/2639) ([`261b094`](https://github.com/kristof-mattei/wsdd-rs/commit/261b094b23e5b04545531adb271b4995fbb71e75))
- Name the HTTP listen backlog after mio's by [Kristof Mattei](https://github.com/kristof-mattei) in [#2640](https://github.com/kristof-mattei/wsdd-rs/pull/2640) ([`cb335e5`](https://github.com/kristof-mattei/wsdd-rs/commit/cb335e52ae0e5fb63623f45efd496cd637ef9623))
- Run metadata exchanges through an `ExchangeRunner` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2644](https://github.com/kristof-mattei/wsdd-rs/pull/2644) ([`f80a539`](https://github.com/kristof-mattei/wsdd-rs/commit/f80a53930b05c2edce135ac0e06981476d956397))

### 🧪 Testing

- `MessageSender::teardown` waits for queued messages by [Kristof Mattei](https://github.com/kristof-mattei) in [#2591](https://github.com/kristof-mattei/wsdd-rs/pull/2591) ([`c7442b7`](https://github.com/kristof-mattei/wsdd-rs/commit/c7442b7d66e8d5623665c9c968d66d653302ec06))
- Run the signal tests only on Unix by [Kristof Mattei](https://github.com/kristof-mattei) in [#2622](https://github.com/kristof-mattei/wsdd-rs/pull/2622) ([`00b00c0`](https://github.com/kristof-mattei/wsdd-rs/commit/00b00c0894fa07e596bcdd7177cd0d57b616cdd6))
- Drop the crate name from the signal test's child marker by [Kristof Mattei](https://github.com/kristof-mattei) in [#2622](https://github.com/kristof-mattei/wsdd-rs/pull/2622) ([`0fe2826`](https://github.com/kristof-mattei/wsdd-rs/commit/0fe2826b0182964b49b7c53b3d9a6d868f3a2e45))

### ⚙️ Miscellaneous Tasks

- *(release)* Check new ballot entries by default by [Kristof Mattei](https://github.com/kristof-mattei) in [#2612](https://github.com/kristof-mattei/wsdd-rs/pull/2612) ([`5289fde`](https://github.com/kristof-mattei/wsdd-rs/commit/5289fde59cfc0439d843f2c8f37df2f7e91fac56))
- *(release)* Verify the release commit against the rendered ballot by [Kristof Mattei](https://github.com/kristof-mattei) in [#2630](https://github.com/kristof-mattei/wsdd-rs/pull/2630) ([`4de328a`](https://github.com/kristof-mattei/wsdd-rs/commit/4de328a3550b5e4972c766d8c36296d4ca8ce8be))
- *(release)* Exclude superseded dependency bumps through `.cliffignore` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2630](https://github.com/kristof-mattei/wsdd-rs/pull/2630) ([`029c3c1`](https://github.com/kristof-mattei/wsdd-rs/commit/029c3c143158eef954188717243b1a6abc37839e))
- Preload the `docker/scout-action` binary with a token by [Kristof Mattei](https://github.com/kristof-mattei) in [#2620](https://github.com/kristof-mattei/wsdd-rs/pull/2620) ([`590641a`](https://github.com/kristof-mattei/wsdd-rs/commit/590641abb20536d4b3d3d522513dbc806d6ba24e))
- Remove the TODO about exit code 3 for `--user` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2624](https://github.com/kristof-mattei/wsdd-rs/pull/2624) ([`c15e180`](https://github.com/kristof-mattei/wsdd-rs/commit/c15e180b053e06dd8dcbd72200e537e1a9dc1780))
## [0.9.3](https://github.com/kristof-mattei/wsdd-rs/compare/v0.9.2..v0.9.3) - 2026-10-12

### 🐛 Bug Fixes

- Log netlink messages and their attributes at trace by [Kristof Mattei](https://github.com/kristof-mattei) in [#2586](https://github.com/kristof-mattei/wsdd-rs/pull/2586) ([`9d877cd`](https://github.com/kristof-mattei/wsdd-rs/commit/9d877cddf4c3324065bc9add13480521c1621362))
- Log new addresses and leaving a multicast group at info by [Kristof Mattei](https://github.com/kristof-mattei) in [#2587](https://github.com/kristof-mattei/wsdd-rs/pull/2587) ([`abb67fa`](https://github.com/kristof-mattei/wsdd-rs/commit/abb67fae106219e8602ddc734d116b7f9edfc9b7))
- Log invalid XAddrs and Byes from unknown endpoints at debug by [Kristof Mattei](https://github.com/kristof-mattei) in [#2588](https://github.com/kristof-mattei/wsdd-rs/pull/2588) ([`65c4f34`](https://github.com/kristof-mattei/wsdd-rs/commit/65c4f3493ee8324bf8db3ee499bcc676d035c6fe))
- Log link state changes at info by [Kristof Mattei](https://github.com/kristof-mattei) in [#2589](https://github.com/kristof-mattei/wsdd-rs/pull/2589) ([`6e5b88d`](https://github.com/kristof-mattei/wsdd-rs/commit/6e5b88d15e6fb7276bdbe15dd8e941a4f9aeb625))
- Log sender shutdown and HTTP binding at debug by [Kristof Mattei](https://github.com/kristof-mattei) in [#2589](https://github.com/kristof-mattei/wsdd-rs/pull/2589) ([`a0c2a75`](https://github.com/kristof-mattei/wsdd-rs/commit/a0c2a7511834a5b0a0d479107bcf0a0432633841))

### 🚜 Refactor

- Structured netlink logs by [Kristof Mattei](https://github.com/kristof-mattei) in [#2585](https://github.com/kristof-mattei/wsdd-rs/pull/2585) ([`f7bfe01`](https://github.com/kristof-mattei/wsdd-rs/commit/f7bfe01c6890a4c4b0a9772210ec07f56dbe2397))
## [0.9.2](https://github.com/kristof-mattei/wsdd-rs/compare/v0.9.1..v0.9.2) - 2026-10-12

### 🐛 Bug Fixes

- Report netlink address deletions in any address state by [Kristof Mattei](https://github.com/kristof-mattei) in [#2564](https://github.com/kristof-mattei/wsdd-rs/pull/2564) ([`9157897`](https://github.com/kristof-mattei/wsdd-rs/commit/915789775b9caf2305f2942cc03583b0a81f3411))
- Log repeated `RTM_NEWADDR` reports of a known address at trace by [Kristof Mattei](https://github.com/kristof-mattei) in [#2564](https://github.com/kristof-mattei/wsdd-rs/pull/2564) ([`dec28c5`](https://github.com/kristof-mattei/wsdd-rs/commit/dec28c50bdb824c44e00e3e089efebcfd52a9f00))
- Log skipped address states by name by [Kristof Mattei](https://github.com/kristof-mattei) in [#2567](https://github.com/kristof-mattei/wsdd-rs/pull/2567) ([`7233e2b`](https://github.com/kristof-mattei/wsdd-rs/commit/7233e2b15c989192c9a9acbf740aee9b5fe6c743))
- Take point-to-point IPv6 addresses from `IFA_LOCAL`, not the peer in `IFA_ADDRESS` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2570](https://github.com/kristof-mattei/wsdd-rs/pull/2570) ([`ebc44aa`](https://github.com/kristof-mattei/wsdd-rs/commit/ebc44aad6c54f4ad0b0a590fcd55b0d62ffe2331))
- Start handlers only on running links with multicast by [Kristof Mattei](https://github.com/kristof-mattei) in [#2574](https://github.com/kristof-mattei/wsdd-rs/pull/2574) ([`f2bd189`](https://github.com/kristof-mattei/wsdd-rs/commit/f2bd189ba9400f574c118651c2322fbf8ede5aa6))
- Dump on a separate netlink socket and redo interrupted dumps by [Kristof Mattei](https://github.com/kristof-mattei) in [#2579](https://github.com/kristof-mattei/wsdd-rs/pull/2579) ([`e91b45a`](https://github.com/kristof-mattei/wsdd-rs/commit/e91b45a9967ffb902ad5b2b53b0cd4287d88628f))
- Read netlink messages larger than a page by [Kristof Mattei](https://github.com/kristof-mattei) in [#2581](https://github.com/kristof-mattei/wsdd-rs/pull/2581) ([`42036f1`](https://github.com/kristof-mattei/wsdd-rs/commit/42036f13acb549f7c889383b79c90da8d66db177))

### 🚜 Refactor

- Read netlink messages through `zerocopy` references instead of raw pointers by [Kristof Mattei](https://github.com/kristof-mattei) in [#2566](https://github.com/kristof-mattei/wsdd-rs/pull/2566) ([`4157e20`](https://github.com/kristof-mattei/wsdd-rs/commit/4157e20a99f186a09fe67d64f96e694dda2c46d4))
- Decode rtnetlink messages into typed variants by [Kristof Mattei](https://github.com/kristof-mattei) in [#2571](https://github.com/kristof-mattei/wsdd-rs/pull/2571) ([`c2e0d44`](https://github.com/kristof-mattei/wsdd-rs/commit/c2e0d44cf148b0733df5f352459b598c581bd52a))
- We rely on rtnetlink, not just netlink by [Kristof Mattei](https://github.com/kristof-mattei) in [#2572](https://github.com/kristof-mattei/wsdd-rs/pull/2572) ([`3fbafde`](https://github.com/kristof-mattei/wsdd-rs/commit/3fbafde2f9498657aeeb724818630cae27117a34))
- Decode `RTM_NEWLINK` and `RTM_DELLINK` messages by [Kristof Mattei](https://github.com/kristof-mattei) in [#2575](https://github.com/kristof-mattei/wsdd-rs/pull/2575) ([`2ec5a6d`](https://github.com/kristof-mattei/wsdd-rs/commit/2ec5a6d6465c6dc2e7330fa682135a55bf3c5e35))
- Return `None` for a non-IP address family instead of an `Err` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2575](https://github.com/kristof-mattei/wsdd-rs/pull/2575) ([`9f6c249`](https://github.com/kristof-mattei/wsdd-rs/commit/9f6c2496efcc8c797d845edbddd1ea53dbb1d8c0))
- Make the netlink structs `Unaligned` and drop `AlignedBuffer` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2576](https://github.com/kristof-mattei/wsdd-rs/pull/2576) ([`0617932`](https://github.com/kristof-mattei/wsdd-rs/commit/0617932aa47be3d425898fac84843ee2d6ce4ea8))
- Drop the unused `Clone` derive on `NetworkInterface` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2577](https://github.com/kristof-mattei/wsdd-rs/pull/2577) ([`5022b14`](https://github.com/kristof-mattei/wsdd-rs/commit/5022b145ab2875ff2b9a3c4c8aded300ced37ca4))
- Check casts of constants at compile time by [Kristof Mattei](https://github.com/kristof-mattei) in [#2582](https://github.com/kristof-mattei/wsdd-rs/pull/2582) ([`cf88d7c`](https://github.com/kristof-mattei/wsdd-rs/commit/cf88d7cf29f510fdf062f9d60b70cd4d19fe1f2a))
- Check the address family and signal casts at compile time by [Kristof Mattei](https://github.com/kristof-mattei) in [#2583](https://github.com/kristof-mattei/wsdd-rs/pull/2583) ([`8df0778`](https://github.com/kristof-mattei/wsdd-rs/commit/8df077884b6396067139ebe7b689ee7805f80cdf))

### 🧪 Testing

- Cover `NLMSG_DONE` and `NLMSG_ERROR` in the netlink parser by [Kristof Mattei](https://github.com/kristof-mattei) in [#2566](https://github.com/kristof-mattei/wsdd-rs/pull/2566) ([`e144525`](https://github.com/kristof-mattei/wsdd-rs/commit/e144525312a7a330132021ca17b6d13f981edb87))
- Cover point-to-point IPv4 and `AF_PHONET` address messages by [Kristof Mattei](https://github.com/kristof-mattei) in [#2569](https://github.com/kristof-mattei/wsdd-rs/pull/2569) ([`e0ea284`](https://github.com/kristof-mattei/wsdd-rs/commit/e0ea28458f223c45629461de8a72fdff7a45f7f2))
- Check that `NLMSG_ERROR` decodes to `Message::Ack` or `Message::Error` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2573](https://github.com/kristof-mattei/wsdd-rs/pull/2573) ([`8f67a24`](https://github.com/kristof-mattei/wsdd-rs/commit/8f67a24dfab37e6f52baa689a42141d5eac6fff6))
## [0.9.1](https://github.com/kristof-mattei/wsdd-rs/compare/v0.9.0..v0.9.1) - 2026-10-10

### 🐛 Bug Fixes

- *(deps)* Update rust crate tokio-util to v0.7.20 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2555](https://github.com/kristof-mattei/wsdd-rs/pull/2555) ([`3c3f7bd`](https://github.com/kristof-mattei/wsdd-rs/commit/3c3f7bdab9293d7d5a1aec025bf898c1bff6dcbf))
- *(deps)* Update rust crate uuid to v1.28.0 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2563](https://github.com/kristof-mattei/wsdd-rs/pull/2563) ([`66ff64f`](https://github.com/kristof-mattei/wsdd-rs/commit/66ff64f8aac2cf0e4e26119f78b7696d59109cc7))
- Let `set_active` succeed after the address monitor stops by [Kristof Mattei](https://github.com/kristof-mattei) in [#2558](https://github.com/kristof-mattei/wsdd-rs/pull/2558) ([`1a4bfac`](https://github.com/kristof-mattei/wsdd-rs/commit/1a4bfacc8aab960b3ff88cd3ac8be4c6a1f6a401))

### 🚜 Refactor

- Rename `set_active` to `start` and store `active` as a `bool` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2559](https://github.com/kristof-mattei/wsdd-rs/pull/2559) ([`0970014`](https://github.com/kristof-mattei/wsdd-rs/commit/0970014b57f2cf8047c2fbd8b81055f0c0985248))

### ⚙️ Miscellaneous Tasks

- Remove the merge-SHA `TODO` that the retag base check covers by [Kristof Mattei](https://github.com/kristof-mattei) in [#2556](https://github.com/kristof-mattei/wsdd-rs/pull/2556) ([`cfebda2`](https://github.com/kristof-mattei/wsdd-rs/commit/cfebda2941093385c351175c27760fff87bc5681))
- Split the Miri tests over 4 jobs with nextest `--partition slice` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2562](https://github.com/kristof-mattei/wsdd-rs/pull/2562) ([`7047321`](https://github.com/kristof-mattei/wsdd-rs/commit/7047321485d22af06b2d54828ad7f1ba0ab71d9a))
## [0.9.0](https://github.com/kristof-mattei/wsdd-rs/compare/v0.8.1..v0.9.0) - 2026-10-08

### 🚀 Features

- Spawn tracked tasks with a name through `TaskTrackerExt` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2546](https://github.com/kristof-mattei/wsdd-rs/pull/2546) ([`0dde422`](https://github.com/kristof-mattei/wsdd-rs/commit/0dde42232a79a94a87cd73c7648365f0babf612f))

### 🐛 Bug Fixes

- End every API server reply with a newline by [Kristof Mattei](https://github.com/kristof-mattei) in [#2544](https://github.com/kristof-mattei/wsdd-rs/pull/2544) ([`409d41a`](https://github.com/kristof-mattei/wsdd-rs/commit/409d41a18871d2fe305b089f3609540711372309))
- Exit with the failing task's error instead of a canned message by [Kristof Mattei](https://github.com/kristof-mattei) in [#2546](https://github.com/kristof-mattei/wsdd-rs/pull/2546) ([`f3cf0f9`](https://github.com/kristof-mattei/wsdd-rs/commit/f3cf0f9a52288ec89cc9bebdbcc398223db42dff))
## [0.8.1](https://github.com/kristof-mattei/wsdd-rs/compare/v0.8.0..v0.8.1) - 2026-10-07

### 🚜 Refactor

- Replace `Shutdown::Signal(u8)` with a two-variant `Signal` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2542](https://github.com/kristof-mattei/wsdd-rs/pull/2542) ([`8a06387`](https://github.com/kristof-mattei/wsdd-rs/commit/8a06387a5d93753752d16c6eda1696dfee117dad))
## [0.8.0](https://github.com/kristof-mattei/wsdd-rs/compare/v0.7.1..v0.8.0) - 2026-10-07

### 🚀 Features

- Log the `MetadataVersion` of Hello, ProbeMatch and ResolveMatch by [Kristof Mattei](https://github.com/kristof-mattei) in [#2535](https://github.com/kristof-mattei/wsdd-rs/pull/2535) ([`ead521e`](https://github.com/kristof-mattei/wsdd-rs/commit/ead521ee0633c52733862b5fa3f925a8b8f50698))

### 🐛 Bug Fixes

- Send the boot time as `MetadataVersion` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2539](https://github.com/kristof-mattei/wsdd-rs/pull/2539) ([`aee9462`](https://github.com/kristof-mattei/wsdd-rs/commit/aee9462802ebd1a551f16fe143cb9352b281d6bd))

### ⚙️ Miscellaneous Tasks

- Remove CodeQL by [Kristof Mattei](https://github.com/kristof-mattei) in [#2540](https://github.com/kristof-mattei/wsdd-rs/pull/2540) ([`e065d20`](https://github.com/kristof-mattei/wsdd-rs/commit/e065d201dcd7901fa879e98f95795dd22adaec55))

### 💼 Other

- Inline `build-scripts` into the `Dockerfile` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2540](https://github.com/kristof-mattei/wsdd-rs/pull/2540) ([`9fcfac0`](https://github.com/kristof-mattei/wsdd-rs/commit/9fcfac00d115a651c6de13c257c33ab217aef0e0))
## [0.7.1](https://github.com/kristof-mattei/wsdd-rs/compare/v0.7.0..v0.7.1) - 2026-10-07

### 🐛 Bug Fixes

- Exit with 128+n as PID 1 instead of warning about a failed re-raise by [Kristof Mattei](https://github.com/kristof-mattei) in [#2530](https://github.com/kristof-mattei/wsdd-rs/pull/2530) ([`5b5f191`](https://github.com/kristof-mattei/wsdd-rs/commit/5b5f191ef20a6706d961f34106f6a53ff5bdc6af))
## [0.7.0](https://github.com/kristof-mattei/wsdd-rs/compare/v0.6.4..v0.7.0) - 2026-10-07

### 🚀 Features

- Reject Hello, Bye and matches without a valid `wsd:AppSequence` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2475](https://github.com/kristof-mattei/wsdd-rs/pull/2475) ([`2befc34`](https://github.com/kristof-mattei/wsdd-rs/commit/2befc34ea665d58a0935f8b743ce78fee455527b))
- Reject Hello and matches without a valid `wsd:MetadataVersion` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2479](https://github.com/kristof-mattei/wsdd-rs/pull/2479) ([`7b0a48a`](https://github.com/kristof-mattei/wsdd-rs/commit/7b0a48a2118e48cf12845a029e5f9044e4547496))
- Abort the metadata exchange when the device sends a Bye by [Kristof Mattei](https://github.com/kristof-mattei) in [#2497](https://github.com/kristof-mattei/wsdd-rs/pull/2497) ([`8b09769`](https://github.com/kristof-mattei/wsdd-rs/commit/8b09769e120dc1decd945313fa5b8a714250e7c9))
- Ignore Hello and Bye older than an earlier message of the same device by [Kristof Mattei](https://github.com/kristof-mattei) in [#2468](https://github.com/kristof-mattei/wsdd-rs/pull/2468) ([`450f368`](https://github.com/kristof-mattei/wsdd-rs/commit/450f3680350b67f5c4a15041287d1c8662dd63a5))
- Ignore a Hello or Bye older than an earlier ProbeMatch or ResolveMatch by [Kristof Mattei](https://github.com/kristof-mattei) in [#2512](https://github.com/kristof-mattei/wsdd-rs/pull/2512) ([`7e36fa3`](https://github.com/kristof-mattei/wsdd-rs/commit/7e36fa38bb0d1fb59b5404a6221d70c632f2af17))
- Log at `INFO` and `wsdd_rs` at `TRACE` by default by [Kristof Mattei](https://github.com/kristof-mattei) in [#2528](https://github.com/kristof-mattei/wsdd-rs/pull/2528) ([`3683cbb`](https://github.com/kristof-mattei/wsdd-rs/commit/3683cbb41a02531f38ab0bf05911e06607e586b0))

### 🐛 Bug Fixes

- *(client)* Start `MATCH_TIMEOUT` at the last copy by [Kristof Mattei](https://github.com/kristof-mattei) in [#2423](https://github.com/kristof-mattei/wsdd-rs/pull/2423) ([`5d2b1b4`](https://github.com/kristof-mattei/wsdd-rs/commit/5d2b1b494007fcb91e2878232a68bc7999a932a2))
- *(deps)* Update rust crate thiserror to v2.0.21 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2417](https://github.com/kristof-mattei/wsdd-rs/pull/2417) ([`1df9e7a`](https://github.com/kristof-mattei/wsdd-rs/commit/1df9e7af721493f558c10b439359673cc4bfe8a5))
- *(deps)* Update rust crate hyper-util to v0.1.21 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2422](https://github.com/kristof-mattei/wsdd-rs/pull/2422) ([`ff193bd`](https://github.com/kristof-mattei/wsdd-rs/commit/ff193bdf43433b3380e6f26a9a4c4ef6392ed1ed))
- *(deps)* Update rust crate uuid to v1.27.0 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2507](https://github.com/kristof-mattei/wsdd-rs/pull/2507) ([`100a542`](https://github.com/kristof-mattei/wsdd-rs/commit/100a5425cdaa6919feb3f1710c25b953f1c0a82d))
- *(deps)* Update rust crate tokio to v1.53.2 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2508](https://github.com/kristof-mattei/wsdd-rs/pull/2508) ([`7a71c85`](https://github.com/kristof-mattei/wsdd-rs/commit/7a71c85b839b081a46704fbbcc4a95edff77cf25))
- *(deps)* Update rust crate ringmap to v0.2.8 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2527](https://github.com/kristof-mattei/wsdd-rs/pull/2527) ([`cd75de9`](https://github.com/kristof-mattei/wsdd-rs/commit/cd75de9639347f76361fc97bfd0a3a9b5acab1c3))
- Pass non-UTF-8 `--chroot` paths to `chroot` instead of panicking by [Kristof Mattei](https://github.com/kristof-mattei) in [#2430](https://github.com/kristof-mattei/wsdd-rs/pull/2430) ([`551417a`](https://github.com/kristof-mattei/wsdd-rs/commit/551417a5182e7b2f33135308b10bcab27445a1c5))
- Share one `AppSequence` counter across all interfaces by [Kristof Mattei](https://github.com/kristof-mattei) in [#2431](https://github.com/kristof-mattei/wsdd-rs/pull/2431) ([`e0fcf3c`](https://github.com/kristof-mattei/wsdd-rs/commit/e0fcf3cb8cc93dbb8b51c9a9bcc1cbf78c03468e))
- Require every probed `Types` entry to match by [Kristof Mattei](https://github.com/kristof-mattei) in [#2432](https://github.com/kristof-mattei/wsdd-rs/pull/2432) ([`53f9831`](https://github.com/kristof-mattei/wsdd-rs/commit/53f983198c8a78fb06942a6a57e0bb8fc81341cb))
- Keep parsing a `Probe` after its `Types` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2433](https://github.com/kristof-mattei/wsdd-rs/pull/2433) ([`13019cc`](https://github.com/kristof-mattei/wsdd-rs/commit/13019cc3b30e898835e4f73e4def809a4a59066a))
- Reject `wsd:Probe` children out of `ProbeType` order by [Kristof Mattei](https://github.com/kristof-mattei) in [#2434](https://github.com/kristof-mattei/wsdd-rs/pull/2434) ([`4e7992f`](https://github.com/kristof-mattei/wsdd-rs/commit/4e7992f91e57cb8dee9e4082623b7631fd37c9d9))
- Reject endpoint metadata children out of schema order by [Kristof Mattei](https://github.com/kristof-mattei) in [#2435](https://github.com/kristof-mattei/wsdd-rs/pull/2435) ([`81b98b4`](https://github.com/kristof-mattei/wsdd-rs/commit/81b98b4deb57723ff1b0c726fb87ff79c29b9655))
- Handle every `wsd:ProbeMatch` in a `wsd:ProbeMatches` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2437](https://github.com/kristof-mattei/wsdd-rs/pull/2437) ([`381d6bb`](https://github.com/kristof-mattei/wsdd-rs/commit/381d6bb7e26a075bba698b978644d0e1f31c4b55))
- Accept a `wsd:ResolveMatches` without a match by [Kristof Mattei](https://github.com/kristof-mattei) in [#2438](https://github.com/kristof-mattei/wsdd-rs/pull/2438) ([`9407fdc`](https://github.com/kristof-mattei/wsdd-rs/commit/9407fdca21ba53670c39e855c9d2871bb3fc4a66))
- Saturate netlink macro lengths instead of underflowing by [Kristof Mattei](https://github.com/kristof-mattei) in [#2439](https://github.com/kristof-mattei/wsdd-rs/pull/2439) ([`2372768`](https://github.com/kristof-mattei/wsdd-rs/commit/237276814a72c7be8efad47bcdc2b136155565d2))
- Compute the next netlink element with `wrapping_byte_add` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2443](https://github.com/kristof-mattei/wsdd-rs/pull/2443) ([`2a5546c`](https://github.com/kristof-mattei/wsdd-rs/commit/2a5546cf817b97fed52f21c34e789a3b13a95227))
- Try the next XAddr when a metadata response has an HTTP error status by [Kristof Mattei](https://github.com/kristof-mattei) in [#2444](https://github.com/kristof-mattei/wsdd-rs/pull/2444) ([`c91c2ce`](https://github.com/kristof-mattei/wsdd-rs/commit/c91c2ce938fcffb8c4e8b224efd0bc76895fd774))
- Stop forcing `ColorChoice::Always` on clap output by [Kristof Mattei](https://github.com/kristof-mattei) in [#2445](https://github.com/kristof-mattei/wsdd-rs/pull/2445) ([`4242b2a`](https://github.com/kristof-mattei/wsdd-rs/commit/4242b2a1cd7200a15b71ab312690c7f5a97e8838))
- Log `NLMSG_NOOP` and netlink ACKs at debug, and the errno of an `NLMSG_ERROR` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2448](https://github.com/kristof-mattei/wsdd-rs/pull/2448) ([`1c5cd88`](https://github.com/kristof-mattei/wsdd-rs/commit/1c5cd88af9cb6b3f786d474d2ae5232c87b02d97))
- Keep the device order among XAddrs of equal priority by [Kristof Mattei](https://github.com/kristof-mattei) in [#2446](https://github.com/kristof-mattei/wsdd-rs/pull/2446) ([`20b746a`](https://github.com/kristof-mattei/wsdd-rs/commit/20b746ab1c7d69431384cb4529c5ee200a0a462f))
- Reject a message with a second `soap:Header` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2450](https://github.com/kristof-mattei/wsdd-rs/pull/2450) ([`90af636`](https://github.com/kristof-mattei/wsdd-rs/commit/90af6365ebd716bd75f13cc1b66404f40977527d))
- Bind the IPv6 fallback socket to the WSD port instead of an ephemeral one by [Kristof Mattei](https://github.com/kristof-mattei) in [#2449](https://github.com/kristof-mattei/wsdd-rs/pull/2449) ([`b43b357`](https://github.com/kristof-mattei/wsdd-rs/commit/b43b3577f654c5032a1f31ad3603798261a0c711))
- Run one handler for an IPv4 address with two masks by [Kristof Mattei](https://github.com/kristof-mattei) in [#2452](https://github.com/kristof-mattei/wsdd-rs/pull/2452) ([`b8f00ad`](https://github.com/kristof-mattei/wsdd-rs/commit/b8f00ad320d123f691fdc10b103bd524132d96f8))
- Split API input into lines before parsing commands by [Kristof Mattei](https://github.com/kristof-mattei) in [#2456](https://github.com/kristof-mattei/wsdd-rs/pull/2456) ([`cbf79c0`](https://github.com/kristof-mattei/wsdd-rs/commit/cbf79c0c40a711bb8a09fe55fa3c8e45ccf35fd3))
- Log a failed `IPV6_MULTICAST_ALL` unset at debug by [Kristof Mattei](https://github.com/kristof-mattei) in [#2461](https://github.com/kristof-mattei/wsdd-rs/pull/2461) ([`17068ff`](https://github.com/kristof-mattei/wsdd-rs/commit/17068ff6e95922f23fc65207a31b2a4b6f1a3443))
- Reject a sign or non-XML whitespace in `xs:unsignedInt` values by [Kristof Mattei](https://github.com/kristof-mattei) in [#2483](https://github.com/kristof-mattei/wsdd-rs/pull/2483) ([`5283a41`](https://github.com/kristof-mattei/wsdd-rs/commit/5283a414d7933a812fa2c0da112a3445d25c5151))
- Reject messages declared as XML 1.1 by [Kristof Mattei](https://github.com/kristof-mattei) in [#2486](https://github.com/kristof-mattei/wsdd-rs/pull/2486) ([`870c19e`](https://github.com/kristof-mattei/wsdd-rs/commit/870c19e024ad8834d46bbab0212addf17b3dc86d))
- Reject a header with more than one `wsd:AppSequence` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2487](https://github.com/kristof-mattei/wsdd-rs/pull/2487) ([`973dc63`](https://github.com/kristof-mattei/wsdd-rs/commit/973dc63aaf5a6c86ed3956bd046a1983a5351ee4))
- Accept a Bye whose `wsd:MetadataVersion` is not an `xs:unsignedInt` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2489](https://github.com/kristof-mattei/wsdd-rs/pull/2489) ([`6a3314d`](https://github.com/kristof-mattei/wsdd-rs/commit/6a3314d69d905188592a3e998fda4ebf6f8dadc1))
- Reject Hello, matches and Probes whose `wsd:Types` has an invalid entry by [Kristof Mattei](https://github.com/kristof-mattei) in [#2491](https://github.com/kristof-mattei/wsdd-rs/pull/2491) ([`ef979bc`](https://github.com/kristof-mattei/wsdd-rs/commit/ef979bc9f604b0e1e323321796f45f865a4acdb5))
- Reject a ResolveMatch without `wsd:XAddrs` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2494](https://github.com/kristof-mattei/wsdd-rs/pull/2494) ([`dd507a5`](https://github.com/kristof-mattei/wsdd-rs/commit/dd507a5f77bda0e33d71b8b3f8cdd53504838cef))
- Discard the fetched metadata when a Bye arrived during the exchange by [Kristof Mattei](https://github.com/kristof-mattei) in [#2496](https://github.com/kristof-mattei/wsdd-rs/pull/2496) ([`0564167`](https://github.com/kristof-mattei/wsdd-rs/commit/056416737198d6001b0bfa96a4385cc81482a74f))
- Report the `AlignedBuffer` length in bytes instead of elements in `Debug` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2503](https://github.com/kristof-mattei/wsdd-rs/pull/2503) ([`088b8ae`](https://github.com/kristof-mattei/wsdd-rs/commit/088b8aeb47d47b14c898b978fe57a68ae6c8e242))

### 📚 Documentation

- Explain `SO_REUSEADDR` on the WSD sockets by [Kristof Mattei](https://github.com/kristof-mattei) in [#2454](https://github.com/kristof-mattei/wsdd-rs/pull/2454) ([`ac1e5fe`](https://github.com/kristof-mattei/wsdd-rs/commit/ac1e5fe9294f1a21fc6d931db2f36b220832896e))
- Vendor DPWS, WS-Addressing, SOAP 1.1/1.2 and RFC 2396 by [Kristof Mattei](https://github.com/kristof-mattei) in [#2458](https://github.com/kristof-mattei/wsdd-rs/pull/2458) ([`98fb7ff`](https://github.com/kristof-mattei/wsdd-rs/commit/98fb7ff3dd00b07a87486113d4066b19b5d61ed0))
- Explain why `Hello` always includes `Types` and `XAddrs` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2461](https://github.com/kristof-mattei/wsdd-rs/pull/2461) ([`ff21995`](https://github.com/kristof-mattei/wsdd-rs/commit/ff2199505925f271d2fc6cca51b67f1eb14bad66))
- Explain `IPV6_V6ONLY` on the WSD multicast socket by [Kristof Mattei](https://github.com/kristof-mattei) in [#2464](https://github.com/kristof-mattei/wsdd-rs/pull/2464) ([`e4e1b3f`](https://github.com/kristof-mattei/wsdd-rs/commit/e4e1b3fa3f3a04b404a3b3c5d457ddf18c753e8e))
- Drop settled TODOs from the README and move the backport baseline to `be083d4` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2466](https://github.com/kristof-mattei/wsdd-rs/pull/2466) ([`aa5d2ba`](https://github.com/kristof-mattei/wsdd-rs/commit/aa5d2ba5d48b57faf34e9bd152b02278cefa0d3b))
- Vendor XML Schema Part 2 by [Kristof Mattei](https://github.com/kristof-mattei) in [#2482](https://github.com/kristof-mattei/wsdd-rs/pull/2482) ([`78c328d`](https://github.com/kristof-mattei/wsdd-rs/commit/78c328d437cebd59c5a663292b038f0c9ae9b9c9))
- Shorten the `parse_unsigned_int` and `metadata_version` comments by [Kristof Mattei](https://github.com/kristof-mattei) in [#2495](https://github.com/kristof-mattei/wsdd-rs/pull/2495) ([`19dfb6b`](https://github.com/kristof-mattei/wsdd-rs/commit/19dfb6baf4b7cd505d9b9fcd6aaad1c3a33e098d))

### 🚜 Refactor

- *(xml)* Add `find_optional_child` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2425](https://github.com/kristof-mattei/wsdd-rs/pull/2425) ([`cbf9c2a`](https://github.com/kristof-mattei/wsdd-rs/commit/cbf9c2aa407cd58f55dff493e67dd8731f56bc9d))
- Classify `wsd:Probe` children with `ProbeChild::from_name` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2436](https://github.com/kristof-mattei/wsdd-rs/pull/2436) ([`37141d2`](https://github.com/kristof-mattei/wsdd-rs/commit/37141d2cb43e630ee999a536daa4776366d179a8))
- Drop the redundant parentheses in `NLMSG_NEXT` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2441](https://github.com/kristof-mattei/wsdd-rs/pull/2441) ([`f00ed9e`](https://github.com/kristof-mattei/wsdd-rs/commit/f00ed9e8cee12a5f217a6b9bfd0233dd33de3c0d))
- Drop the identity casts in `RTA_NEXT` and `NLMSG_NEXT` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2442](https://github.com/kristof-mattei/wsdd-rs/pull/2442) ([`25a6d3b`](https://github.com/kristof-mattei/wsdd-rs/commit/25a6d3bad8fdd1cda1d6b9b006f4cb94c1cbbc31))
- Match every `XmlEvent` when tracking `XmlReader` depth by [Kristof Mattei](https://github.com/kristof-mattei) in [#2451](https://github.com/kristof-mattei/wsdd-rs/pull/2451) ([`65a8bd2`](https://github.com/kristof-mattei/wsdd-rs/commit/65a8bd2c9c7ed80d1d25c4e55ca5369e3b8619e9))
- Drop unused equality on `NetworkAddress` and `NetworkInterface` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2457](https://github.com/kristof-mattei/wsdd-rs/pull/2457) ([`7a9c62b`](https://github.com/kristof-mattei/wsdd-rs/commit/7a9c62b40e3856fed6ad13f1fc167e901b539a54))
- Drop the fixed flow label from the IPv6 multicast address by [Kristof Mattei](https://github.com/kristof-mattei) in [#2463](https://github.com/kristof-mattei/wsdd-rs/pull/2463) ([`bc28148`](https://github.com/kristof-mattei/wsdd-rs/commit/bc28148412dc1d4966f6b5eb7d88d9f7b5dc7299))
- Share the XAddrs checks of Hello, ProbeMatch and ResolveMatch by [Kristof Mattei](https://github.com/kristof-mattei) in [#2469](https://github.com/kristof-mattei/wsdd-rs/pull/2469) ([`3910d2c`](https://github.com/kristof-mattei/wsdd-rs/commit/3910d2c39716299e19f0665e9f44902196643e20))
- Type the `AppSequence` `InstanceId` as `u64` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2474](https://github.com/kristof-mattei/wsdd-rs/pull/2474) ([`c52690f`](https://github.com/kristof-mattei/wsdd-rs/commit/c52690f8cbc7f1ec21d9701ed953617889ca6d6b))
- Report why a `wsd:AppSequence` is invalid by [Kristof Mattei](https://github.com/kristof-mattei) in [#2478](https://github.com/kristof-mattei/wsdd-rs/pull/2478) ([`84e9c35`](https://github.com/kristof-mattei/wsdd-rs/commit/84e9c3563485ec500b4363c03bf4c3bb6af7a7ce))
- Wrap the discovered devices in `Devices` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2480](https://github.com/kristof-mattei/wsdd-rs/pull/2480) ([`1640d47`](https://github.com/kristof-mattei/wsdd-rs/commit/1640d474885b0f0fb0975213ff1decd016420e44))
- Trim `xs:unsignedInt` values with `is_whitespace_char` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2493](https://github.com/kristof-mattei/wsdd-rs/pull/2493) ([`b98ab3f`](https://github.com/kristof-mattei/wsdd-rs/commit/b98ab3f0a155d6d7eb436cb8ae9c589b930340bd))
- Accept any `AsRef<[u8]>` in `deconstruct_message` and `deconstruct_http_message` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2498](https://github.com/kristof-mattei/wsdd-rs/pull/2498) ([`a3d9890`](https://github.com/kristof-mattei/wsdd-rs/commit/a3d989018da4fb7a3d770746fe22e66ad1f23bdb))
- Rename `observe_announcement` to `observe` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2519](https://github.com/kristof-mattei/wsdd-rs/pull/2519) ([`a061774`](https://github.com/kristof-mattei/wsdd-rs/commit/a0617743116b76419e5bff2b7c22aade91c448e1))

### 🧪 Testing

- Separate the unique local and link-local `is_multicastable` cases by [Kristof Mattei](https://github.com/kristof-mattei) in [#2447](https://github.com/kristof-mattei/wsdd-rs/pull/2447) ([`cd0dce6`](https://github.com/kristof-mattei/wsdd-rs/commit/cd0dce617448fe6d342ce721708f422153bc93f4))
- Round-trip the metadata exchange between the HTTP server and the client by [Kristof Mattei](https://github.com/kristof-mattei) in [#2465](https://github.com/kristof-mattei/wsdd-rs/pull/2465) ([`6956736`](https://github.com/kristof-mattei/wsdd-rs/commit/695673620f023e4281719022de692c67e3813323))
- Write through `DerefMut` of `AlignedBuffer` and read the bytes back by [Kristof Mattei](https://github.com/kristof-mattei) in [#2503](https://github.com/kristof-mattei/wsdd-rs/pull/2503) ([`b24c817`](https://github.com/kristof-mattei/wsdd-rs/commit/b24c81718303ad3c310a728c2ec72e23835ff9e8))
- Move repeated client test setup into helpers by [Kristof Mattei](https://github.com/kristof-mattei) in [#2511](https://github.com/kristof-mattei/wsdd-rs/pull/2511) ([`e00932c`](https://github.com/kristof-mattei/wsdd-rs/commit/e00932c4d454f44b43d41d8cb4e0477558f209c9))

### ⚙️ Miscellaneous Tasks

- *(ci)* Increase timeouts by [Kristof Mattei](https://github.com/kristof-mattei) in [#2529](https://github.com/kristof-mattei/wsdd-rs/pull/2529) ([`afdcbb4`](https://github.com/kristof-mattei/wsdd-rs/commit/afdcbb4ad0875a47571030915a6e00c07283b90e))
- *(cspell)* Skip `documentation/` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2458](https://github.com/kristof-mattei/wsdd-rs/pull/2458) ([`c185bd8`](https://github.com/kristof-mattei/wsdd-rs/commit/c185bd87fed67d646789a737bbc559d936608650))
- *(docker)* Compare the PR image against its base commit's image instead of `edge` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2529](https://github.com/kristof-mattei/wsdd-rs/pull/2529) ([`73bd78b`](https://github.com/kristof-mattei/wsdd-rs/commit/73bd78b97674f97a64d1b60f3fa294d8fcf5cf3a))
- *(github)* Lint the pull request title by [Kristof Mattei](https://github.com/kristof-mattei) in [#2481](https://github.com/kristof-mattei/wsdd-rs/pull/2481) ([`35a772a`](https://github.com/kristof-mattei/wsdd-rs/commit/35a772aaf4901097a0d8c27bd681515f8f1f9bea))
- *(release)* Compare the release commit's base image instead of `edge` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2529](https://github.com/kristof-mattei/wsdd-rs/pull/2529) ([`08f21ab`](https://github.com/kristof-mattei/wsdd-rs/commit/08f21ab3ca6724b24275b69c9479a49fba0823a2))
- Drop commented-out Python that we have already implemented by [Kristof Mattei](https://github.com/kristof-mattei) in [#2459](https://github.com/kristof-mattei/wsdd-rs/pull/2459) ([`4eeecbb`](https://github.com/kristof-mattei/wsdd-rs/commit/4eeecbbcc7367745471725e16144411b6ff9341f))
- Drop the `is_global` TODO from `is_multicastable` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2461](https://github.com/kristof-mattei/wsdd-rs/pull/2461) ([`28791cd`](https://github.com/kristof-mattei/wsdd-rs/commit/28791cd6cdc9e6162cc8490b87e372ee16d80db1))
- Shfmt by [Kristof Mattei](https://github.com/kristof-mattei) in [#2481](https://github.com/kristof-mattei/wsdd-rs/pull/2481) ([`6fbb336`](https://github.com/kristof-mattei/wsdd-rs/commit/6fbb3360eb67cbb99bd16caf8ba3b51e8e1af54f))
- Support GitHub stacked PRs by [Kristof Mattei](https://github.com/kristof-mattei) in [#2499](https://github.com/kristof-mattei/wsdd-rs/pull/2499) ([`5f43637`](https://github.com/kristof-mattei/wsdd-rs/commit/5f43637d79da34027396a78034bc9618e9d1aaf8))
- Run the changelog selection check on stacked PRs by [Kristof Mattei](https://github.com/kristof-mattei) in [#2499](https://github.com/kristof-mattei/wsdd-rs/pull/2499) ([`02e9dd7`](https://github.com/kristof-mattei/wsdd-rs/commit/02e9dd7b88a57134eadcf5034a1cdc9418d1c928))
- Fail the retag when the PR's artifacts were built against another base by [Kristof Mattei](https://github.com/kristof-mattei) in [#2499](https://github.com/kristof-mattei/wsdd-rs/pull/2499) ([`4f413a3`](https://github.com/kristof-mattei/wsdd-rs/commit/4f413a3ee58db1614ba3437e6ee9188be9668dc8))
- Identify the build cache's PR from the incoming PR's image by [Kristof Mattei](https://github.com/kristof-mattei) in [#2499](https://github.com/kristof-mattei/wsdd-rs/pull/2499) ([`adfa27a`](https://github.com/kristof-mattei/wsdd-rs/commit/adfa27aa44c8f8a8ac1d0e7437d05e4cb96842ce))
- End the `grcov` test-module exclusion at the closing brace by [Kristof Mattei](https://github.com/kristof-mattei) in [#2529](https://github.com/kristof-mattei/wsdd-rs/pull/2529) ([`12d6daf`](https://github.com/kristof-mattei/wsdd-rs/commit/12d6daf7f488ff326e1ce0f0015c17b80a7a0971))
- End the `grcov` test-module branch exclusion at the closing brace by [Kristof Mattei](https://github.com/kristof-mattei) in [#2529](https://github.com/kristof-mattei/wsdd-rs/pull/2529) ([`2a9d642`](https://github.com/kristof-mattei/wsdd-rs/commit/2a9d6424a522b62e6c9f5bdd9b11c44bb8239dd1))
- End the `grcov` test-module exclusions only at a bare closing brace by [Kristof Mattei](https://github.com/kristof-mattei) in [#2529](https://github.com/kristof-mattei/wsdd-rs/pull/2529) ([`0e0176f`](https://github.com/kristof-mattei/wsdd-rs/commit/0e0176f7f2120fa4ea73e52e1ad987ba62319b8f))
- Consolidate the coverage pipeline into `generate-test-report.sh` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2529](https://github.com/kristof-mattei/wsdd-rs/pull/2529) ([`a30c4db`](https://github.com/kristof-mattei/wsdd-rs/commit/a30c4dbb2df96934f42afd83df484c328e3eeba0))

### ◀️ Revert

- *(github)* Lint the pull request title by [Kristof Mattei](https://github.com/kristof-mattei) in [#2481](https://github.com/kristof-mattei/wsdd-rs/pull/2481) ([`d5d1305`](https://github.com/kristof-mattei/wsdd-rs/commit/d5d1305b1026c616cc8a12e141e9f32546fca5eb))
## [0.6.4](https://github.com/kristof-mattei/wsdd-rs/compare/v0.6.3..v0.6.4) - 2026-09-21

### 💼 Other

- Link the container binaries with mold by [Kristof Mattei](https://github.com/kristof-mattei) in [#2405](https://github.com/kristof-mattei/wsdd-rs/pull/2405) ([`525e8a0`](https://github.com/kristof-mattei/wsdd-rs/commit/525e8a0bed4f69ffeb72679c79ff7ba10fc034b2))
## [0.6.3](https://github.com/kristof-mattei/wsdd-rs/compare/v0.6.2..v0.6.3) - 2026-09-18

### 🐛 Bug Fixes

- Treat an empty `RUST_LOG` like an absent one by [Kristof Mattei](https://github.com/kristof-mattei) in [#2384](https://github.com/kristof-mattei/wsdd-rs/pull/2384) ([`d40aa50`](https://github.com/kristof-mattei/wsdd-rs/commit/d40aa50968ad00492a119a1398f612504e7418a9))
- Treat an empty or blank `RUST_LOG` like an absent one by [Kristof Mattei](https://github.com/kristof-mattei) in [#2386](https://github.com/kristof-mattei/wsdd-rs/pull/2386) ([`5491710`](https://github.com/kristof-mattei/wsdd-rs/commit/54917103cba4960cfaee44e57bbe1a2d333c865a))

### ⚙️ Miscellaneous Tasks

- *(codeql)* Install mold before the Rust analysis by [Kristof Mattei](https://github.com/kristof-mattei) in [#2394](https://github.com/kristof-mattei/wsdd-rs/pull/2394) ([`57ea65e`](https://github.com/kristof-mattei/wsdd-rs/commit/57ea65e196db2aa5643351b8f5de254ad035cba6))
- *(codeql)* Analyze the Rust code for FreeBSD as well by [Kristof Mattei](https://github.com/kristof-mattei) in [#2397](https://github.com/kristof-mattei/wsdd-rs/pull/2397) ([`04370f2`](https://github.com/kristof-mattei/wsdd-rs/commit/04370f20424b2143fc20318d8e5f32282a06b76e))
- *(release)* Copy the container to Docker Hub from a `docker-io` environment that links to the released tags by [Kristof Mattei](https://github.com/kristof-mattei) in [#2394](https://github.com/kristof-mattei/wsdd-rs/pull/2394) ([`0e842b0`](https://github.com/kristof-mattei/wsdd-rs/commit/0e842b00a4b6b771dfc406af570eae697cf3337e))
- Add the `authors` and `vendor` OCI labels to the container by [Kristof Mattei](https://github.com/kristof-mattei) in [#2390](https://github.com/kristof-mattei/wsdd-rs/pull/2390) ([`c99a47a`](https://github.com/kristof-mattei/wsdd-rs/commit/c99a47add3497590e832ec4c69e4027a13afa808))
- Annotate the deb artifact with `authors`, `revision`, `source` and `vendor` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2390](https://github.com/kristof-mattei/wsdd-rs/pull/2390) ([`6b3596e`](https://github.com/kristof-mattei/wsdd-rs/commit/6b3596e797b4bcb6955459ebc04ed534fe4d7ef9))
## [0.6.2](https://github.com/kristof-mattei/wsdd-rs/compare/v0.6.1..v0.6.2) - 2026-09-13

### 💼 Other

- Name the entrypoint binary after the application by [Kristof Mattei](https://github.com/kristof-mattei) in [#2369](https://github.com/kristof-mattei/wsdd-rs/pull/2369) ([`31126fc`](https://github.com/kristof-mattei/wsdd-rs/commit/31126fc1e47b47022d7fd6f7a190cde21ccd93b5))
## [0.6.1](https://github.com/kristof-mattei/wsdd-rs/compare/v0.6.0..v0.6.1) - 2026-09-12

### 🐛 Bug Fixes

- Re-raise fatal signals instead of exiting 128+n by [Kristof Mattei](https://github.com/kristof-mattei) in [#2366](https://github.com/kristof-mattei/wsdd-rs/pull/2366) ([`ec8ae5a`](https://github.com/kristof-mattei/wsdd-rs/commit/ec8ae5abc3ac235e289ac0d0d6092f74592c2ab7))
## [0.6.0](https://github.com/kristof-mattei/wsdd-rs/compare/v0.5.0..v0.6.0) - 2026-09-05

### 🚀 Features

- Build, attest and publish Debian packages by [Kristof Mattei](https://github.com/kristof-mattei) in [#2328](https://github.com/kristof-mattei/wsdd-rs/pull/2328) ([`23dde52`](https://github.com/kristof-mattei/wsdd-rs/commit/23dde5291a54aac4241f38d0df79a23d9a95e003))

### 🐛 Bug Fixes

- Swap `OnEarlyDrop` and `TraceLayer` to make sure we can surface errors (but log them as debug) by [Kristof Mattei](https://github.com/kristof-mattei) in [#2296](https://github.com/kristof-mattei/wsdd-rs/pull/2296) ([`29e7cce`](https://github.com/kristof-mattei/wsdd-rs/commit/29e7cceecdbda3a6159283708508c90668b2e96f))
## [0.5.0](https://github.com/kristof-mattei/wsdd-rs/compare/v0.4.7..v0.5.0) - 2026-08-14

### ⚠️ Breaking Changes

- Drop `-v` and `-s` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2246](https://github.com/kristof-mattei/wsdd-rs/pull/2246) ([`feb5dd3`](https://github.com/kristof-mattei/wsdd-rs/commit/feb5dd36132b8d6aa652d87df40fb8be15a1d928))

  `-v`, `--verbose`, `-s` and `--shortlog` are rejected as unknown arguments. A unit file or script passing them fails to start instead of ignoring them. Set `RUST_LOG` for level and per-target filtering.

### 🐛 Bug Fixes

- *(ci)* Grant issues read so test result comments work in private repos by [Kristof Mattei](https://github.com/kristof-mattei) in [#2218](https://github.com/kristof-mattei/wsdd-rs/pull/2218) ([`d005c4c`](https://github.com/kristof-mattei/wsdd-rs/commit/d005c4c7eba096267cbbb1130e652ff6b71797f3))
- *(ci)* Missing permissions by [Kristof Mattei](https://github.com/kristof-mattei) in [#2219](https://github.com/kristof-mattei/wsdd-rs/pull/2219) ([`5e92e26`](https://github.com/kristof-mattei/wsdd-rs/commit/5e92e26b15d374bc150e6e1d9f09cb2d8e553e36))
- *(ci)* Retry transient `gh api` failures in container cleanup by [Kristof Mattei](https://github.com/kristof-mattei) in [#2248](https://github.com/kristof-mattei/wsdd-rs/pull/2248) ([`7fbd45f`](https://github.com/kristof-mattei/wsdd-rs/commit/7fbd45f01ce847d0fcba1ed4ccecef9288360a57))
- *(client)* Only accept `ProbeMatches` within `MATCH_TIMEOUT` of the `Probe` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2232](https://github.com/kristof-mattei/wsdd-rs/pull/2232) ([`04835b3`](https://github.com/kristof-mattei/wsdd-rs/commit/04835b37b6a23d96f760f39463f4e7919198afc5))
- *(client)* Require `ResolveMatches` to correlate to a `Resolve` we sent by [Kristof Mattei](https://github.com/kristof-mattei) in [#2233](https://github.com/kristof-mattei/wsdd-rs/pull/2233) ([`a8c05c7`](https://github.com/kristof-mattei/wsdd-rs/commit/a8c05c7ab300e2b38cf3b39c536c5d1ef3b9ed59))
- *(deps)* Update rust crate clap to v4.6.6 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2226](https://github.com/kristof-mattei/wsdd-rs/pull/2226) ([`d120e6a`](https://github.com/kristof-mattei/wsdd-rs/commit/d120e6a54c3a83f5aaf549af068e4d0643c607e1))
- *(deps)* Update rust crate xml to v1.4.0 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2227](https://github.com/kristof-mattei/wsdd-rs/pull/2227) ([`777a2bb`](https://github.com/kristof-mattei/wsdd-rs/commit/777a2bbb93d6c79b3df26d59c93a2e465c716b88))
- *(deps)* Update rust crate thiserror to v2.0.20 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2235](https://github.com/kristof-mattei/wsdd-rs/pull/2235) ([`d24417a`](https://github.com/kristof-mattei/wsdd-rs/commit/d24417aeadd91b06fe08e498bb389616e0ab33bb))
- Actionlint errors by [Kristof Mattei](https://github.com/kristof-mattei) in [#2220](https://github.com/kristof-mattei/wsdd-rs/pull/2220) ([`110fca4`](https://github.com/kristof-mattei/wsdd-rs/commit/110fca45f789675efa391c16c62ac4db4b08b765))
- Skip addresses whose interface vanished instead of shutting down by [Kristof Mattei](https://github.com/kristof-mattei) in [#2237](https://github.com/kristof-mattei/wsdd-rs/pull/2237) ([`2e61f02`](https://github.com/kristof-mattei/wsdd-rs/commit/2e61f025da8cb8a8bdb9620ca3a14d230efe26ea))
- Survive netlink receive queue overflow by [Kristof Mattei](https://github.com/kristof-mattei) in [#2241](https://github.com/kristof-mattei/wsdd-rs/pull/2241) ([`461b58c`](https://github.com/kristof-mattei/wsdd-rs/commit/461b58c6404937797fc98d580d37b463c697e81c))
- Honor IP addresses given to `--interface` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2243](https://github.com/kristof-mattei/wsdd-rs/pull/2243) ([`7971d81`](https://github.com/kristof-mattei/wsdd-rs/commit/7971d81d2030c6050a73e1deda571a2a2a3fef97))
- Accept any URI as `MessageID` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2244](https://github.com/kristof-mattei/wsdd-rs/pull/2244) ([`c479734`](https://github.com/kristof-mattei/wsdd-rs/commit/c479734d11258875febaa3d64b43b10e8e484687))
- Emit `Types` before `XAddrs` in `Hello` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2247](https://github.com/kristof-mattei/wsdd-rs/pull/2247) ([`b9578f4`](https://github.com/kristof-mattei/wsdd-rs/commit/b9578f48b39f4fa6e85a60df057efeefec1424c4))
- Uppercase the workgroup value by [Kristof Mattei](https://github.com/kristof-mattei) in [#2250](https://github.com/kristof-mattei/wsdd-rs/pull/2250) ([`fec8738`](https://github.com/kristof-mattei/wsdd-rs/commit/fec8738d7fad006a8a646d5763b80c8537750153))
- Duplicate-check every HTTP message, not just `Probe` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2251](https://github.com/kristof-mattei/wsdd-rs/pull/2251) ([`81f7e87`](https://github.com/kristof-mattei/wsdd-rs/commit/81f7e877b453e2356683d18c873226a2414c4ed0))
- Keep DisplayName when `pub:Computer` has no `/` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2253](https://github.com/kristof-mattei/wsdd-rs/pull/2253) ([`249f281`](https://github.com/kristof-mattei/wsdd-rs/commit/249f28177ee1ee3c35d6f38007f36ba398f0f988))
- `to_listen` tried to parse non-digits as ports by [Kristof Mattei](https://github.com/kristof-mattei) in [#2255](https://github.com/kristof-mattei/wsdd-rs/pull/2255) ([`e5a066a`](https://github.com/kristof-mattei/wsdd-rs/commit/e5a066af257d20c45dc77f10ab8abf423ecb1324))
- API TCP mode refused `::1` clients by [Kristof Mattei](https://github.com/kristof-mattei) in [#2255](https://github.com/kristof-mattei/wsdd-rs/pull/2255) ([`83a6801`](https://github.com/kristof-mattei/wsdd-rs/commit/83a6801d80a376829751c41541d368b6b51b1828))
- Unicast `Probe` messages sent to port 3702 went unanswered by [Kristof Mattei](https://github.com/kristof-mattei) in [#2258](https://github.com/kristof-mattei/wsdd-rs/pull/2258) ([`f4b02f7`](https://github.com/kristof-mattei/wsdd-rs/commit/f4b02f776343e289388e790c73862ce262f5c96a))
- API server accept loop stalled at the connection cap by [Kristof Mattei](https://github.com/kristof-mattei) in [#2260](https://github.com/kristof-mattei/wsdd-rs/pull/2260) ([`6d9c4ea`](https://github.com/kristof-mattei/wsdd-rs/commit/6d9c4eaaf55e3d7c17d42d65a51ecd4d30343de2))

### ⚡ Performance

- Return `String` from `format_wsd_discovered_device` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2254](https://github.com/kristof-mattei/wsdd-rs/pull/2254) ([`3117828`](https://github.com/kristof-mattei/wsdd-rs/commit/3117828d7fa96e724d9bb48d2a9ca9403c3161b2))

### 🚜 Refactor

- *(cli)* Switch clap from builder to derive API by [Kristof Mattei](https://github.com/kristof-mattei) in [#2229](https://github.com/kristof-mattei/wsdd-rs/pull/2229) ([`6f069df`](https://github.com/kristof-mattei/wsdd-rs/commit/6f069df83b8ef3acf9430b1504055ff38b5be989))
- Encapsulate the API server's listeners behind one `accept()` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2263](https://github.com/kristof-mattei/wsdd-rs/pull/2263) ([`9521e61`](https://github.com/kristof-mattei/wsdd-rs/commit/9521e61cf75cb2304b8561ce3656e3bf47b67267))

### 🧪 Testing

- Parameterize the `XAddrs` port in the resolve-matches template by [Kristof Mattei](https://github.com/kristof-mattei) in [#2230](https://github.com/kristof-mattei/wsdd-rs/pull/2230) ([`b964c7f`](https://github.com/kristof-mattei/wsdd-rs/commit/b964c7f4c43d7687c0852ed0bcbaa854e2684b33))
- Use more assert_matches by [Kristof Mattei](https://github.com/kristof-mattei) in [#2234](https://github.com/kristof-mattei/wsdd-rs/pull/2234) ([`e3b0e2d`](https://github.com/kristof-mattei/wsdd-rs/commit/e3b0e2de7bc1fd2acb5ad5bbd644ac19650db8d8))
- Mock interface name resolution by [Kristof Mattei](https://github.com/kristof-mattei) in [#2240](https://github.com/kristof-mattei/wsdd-rs/pull/2240) ([`fb92a09`](https://github.com/kristof-mattei/wsdd-rs/commit/fb92a09c5cfe5b221a03affe66a2fbf9b70801cb))
- Stop asserting id shapes we don't own by [Kristof Mattei](https://github.com/kristof-mattei) in [#2244](https://github.com/kristof-mattei/wsdd-rs/pull/2244) ([`d6edb18`](https://github.com/kristof-mattei/wsdd-rs/commit/d6edb1805a2c46b502354257b9f464d0b38aff47))
- Put actual left, expected right in `assert_eq!` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2252](https://github.com/kristof-mattei/wsdd-rs/pull/2252) ([`29d44d8`](https://github.com/kristof-mattei/wsdd-rs/commit/29d44d84313239c4266941a40d3d58f27f073d66))

### ⚙️ Miscellaneous Tasks

- *(ci)* Actionlint by [Kristof Mattei](https://github.com/kristof-mattei) in [#2220](https://github.com/kristof-mattei/wsdd-rs/pull/2220) ([`729f415`](https://github.com/kristof-mattei/wsdd-rs/commit/729f41554cab0e3b67a2ffc53f46f3bf8b55ec22))
- *(ci)* We don't have python actions by [Kristof Mattei](https://github.com/kristof-mattei) in [#2220](https://github.com/kristof-mattei/wsdd-rs/pull/2220) ([`91ee78b`](https://github.com/kristof-mattei/wsdd-rs/commit/91ee78b23869880c9bacb6cecff58559cbb31afd))
- *(ci)* Use git-cliff for conventional-commit validation, dropping cocogitto by [Kristof Mattei](https://github.com/kristof-mattei) in [#2245](https://github.com/kristof-mattei/wsdd-rs/pull/2245) ([`bfa5602`](https://github.com/kristof-mattei/wsdd-rs/commit/bfa5602da15f82b6cb96ce09a92ee69c3e3b973d))
- *(ci)* Limit linting to commits in this PR by [Kristof Mattei](https://github.com/kristof-mattei) in [#2248](https://github.com/kristof-mattei/wsdd-rs/pull/2248) ([`8127689`](https://github.com/kristof-mattei/wsdd-rs/commit/8127689917ff740aa31b0869a623cb0caf3892b0))
- *(ci)* Create fake version-bump patch to build locally by [Kristof Mattei](https://github.com/kristof-mattei) in [#2266](https://github.com/kristof-mattei/wsdd-rs/pull/2266) ([`acebe1b`](https://github.com/kristof-mattei/wsdd-rs/commit/acebe1b114af910b7d02ff73045345456c46c17c))
- *(ci)* Pin ubuntu runner image by [Kristof Mattei](https://github.com/kristof-mattei) in [#2266](https://github.com/kristof-mattei/wsdd-rs/pull/2266) ([`9eb5dc0`](https://github.com/kristof-mattei/wsdd-rs/commit/9eb5dc0f429dd33e486282c4d640f2d690053962))
- *(lint)* Enforce strict conventional commit subjects by [Kristof Mattei](https://github.com/kristof-mattei) in [#2248](https://github.com/kristof-mattei/wsdd-rs/pull/2248) ([`7181ba2`](https://github.com/kristof-mattei/wsdd-rs/commit/7181ba2ac14778b62bd992b09023f4e0d73d9b1f))
- *(release)* Truncate bodies by characters instead of bytes by [Kristof Mattei](https://github.com/kristof-mattei) in [#2248](https://github.com/kristof-mattei/wsdd-rs/pull/2248) ([`f46b4c4`](https://github.com/kristof-mattei/wsdd-rs/commit/f46b4c47f38fcab04c749b7219f25302c895259b))
- Editorconfig parser doesn't understand comments after statement by [Kristof Mattei](https://github.com/kristof-mattei) in [#2215](https://github.com/kristof-mattei/wsdd-rs/pull/2215) ([`93857d2`](https://github.com/kristof-mattei/wsdd-rs/commit/93857d2415a9f1e9aaf91f2ab374604a2d56b0ff))
- Reset permissions in all-done by [Kristof Mattei](https://github.com/kristof-mattei) in [#2215](https://github.com/kristof-mattei/wsdd-rs/pull/2215) ([`309ccc2`](https://github.com/kristof-mattei/wsdd-rs/commit/309ccc2e1ddf497ba29169daae21b4c210dd927b))
- Explicitly wait for the miri tests to past in rust.yml by [Kristof Mattei](https://github.com/kristof-mattei) in [#2217](https://github.com/kristof-mattei/wsdd-rs/pull/2217) ([`1a13db3`](https://github.com/kristof-mattei/wsdd-rs/commit/1a13db37b013c415aa6d777d88bb7a42e628ffea))
- The aggregator should not be allowed to read anything by [Kristof Mattei](https://github.com/kristof-mattei) in [#2220](https://github.com/kristof-mattei/wsdd-rs/pull/2220) ([`cea3733`](https://github.com/kristof-mattei/wsdd-rs/commit/cea373369aed7f97161816dd505df8535c2fedc4))
- Update dictionary by [Kristof Mattei](https://github.com/kristof-mattei) in [#2220](https://github.com/kristof-mattei/wsdd-rs/pull/2220) ([`7d8dfb3`](https://github.com/kristof-mattei/wsdd-rs/commit/7d8dfb3132bff15ec3d5f0a8f79279fcceb0a5a7))
- Bolster signals by [Kristof Mattei](https://github.com/kristof-mattei) in [#2225](https://github.com/kristof-mattei/wsdd-rs/pull/2225) ([`6fbae10`](https://github.com/kristof-mattei/wsdd-rs/commit/6fbae10b87291afc8fb6cb302eae5756574ac014))
- Compute version bump offline with git-cliff by [Kristof Mattei](https://github.com/kristof-mattei) in [#2245](https://github.com/kristof-mattei/wsdd-rs/pull/2245) ([`5fd481c`](https://github.com/kristof-mattei/wsdd-rs/commit/5fd481c61d030d20bdcaa26f2cdd1aaf8db607f2))
- Update from upstream by [Kristof Mattei](https://github.com/kristof-mattei) in [#2248](https://github.com/kristof-mattei/wsdd-rs/pull/2248) ([`225bfad`](https://github.com/kristof-mattei/wsdd-rs/commit/225bfadfcbeed2c61e7d997d2c0f2f58f8d61b4e))
- Add docs by [Kristof Mattei](https://github.com/kristof-mattei) in [#2262](https://github.com/kristof-mattei/wsdd-rs/pull/2262) ([`e8e0298`](https://github.com/kristof-mattei/wsdd-rs/commit/e8e02981418c3d5b2cf7ab63092975aebe01c5f6))
- Pass `--all-features` in `generate-test-report.sh` by [Kristof Mattei](https://github.com/kristof-mattei) in [#2266](https://github.com/kristof-mattei/wsdd-rs/pull/2266) ([`16b162a`](https://github.com/kristof-mattei/wsdd-rs/commit/16b162ab665208b514e43270457bdf66db5f01c8))
## [0.4.7](https://github.com/kristof-mattei/wsdd-rs/compare/v0.4.6..v0.4.7) - 2026-08-05

### 🐛 Bug Fixes

- *(ci)* Retry the PR number lookup when retagging the build cache by [Kristof Mattei](https://github.com/kristof-mattei) in [#2201](https://github.com/kristof-mattei/wsdd-rs/pull/2201) ([`0d2e88a`](https://github.com/kristof-mattei/wsdd-rs/commit/0d2e88a8e91d40e49896be88e8f9d9ecc25ee6ed))
- *(deps)* Update rust crate time to v0.3.55 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2191](https://github.com/kristof-mattei/wsdd-rs/pull/2191) ([`277c428`](https://github.com/kristof-mattei/wsdd-rs/commit/277c42840405790c82f253f1c7cd45f54e7d636a))
- *(deps)* Update rust crate ipnet to v2.12.1 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2193](https://github.com/kristof-mattei/wsdd-rs/pull/2193) ([`0e1aa39`](https://github.com/kristof-mattei/wsdd-rs/commit/0e1aa3905d5a818e813b5a204e617b61064930b8))

### ⚙️ Miscellaneous Tasks

- *(ci)* Ignore all untracked files via git by [Kristof Mattei](https://github.com/kristof-mattei) in [#2208](https://github.com/kristof-mattei/wsdd-rs/pull/2208) ([`5957a74`](https://github.com/kristof-mattei/wsdd-rs/commit/5957a7462d32571f4a58d53588086dccc1d410df))
- *(ci)* Tighten permissions by [Kristof Mattei](https://github.com/kristof-mattei) in [#2208](https://github.com/kristof-mattei/wsdd-rs/pull/2208) ([`df43ce0`](https://github.com/kristof-mattei/wsdd-rs/commit/df43ce0e669655ee4e11a512a5918eb10f557813))
- Ban `time::Duration`, it's deprecated by [Kristof Mattei](https://github.com/kristof-mattei) in [#2203](https://github.com/kristof-mattei/wsdd-rs/pull/2203) ([`85e4aa2`](https://github.com/kristof-mattei/wsdd-rs/commit/85e4aa2f6e7543a9467aca468d0425c3241fe788))
## [0.4.6](https://github.com/kristof-mattei/wsdd-rs/compare/v0.4.5..v0.4.6) - 2026-08-01

### 🐛 Bug Fixes

- *(ci)* Poll for the release source tag instead of racing the push retag by [Kristof Mattei](https://github.com/kristof-mattei) in [#2189](https://github.com/kristof-mattei/wsdd-rs/pull/2189) ([`c0be1d5`](https://github.com/kristof-mattei/wsdd-rs/commit/c0be1d5486cbb92bf8772e4aff991b4da9861f99))
- *(ci)* Skip Docker Hub tags that already exist with the expected digest by [Kristof Mattei](https://github.com/kristof-mattei) in [#2189](https://github.com/kristof-mattei/wsdd-rs/pull/2189) ([`784a607`](https://github.com/kristof-mattei/wsdd-rs/commit/784a607d54f6872e85ed0fc069377ae347530858))
- *(ci)* Give untagged container versions a grace period before cleanup by [Kristof Mattei](https://github.com/kristof-mattei) in [#2189](https://github.com/kristof-mattei/wsdd-rs/pull/2189) ([`9ee8d74`](https://github.com/kristof-mattei/wsdd-rs/commit/9ee8d74bd0d58c14a23d09343a26efe31527a8b7))
## [0.4.5](https://github.com/kristof-mattei/wsdd-rs/compare/v0.4.4..v0.4.5) - 2026-07-31

### 🐛 Bug Fixes

- *(ci)* Parallel upload by [Kristof Mattei](https://github.com/kristof-mattei) in [#2073](https://github.com/kristof-mattei/wsdd-rs/pull/2073) ([`c690c06`](https://github.com/kristof-mattei/wsdd-rs/commit/c690c0622b43647b20f2f31e5a2b8fcab6418b3c))
- *(ci)* Disable caching ./target by [Kristof Mattei](https://github.com/kristof-mattei) in [#2073](https://github.com/kristof-mattei/wsdd-rs/pull/2073) ([`b9452ad`](https://github.com/kristof-mattei/wsdd-rs/commit/b9452adde2041cfb056b250b9dc1fe33ff81347b))
- *(ci)* `warm-up-cache` does not need mold by [Kristof Mattei](https://github.com/kristof-mattei) in [#2073](https://github.com/kristof-mattei/wsdd-rs/pull/2073) ([`b1f29a5`](https://github.com/kristof-mattei/wsdd-rs/commit/b1f29a5cf0d51fb9b9d5c86f3a437548832b04e9))
- *(ci)* Don't cache cargo registry by [Kristof Mattei](https://github.com/kristof-mattei) in [#2074](https://github.com/kristof-mattei/wsdd-rs/pull/2074) ([`4122327`](https://github.com/kristof-mattei/wsdd-rs/commit/41223274ed701eafd121660d73c9d77bb073167d))
- *(ci)* Disable registry caching in crate release by [Kristof Mattei](https://github.com/kristof-mattei) in [#2074](https://github.com/kristof-mattei/wsdd-rs/pull/2074) ([`227ac02`](https://github.com/kristof-mattei/wsdd-rs/commit/227ac0201fe4cf8ad8a6f8d5df08c1c369b11df5))
- *(ci)* Add missing read permissions by [Kristof Mattei](https://github.com/kristof-mattei) in [#2075](https://github.com/kristof-mattei/wsdd-rs/pull/2075) ([`0272238`](https://github.com/kristof-mattei/wsdd-rs/commit/027223880c30bf615630839cf7913ba63549b4fd))
- *(ci)* Retry installing spellcheck, it's sometimes flaky, also disable compile when the HTTP request fails by [Kristof Mattei](https://github.com/kristof-mattei) in [#2081](https://github.com/kristof-mattei/wsdd-rs/pull/2081) ([`1dd49a7`](https://github.com/kristof-mattei/wsdd-rs/commit/1dd49a7b7cda4f75ec810e29fdea0c7e7357abd5))
- *(ci)* Disable asking for funds when installing pnpm by [Kristof Mattei](https://github.com/kristof-mattei) in [#2126](https://github.com/kristof-mattei/wsdd-rs/pull/2126) ([`b661b33`](https://github.com/kristof-mattei/wsdd-rs/commit/b661b336aeed70395e1a0a25484b48d88f6d3cb4))
- *(ci)* Merge the PR based on the branch name, not the url by [Kristof Mattei](https://github.com/kristof-mattei) in [#2168](https://github.com/kristof-mattei/wsdd-rs/pull/2168) ([`b0af60a`](https://github.com/kristof-mattei/wsdd-rs/commit/b0af60a01b2f10665e3d2ffaf658fc5e9f4c1cff))
- *(ci)* Address actionlint by [Kristof Mattei](https://github.com/kristof-mattei) in [#2185](https://github.com/kristof-mattei/wsdd-rs/pull/2185) ([`3d8e464`](https://github.com/kristof-mattei/wsdd-rs/commit/3d8e4648ec20159a31b930c0a6a6f39fa5b0eb6e))
- *(deps)* Update rust crate rand to v0.10.2 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2067](https://github.com/kristof-mattei/wsdd-rs/pull/2067) ([`cbce1f0`](https://github.com/kristof-mattei/wsdd-rs/commit/cbce1f0d0af662dc091d063be2e0997339d2ec10))
- *(deps)* Pin dependencies by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2073](https://github.com/kristof-mattei/wsdd-rs/pull/2073) ([`6e3faf5`](https://github.com/kristof-mattei/wsdd-rs/commit/6e3faf5afa52deaeb3d8539dc6e2f79268559d11))
- *(deps)* Update rust crate bytes to v1.12.1 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2086](https://github.com/kristof-mattei/wsdd-rs/pull/2086) ([`ddcb7bc`](https://github.com/kristof-mattei/wsdd-rs/commit/ddcb7bc883e06b95bd5c557dd5e5df636820a804))
- *(deps)* Update rust crate socket2 to v0.6.5 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2108](https://github.com/kristof-mattei/wsdd-rs/pull/2108) ([`36c2dc0`](https://github.com/kristof-mattei/wsdd-rs/commit/36c2dc0e2d2aaa2ad59308c8c99ee3fddb946e97))
- *(deps)* Update rust crate uuid to v1.24.0 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2116](https://github.com/kristof-mattei/wsdd-rs/pull/2116) ([`b61d96f`](https://github.com/kristof-mattei/wsdd-rs/commit/b61d96fbf203dfedd64aeb7366afc21794c97053))
- *(deps)* Update rust crate thiserror to v2.0.19 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2127](https://github.com/kristof-mattei/wsdd-rs/pull/2127) ([`8e75206`](https://github.com/kristof-mattei/wsdd-rs/commit/8e75206f20d9ca8393f27f522356e62442741d96))
- *(deps)* Update rust crate time to v0.3.54 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2135](https://github.com/kristof-mattei/wsdd-rs/pull/2135) ([`2b9ae14`](https://github.com/kristof-mattei/wsdd-rs/commit/2b9ae14e7e148219493b698c944cc72c693efc7d))
- *(deps)* Update rust crate tokio to v1.53.1 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2139](https://github.com/kristof-mattei/wsdd-rs/pull/2139) ([`aaf4251`](https://github.com/kristof-mattei/wsdd-rs/commit/aaf425174adbbaceb2d965e07189b4ee730b0c2d))
- *(deps)* Update rust crate tokio-util to v0.7.19 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2145](https://github.com/kristof-mattei/wsdd-rs/pull/2145) ([`2480062`](https://github.com/kristof-mattei/wsdd-rs/commit/248006282774205f67372003600bf9c06568d4b4))
- *(deps)* Update rust crate http to v1.5.0 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2175](https://github.com/kristof-mattei/wsdd-rs/pull/2175) ([`7ed40aa`](https://github.com/kristof-mattei/wsdd-rs/commit/7ed40aa7546919569d37b766cab2fd64a7eeea82))
- *(deps)* Update rust crate clap to v4.6.5 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2186](https://github.com/kristof-mattei/wsdd-rs/pull/2186) ([`96c60c1`](https://github.com/kristof-mattei/wsdd-rs/commit/96c60c1e27205571776cd2de8db4c52090f294c7))
- `cargo-fmt` does not need cache, and shouldn't try to restore it, worse, it could save a broken cache should `warm-up-cache` fail by [Kristof Mattei](https://github.com/kristof-mattei) in [#2073](https://github.com/kristof-mattei/wsdd-rs/pull/2073) ([`f30035a`](https://github.com/kristof-mattei/wsdd-rs/commit/f30035a937be4e0f0ff705beb239c300b7d7c3a4))
- Remove the `-build` in the cache name by [Kristof Mattei](https://github.com/kristof-mattei) in [#2073](https://github.com/kristof-mattei/wsdd-rs/pull/2073) ([`ec0649f`](https://github.com/kristof-mattei/wsdd-rs/commit/ec0649fb55579105c509cadd533d83e0143eb150))
- Only restore by [Kristof Mattei](https://github.com/kristof-mattei) in [#2073](https://github.com/kristof-mattei/wsdd-rs/pull/2073) ([`cb8f178`](https://github.com/kristof-mattei/wsdd-rs/commit/cb8f1786ae3b72f919f13b8a73410ba63c0b2b86))
- Address clippy warnings by [Kristof Mattei](https://github.com/kristof-mattei) in [#2094](https://github.com/kristof-mattei/wsdd-rs/pull/2094) ([`eea9184`](https://github.com/kristof-mattei/wsdd-rs/commit/eea9184c033420419b72978ead1f4d5fb125d734))
- Remove spellcheck reference, no longer needed by [Kristof Mattei](https://github.com/kristof-mattei) in [#2166](https://github.com/kristof-mattei/wsdd-rs/pull/2166) ([`1aacc26`](https://github.com/kristof-mattei/wsdd-rs/commit/1aacc261f4ad808199dbea19fd4a81abdd7143ac))
- Prettier config typescript version by [Kristof Mattei](https://github.com/kristof-mattei) in [#2168](https://github.com/kristof-mattei/wsdd-rs/pull/2168) ([`9a04bc8`](https://github.com/kristof-mattei/wsdd-rs/commit/9a04bc814c428efb9b1af82b6395e8a08fb69caa))
- For markdown, decrease tabwidth by [Kristof Mattei](https://github.com/kristof-mattei) in [#2168](https://github.com/kristof-mattei/wsdd-rs/pull/2168) ([`775286c`](https://github.com/kristof-mattei/wsdd-rs/commit/775286c57e10452aa3580f168399f48f50066e40))

### ⚙️ Miscellaneous Tasks

- *(ci)* Long-form options by [Kristof Mattei](https://github.com/kristof-mattei) in [#2132](https://github.com/kristof-mattei/wsdd-rs/pull/2132) ([`8cc89ce`](https://github.com/kristof-mattei/wsdd-rs/commit/8cc89ce310fd951216ebb9bf5dad46a9eb5b4cab))
- *(ci)* Create release commits with the api so they're signed by [Kristof Mattei](https://github.com/kristof-mattei) in [#2178](https://github.com/kristof-mattei/wsdd-rs/pull/2178) ([`0cacc4c`](https://github.com/kristof-mattei/wsdd-rs/commit/0cacc4cfff7e3e44eaaa27a9fcdf0d7006720c8b))
- *(ci)* Let release runs finish and clean up stranded branches by [Kristof Mattei](https://github.com/kristof-mattei) in [#2178](https://github.com/kristof-mattei/wsdd-rs/pull/2178) ([`09c302f`](https://github.com/kristof-mattei/wsdd-rs/commit/09c302fef81815f523c7a8fa2b849b02222d3bdc))
- *(ci)* Pass the github token to git-cliff via the environment by [Kristof Mattei](https://github.com/kristof-mattei) in [#2178](https://github.com/kristof-mattei/wsdd-rs/pull/2178) ([`73fe1c0`](https://github.com/kristof-mattei/wsdd-rs/commit/73fe1c0d32e7de5d97b90a7ee7433ef7edb75959))
- *(ci)* Only mark stable releases as latest by [Kristof Mattei](https://github.com/kristof-mattei) in [#2178](https://github.com/kristof-mattei/wsdd-rs/pull/2178) ([`357e974`](https://github.com/kristof-mattei/wsdd-rs/commit/357e974a1e321345048fc53d805da083c191149e))
- *(ci)* Update the release PR body via the rest api by [Kristof Mattei](https://github.com/kristof-mattei) in [#2184](https://github.com/kristof-mattei/wsdd-rs/pull/2184) ([`0358506`](https://github.com/kristof-mattei/wsdd-rs/commit/035850687f39ce852128a059f83f596cba9fab40))
- *(ci)* Upload images sequentially by [Kristof Mattei](https://github.com/kristof-mattei) in [#2185](https://github.com/kristof-mattei/wsdd-rs/pull/2185) ([`128f6d4`](https://github.com/kristof-mattei/wsdd-rs/commit/128f6d4a0436cec8aeba4754262307ff0274b9df))
- Missing codeql.yml permission by [Kristof Mattei](https://github.com/kristof-mattei) in [#2075](https://github.com/kristof-mattei/wsdd-rs/pull/2075) ([`760bd59`](https://github.com/kristof-mattei/wsdd-rs/commit/760bd592b94e4b01b2220f40a96ff8430a312015))
- Missing attestation permission by [Kristof Mattei](https://github.com/kristof-mattei) in [#2075](https://github.com/kristof-mattei/wsdd-rs/pull/2075) ([`babe2a3`](https://github.com/kristof-mattei/wsdd-rs/commit/babe2a3c30a87c76a47a9429c24330ab8fb09859))
- Update comments by [Kristof Mattei](https://github.com/kristof-mattei) in [#2084](https://github.com/kristof-mattei/wsdd-rs/pull/2084) ([`44387e6`](https://github.com/kristof-mattei/wsdd-rs/commit/44387e68ce12b5670b873d3b469761e99fca20a5))
- Ban more macros by [Kristof Mattei](https://github.com/kristof-mattei) in [#2085](https://github.com/kristof-mattei/wsdd-rs/pull/2085) ([`602457a`](https://github.com/kristof-mattei/wsdd-rs/commit/602457a4d5bcd65f5214d48e5601836041bebc0f))
- Cspell by [Kristof Mattei](https://github.com/kristof-mattei) in [#2132](https://github.com/kristof-mattei/wsdd-rs/pull/2132) ([`9f5797a`](https://github.com/kristof-mattei/wsdd-rs/commit/9f5797a16adf5f2880b5bbdea2827ad7cf465688))
- Fix old merge issue by [Kristof Mattei](https://github.com/kristof-mattei) in [#2133](https://github.com/kristof-mattei/wsdd-rs/pull/2133) ([`0aa3a80`](https://github.com/kristof-mattei/wsdd-rs/commit/0aa3a803d23a365c7d6c6798bc18681f98a38c32))
- Remove copilot instructions as copilot is now behind a paywall by [Kristof Mattei](https://github.com/kristof-mattei) in [#2168](https://github.com/kristof-mattei/wsdd-rs/pull/2168) ([`8a34ae2`](https://github.com/kristof-mattei/wsdd-rs/commit/8a34ae290dfdb5ddf5d2b73eeca90a14146f3e9b))
- Remove unused word by [Kristof Mattei](https://github.com/kristof-mattei) in [#2185](https://github.com/kristof-mattei/wsdd-rs/pull/2185) ([`4cf5b2d`](https://github.com/kristof-mattei/wsdd-rs/commit/4cf5b2dbd13e7d5f8143634ffaa773f10175141c))
- Update dictionary by [Kristof Mattei](https://github.com/kristof-mattei) in [#2185](https://github.com/kristof-mattei/wsdd-rs/pull/2185) ([`e7f3adf`](https://github.com/kristof-mattei/wsdd-rs/commit/e7f3adf73bd90fcf5c8312052e247aafa3bb5dea))

### 💼 Other

- Generate SBOM & provenance attestations, embedding the actual crate list via cargo-auditable by [Kristof Mattei](https://github.com/kristof-mattei) in [#2184](https://github.com/kristof-mattei/wsdd-rs/pull/2184) ([`7069ac7`](https://github.com/kristof-mattei/wsdd-rs/commit/7069ac7c50b8a9c3eab63e1b31ebf77164141d7c))
## [0.4.4](https://github.com/kristof-mattei/wsdd-rs/compare/v0.4.3..v0.4.4) - 2026-07-01

### 🐛 Bug Fixes

- *(deps)* Update rust crate http to 1.4.2 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1991](https://github.com/kristof-mattei/wsdd-rs/pull/1991) ([`012e976`](https://github.com/kristof-mattei/wsdd-rs/commit/012e976b156ffe0e7ebc8f60f9df08da505f6561))
- *(deps)* Update rust crate tower-http to 0.7.0 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2012](https://github.com/kristof-mattei/wsdd-rs/pull/2012) ([`92e3485`](https://github.com/kristof-mattei/wsdd-rs/commit/92e3485aaac53a3e6125b4fd47966fbc77863568))
- *(deps)* Update rust crate bytes to 1.12.0 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2020](https://github.com/kristof-mattei/wsdd-rs/pull/2020) ([`6239573`](https://github.com/kristof-mattei/wsdd-rs/commit/62395732447bcb60192ab200df3c172e74ff9cdc))
- *(deps)* Update rust crate uuid to 1.23.4 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2041](https://github.com/kristof-mattei/wsdd-rs/pull/2041) ([`bf9e07a`](https://github.com/kristof-mattei/wsdd-rs/commit/bf9e07a72c4f1d92dc4adcafac29bf8e25da0144))
- *(deps)* Pin dependencies by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2053](https://github.com/kristof-mattei/wsdd-rs/pull/2053) ([`0c7037d`](https://github.com/kristof-mattei/wsdd-rs/commit/0c7037da1d97e611a51bc0e8be54706c03620a49))
- *(deps)* Update rust crate time to v0.3.53 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#2063](https://github.com/kristof-mattei/wsdd-rs/pull/2063) ([`1a46bb2`](https://github.com/kristof-mattei/wsdd-rs/commit/1a46bb270792fe2b5076c17f7ea1b9cfaec6746f))

### ⚙️ Miscellaneous Tasks

- Tasks.json should not be executable by [Kristof Mattei](https://github.com/kristof-mattei) in [#2034](https://github.com/kristof-mattei/wsdd-rs/pull/2034) ([`5527290`](https://github.com/kristof-mattei/wsdd-rs/commit/552729080cf37c4ef92e90228e73971c42540bd9))
## [0.4.3](https://github.com/kristof-mattei/wsdd-rs/compare/v0.4.2..v0.4.3) - 2026-06-02

### 🐛 Bug Fixes

- *(deps)* Update rust crate socket2 to 0.6.4 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1960](https://github.com/kristof-mattei/wsdd-rs/pull/1960) ([`b682b17`](https://github.com/kristof-mattei/wsdd-rs/commit/b682b176eb5da1fb43ebd3eb75a2ae3319120c1d))
- *(deps)* Update rust crate uuid to 1.23.2 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1965](https://github.com/kristof-mattei/wsdd-rs/pull/1965) ([`c292218`](https://github.com/kristof-mattei/wsdd-rs/commit/c2922187098e7250de9431361ed7125483348a92))

### ⚙️ Miscellaneous Tasks

- Use unit structs by [Kristof Mattei](https://github.com/kristof-mattei) in [#1953](https://github.com/kristof-mattei/wsdd-rs/pull/1953) ([`bd2ad56`](https://github.com/kristof-mattei/wsdd-rs/commit/bd2ad5691febbce72d3ff5c66a30f24a5b66aa42))
- Mandate `pretty_assertions::assert_matches` over `std` version by [Kristof Mattei](https://github.com/kristof-mattei) in [#1964](https://github.com/kristof-mattei/wsdd-rs/pull/1964) ([`d5e030c`](https://github.com/kristof-mattei/wsdd-rs/commit/d5e030cf9a767a50b2c10ad5eac80bf2257c49ab))
## [0.4.2](https://github.com/kristof-mattei/wsdd-rs/compare/v0.4.1..v0.4.2) - 2026-05-26

### 🐛 Bug Fixes

- *(deps)* Update rust crate pin-project to 1.1.13 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1900](https://github.com/kristof-mattei/wsdd-rs/pull/1900) ([`3477ed8`](https://github.com/kristof-mattei/wsdd-rs/commit/3477ed8f297615b4bb78add4b8f8b34f768ed918))
- *(deps)* Update rust crate tower-http to 0.6.11 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1912](https://github.com/kristof-mattei/wsdd-rs/pull/1912) ([`917b661`](https://github.com/kristof-mattei/wsdd-rs/commit/917b661da52208acacb549fd91926ba1204ed213))
- *(deps)* Update rust crate mimalloc to 0.1.52 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1937](https://github.com/kristof-mattei/wsdd-rs/pull/1937) ([`1890f97`](https://github.com/kristof-mattei/wsdd-rs/commit/1890f97240cf108d41c370179666282ebe343759))
- *(deps)* Update rust crate http to 1.4.1 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1945](https://github.com/kristof-mattei/wsdd-rs/pull/1945) ([`e769d05`](https://github.com/kristof-mattei/wsdd-rs/commit/e769d05e0223e8302888ed1e5163a273c76f104b))
- *(deps)* Update rust crate reqwest to 0.13.4 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1946](https://github.com/kristof-mattei/wsdd-rs/pull/1946) ([`f8bc147`](https://github.com/kristof-mattei/wsdd-rs/commit/f8bc147150aaed6386f5283d6762a7028581ee07))
- Managed to remove some `as` conversions, enabled lint, and excused the places where we can't get rid of it by [Kristof Mattei](https://github.com/kristof-mattei) in [#1936](https://github.com/kristof-mattei/wsdd-rs/pull/1936) ([`06d7feb`](https://github.com/kristof-mattei/wsdd-rs/commit/06d7feb409fd9b079e2a66cb44b278ac1eeb5c98))
- Use `Option::zip` instead of manual implementation by [Kristof Mattei](https://github.com/kristof-mattei) in [#1940](https://github.com/kristof-mattei/wsdd-rs/pull/1940) ([`c2ed504`](https://github.com/kristof-mattei/wsdd-rs/commit/c2ed504fa9dcba196fda0c06f71f86e74d1dc150))
- Empty slices now render `[]` instead of nothing by [Kristof Mattei](https://github.com/kristof-mattei) in [#1941](https://github.com/kristof-mattei/wsdd-rs/pull/1941) ([`83b9b1c`](https://github.com/kristof-mattei/wsdd-rs/commit/83b9b1cf28780969199710f63c4f307a6b0a7f55))
- We don't want to tie our API signature into something that can be transmutable by [Kristof Mattei](https://github.com/kristof-mattei) in [#1943](https://github.com/kristof-mattei/wsdd-rs/pull/1943) ([`ca45fff`](https://github.com/kristof-mattei/wsdd-rs/commit/ca45fff8442d4c73fece8ff2fa3d1b12926ca55f))
- Add additional assert on the size of the backing type, as we're interested in both size AND alignment by [Kristof Mattei](https://github.com/kristof-mattei) in [#1950](https://github.com/kristof-mattei/wsdd-rs/pull/1950) ([`0efb947`](https://github.com/kristof-mattei/wsdd-rs/commit/0efb947ca1606e74b2e23750d4a0920721dd2c0c))

### ⚙️ Miscellaneous Tasks

- Node v26 and pnpm 11.2.2 by [Kristof Mattei](https://github.com/kristof-mattei) in [#1923](https://github.com/kristof-mattei/wsdd-rs/pull/1923) ([`16139f7`](https://github.com/kristof-mattei/wsdd-rs/commit/16139f7f5ad75af955e9cb7cce9a5968d478ee04))
- Enable `as_conversions` lint by [Kristof Mattei](https://github.com/kristof-mattei) in [#1937](https://github.com/kristof-mattei/wsdd-rs/pull/1937) ([`3bfb7bb`](https://github.com/kristof-mattei/wsdd-rs/commit/3bfb7bb6d1a60f11ecfa7c46b7b6f3d5f4e795a0))
- Re-establish contents by [Kristof Mattei](https://github.com/kristof-mattei) in [#1937](https://github.com/kristof-mattei/wsdd-rs/pull/1937) ([`5c48a3e`](https://github.com/kristof-mattei/wsdd-rs/commit/5c48a3e1b62ae74bc99f81e01ffa784facfbd0d3))
- Pass-through fmt instead of re-wrapping it with a `write!` by [Kristof Mattei](https://github.com/kristof-mattei) in [#1942](https://github.com/kristof-mattei/wsdd-rs/pull/1942) ([`a9723cd`](https://github.com/kristof-mattei/wsdd-rs/commit/a9723cd65572c32259c0991c632f7decf706e198))
- Move `flatten_shutdown_handle` to `task` module, it fits better there by [Kristof Mattei](https://github.com/kristof-mattei) in [#1944](https://github.com/kristof-mattei/wsdd-rs/pull/1944) ([`04c6319`](https://github.com/kristof-mattei/wsdd-rs/commit/04c63190b2aa198dfd0f72f90b1c15b0f78dea89))
- Store socket with address so `local_addr()` is infallible by [Kristof Mattei](https://github.com/kristof-mattei) in [#1947](https://github.com/kristof-mattei/wsdd-rs/pull/1947) ([`ab877a0`](https://github.com/kristof-mattei/wsdd-rs/commit/ab877a0e3aefa49a90c4e1fda5b2e3b9ee16d285))
- Remove useless assert by [Kristof Mattei](https://github.com/kristof-mattei) in [#1949](https://github.com/kristof-mattei/wsdd-rs/pull/1949) ([`b2519cd`](https://github.com/kristof-mattei/wsdd-rs/commit/b2519cdde2bf612d6d6b14cf4add1e54c540a3a9))
## [0.4.1](https://github.com/kristof-mattei/wsdd-rs/compare/v0.4.0..v0.4.1) - 2026-05-12

### 🐛 Bug Fixes

- *(deps)* Update rust crate pin-project to 1.1.12 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1857](https://github.com/kristof-mattei/wsdd-rs/pull/1857) ([`49e27dc`](https://github.com/kristof-mattei/wsdd-rs/commit/49e27dc88b6767b4acd0f6b6a0fc5f5b81519ccb))
- *(deps)* Update rust crate tower-http to 0.6.10 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1860](https://github.com/kristof-mattei/wsdd-rs/pull/1860) ([`f18cf1e`](https://github.com/kristof-mattei/wsdd-rs/commit/f18cf1e433d4389f5c6ce30dcd9f6220243dc63c))
- *(deps)* Update rust crate xml to 1.3.0 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1870](https://github.com/kristof-mattei/wsdd-rs/pull/1870) ([`25f7555`](https://github.com/kristof-mattei/wsdd-rs/commit/25f7555f642ede5727d5bd7ebafea3ddb4da98dc))
- *(deps)* Update rust crate tokio to 1.52.3 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1876](https://github.com/kristof-mattei/wsdd-rs/pull/1876) ([`2f12a64`](https://github.com/kristof-mattei/wsdd-rs/commit/2f12a64d720a97ccaf34a1658d801aaee42ae4ce))
- *(deps)* Update rust crate hashbrown to 0.17.1 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1882](https://github.com/kristof-mattei/wsdd-rs/pull/1882) ([`8988fc0`](https://github.com/kristof-mattei/wsdd-rs/commit/8988fc0e2265201df1184d997644661d2ea6991e))
- *(test)* Real socket doesn't end, it just sits there and nothing is received by [Kristof Mattei](https://github.com/kristof-mattei) in [#1887](https://github.com/kristof-mattei/wsdd-rs/pull/1887) ([`72d7893`](https://github.com/kristof-mattei/wsdd-rs/commit/72d7893ee54c893ea43a62637a91a2e0cb703a0b))
- Depth now correctly works with next and peek by [Kristof Mattei](https://github.com/kristof-mattei) in [#1842](https://github.com/kristof-mattei/wsdd-rs/pull/1842) ([`707fab8`](https://github.com/kristof-mattei/wsdd-rs/commit/707fab86e704b778212826e185c6d83040c8dad4))
- Add on-early-drop handler by [Kristof Mattei](https://github.com/kristof-mattei) in [#1861](https://github.com/kristof-mattei/wsdd-rs/pull/1861) ([`5e1c56e`](https://github.com/kristof-mattei/wsdd-rs/commit/5e1c56e0acf426a3fed948826538e81097543af7))
- Remove static global, pass in as reference by [Kristof Mattei](https://github.com/kristof-mattei) in [#1862](https://github.com/kristof-mattei/wsdd-rs/pull/1862) ([`a409ebe`](https://github.com/kristof-mattei/wsdd-rs/commit/a409ebe3fa4a59fdf7a2378a5189e73493c392f7))
- Use structs with pre-defined alignment, as opposed to relying on non-guaranteed ABIs by [Kristof Mattei](https://github.com/kristof-mattei) in [#1867](https://github.com/kristof-mattei/wsdd-rs/pull/1867) ([`560b68a`](https://github.com/kristof-mattei/wsdd-rs/commit/560b68a9b12fb5b2d5f771643fc606766333036d))
- No need for `as_ref()` by [Kristof Mattei](https://github.com/kristof-mattei) in [#1874](https://github.com/kristof-mattei/wsdd-rs/pull/1874) ([`afffd8a`](https://github.com/kristof-mattei/wsdd-rs/commit/afffd8a29ab09936f6f4aa0ce1d10238435a7331))
- Round up buffer size instead of failure at runtime by [Kristof Mattei](https://github.com/kristof-mattei) in [#1884](https://github.com/kristof-mattei/wsdd-rs/pull/1884) ([`530417f`](https://github.com/kristof-mattei/wsdd-rs/commit/530417f31330dfb2451d30779344e8fcc5a5f5e9))

### ⚙️ Miscellaneous Tasks

- *(comment)* Clean up comments by [Kristof Mattei](https://github.com/kristof-mattei) in [#1898](https://github.com/kristof-mattei/wsdd-rs/pull/1898) ([`52a4ca3`](https://github.com/kristof-mattei/wsdd-rs/commit/52a4ca3be786d03ee5ab3158cfa823d0fee849c4))
- *(docs)* Document why we can't do `align_of` internally by [Kristof Mattei](https://github.com/kristof-mattei) in [#1886](https://github.com/kristof-mattei/wsdd-rs/pull/1886) ([`00605a3`](https://github.com/kristof-mattei/wsdd-rs/commit/00605a3b3e7210fd71e71c73c9f9b812747a66dc))
- Remove redundant `Index` and `IndexMut` implementations by [Kristof Mattei](https://github.com/kristof-mattei) in [#1863](https://github.com/kristof-mattei/wsdd-rs/pull/1863) ([`f254784`](https://github.com/kristof-mattei/wsdd-rs/commit/f2547844080b65879457af5cf1fc709ab7e0a773))
- Better comments by [Kristof Mattei](https://github.com/kristof-mattei) in [#1872](https://github.com/kristof-mattei/wsdd-rs/pull/1872) ([`cf01ad9`](https://github.com/kristof-mattei/wsdd-rs/commit/cf01ad9fe4a6ea78580bf1dd7682e09565e90315))
- Address page size minimum by [Kristof Mattei](https://github.com/kristof-mattei) in [#1873](https://github.com/kristof-mattei/wsdd-rs/pull/1873) ([`e9a9be1`](https://github.com/kristof-mattei/wsdd-rs/commit/e9a9be15b1fc2db8f1f854f6a0ffa0cd88f1936b))
- More tests by [Kristof Mattei](https://github.com/kristof-mattei) in [#1885](https://github.com/kristof-mattei/wsdd-rs/pull/1885) ([`b95fb9a`](https://github.com/kristof-mattei/wsdd-rs/commit/b95fb9a00a4033ffa4ed677234a9afa9687df487))
## [0.4.0](https://github.com/kristof-mattei/wsdd-rs/compare/v0.3.0..v0.4.0) - 2026-04-30

### 🚀 Features

- Checkbox to allow for auto-merging a release PR by [Kristof Mattei](https://github.com/kristof-mattei) in [#1824](https://github.com/kristof-mattei/wsdd-rs/pull/1824) ([`8b67c89`](https://github.com/kristof-mattei/wsdd-rs/commit/8b67c89b30a8d6b3d4822110734fa4497caabe28))

### 🐛 Bug Fixes

- *(deps)* Update rust crate reqwest to 0.13.3 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1825](https://github.com/kristof-mattei/wsdd-rs/pull/1825) ([`c9f79e8`](https://github.com/kristof-mattei/wsdd-rs/commit/c9f79e89d1a4592591d7585d8850146e78c751ce))

### ⚙️ Miscellaneous Tasks

- No inline by [Kristof Mattei](https://github.com/kristof-mattei) in [#1832](https://github.com/kristof-mattei/wsdd-rs/pull/1832) ([`da0c17f`](https://github.com/kristof-mattei/wsdd-rs/commit/da0c17f7dc7341d83dbb924514ea3f19ca61792a))
- Rename for clarity by [Kristof Mattei](https://github.com/kristof-mattei) in [#1833](https://github.com/kristof-mattei/wsdd-rs/pull/1833) ([`3e700aa`](https://github.com/kristof-mattei/wsdd-rs/commit/3e700aa55acddbbf76db313e14fddde259e57ffd))
- Extract common test setup in setup fn by [Kristof Mattei](https://github.com/kristof-mattei) in [#1837](https://github.com/kristof-mattei/wsdd-rs/pull/1837) ([`c16e171`](https://github.com/kristof-mattei/wsdd-rs/commit/c16e171079a941850190d4f5a47173b1c9b75493))
- Merge exit paths by [Kristof Mattei](https://github.com/kristof-mattei) in [#1838](https://github.com/kristof-mattei/wsdd-rs/pull/1838) ([`d9dfd27`](https://github.com/kristof-mattei/wsdd-rs/commit/d9dfd27ea91a6f026ea4a78c2f92b17f3b91706a))
- XmlEvent::EndDocument can't happen when we just started reading an element, if we'd reach EndDocument, it'd be an error by [Kristof Mattei](https://github.com/kristof-mattei) in [#1839](https://github.com/kristof-mattei/wsdd-rs/pull/1839) ([`61fc0a3`](https://github.com/kristof-mattei/wsdd-rs/commit/61fc0a34a958a6b5ac0a1e1309b3b63f68556a58))
## [0.3.0](https://github.com/kristof-mattei/wsdd-rs/compare/v0.2.3..v0.3.0) - 2026-04-25

### 🚀 Features

- Remove ignoring of shared by [Kristof Mattei](https://github.com/kristof-mattei) in [#1796](https://github.com/kristof-mattei/wsdd-rs/pull/1796) ([`9bbca61`](https://github.com/kristof-mattei/wsdd-rs/commit/9bbca616dc5527c18bbf3f5ed73c30a71191cdfe))

### 🐛 Bug Fixes

- *(deps)* Bump hashbrown, use into_key, no need to use the raw entry API anymore by [Kristof Mattei](https://github.com/kristof-mattei) in [#1741](https://github.com/kristof-mattei/wsdd-rs/pull/1741) ([`ba81aca`](https://github.com/kristof-mattei/wsdd-rs/commit/ba81aca71e379cfbc1213b5a0cc7d9219cbadf23))
- *(deps)* Update rust crate ringmap to 0.2.5 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1744](https://github.com/kristof-mattei/wsdd-rs/pull/1744) ([`400e452`](https://github.com/kristof-mattei/wsdd-rs/commit/400e452c4ec1dbbb1ee10d417d197841d990854d))
- *(deps)* Update rust crate rand to 0.10.1 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1756](https://github.com/kristof-mattei/wsdd-rs/pull/1756) ([`ce13949`](https://github.com/kristof-mattei/wsdd-rs/commit/ce139491875415890442df8b60dab2afac4f80d4))
- *(deps)* Update rust crate axum to 0.8.9 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1767](https://github.com/kristof-mattei/wsdd-rs/pull/1767) ([`e8fd0e5`](https://github.com/kristof-mattei/wsdd-rs/commit/e8fd0e51e5118a5d9d111dee4422c93ab75ae59c))
- *(deps)* Update rust crate tokio to 1.52.1 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1787](https://github.com/kristof-mattei/wsdd-rs/pull/1787) ([`0578ca5`](https://github.com/kristof-mattei/wsdd-rs/commit/0578ca5254fcceba0016932d9dc500b854e587a1))
- *(deps)* `mimalloc` by default now is v3, removing flag by [Kristof Mattei](https://github.com/kristof-mattei) in [#1803](https://github.com/kristof-mattei/wsdd-rs/pull/1803) ([`07ce805`](https://github.com/kristof-mattei/wsdd-rs/commit/07ce8054f0fd57cff23fe32d11cb1a7112d8e060))
- *(deps)* `mimalloc` by default now is v3, removing flag by [Kristof Mattei](https://github.com/kristof-mattei) in [#1806](https://github.com/kristof-mattei/wsdd-rs/pull/1806) ([`c0fdb8a`](https://github.com/kristof-mattei/wsdd-rs/commit/c0fdb8aa5fae0dd08bcfb2441388bd458dd23a0c))
- *(deps)* Update rust crate mimalloc to 0.1.50 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1816](https://github.com/kristof-mattei/wsdd-rs/pull/1816) ([`f488e9c`](https://github.com/kristof-mattei/wsdd-rs/commit/f488e9c023782304221631029603e77be7779648))
- Hashbrown 0.17.0 changed trait restrictions, need to explicitly create key now, see https://github.com/rust-lang/hashbrown/issues/711 by [Kristof Mattei](https://github.com/kristof-mattei) in [#1741](https://github.com/kristof-mattei/wsdd-rs/pull/1741) ([`3793862`](https://github.com/kristof-mattei/wsdd-rs/commit/37938620b25d2993ff35a60f58fa57bc909cba99))
- Properly signal exit reason by [Kristof Mattei](https://github.com/kristof-mattei) in [#1751](https://github.com/kristof-mattei/wsdd-rs/pull/1751) ([`1ad8679`](https://github.com/kristof-mattei/wsdd-rs/commit/1ad8679d18b6982594b2a67b011a7e11b1b6a4e0))
- Race condition on task failure and CTRL+c, task failure now wins by [Kristof Mattei](https://github.com/kristof-mattei) in [#1751](https://github.com/kristof-mattei/wsdd-rs/pull/1751) ([`9ea5b44`](https://github.com/kristof-mattei/wsdd-rs/commit/9ea5b44e6f00836b4503bffbe9c0763727e9d8fc))
- Ctrl_c works on Windows by [Kristof Mattei](https://github.com/kristof-mattei) in [#1751](https://github.com/kristof-mattei/wsdd-rs/pull/1751) ([`ef84df1`](https://github.com/kristof-mattei/wsdd-rs/commit/ef84df14ffb1626a4c8ee08b90897d8e10f39231))
- Disable plugins by [Kristof Mattei](https://github.com/kristof-mattei) in [#1785](https://github.com/kristof-mattei/wsdd-rs/pull/1785) ([`3725751`](https://github.com/kristof-mattei/wsdd-rs/commit/37257510cce405e0426a57c6e76ec53d73454c91))
- Wrong lower bound by [Kristof Mattei](https://github.com/kristof-mattei) in [#1801](https://github.com/kristof-mattei/wsdd-rs/pull/1801) ([`2840990`](https://github.com/kristof-mattei/wsdd-rs/commit/28409903a983ba77d51ce3ced8e908808a0078ad))

### ⚙️ Miscellaneous Tasks

- *(ci)* Restore ability to do prerelease versions by [Kristof Mattei](https://github.com/kristof-mattei) in [#1747](https://github.com/kristof-mattei/wsdd-rs/pull/1747) ([`7c5b0ea`](https://github.com/kristof-mattei/wsdd-rs/commit/7c5b0ea895c5e92aa3c69fec62e3a7156f2ca183))
- *(ci)* Allow re-release pre-release without having to add features by [Kristof Mattei](https://github.com/kristof-mattei) in [#1747](https://github.com/kristof-mattei/wsdd-rs/pull/1747) ([`657a7db`](https://github.com/kristof-mattei/wsdd-rs/commit/657a7db145169f1dd3cd17b587324fae32ec4d04))
- *(comment)* Remove old comments by [Kristof Mattei](https://github.com/kristof-mattei) in [#1800](https://github.com/kristof-mattei/wsdd-rs/pull/1800) ([`6100bb2`](https://github.com/kristof-mattei/wsdd-rs/commit/6100bb2927b45dd1085840677099a13160ff6c4d))
- *(docs)* Add more documentation to the constants by [Kristof Mattei](https://github.com/kristof-mattei) in [#1800](https://github.com/kristof-mattei/wsdd-rs/pull/1800) ([`2abcc53`](https://github.com/kristof-mattei/wsdd-rs/commit/2abcc53187fce89e86d3e2f5f9d559d294f41175))
- *(release)* Link in release proposal now points to sha as tag doesn't exist yet by [Kristof Mattei](https://github.com/kristof-mattei) in [#1792](https://github.com/kristof-mattei/wsdd-rs/pull/1792) ([`f2bcfc8`](https://github.com/kristof-mattei/wsdd-rs/commit/f2bcfc8ed61488c9863b26533432becd6e7267df))
- We don't use the raw-entry feature, and it's deprecated by [Kristof Mattei](https://github.com/kristof-mattei) in [#1753](https://github.com/kristof-mattei/wsdd-rs/pull/1753) ([`5e4afe8`](https://github.com/kristof-mattei/wsdd-rs/commit/5e4afe85ca3927a932de284552f0859dc7a0983f))
- Typo by [Kristof Mattei](https://github.com/kristof-mattei) in [#1751](https://github.com/kristof-mattei/wsdd-rs/pull/1751) ([`c94be29`](https://github.com/kristof-mattei/wsdd-rs/commit/c94be29440ef378a483ff2ad5e105f15ff5372fd))
- I want cargo fmt in tokio::select! by [Kristof Mattei](https://github.com/kristof-mattei) in [#1751](https://github.com/kristof-mattei/wsdd-rs/pull/1751) ([`dd5922f`](https://github.com/kristof-mattei/wsdd-rs/commit/dd5922ffaf5cb4cec5cb624d317c4541ef3026e8))
- Rename and extract inner function by [Kristof Mattei](https://github.com/kristof-mattei) in [#1751](https://github.com/kristof-mattei/wsdd-rs/pull/1751) ([`877373c`](https://github.com/kristof-mattei/wsdd-rs/commit/877373c2f12c14070bf989ed68e6e0680948f3c1))
- Update outdated comment by [Kristof Mattei](https://github.com/kristof-mattei) in [#1751](https://github.com/kristof-mattei/wsdd-rs/pull/1751) ([`b45dae4`](https://github.com/kristof-mattei/wsdd-rs/commit/b45dae4c3824dedce1bf7a89b47f7421b450a391))
- Calculate once by [Kristof Mattei](https://github.com/kristof-mattei) in [#1751](https://github.com/kristof-mattei/wsdd-rs/pull/1751) ([`cfc9b36`](https://github.com/kristof-mattei/wsdd-rs/commit/cfc9b36f04a73ac40d72d46cdb7f9535f872df3d))
- Remove comment by [Kristof Mattei](https://github.com/kristof-mattei) in [#1751](https://github.com/kristof-mattei/wsdd-rs/pull/1751) ([`2cc70e9`](https://github.com/kristof-mattei/wsdd-rs/commit/2cc70e9112c854aa9353ed8c762cbdcda7bf46fd))
- Typo by [Kristof Mattei](https://github.com/kristof-mattei) in [#1751](https://github.com/kristof-mattei/wsdd-rs/pull/1751) ([`efab097`](https://github.com/kristof-mattei/wsdd-rs/commit/efab0975a74a76ee95e3d63d58c2e1949414db72))
- Switch crate as const_format relies on outdated version of const by [Kristof Mattei](https://github.com/kristof-mattei) in [#1774](https://github.com/kristof-mattei/wsdd-rs/pull/1774) ([`4a41383`](https://github.com/kristof-mattei/wsdd-rs/commit/4a41383a4eb8dec34c47fdf1048fb280363c32b5))
- Bump packages by [Kristof Mattei](https://github.com/kristof-mattei) in [#1786](https://github.com/kristof-mattei/wsdd-rs/pull/1786) ([`d9b553f`](https://github.com/kristof-mattei/wsdd-rs/commit/d9b553ff6f356df0fda41a771110d5f99a69d1a5))
- Clippy 1.95.0 by [Kristof Mattei](https://github.com/kristof-mattei) in [#1790](https://github.com/kristof-mattei/wsdd-rs/pull/1790) ([`62646e3`](https://github.com/kristof-mattei/wsdd-rs/commit/62646e30941d0e8a35fa13a9dbdc6ed495ab1e01))
- Fmt by [Kristof Mattei](https://github.com/kristof-mattei) in [#1790](https://github.com/kristof-mattei/wsdd-rs/pull/1790) ([`d5cff29`](https://github.com/kristof-mattei/wsdd-rs/commit/d5cff299856443c60343e7434e5da9235f71aa08))
- Use const durations instead of numbers with no meaning by [Kristof Mattei](https://github.com/kristof-mattei) in [#1799](https://github.com/kristof-mattei/wsdd-rs/pull/1799) ([`d3f8669`](https://github.com/kristof-mattei/wsdd-rs/commit/d3f86691a6e744a3673adb93255155f25aa3c5d7))
- Move to keep track by [Kristof Mattei](https://github.com/kristof-mattei) in [#1816](https://github.com/kristof-mattei/wsdd-rs/pull/1816) ([`ec6b22a`](https://github.com/kristof-mattei/wsdd-rs/commit/ec6b22afa84991970d7f38e1def3be67b4a00868))
- Restore by [Kristof Mattei](https://github.com/kristof-mattei) in [#1816](https://github.com/kristof-mattei/wsdd-rs/pull/1816) ([`5c83a4f`](https://github.com/kristof-mattei/wsdd-rs/commit/5c83a4feb15b568adf5cb901b4343758689d8ee6))
## [0.2.3](https://github.com/kristof-mattei/wsdd-rs/compare/v0.2.2..v0.2.3) - 2026-04-05

### 🐛 Bug Fixes

- *(deps)* Update rust crate ringmap to 0.2.4 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1720](https://github.com/kristof-mattei/wsdd-rs/pull/1720) ([`e694b62`](https://github.com/kristof-mattei/wsdd-rs/commit/e694b626883ad66cd4c77277230b868c13c2d8c8))
- *(deps)* Update rust crate tokio to 1.51.0 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1721](https://github.com/kristof-mattei/wsdd-rs/pull/1721) ([`99eeeae`](https://github.com/kristof-mattei/wsdd-rs/commit/99eeeae3b2a5080d1be84ce8b125f096925e9894))
- We can now release without having ANY tags on the repo by [Kristof Mattei](https://github.com/kristof-mattei) in [#1725](https://github.com/kristof-mattei/wsdd-rs/pull/1725) ([`80cbc44`](https://github.com/kristof-mattei/wsdd-rs/commit/80cbc44189bf721637640dbf7257f852ca82f877))

### ⚙️ Miscellaneous Tasks

- *(ci)* Upload edge to docker.io by [Kristof Mattei](https://github.com/kristof-mattei) in [#1725](https://github.com/kristof-mattei/wsdd-rs/pull/1725) ([`f235bac`](https://github.com/kristof-mattei/wsdd-rs/commit/f235bac7e7bf720a4c42711f12fa57cb361c6adf))
- *(ci)* Reattest every stage by [Kristof Mattei](https://github.com/kristof-mattei) in [#1725](https://github.com/kristof-mattei/wsdd-rs/pull/1725) ([`19c7f04`](https://github.com/kristof-mattei/wsdd-rs/commit/19c7f048fad6474f798c9d810dbe1d2278731d6d))
- *(ci)* Use skopeo wherever possible by [Kristof Mattei](https://github.com/kristof-mattei) in [#1725](https://github.com/kristof-mattei/wsdd-rs/pull/1725) ([`50a6786`](https://github.com/kristof-mattei/wsdd-rs/commit/50a678665fd200021293e938c0b493891077a5ef))
- *(ci)* Scout for visualizing cves etc by [Kristof Mattei](https://github.com/kristof-mattei) in [#1725](https://github.com/kristof-mattei/wsdd-rs/pull/1725) ([`2fe6e06`](https://github.com/kristof-mattei/wsdd-rs/commit/2fe6e06ada42423eeacec95be6a29ccbd3806068))
- *(ci)* Username is not secret by [Kristof Mattei](https://github.com/kristof-mattei) in [#1725](https://github.com/kristof-mattei/wsdd-rs/pull/1725) ([`7d168f4`](https://github.com/kristof-mattei/wsdd-rs/commit/7d168f446d7bbdabaf2bd58c2818af2a65b07c41))
- *(release)* Release v0.2.3 by [github\-actions\[bot\]](https://github.com/github-actions[bot]) in [#1726](https://github.com/kristof-mattei/wsdd-rs/pull/1726) ([`98e3c62`](https://github.com/kristof-mattei/wsdd-rs/commit/98e3c622d134246ff7db129feb194bdb83313001))
- Sort tags by creation time by [Kristof Mattei](https://github.com/kristof-mattei) in [#1716](https://github.com/kristof-mattei/wsdd-rs/pull/1716) ([`39ce04b`](https://github.com/kristof-mattei/wsdd-rs/commit/39ce04bd2b02ef17d869c2828bf3e641854a25b1))
- Fix fmt by [Kristof Mattei](https://github.com/kristof-mattei) in [#1725](https://github.com/kristof-mattei/wsdd-rs/pull/1725) ([`1c63af5`](https://github.com/kristof-mattei/wsdd-rs/commit/1c63af585079ee98e0b241fc6683c31982159106))
## [0.2.2](https://github.com/kristof-mattei/wsdd-rs/compare/v0.2.1..v0.2.2) - 2026-04-01

### 🐛 Bug Fixes

- Remove unneeded clone by [Kristof Mattei](https://github.com/kristof-mattei) in [#1710](https://github.com/kristof-mattei/wsdd-rs/pull/1710) ([`0c7c5cd`](https://github.com/kristof-mattei/wsdd-rs/commit/0c7c5cdb100259f733b4f40821db5a659ac0239d))
- Allow recover from failed publish by [Kristof Mattei](https://github.com/kristof-mattei) in [#1711](https://github.com/kristof-mattei/wsdd-rs/pull/1711) ([`4a6232d`](https://github.com/kristof-mattei/wsdd-rs/commit/4a6232df706f61d1ea6bd7e74262ed468bf8d2aa))

### ⚙️ Miscellaneous Tasks

- *(release)* Release v0.2.2 by [github\-actions\[bot\]](https://github.com/github-actions[bot]) in [#1712](https://github.com/kristof-mattei/wsdd-rs/pull/1712) ([`8033b52`](https://github.com/kristof-mattei/wsdd-rs/commit/8033b5224863375c7df75931079e40e86147d8ca))
- Prepare doesn't need the cache & toolchain by [Kristof Mattei](https://github.com/kristof-mattei) in [#1711](https://github.com/kristof-mattei/wsdd-rs/pull/1711) ([`a255daf`](https://github.com/kristof-mattei/wsdd-rs/commit/a255daf9066d8a79c834e73fee97a89c7d32b1a2))
- Render username link by [Kristof Mattei](https://github.com/kristof-mattei) in [#1711](https://github.com/kristof-mattei/wsdd-rs/pull/1711) ([`19debe7`](https://github.com/kristof-mattei/wsdd-rs/commit/19debe713ec00dc8f6534a65bab8f1f9ef5dccec))
## [0.2.1](https://github.com/kristof-mattei/wsdd-rs/compare/v0.2.0..v0.2.1) - 2026-03-29

### 🐛 Bug Fixes

- *(deps)* Update rust crate clap to 4.6.0 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1628](https://github.com/kristof-mattei/wsdd-rs/pull/1628) ([`e80a89d`](https://github.com/kristof-mattei/wsdd-rs/commit/e80a89de8a514b648eff17c1f1e408ee246ddd29))
- *(deps)* Update rust crate tracing-subscriber to 0.3.23 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1633](https://github.com/kristof-mattei/wsdd-rs/pull/1633) ([`78f2c57`](https://github.com/kristof-mattei/wsdd-rs/commit/78f2c57fd331f1ec3ea9c4870a4707316b5b2839))
- *(deps)* Update rust crate uuid to 1.23.0 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1688](https://github.com/kristof-mattei/wsdd-rs/pull/1688) ([`b49d7c4`](https://github.com/kristof-mattei/wsdd-rs/commit/b49d7c49ce7e3042582be9f103d0809883342267))
- Embed the calculated version in the image label, not the PR it came from by [Kristof Mattei](https://github.com/kristof-mattei) in [#1632](https://github.com/kristof-mattei/wsdd-rs/pull/1632) ([`654a96c`](https://github.com/kristof-mattei/wsdd-rs/commit/654a96c34a4b33e89f2b6eecc443d8097b5cd1c2))
- `std::mem::zeroed()` asserts that all zeroes is valid for the struct by [Kristof Mattei](https://github.com/kristof-mattei) in [#1659](https://github.com/kristof-mattei/wsdd-rs/pull/1659) ([`6a712fb`](https://github.com/kristof-mattei/wsdd-rs/commit/6a712fb01808144363d6696ac9dc712c5ca4a183))
- Use skopeo to copy the image, as buildx wrapped the image in an OCI image index by [Kristof Mattei](https://github.com/kristof-mattei) in [#1675](https://github.com/kristof-mattei/wsdd-rs/pull/1675) ([`7c179a2`](https://github.com/kristof-mattei/wsdd-rs/commit/7c179a2ac1aeda46e08cb54383d904aed5dc5c8b))

### ⚙️ Miscellaneous Tasks

- *(build)* Switch to annotations by [Kristof Mattei](https://github.com/kristof-mattei) in [#1700](https://github.com/kristof-mattei/wsdd-rs/pull/1700) ([`c041c69`](https://github.com/kristof-mattei/wsdd-rs/commit/c041c6948bd7f7318ad320659d8233d416bcbd6a))
- *(release)* Release v0.2.1 by [github\-actions\[bot\]](https://github.com/github-actions[bot]) in [#1704](https://github.com/kristof-mattei/wsdd-rs/pull/1704) ([`5d3013a`](https://github.com/kristof-mattei/wsdd-rs/commit/5d3013a1e9f7255a3e7d69abf80ab3f4efdb849a))
- Skip more when releasing by [Kristof Mattei](https://github.com/kristof-mattei) in [#1624](https://github.com/kristof-mattei/wsdd-rs/pull/1624) ([`762a3bc`](https://github.com/kristof-mattei/wsdd-rs/commit/762a3bcfe9b2c625e41b5020939e9bcdb3fb8815))
- Lowercase variables by [Kristof Mattei](https://github.com/kristof-mattei) in [#1632](https://github.com/kristof-mattei/wsdd-rs/pull/1632) ([`dff26ac`](https://github.com/kristof-mattei/wsdd-rs/commit/dff26ac37a1826cf3b57c9c848aba1a9de9e5d67))
- Lowercase variables & path hygiene by [Kristof Mattei](https://github.com/kristof-mattei) in [#1632](https://github.com/kristof-mattei/wsdd-rs/pull/1632) ([`668015d`](https://github.com/kristof-mattei/wsdd-rs/commit/668015dbabaf3cf2f2480896ed7737e4b8f7490c))
- Disable formatting on push to main, different array syntax by [Kristof Mattei](https://github.com/kristof-mattei) in [#1637](https://github.com/kristof-mattei/wsdd-rs/pull/1637) ([`c1d61b0`](https://github.com/kristof-mattei/wsdd-rs/commit/c1d61b06948c3bde697272a21bd27c66d0cb5fd8))
- Use same [] syntax everywhere for yaml by [Kristof Mattei](https://github.com/kristof-mattei) in [#1667](https://github.com/kristof-mattei/wsdd-rs/pull/1667) ([`a90eeff`](https://github.com/kristof-mattei/wsdd-rs/commit/a90eefffd10960f09c14efb2200161ef2663f6d2))
- Move / add mold by [Kristof Mattei](https://github.com/kristof-mattei) in [#1667](https://github.com/kristof-mattei/wsdd-rs/pull/1667) ([`639f3a5`](https://github.com/kristof-mattei/wsdd-rs/commit/639f3a50a697763fc25b8e0c4934a16ad8e83cd6))
- Improve caching by [Kristof Mattei](https://github.com/kristof-mattei) in [#1667](https://github.com/kristof-mattei/wsdd-rs/pull/1667) ([`6841817`](https://github.com/kristof-mattei/wsdd-rs/commit/6841817ca0e5927b21745c8608c9e2a972ea92fc))
- Test by [Kristof Mattei](https://github.com/kristof-mattei) in [#1667](https://github.com/kristof-mattei/wsdd-rs/pull/1667) ([`222103f`](https://github.com/kristof-mattei/wsdd-rs/commit/222103f074c48ae8645cb5ae37c4fed4fcea447d))
- Remove test by [Kristof Mattei](https://github.com/kristof-mattei) in [#1667](https://github.com/kristof-mattei/wsdd-rs/pull/1667) ([`c73b6d6`](https://github.com/kristof-mattei/wsdd-rs/commit/c73b6d6d7181b52e65b4e94f37bbde8ddeabac74))
- Not needed by [Kristof Mattei](https://github.com/kristof-mattei) in [#1667](https://github.com/kristof-mattei/wsdd-rs/pull/1667) ([`e92df85`](https://github.com/kristof-mattei/wsdd-rs/commit/e92df85de4a37e42e9774e6f983c27ebdf09b3c2))
- Remove suprious newline by [Kristof Mattei](https://github.com/kristof-mattei) in [#1668](https://github.com/kristof-mattei/wsdd-rs/pull/1668) ([`be7faa7`](https://github.com/kristof-mattei/wsdd-rs/commit/be7faa7228268d8f0b97fdb7348ac2a552e3c6c6))
- Sort by [Kristof Mattei](https://github.com/kristof-mattei) in [#1672](https://github.com/kristof-mattei/wsdd-rs/pull/1672) ([`a8b16ab`](https://github.com/kristof-mattei/wsdd-rs/commit/a8b16abc3b307557d1728ff6a5d6f8f217498382))
- Move build cache by [Kristof Mattei](https://github.com/kristof-mattei) in [#1673](https://github.com/kristof-mattei/wsdd-rs/pull/1673) ([`0ab1328`](https://github.com/kristof-mattei/wsdd-rs/commit/0ab1328687c12bf15ae3e21bb031a2d38632c4c8))
- Rename by [Kristof Mattei](https://github.com/kristof-mattei) in [#1674](https://github.com/kristof-mattei/wsdd-rs/pull/1674) ([`6544b67`](https://github.com/kristof-mattei/wsdd-rs/commit/6544b67f89b757a1a86986291fd1efef42f07445))
- Stop skopeo from trying to infer type by [Kristof Mattei](https://github.com/kristof-mattei) in [#1678](https://github.com/kristof-mattei/wsdd-rs/pull/1678) ([`66ca282`](https://github.com/kristof-mattei/wsdd-rs/commit/66ca282f0a4adcd2a4ee63f8ad69c9c822ac88ac))
- Ensure we copy all layers by [Kristof Mattei](https://github.com/kristof-mattei) in [#1678](https://github.com/kristof-mattei/wsdd-rs/pull/1678) ([`6428eb8`](https://github.com/kristof-mattei/wsdd-rs/commit/6428eb84930a25d7c8d4fda31d0f32dc4ad55f9f))
- Also run build & spellcheck once merged, this warms up the cache for subsequent builds by [Kristof Mattei](https://github.com/kristof-mattei) in [#1693](https://github.com/kristof-mattei/wsdd-rs/pull/1693) ([`e6db1ca`](https://github.com/kristof-mattei/wsdd-rs/commit/e6db1ca9fa9b6353c81e9c3870a31fdde32303ce))
- Speed up spellcheck compilation with sccache by [Kristof Mattei](https://github.com/kristof-mattei) in [#1693](https://github.com/kristof-mattei/wsdd-rs/pull/1693) ([`5e53dcd`](https://github.com/kristof-mattei/wsdd-rs/commit/5e53dcd877309fafb5cf123c5a39697ccd2f47d7))
- Enable sccache for spellcheck by [Kristof Mattei](https://github.com/kristof-mattei) in [#1693](https://github.com/kristof-mattei/wsdd-rs/pull/1693) ([`d99fa01`](https://github.com/kristof-mattei/wsdd-rs/commit/d99fa01ce7d28befefea7882be13557a9d9ffc24))
- Remove cache cargo for spellcheck, as it doesn't do anything by [Kristof Mattei](https://github.com/kristof-mattei) in [#1693](https://github.com/kristof-mattei/wsdd-rs/pull/1693) ([`565017e`](https://github.com/kristof-mattei/wsdd-rs/commit/565017e04b68ad7de0efad32f98ba111041d773a))
- Use a spellcheck fork for quicker installation by [Kristof Mattei](https://github.com/kristof-mattei) in [#1694](https://github.com/kristof-mattei/wsdd-rs/pull/1694) ([`93bfd69`](https://github.com/kristof-mattei/wsdd-rs/commit/93bfd695bd0a871fbdb10a269b4d266194303729))
- No need to do spellcheck on push anymore, as we use pre-built binaries by [Kristof Mattei](https://github.com/kristof-mattei) in [#1694](https://github.com/kristof-mattei/wsdd-rs/pull/1694) ([`afa2005`](https://github.com/kristof-mattei/wsdd-rs/commit/afa2005227a8ac9fb078efe5abf6f9cad8f52c37))
- Convert manifest to index annotations by [Kristof Mattei](https://github.com/kristof-mattei) in [#1700](https://github.com/kristof-mattei/wsdd-rs/pull/1700) ([`affcb0a`](https://github.com/kristof-mattei/wsdd-rs/commit/affcb0a26c6f809ad3d355a997a62075ed22b827))
- Don't run machete on push by [Kristof Mattei](https://github.com/kristof-mattei) in [#1700](https://github.com/kristof-mattei/wsdd-rs/pull/1700) ([`f6bdbd8`](https://github.com/kristof-mattei/wsdd-rs/commit/f6bdbd887606edbc9ed3a52615afe69de39ed220))
- If no component bumps, bump patch by [Kristof Mattei](https://github.com/kristof-mattei) in [#1700](https://github.com/kristof-mattei/wsdd-rs/pull/1700) ([`fd4eca7`](https://github.com/kristof-mattei/wsdd-rs/commit/fd4eca7deceb7d644a16cb69879411090ed9e599))
- Add labels to the image too by [Kristof Mattei](https://github.com/kristof-mattei) in [#1701](https://github.com/kristof-mattei/wsdd-rs/pull/1701) ([`ba1cd05`](https://github.com/kristof-mattei/wsdd-rs/commit/ba1cd0507337529bdf19dbd8da2bd78014f79ced))
- Ability to publish to docker hub as well by [Kristof Mattei](https://github.com/kristof-mattei) in [#1702](https://github.com/kristof-mattei/wsdd-rs/pull/1702) ([`99103ff`](https://github.com/kristof-mattei/wsdd-rs/commit/99103ffedc5d4a2322609d3ce9f7e11af58bb1cd))
- Clarify name by [Kristof Mattei](https://github.com/kristof-mattei) in [#1703](https://github.com/kristof-mattei/wsdd-rs/pull/1703) ([`4ea320e`](https://github.com/kristof-mattei/wsdd-rs/commit/4ea320e830a0c69560e9ebc67fcdcca0f4687605))
## [0.2.0](https://github.com/kristof-mattei/wsdd-rs/compare/v0.1.0..v0.2.0) - 2026-03-12

### 🚀 Features

- Prerelease types by [Kristof Mattei](https://github.com/kristof-mattei) in [#1537](https://github.com/kristof-mattei/wsdd-rs/pull/1537) ([`c27ba7c`](https://github.com/kristof-mattei/wsdd-rs/commit/c27ba7c358bec30b3332520cd8aca88b73dafebf))
- Remove crane by [Kristof Mattei](https://github.com/kristof-mattei) in [#1622](https://github.com/kristof-mattei/wsdd-rs/pull/1622) ([`073ba68`](https://github.com/kristof-mattei/wsdd-rs/commit/073ba68f70d54c2adebaa489958e9527f20b6c9f))

### 🐛 Bug Fixes

- *(deps)* Update rust crate clap to 4.5.60 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1540](https://github.com/kristof-mattei/wsdd-rs/pull/1540) ([`8a97bcf`](https://github.com/kristof-mattei/wsdd-rs/commit/8a97bcf296b82863e3787b118a813c77e8115f7e))
- *(deps)* Update rust crate pin-project to 1.1.11 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1572](https://github.com/kristof-mattei/wsdd-rs/pull/1572) ([`7e05f7e`](https://github.com/kristof-mattei/wsdd-rs/commit/7e05f7ebbef05a361b12251bd5324b6003d90b06))
- *(deps)* Update rust crate ipnet to 2.12.0 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1582](https://github.com/kristof-mattei/wsdd-rs/pull/1582) ([`9f58083`](https://github.com/kristof-mattei/wsdd-rs/commit/9f580838aee2fc85e6f8d85636be477ae32066c7))
- *(deps)* Update rust crate tokio to 1.50.0 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1583](https://github.com/kristof-mattei/wsdd-rs/pull/1583) ([`ccbc1f6`](https://github.com/kristof-mattei/wsdd-rs/commit/ccbc1f64ef2066207894b49659d3c732bcf97216))
- *(deps)* Update rust crate uuid to 1.22.0 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1602](https://github.com/kristof-mattei/wsdd-rs/pull/1602) ([`6588df0`](https://github.com/kristof-mattei/wsdd-rs/commit/6588df0ffdac1dd2c619cf400ce42c0b52dd13ce))
- *(deps)* Update rust crate socket2 to 0.6.3 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1603](https://github.com/kristof-mattei/wsdd-rs/pull/1603) ([`67aa3cf`](https://github.com/kristof-mattei/wsdd-rs/commit/67aa3cf131a74064456c53f916d2d2d964abc1a4))
- Truncate changelog when too long by [Kristof Mattei](https://github.com/kristof-mattei) in [#1546](https://github.com/kristof-mattei/wsdd-rs/pull/1546) ([`d06dc1c`](https://github.com/kristof-mattei/wsdd-rs/commit/d06dc1c8f9e10be96f3bf88aca729b2886c5ca31))
- Also truncate the release notes in the release by [Kristof Mattei](https://github.com/kristof-mattei) in [#1546](https://github.com/kristof-mattei/wsdd-rs/pull/1546) ([`5c05c13`](https://github.com/kristof-mattei/wsdd-rs/commit/5c05c13dfee4524b931f1879804cdff9e80c6a33))
- Long form options by [Kristof Mattei](https://github.com/kristof-mattei) in [#1546](https://github.com/kristof-mattei/wsdd-rs/pull/1546) ([`55c52d6`](https://github.com/kristof-mattei/wsdd-rs/commit/55c52d64284913d31a02cbc831c82b0b94465176))
- Truncation on total size, not characters per line by [Kristof Mattei](https://github.com/kristof-mattei) in [#1546](https://github.com/kristof-mattei/wsdd-rs/pull/1546) ([`62df253`](https://github.com/kristof-mattei/wsdd-rs/commit/62df253e9217379e282005a81983159343359b1e))
- Add , for readability by [Kristof Mattei](https://github.com/kristof-mattei) in [#1546](https://github.com/kristof-mattei/wsdd-rs/pull/1546) ([`910b62f`](https://github.com/kristof-mattei/wsdd-rs/commit/910b62fbdf9c3ba6895f9d2945d3be90f33fb9c3))
- Ensure pre-release and release tags on containers are emitted with the 'v' prefix by [Kristof Mattei](https://github.com/kristof-mattei) in [#1546](https://github.com/kristof-mattei/wsdd-rs/pull/1546) ([`6edac00`](https://github.com/kristof-mattei/wsdd-rs/commit/6edac007d710b502d0db3c6e95a644eaf6a2044a))
- Skip spellcheck on release/ branches by [Kristof Mattei](https://github.com/kristof-mattei) in [#1546](https://github.com/kristof-mattei/wsdd-rs/pull/1546) ([`736f013`](https://github.com/kristof-mattei/wsdd-rs/commit/736f01396b30052e9f01927fd93f321f49ffeb8a))
- Close task tracker earlier by [Kristof Mattei](https://github.com/kristof-mattei) in [#1549](https://github.com/kristof-mattei/wsdd-rs/pull/1549) ([`e31ed41`](https://github.com/kristof-mattei/wsdd-rs/commit/e31ed41c3ec6b9a87cf6cc0eda9f0ca47b920f38))
- Don't render commit id if it doesn't exist yet by [Kristof Mattei](https://github.com/kristof-mattei) in [#1585](https://github.com/kristof-mattei/wsdd-rs/pull/1585) ([`3528d32`](https://github.com/kristof-mattei/wsdd-rs/commit/3528d32c7ccb599a9611741fb36736298b36ffde))
- Disable pre-release by [Kristof Mattei](https://github.com/kristof-mattei) in [#1585](https://github.com/kristof-mattei/wsdd-rs/pull/1585) ([`79d7dd0`](https://github.com/kristof-mattei/wsdd-rs/commit/79d7dd0d0b7dea0e7e5fa1a737e845dea6caa14a))
- Set default to `none` by [Kristof Mattei](https://github.com/kristof-mattei) in [#1585](https://github.com/kristof-mattei/wsdd-rs/pull/1585) ([`8f01df9`](https://github.com/kristof-mattei/wsdd-rs/commit/8f01df921bd091f5230f2721a078de8981ee8265))
- Fix trailing spaces by [Kristof Mattei](https://github.com/kristof-mattei) in [#1585](https://github.com/kristof-mattei/wsdd-rs/pull/1585) ([`9341634`](https://github.com/kristof-mattei/wsdd-rs/commit/934163416392000dddfdea80a3cdb1e7156acb47))

### ⚙️ Miscellaneous Tasks

- *(ci)* Allow empty by [Kristof Mattei](https://github.com/kristof-mattei) in [#1614](https://github.com/kristof-mattei/wsdd-rs/pull/1614) ([`e6ce7fb`](https://github.com/kristof-mattei/wsdd-rs/commit/e6ce7fbb2a3ceb423c1c822dca92049f70f43ea2))
- *(ci)* Comment cleanup by [Kristof Mattei](https://github.com/kristof-mattei) in [#1614](https://github.com/kristof-mattei/wsdd-rs/pull/1614) ([`4fa99d9`](https://github.com/kristof-mattei/wsdd-rs/commit/4fa99d9cace57656b0c725fa995cbf85cedd07b4))
- *(release)* Release v0.2.0 by [github\-actions\[bot\]](https://github.com/github-actions[bot]) in [#1623](https://github.com/kristof-mattei/wsdd-rs/pull/1623) ([`654bec4`](https://github.com/kristof-mattei/wsdd-rs/commit/654bec493224d94034d343f18fa4cfe467752aa0))
- Remove colon by [Kristof Mattei](https://github.com/kristof-mattei) in [#1546](https://github.com/kristof-mattei/wsdd-rs/pull/1546) ([`635bd83`](https://github.com/kristof-mattei/wsdd-rs/commit/635bd8386a4c2e47f7cace63f54341234c80218f))
- Decrease verbosity by [Kristof Mattei](https://github.com/kristof-mattei) in [#1546](https://github.com/kristof-mattei/wsdd-rs/pull/1546) ([`64c0473`](https://github.com/kristof-mattei/wsdd-rs/commit/64c04739ca3f7bb5711c2adc38a690f6413f48e7))
- Print header before trying to parse config by [Kristof Mattei](https://github.com/kristof-mattei) ([`ffcdbc0`](https://github.com/kristof-mattei/wsdd-rs/commit/ffcdbc0cee15c434faac5b74060ef9e33b5d468b))
- Unpin miri toolchain by [Kristof Mattei](https://github.com/kristof-mattei) in [#1554](https://github.com/kristof-mattei/wsdd-rs/pull/1554) ([`a79fdab`](https://github.com/kristof-mattei/wsdd-rs/commit/a79fdab42b474afb7dbd7b1cb1547c981b0c112c))
- `attest-build-provenance` is deprecated by [Kristof Mattei](https://github.com/kristof-mattei) in [#1565](https://github.com/kristof-mattei/wsdd-rs/pull/1565) ([`26fa46a`](https://github.com/kristof-mattei/wsdd-rs/commit/26fa46a6ed449dddd256e1817aa81300cd374346))
- Typo by [Kristof Mattei](https://github.com/kristof-mattei) in [#1577](https://github.com/kristof-mattei/wsdd-rs/pull/1577) ([`59e98b7`](https://github.com/kristof-mattei/wsdd-rs/commit/59e98b7382ca6c0a220af8fdbe468ef70b21128c))
- Clean up ignore by [Kristof Mattei](https://github.com/kristof-mattei) in [#1591](https://github.com/kristof-mattei/wsdd-rs/pull/1591) ([`404a01e`](https://github.com/kristof-mattei/wsdd-rs/commit/404a01e12c18e72240ce1f85a49ee6aa8fc9e403))
- Rust 1.94.0 Docker by [Kristof Mattei](https://github.com/kristof-mattei) in [#1600](https://github.com/kristof-mattei/wsdd-rs/pull/1600) ([`9427eb1`](https://github.com/kristof-mattei/wsdd-rs/commit/9427eb18b46bf01da1357e3d83312f0846aa42ae))
- Pin sha for Rust image by [Kristof Mattei](https://github.com/kristof-mattei) in [#1600](https://github.com/kristof-mattei/wsdd-rs/pull/1600) ([`e2986db`](https://github.com/kristof-mattei/wsdd-rs/commit/e2986db43914999be69f279056fd5be0908f7216))
- Use trixie as dev image by [Kristof Mattei](https://github.com/kristof-mattei) in [#1622](https://github.com/kristof-mattei/wsdd-rs/pull/1622) ([`caa35f4`](https://github.com/kristof-mattei/wsdd-rs/commit/caa35f407f67a6bf86e45f83735ec9a5d31df207))
- Devcontainer mold by [Kristof Mattei](https://github.com/kristof-mattei) in [#1622](https://github.com/kristof-mattei/wsdd-rs/pull/1622) ([`d4a14c0`](https://github.com/kristof-mattei/wsdd-rs/commit/d4a14c05f92ed61bad93d07ce0ab095b282d0111))
## [0.1.0](https://github.com/kristof-mattei/wsdd-rs/compare/v0.0.2..v0.1.0) - 2026-02-18

### 🚀 Features

- Use PRs to control releases by [Kristof Mattei](https://github.com/kristof-mattei) in [#1523](https://github.com/kristof-mattei/wsdd-rs/pull/1523) ([`46c8d8f`](https://github.com/kristof-mattei/wsdd-rs/commit/46c8d8fe83ab70fbc9894044c1ebf67b8a277151))
- Use PRs to control releases by [Kristof Mattei](https://github.com/kristof-mattei) in [#1524](https://github.com/kristof-mattei/wsdd-rs/pull/1524) ([`6025b82`](https://github.com/kristof-mattei/wsdd-rs/commit/6025b8250b0e659104ea0a86a46bc48ba025cb15))
- Add username & PR by [Kristof Mattei](https://github.com/kristof-mattei) in [#1534](https://github.com/kristof-mattei/wsdd-rs/pull/1534) ([`e20ac88`](https://github.com/kristof-mattei/wsdd-rs/commit/e20ac88c0fa5c191e6f82a3e292060074a7acbb6))

### 🐛 Bug Fixes

- *(deps)* Update rust crate clap to 4.5.59 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1530](https://github.com/kristof-mattei/wsdd-rs/pull/1530) ([`9dbe3a4`](https://github.com/kristof-mattei/wsdd-rs/commit/9dbe3a4275c271ea33649ea247632448241fa1e2))
- Prevent injection by [Kristof Mattei](https://github.com/kristof-mattei) in [#1524](https://github.com/kristof-mattei/wsdd-rs/pull/1524) ([`59671e9`](https://github.com/kristof-mattei/wsdd-rs/commit/59671e96be74e797298077dca7e0f43c170b4174))
- Exclude more, fix path, output by [Kristof Mattei](https://github.com/kristof-mattei) in [#1527](https://github.com/kristof-mattei/wsdd-rs/pull/1527) ([`960f0b9`](https://github.com/kristof-mattei/wsdd-rs/commit/960f0b9c1cdd36cba6821a5a23fe3f9b849866e9))
- Spacing by [Kristof Mattei](https://github.com/kristof-mattei) in [#1527](https://github.com/kristof-mattei/wsdd-rs/pull/1527) ([`b9e5c3c`](https://github.com/kristof-mattei/wsdd-rs/commit/b9e5c3cf40a3abca5eee0d36ee1c0eeb74041ab6))
- Added comments by [Kristof Mattei](https://github.com/kristof-mattei) in [#1527](https://github.com/kristof-mattei/wsdd-rs/pull/1527) ([`a967b76`](https://github.com/kristof-mattei/wsdd-rs/commit/a967b76d0648c9348938d08b5eb85f6eb78e8183))
- Temp file by [Kristof Mattei](https://github.com/kristof-mattei) in [#1534](https://github.com/kristof-mattei/wsdd-rs/pull/1534) ([`98d9e13`](https://github.com/kristof-mattei/wsdd-rs/commit/98d9e1349616df02e11404b6501bd5844253eec2))
- Delete test-release.yml workflow by [Kristof Mattei](https://github.com/kristof-mattei) in [#1534](https://github.com/kristof-mattei/wsdd-rs/pull/1534) ([`5473330`](https://github.com/kristof-mattei/wsdd-rs/commit/5473330ead5d036a76efea837e0e5b56ef40173f))
- Backticks by [Kristof Mattei](https://github.com/kristof-mattei) in [#1534](https://github.com/kristof-mattei/wsdd-rs/pull/1534) ([`fbe5412`](https://github.com/kristof-mattei/wsdd-rs/commit/fbe5412a6da2f25cb5d06320d8b16ffa65b7bbcd))
- Push with token that can trigger workflows, otherwise force pushes don't trigger the PR by [Kristof Mattei](https://github.com/kristof-mattei) in [#1534](https://github.com/kristof-mattei/wsdd-rs/pull/1534) ([`2384e4e`](https://github.com/kristof-mattei/wsdd-rs/commit/2384e4e356e2f516f343409b5a311fb9a4b7cd08))
- Remove `-` by [Kristof Mattei](https://github.com/kristof-mattei) in [#1534](https://github.com/kristof-mattei/wsdd-rs/pull/1534) ([`b8df04c`](https://github.com/kristof-mattei/wsdd-rs/commit/b8df04cf2d1f4f1abe9f8c670882cdbf4837f1d6))

### ⚙️ Miscellaneous Tasks

- *(release)* Release v0.1.0 by [github\-actions\[bot\]](https://github.com/github-actions[bot]) in [#1535](https://github.com/kristof-mattei/wsdd-rs/pull/1535) ([`2f966ae`](https://github.com/kristof-mattei/wsdd-rs/commit/2f966ae2b2fff45dd0aa84272fc37718250fe246))
## [0.0.2](https://github.com/kristof-mattei/wsdd-rs/compare/v0.0.1..v0.0.2) - 2026-02-14

### 🐛 Bug Fixes

- *(deps)* Update rust crate uuid to 1.21.0 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1521](https://github.com/kristof-mattei/wsdd-rs/pull/1521) ([`306f84b`](https://github.com/kristof-mattei/wsdd-rs/commit/306f84ba24834c1856e182f28b01acc395da2eaf))
- Typo by [Kristof Mattei](https://github.com/kristof-mattei) in [#1518](https://github.com/kristof-mattei/wsdd-rs/pull/1518) ([`4e9bdfb`](https://github.com/kristof-mattei/wsdd-rs/commit/4e9bdfb8d6f0539e979a57c3ad16911f9da9f57b))
- Simplify error structure by [Kristof Mattei](https://github.com/kristof-mattei) in [#1519](https://github.com/kristof-mattei/wsdd-rs/pull/1519) ([`b311519`](https://github.com/kristof-mattei/wsdd-rs/commit/b311519a05d5074ec970b792d1e950f9a46a5cb7))

### ⚙️ Miscellaneous Tasks

- *(release)* Release v0.0.2 by wsdd\-rs\-release\[bot\] ([`6e6fc0b`](https://github.com/kristof-mattei/wsdd-rs/commit/6e6fc0b71a202e3eca743c09b5d759d5cb961748))
## [0.0.1] - 2026-02-13

### 🚀 Features

- *(ci)* Multi level by [Kristof Mattei](https://github.com/kristof-mattei) in [#818](https://github.com/kristof-mattei/wsdd-rs/pull/818) ([`eb36e7a`](https://github.com/kristof-mattei/wsdd-rs/commit/eb36e7acf6ab747376cddd1d67e917262d6627dd))
- Initial commit by [Kristof Mattei](https://github.com/kristof-mattei) ([`7af0684`](https://github.com/kristof-mattei/wsdd-rs/commit/7af0684c86b197699123cc67d0d87ec66fbd1e2e))
- Added Quz and test by [Kristof Mattei](https://github.com/kristof-mattei) ([`07ee173`](https://github.com/kristof-mattei/wsdd-rs/commit/07ee173edd9983669abfac91aa60245c7347d911))
- Use crane as tool instead of elaborate docker setup by [Kristof Mattei](https://github.com/kristof-mattei) ([`a5bc70b`](https://github.com/kristof-mattei/wsdd-rs/commit/a5bc70b9231c9fe16b4594e6349d75f5c0986932))
- Allowed for concurrent building of docker container by [Kristof Mattei](https://github.com/kristof-mattei) ([`7a99b3b`](https://github.com/kristof-mattei/wsdd-rs/commit/7a99b3b303846cb1a98e80f54f5950faee7fc28a))
- Grcov -> tarpaulin by [Kristof Mattei](https://github.com/kristof-mattei) ([`a37fa30`](https://github.com/kristof-mattei/wsdd-rs/commit/a37fa307247860f4071f31a569506b1bc8544045))
- Use cog by [Kristof Mattei](https://github.com/kristof-mattei) ([`146fdca`](https://github.com/kristof-mattei/wsdd-rs/commit/146fdca905e0a1d268eb9750934e3204803be68b))
- Use shell by [Kristof Mattei](https://github.com/kristof-mattei) ([`2a266e9`](https://github.com/kristof-mattei/wsdd-rs/commit/2a266e93167b8a39c482a8a615e12ecd5ddc4c21))
- Rust 1.58.0 by [Kristof Mattei](https://github.com/kristof-mattei) ([`3ac03e8`](https://github.com/kristof-mattei/wsdd-rs/commit/3ac03e829ae931369967728de3326294446a53e5))
- Rust 1.60.0 by [Kristof Mattei](https://github.com/kristof-mattei) ([`0180532`](https://github.com/kristof-mattei/wsdd-rs/commit/0180532b1e432662ccb7908ebc98d39ad501a227))
- Rust 1.61.0 by [Kristof Mattei](https://github.com/kristof-mattei) ([`c130478`](https://github.com/kristof-mattei/wsdd-rs/commit/c130478ad91eaf6b1cea04a2cfe57f6e926efa92))
- Upgrade semgrep to latest version by [Kristof Mattei](https://github.com/kristof-mattei) ([`c7dc4f5`](https://github.com/kristof-mattei/wsdd-rs/commit/c7dc4f5bf96c15784a6b6b5c7ff260a15f244dcd))
- Devcontainer by [Kristof Mattei](https://github.com/kristof-mattei) ([`1d77ed5`](https://github.com/kristof-mattei/wsdd-rs/commit/1d77ed59fbf4915e3b1393867d56ec36a22f9b42))
- More rust 1.62 by [Kristof Mattei](https://github.com/kristof-mattei) ([`628756b`](https://github.com/kristof-mattei/wsdd-rs/commit/628756bf8790f9ffe84ac5cb3ff37baac70c7fcc))
- Sync-repo-settings first pass by [Kristof Mattei](https://github.com/kristof-mattei) ([`0d88baa`](https://github.com/kristof-mattei/wsdd-rs/commit/0d88baa34a3d7b167028941aafdf32e5c464b9c2))
- Generalize dockerfile by [Kristof Mattei](https://github.com/kristof-mattei) ([`be4e9a5`](https://github.com/kristof-mattei/wsdd-rs/commit/be4e9a5fe9cc34bcd239080845ace4c6a631ba97))
- Multi-platform images by [Kristof Mattei](https://github.com/kristof-mattei) ([`45196bd`](https://github.com/kristof-mattei/wsdd-rs/commit/45196bd6bd8801472a6db0b76278fbeaa54c1ca1))
- Codecov by [Kristof Mattei](https://github.com/kristof-mattei) ([`fac48b6`](https://github.com/kristof-mattei/wsdd-rs/commit/fac48b684db19cf74aae4afbf77783a9d31cacc2))
- Docker multiplatform by [Kristof Mattei](https://github.com/kristof-mattei) ([`c1f9221`](https://github.com/kristof-mattei/wsdd-rs/commit/c1f922116dd2e78d149247667a514f3bb4724aa1))
- Support for releasing crates by [Kristof Mattei](https://github.com/kristof-mattei) ([`6da4854`](https://github.com/kristof-mattei/wsdd-rs/commit/6da485494a7d16767c01b0255eae49fff6cb6dcf))
- Get rid of semantic release, use cocogitto by [Kristof Mattei](https://github.com/kristof-mattei) ([`a4b5e8c`](https://github.com/kristof-mattei/wsdd-rs/commit/a4b5e8cf58786d438cccee5678dcad0bc1fdcdb2))
- WSD Host hello, probe & resolve implemented by [Kristof Mattei](https://github.com/kristof-mattei) in [#377](https://github.com/kristof-mattei/wsdd-rs/pull/377) ([`0add4a7`](https://github.com/kristof-mattei/wsdd-rs/commit/0add4a7200c50d2223cd6ad2f92ae86adfdbd8c3))
- Extracted sender / receiver logic by [Kristof Mattei](https://github.com/kristof-mattei) in [#393](https://github.com/kristof-mattei/wsdd-rs/pull/393) ([`7c5c222`](https://github.com/kristof-mattei/wsdd-rs/commit/7c5c2227be9757febb3a31f02206e85e9fe48704))
- Use max-sized queue instead of hashset by [Kristof Mattei](https://github.com/kristof-mattei) in [#395](https://github.com/kristof-mattei/wsdd-rs/pull/395) ([`df13ec6`](https://github.com/kristof-mattei/wsdd-rs/commit/df13ec68f1ab1cae7516bbdd025d2304fd8174c3))
- Send relates-to in resolve- & probe-match by [Kristof Mattei](https://github.com/kristof-mattei) in [#396](https://github.com/kristof-mattei/wsdd-rs/pull/396) ([`f5df68c`](https://github.com/kristof-mattei/wsdd-rs/commit/f5df68c878dd4e08e38b86a343cb781a7aa72286))
- New client features by [Kristof Mattei](https://github.com/kristof-mattei) in [#421](https://github.com/kristof-mattei/wsdd-rs/pull/421) ([`81c2b71`](https://github.com/kristof-mattei/wsdd-rs/commit/81c2b71963b4a345b1a8e78b8d548e12b807258d))
- Add cross building by [Kristof Mattei](https://github.com/kristof-mattei) in [#504](https://github.com/kristof-mattei/wsdd-rs/pull/504) ([`46dedc2`](https://github.com/kristof-mattei/wsdd-rs/commit/46dedc27e9c8fc8af3110a95ac803c08f6a82aa8))
- Multiplatform with caching by [Kristof Mattei](https://github.com/kristof-mattei) in [#555](https://github.com/kristof-mattei/wsdd-rs/pull/555) ([`6c5188b`](https://github.com/kristof-mattei/wsdd-rs/commit/6c5188b32d43e0f8ae0bd1d9082871b23e244116))
- Enable codeql by [Kristof Mattei](https://github.com/kristof-mattei) in [#588](https://github.com/kristof-mattei/wsdd-rs/pull/588) ([`9d22fa5`](https://github.com/kristof-mattei/wsdd-rs/commit/9d22fa5261061d03a3c63a9fa5f5599e374b36ed))
- Update publish defaults by [Kristof Mattei](https://github.com/kristof-mattei) in [#607](https://github.com/kristof-mattei/wsdd-rs/pull/607) ([`406e06c`](https://github.com/kristof-mattei/wsdd-rs/commit/406e06cae013094a6e2995e2c49158b1677b814e))
- Ensure formatting works by [Kristof Mattei](https://github.com/kristof-mattei) in [#607](https://github.com/kristof-mattei/wsdd-rs/pull/607) ([`a7ae4c6`](https://github.com/kristof-mattei/wsdd-rs/commit/a7ae4c6870fcd124a76741003d4dce3773f7a056))
- Attest individual and multiplatform images by [Kristof Mattei](https://github.com/kristof-mattei) in [#607](https://github.com/kristof-mattei/wsdd-rs/pull/607) ([`b2393c1`](https://github.com/kristof-mattei/wsdd-rs/commit/b2393c1478174e162e13e33ac06c4d3ccf028e84))
- Restrict ALL by [Kristof Mattei](https://github.com/kristof-mattei) in [#618](https://github.com/kristof-mattei/wsdd-rs/pull/618) ([`28544d3`](https://github.com/kristof-mattei/wsdd-rs/commit/28544d39a362f8b2e9066f1a4ba89e8f9a6e3941))
- I rule(set) by [Kristof Mattei](https://github.com/kristof-mattei) in [#672](https://github.com/kristof-mattei/wsdd-rs/pull/672) ([`37253e2`](https://github.com/kristof-mattei/wsdd-rs/commit/37253e288eefd5b1e8f7c40184fcf7b9acd90ec4))
- Use anchors to dedup build by [Kristof Mattei](https://github.com/kristof-mattei) in [#672](https://github.com/kristof-mattei/wsdd-rs/pull/672) ([`f6cafa4`](https://github.com/kristof-mattei/wsdd-rs/commit/f6cafa45b7e0bfd4c29dc2f7f0e57ba258a96922))
- Pin to trixie, use gcc-14 from trixie by [Kristof Mattei](https://github.com/kristof-mattei) in [#678](https://github.com/kristof-mattei/wsdd-rs/pull/678) ([`e0ea2a2`](https://github.com/kristof-mattei/wsdd-rs/commit/e0ea2a212118b3a24d52bb86ae8bb5ed8e6582bd))
- Separate cache based on target to allow for more efficient caching by [Kristof Mattei](https://github.com/kristof-mattei) in [#693](https://github.com/kristof-mattei/wsdd-rs/pull/693) ([`89bcb9b`](https://github.com/kristof-mattei/wsdd-rs/commit/89bcb9be9680fa5d0df610d93fb9b978a3362202))
- Pass in network address to allow for logging on which interface something arrived by [Kristof Mattei](https://github.com/kristof-mattei) in [#696](https://github.com/kristof-mattei/wsdd-rs/pull/696) ([`ad9e877`](https://github.com/kristof-mattei/wsdd-rs/commit/ad9e87764f045825d14749bb0d8e1f4864eaefab))
- Tokio-console is now a feature by [Kristof Mattei](https://github.com/kristof-mattei) in [#697](https://github.com/kristof-mattei/wsdd-rs/pull/697) ([`b8b4ddc`](https://github.com/kristof-mattei/wsdd-rs/commit/b8b4ddc7b8a30750a14163fe18a7d0e4603e9035))
- Pass on the source address so we can log who the message is from by [Kristof Mattei](https://github.com/kristof-mattei) in [#706](https://github.com/kristof-mattei/wsdd-rs/pull/706) ([`bf24fc1`](https://github.com/kristof-mattei/wsdd-rs/commit/bf24fc145d066fbd4492d20b55b6ed5a114d76e9))
- Write output to per-target folder, otherwise caches overwrite each other causing recompilation in the install step by [Kristof Mattei](https://github.com/kristof-mattei) in [#714](https://github.com/kristof-mattei/wsdd-rs/pull/714) ([`aabbed1`](https://github.com/kristof-mattei/wsdd-rs/commit/aabbed1fd86be610b46a911d2d1cf7231b0ec5ac))
- When doing metadata exchange, use an explicit interface instead of adding host header and changing URL to direct request over that interface by [Kristof Mattei](https://github.com/kristof-mattei) in [#727](https://github.com/kristof-mattei/wsdd-rs/pull/727) ([`140899b`](https://github.com/kristof-mattei/wsdd-rs/commit/140899b093e25e50814cec1ace6955d09b916906))
- Client can handle bye by [Kristof Mattei](https://github.com/kristof-mattei) in [#732](https://github.com/kristof-mattei/wsdd-rs/pull/732) ([`65bd0d7`](https://github.com/kristof-mattei/wsdd-rs/commit/65bd0d74aeeb4f9dea02d29b090043b27c95cd2b))
- Expanded header extraction by [Kristof Mattei](https://github.com/kristof-mattei) in [#733](https://github.com/kristof-mattei/wsdd-rs/pull/733) ([`452936a`](https://github.com/kristof-mattei/wsdd-rs/commit/452936a854cf7f8955721e1335d4be1acc14450b))
- Probe matches by [Kristof Mattei](https://github.com/kristof-mattei) in [#734](https://github.com/kristof-mattei/wsdd-rs/pull/734) ([`17fc08e`](https://github.com/kristof-mattei/wsdd-rs/commit/17fc08e75c9039888d429b49b5dba584c2514f1e))
- Test host's output by [Kristof Mattei](https://github.com/kristof-mattei) in [#741](https://github.com/kristof-mattei/wsdd-rs/pull/741) ([`4c4bac9`](https://github.com/kristof-mattei/wsdd-rs/commit/4c4bac9ceb2494101737dd69b51340b9fcd0df20))
- Client test resolve by [Kristof Mattei](https://github.com/kristof-mattei) in [#743](https://github.com/kristof-mattei/wsdd-rs/pull/743) ([`5421b60`](https://github.com/kristof-mattei/wsdd-rs/commit/5421b60cce812c6e9a581b59e27256c5a1e41015))
- Start of client handles hello with xaddr test by [Kristof Mattei](https://github.com/kristof-mattei) in [#745](https://github.com/kristof-mattei/wsdd-rs/pull/745) ([`6f26702`](https://github.com/kristof-mattei/wsdd-rs/commit/6f267023123fd88ef786dd9e565c3b2217fda6f5))
- Allow message to self-log by [Kristof Mattei](https://github.com/kristof-mattei) in [#745](https://github.com/kristof-mattei/wsdd-rs/pull/745) ([`621b924`](https://github.com/kristof-mattei/wsdd-rs/commit/621b9247a066c8bffcae24fe3afa18e0b3f8466b))
- Allow message to self-log by [Kristof Mattei](https://github.com/kristof-mattei) in [#746](https://github.com/kristof-mattei/wsdd-rs/pull/746) ([`b2aed79`](https://github.com/kristof-mattei/wsdd-rs/commit/b2aed79da17303bf68a22585ffee8aa289025ac7))
- Test metadata get by [Kristof Mattei](https://github.com/kristof-mattei) in [#745](https://github.com/kristof-mattei/wsdd-rs/pull/745) ([`aa63ff6`](https://github.com/kristof-mattei/wsdd-rs/commit/aa63ff6597b92b628cb29ba76783298b52ce40d5))
- Use git-cliff for better changelogs by [Kristof Mattei](https://github.com/kristof-mattei) in [#807](https://github.com/kristof-mattei/wsdd-rs/pull/807) ([`cb13014`](https://github.com/kristof-mattei/wsdd-rs/commit/cb130144b31681f7bc6d70dd9843d4d2110463bd))
- Add the self-referencing commit too by [Kristof Mattei](https://github.com/kristof-mattei) in [#807](https://github.com/kristof-mattei/wsdd-rs/pull/807) ([`3b18cba`](https://github.com/kristof-mattei/wsdd-rs/commit/3b18cba9bfb761c67d844e26b0c189f654c68d9b))
- Diff is generated after the tag, so we don't need to add the as-if message by [Kristof Mattei](https://github.com/kristof-mattei) in [#807](https://github.com/kristof-mattei/wsdd-rs/pull/807) ([`7b9b76e`](https://github.com/kristof-mattei/wsdd-rs/commit/7b9b76e224972b4063357ec818ca403457ea90e9))
- Use target cpu for optimal builds by [Kristof Mattei](https://github.com/kristof-mattei) in [#818](https://github.com/kristof-mattei/wsdd-rs/pull/818) ([`0cf1732`](https://github.com/kristof-mattei/wsdd-rs/commit/0cf17329e505ee5fd266a1777147321d6618a3ec))
- Foundation of wsd device xml parsing by [Kristof Mattei](https://github.com/kristof-mattei) in [#841](https://github.com/kristof-mattei/wsdd-rs/pull/841) ([`9d1be23`](https://github.com/kristof-mattei/wsdd-rs/commit/9d1be231f0717f5b187be78964b4fe5067f7e789))
- Use xml-rs for reading by [Kristof Mattei](https://github.com/kristof-mattei) in [#842](https://github.com/kristof-mattei/wsdd-rs/pull/842) ([`6621a00`](https://github.com/kristof-mattei/wsdd-rs/commit/6621a007424dfe4f4fbf529184a0b9cd60d3cdab))
- Use xml-rs for writing, no more quick-xml by [Kristof Mattei](https://github.com/kristof-mattei) in [#843](https://github.com/kristof-mattei/wsdd-rs/pull/843) ([`f07ee9b`](https://github.com/kristof-mattei/wsdd-rs/commit/f07ee9b88ebfaf92eebbc4a71a8df4861dafd09c))
- Moved extra headers to trait instead of stateful callback by [Kristof Mattei](https://github.com/kristof-mattei) in [#850](https://github.com/kristof-mattei/wsdd-rs/pull/850) ([`9aba142`](https://github.com/kristof-mattei/wsdd-rs/commit/9aba142fa767b7c53569b459bd8f70ef5eb3b8b0))
- Api server foundation by [Kristof Mattei](https://github.com/kristof-mattei) in [#891](https://github.com/kristof-mattei/wsdd-rs/pull/891) ([`43c2887`](https://github.com/kristof-mattei/wsdd-rs/commit/43c2887ae327c71dfba56bd0450d776902959594))
- Api server foundation by [Kristof Mattei](https://github.com/kristof-mattei) in [#891](https://github.com/kristof-mattei/wsdd-rs/pull/891) ([`e320127`](https://github.com/kristof-mattei/wsdd-rs/commit/e32012751605c72e326c985f077b8ecb6e188bf6))
- Api server stop / start by [Kristof Mattei](https://github.com/kristof-mattei) in [#895](https://github.com/kristof-mattei/wsdd-rs/pull/895) ([`46da0c3`](https://github.com/kristof-mattei/wsdd-rs/commit/46da0c354fa40b5f7603fd6224e6cb5a8a762af2))
- Relax by [Kristof Mattei](https://github.com/kristof-mattei) in [#903](https://github.com/kristof-mattei/wsdd-rs/pull/903) ([`ca95ff2`](https://github.com/kristof-mattei/wsdd-rs/commit/ca95ff2c65ed33b743ffd5c8cd1c038fc8b4b816))
- List devices by [Kristof Mattei](https://github.com/kristof-mattei) in [#941](https://github.com/kristof-mattei/wsdd-rs/pull/941) ([`38dd05f`](https://github.com/kristof-mattei/wsdd-rs/commit/38dd05f9ed1e4af5609dc2315b35d87a138c3e69))
- Implemented clear devices, list devices and send probes by [Kristof Mattei](https://github.com/kristof-mattei) in [#941](https://github.com/kristof-mattei/wsdd-rs/pull/941) ([`f5e2c66`](https://github.com/kristof-mattei/wsdd-rs/commit/f5e2c66f0a0b60dacb7289c7fd24c52e9ebd1df3))
- Client & host's init complete faster as they don't await probe/hello anymore by [Kristof Mattei](https://github.com/kristof-mattei) in [#951](https://github.com/kristof-mattei/wsdd-rs/pull/951) ([`b66058f`](https://github.com/kristof-mattei/wsdd-rs/commit/b66058f398858ed407a53ba4a7ff904d4bd2cb50))
- Prevent sending hello / probe when shutting down by [Kristof Mattei](https://github.com/kristof-mattei) in [#951](https://github.com/kristof-mattei/wsdd-rs/pull/951) ([`c209eee`](https://github.com/kristof-mattei/wsdd-rs/commit/c209eee0d530cb2869f5602aa443d8cc168d9b6f))
- Http server by [Kristof Mattei](https://github.com/kristof-mattei) in [#957](https://github.com/kristof-mattei/wsdd-rs/pull/957) ([`dc7399d`](https://github.com/kristof-mattei/wsdd-rs/commit/dc7399db52a64acd750c06dd597a6436f54c90bf))
- Mimalloc by [Kristof Mattei](https://github.com/kristof-mattei) in [#960](https://github.com/kristof-mattei/wsdd-rs/pull/960) ([`20ef31e`](https://github.com/kristof-mattei/wsdd-rs/commit/20ef31e5fb4015f96f1df19c7107c10ed2afcf69))
- Buildscript to embed targetted platform by [Kristof Mattei](https://github.com/kristof-mattei) in [#963](https://github.com/kristof-mattei/wsdd-rs/pull/963) ([`40464d9`](https://github.com/kristof-mattei/wsdd-rs/commit/40464d910ef834a24b9e16f1007b742fbc496595))
- Use netlink-packet-* for MUCH easier serialization / deserialization by [Kristof Mattei](https://github.com/kristof-mattei) in [#1000](https://github.com/kristof-mattei/wsdd-rs/pull/1000) ([`c27afe4`](https://github.com/kristof-mattei/wsdd-rs/commit/c27afe4228bfe57b1cf6a1fc40f17c62cafb8621))
- Buffer is now 4-byte aligned, which is required for our structs by [Kristof Mattei](https://github.com/kristof-mattei) in [#999](https://github.com/kristof-mattei/wsdd-rs/pull/999) ([`f838806`](https://github.com/kristof-mattei/wsdd-rs/commit/f8388061bd83bedbb6ff107fb5cf7d2715fa43c0))
- Use child cancellation tokens to better scope cancellation by [Kristof Mattei](https://github.com/kristof-mattei) in [#1004](https://github.com/kristof-mattei/wsdd-rs/pull/1004) ([`586689a`](https://github.com/kristof-mattei/wsdd-rs/commit/586689a327323ee82fb8ce26dee6c909897e0216))
- Miri support by [Kristof Mattei](https://github.com/kristof-mattei) in [#1014](https://github.com/kristof-mattei/wsdd-rs/pull/1014) ([`4402796`](https://github.com/kristof-mattei/wsdd-rs/commit/4402796e1e9018452e95bf1f953d6456d3ac32d8))
- Listen on systemd fd by [Kristof Mattei](https://github.com/kristof-mattei) in [#1036](https://github.com/kristof-mattei/wsdd-rs/pull/1036) ([`048fc4e`](https://github.com/kristof-mattei/wsdd-rs/commit/048fc4e59e6fd45f7c049d3392ad24d5ec00ce88))
- Wrap xml reader by [Kristof Mattei](https://github.com/kristof-mattei) in [#1037](https://github.com/kristof-mattei/wsdd-rs/pull/1037) ([`4e5e6d0`](https://github.com/kristof-mattei/wsdd-rs/commit/4e5e6d08310a2e364e6046e80ac9311db94e4ffb))
- Make clippy more strict by [Kristof Mattei](https://github.com/kristof-mattei) in [#1110](https://github.com/kristof-mattei/wsdd-rs/pull/1110) ([`17f9b68`](https://github.com/kristof-mattei/wsdd-rs/commit/17f9b68bafb0b8b550fac341f8a429e8480cdf69))
- Remove cargo-get, use cargo metadata by [Kristof Mattei](https://github.com/kristof-mattei) in [#1126](https://github.com/kristof-mattei/wsdd-rs/pull/1126) ([`5c3ba9b`](https://github.com/kristof-mattei/wsdd-rs/commit/5c3ba9b2d608d3bf1917c0a61f8e3e00c3645b53))
- Ensure we don't process a message twice when another thread inserts the message id into the list before we insert it by [Kristof Mattei](https://github.com/kristof-mattei) in [#1155](https://github.com/kristof-mattei/wsdd-rs/pull/1155) ([`b194259`](https://github.com/kristof-mattei/wsdd-rs/commit/b1942595dd0f3e6a3e3dc4c00b4b251fb64a378a))
- More tests by [Kristof Mattei](https://github.com/kristof-mattei) in [#1178](https://github.com/kristof-mattei/wsdd-rs/pull/1178) ([`3a2b01c`](https://github.com/kristof-mattei/wsdd-rs/commit/3a2b01c232a0a2036c6cc16b05f5fc577518e0a8))
- Store netmask as well by [Kristof Mattei](https://github.com/kristof-mattei) in [#1193](https://github.com/kristof-mattei/wsdd-rs/pull/1193) ([`5e1506c`](https://github.com/kristof-mattei/wsdd-rs/commit/5e1506c4c502d5faf03da7bb9f7157d112772ba1))
- Dns lookup foundation by [Kristof Mattei](https://github.com/kristof-mattei) in [#1201](https://github.com/kristof-mattei/wsdd-rs/pull/1201) ([`3b2d8bf`](https://github.com/kristof-mattei/wsdd-rs/commit/3b2d8bfc0c5238e6e30f4d7c160d35221ae40b92))
- ProbeMatches always sent `wsdp:Device pub:Computer` by [Kristof Mattei](https://github.com/kristof-mattei) in [#1202](https://github.com/kristof-mattei/wsdd-rs/pull/1202) ([`893e022`](https://github.com/kristof-mattei/wsdd-rs/commit/893e02235725c462563c593b434f1b1772cfe47a))
- Try more xaddrs by [Kristof Mattei](https://github.com/kristof-mattei) in [#1212](https://github.com/kristof-mattei/wsdd-rs/pull/1212) ([`bfbe556`](https://github.com/kristof-mattei/wsdd-rs/commit/bfbe556bab7da78ebfea3881bf7a57928ec507a7))
- Flip expected / response in assert to get better visualization of issues by [Kristof Mattei](https://github.com/kristof-mattei) in [#1216](https://github.com/kristof-mattei/wsdd-rs/pull/1216) ([`cfbbafa`](https://github.com/kristof-mattei/wsdd-rs/commit/cfbbafa2b30f27043e21730516deeb644ab5a348))
- Clean up test setups for client specifically by [Kristof Mattei](https://github.com/kristof-mattei) in [#1225](https://github.com/kristof-mattei/wsdd-rs/pull/1225) ([`715be5f`](https://github.com/kristof-mattei/wsdd-rs/commit/715be5fedb54f642034b4e0072bec19606701fc7))
- All this work to prevent cloning the address? by [Kristof Mattei](https://github.com/kristof-mattei) in [#1230](https://github.com/kristof-mattei/wsdd-rs/pull/1230) ([`553774c`](https://github.com/kristof-mattei/wsdd-rs/commit/553774cbc0daab3733956ca72f1dc604061496db))
- We now send strongly typed messages by [Kristof Mattei](https://github.com/kristof-mattei) in [#1241](https://github.com/kristof-mattei/wsdd-rs/pull/1241) ([`16d0af5`](https://github.com/kristof-mattei/wsdd-rs/commit/16d0af5c1a84f4b9eb6cc1ce8d411ec965a12815))
- Comment housekeeping + updated some logging statements by [Kristof Mattei](https://github.com/kristof-mattei) in [#1244](https://github.com/kristof-mattei/wsdd-rs/pull/1244) ([`d3e8981`](https://github.com/kristof-mattei/wsdd-rs/commit/d3e89818bcd7ff5f93ccdc22d6ff4c3e1b85e99f))
- Probe: type can be omitted by [Kristof Mattei](https://github.com/kristof-mattei) in [#1245](https://github.com/kristof-mattei/wsdd-rs/pull/1245) ([`393e938`](https://github.com/kristof-mattei/wsdd-rs/commit/393e938af22055c17a3b118b0701032fc6b5c66d))
- Support for directed probe by [Kristof Mattei](https://github.com/kristof-mattei) in [#1247](https://github.com/kristof-mattei/wsdd-rs/pull/1247) ([`8777fbc`](https://github.com/kristof-mattei/wsdd-rs/commit/8777fbc4036854e34becefbeb145b845458ec963))
- Bind to random port by [Kristof Mattei](https://github.com/kristof-mattei) in [#1247](https://github.com/kristof-mattei/wsdd-rs/pull/1247) ([`3faa3ea`](https://github.com/kristof-mattei/wsdd-rs/commit/3faa3ea57db57d1692aafa9fad4c37f1b0e258aa))
- Sequence id no longer changes all the time by [Kristof Mattei](https://github.com/kristof-mattei) in [#1252](https://github.com/kristof-mattei/wsdd-rs/pull/1252) ([`1a9e0fa`](https://github.com/kristof-mattei/wsdd-rs/commit/1a9e0faa0d50e70955154820234e454df9c01979))
- Move xml parsers to separate namespace by [Kristof Mattei](https://github.com/kristof-mattei) in [#1256](https://github.com/kristof-mattei/wsdd-rs/pull/1256) ([`8c78272`](https://github.com/kristof-mattei/wsdd-rs/commit/8c782723f3ea2871fa397b3fa70cee0faf6bcf4f))
- Parse xml before delivering by [Kristof Mattei](https://github.com/kristof-mattei) in [#1254](https://github.com/kristof-mattei/wsdd-rs/pull/1254) ([`d87d6e6`](https://github.com/kristof-mattei/wsdd-rs/commit/d87d6e602f96ed5129344659418daafd6b82973c))
- Spellchecking by [Kristof Mattei](https://github.com/kristof-mattei) in [#1265](https://github.com/kristof-mattei/wsdd-rs/pull/1265) ([`24a6d99`](https://github.com/kristof-mattei/wsdd-rs/commit/24a6d99129e435531f933b491df1694a1f41b80a))
- Add spell-checking by [Kristof Mattei](https://github.com/kristof-mattei) in [#1266](https://github.com/kristof-mattei/wsdd-rs/pull/1266) ([`aafed8a`](https://github.com/kristof-mattei/wsdd-rs/commit/aafed8a7e54b88066c1c5feb66b2b003873ecd1c))
- Use entry_ref by [Kristof Mattei](https://github.com/kristof-mattei) in [#1284](https://github.com/kristof-mattei/wsdd-rs/pull/1284) ([`c0c1948`](https://github.com/kristof-mattei/wsdd-rs/commit/c0c19482a8fe145980933bfe37e6f83c9cea0d82))
- Add kernel buffer by [Kristof Mattei](https://github.com/kristof-mattei) in [#1338](https://github.com/kristof-mattei/wsdd-rs/pull/1338) ([`dd4be7e`](https://github.com/kristof-mattei/wsdd-rs/commit/dd4be7e6af3eb364c9438773ee11d897d5b7aa7e))
- Back to old style for requesting the current state by [Kristof Mattei](https://github.com/kristof-mattei) in [#1340](https://github.com/kristof-mattei/wsdd-rs/pull/1340) ([`79097c2`](https://github.com/kristof-mattei/wsdd-rs/commit/79097c285bd288b8a54381cb7ff7bc4af84a1ce4))
- Use aligned buffer by [Kristof Mattei](https://github.com/kristof-mattei) in [#1343](https://github.com/kristof-mattei/wsdd-rs/pull/1343) ([`3a6a6cd`](https://github.com/kristof-mattei/wsdd-rs/commit/3a6a6cdffe2446628d64f4535d4bb64fbe8f95f0))
- Extract fns by [Kristof Mattei](https://github.com/kristof-mattei) in [#1346](https://github.com/kristof-mattei/wsdd-rs/pull/1346) ([`b0221f7`](https://github.com/kristof-mattei/wsdd-rs/commit/b0221f7cd462f8e1f1e710170e0f3d7282633207))
- Add trait to allow for testing without needing sockets by [Kristof Mattei](https://github.com/kristof-mattei) in [#1356](https://github.com/kristof-mattei/wsdd-rs/pull/1356) ([`c2de820`](https://github.com/kristof-mattei/wsdd-rs/commit/c2de820e321412997a1ef41fc19b60ae8694f8d3))
- Pass in only the buffer, and pull the pointer and lifetime from the buffer by [Kristof Mattei](https://github.com/kristof-mattei) in [#1357](https://github.com/kristof-mattei/wsdd-rs/pull/1357) ([`51188ec`](https://github.com/kristof-mattei/wsdd-rs/commit/51188ec2af4f506ff634acba9d753a9f671a56ac))
- Test for network parsing and run the ones possible with Miri by [Kristof Mattei](https://github.com/kristof-mattei) in [#1359](https://github.com/kristof-mattei/wsdd-rs/pull/1359) ([`8691726`](https://github.com/kristof-mattei/wsdd-rs/commit/8691726af777a75ec3fc5884f48d8dc7954a6baf))
- Buffer size now is based on page size by [Kristof Mattei](https://github.com/kristof-mattei) in [#1363](https://github.com/kristof-mattei/wsdd-rs/pull/1363) ([`2e6bc3c`](https://github.com/kristof-mattei/wsdd-rs/commit/2e6bc3cce9d90b1f90b30f18579aa079b69498c5))
- Clippy 1.93 lints by [Kristof Mattei](https://github.com/kristof-mattei) in [#1387](https://github.com/kristof-mattei/wsdd-rs/pull/1387) ([`f13cef9`](https://github.com/kristof-mattei/wsdd-rs/commit/f13cef988195cc51a3fc02715bca40f5a117cdf1))
- Multiple crates by [Kristof Mattei](https://github.com/kristof-mattei) in [#1427](https://github.com/kristof-mattei/wsdd-rs/pull/1427) ([`13e7d25`](https://github.com/kristof-mattei/wsdd-rs/commit/13e7d254c2a9ab9c0cfe6b568ee9e946937ec9f8))
- Back to manual parsing for efficiency by [Kristof Mattei](https://github.com/kristof-mattei) in [#1344](https://github.com/kristof-mattei/wsdd-rs/pull/1344) ([`e939418`](https://github.com/kristof-mattei/wsdd-rs/commit/e939418528aca0897cc1a205d23be85b29a81646))
- Move to crates by [Kristof Mattei](https://github.com/kristof-mattei) in [#1456](https://github.com/kristof-mattei/wsdd-rs/pull/1456) ([`51ff0f0`](https://github.com/kristof-mattei/wsdd-rs/commit/51ff0f0005f659b594dca4a7e007e7b11e00dc9a))
- Modernize build by [Kristof Mattei](https://github.com/kristof-mattei) in [#1472](https://github.com/kristof-mattei/wsdd-rs/pull/1472) ([`80a409e`](https://github.com/kristof-mattei/wsdd-rs/commit/80a409e515740565941b92c6694d7ef4470f6ba9))
- Use `CARGO_TARGET_DIR` to separate caches by [Kristof Mattei](https://github.com/kristof-mattei) in [#1486](https://github.com/kristof-mattei/wsdd-rs/pull/1486) ([`d6a7766`](https://github.com/kristof-mattei/wsdd-rs/commit/d6a776643631728c2ca8e02fd87eaf46328f6d45))
- Move depth tracking to reader by [Kristof Mattei](https://github.com/kristof-mattei) in [#1506](https://github.com/kristof-mattei/wsdd-rs/pull/1506) ([`bb70cf7`](https://github.com/kristof-mattei/wsdd-rs/commit/bb70cf76a54f0455924181f0625a250fe11837af))

### 🐛 Bug Fixes

- *(ci)* Only pre-build cargo-edit when we actually build a container by [Kristof Mattei](https://github.com/kristof-mattei) in [#834](https://github.com/kristof-mattei/wsdd-rs/pull/834) ([`9bfd2a5`](https://github.com/kristof-mattei/wsdd-rs/commit/9bfd2a517d7b9a9081211c94e124de3ddcf19fc3))
- *(ci)* Surpress "warning: be sure to add `/output/bin` to your PATH to be able to run the installed binaries" by [Kristof Mattei](https://github.com/kristof-mattei) in [#836](https://github.com/kristof-mattei/wsdd-rs/pull/836) ([`77f6810`](https://github.com/kristof-mattei/wsdd-rs/commit/77f681080fb7d2b399ba3944c63db8d1bbfaa169))
- *(ci)* Use --list-different to actually list the files different by [Kristof Mattei](https://github.com/kristof-mattei) in [#840](https://github.com/kristof-mattei/wsdd-rs/pull/840) ([`37e5d53`](https://github.com/kristof-mattei/wsdd-rs/commit/37e5d53fe82cf449cc43fed4a8ff33bd1e7635b4))
- *(deps)* Update rust crate openssl to 0.10.73 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#537](https://github.com/kristof-mattei/wsdd-rs/pull/537) ([`818d5d7`](https://github.com/kristof-mattei/wsdd-rs/commit/818d5d763e04fc8e3f0638a9264e9c8f1aecc4cb))
- *(deps)* Update rust crate color-eyre to 0.6.5 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#537](https://github.com/kristof-mattei/wsdd-rs/pull/537) ([`6cbb98d`](https://github.com/kristof-mattei/wsdd-rs/commit/6cbb98dc877f5d2785ceb938f3fca30172c21bbe))
- *(deps)* Update rust crate quick-xml to 0.38.3 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#700](https://github.com/kristof-mattei/wsdd-rs/pull/700) ([`ca10be7`](https://github.com/kristof-mattei/wsdd-rs/commit/ca10be7f2f28ed7a2dd898f76cc16eaa1d44d746))
- *(deps)* Update rust crate tracing-subscriber to v0.3.20 [security] by [renovate\[bot\]](https://github.com/renovate[bot]) in [#721](https://github.com/kristof-mattei/wsdd-rs/pull/721) ([`403493f`](https://github.com/kristof-mattei/wsdd-rs/commit/403493f81bc196e00a53ada00d0ad23746b8b50c))
- *(deps)* Update rust crate tracing-subscriber to 0.3.20 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#724](https://github.com/kristof-mattei/wsdd-rs/pull/724) ([`1637194`](https://github.com/kristof-mattei/wsdd-rs/commit/1637194aa49bac0bf9518cc1d94f57bb586bd52a))
- *(deps)* Update rust crate console-subscriber to 0.5.0 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#969](https://github.com/kristof-mattei/wsdd-rs/pull/969) ([`853f744`](https://github.com/kristof-mattei/wsdd-rs/commit/853f74484839e53e877ecf5a897b69073da7eda7))
- *(deps)* Update rust crate delegate to 0.13.5 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1043](https://github.com/kristof-mattei/wsdd-rs/pull/1043) ([`d33b3ad`](https://github.com/kristof-mattei/wsdd-rs/commit/d33b3adf4de4bf4c66189306e1a329e12a11785c))
- *(deps)* Update rust crate hashbrown to 0.16.1 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1061](https://github.com/kristof-mattei/wsdd-rs/pull/1061) ([`fd98039`](https://github.com/kristof-mattei/wsdd-rs/commit/fd9803905a38e97de9964f74cc76f884650b50eb))
- *(deps)* Update rust crate http to 1.4.0 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1073](https://github.com/kristof-mattei/wsdd-rs/pull/1073) ([`ebd87a2`](https://github.com/kristof-mattei/wsdd-rs/commit/ebd87a2d169964631a70a961a8799839b8950df1))
- *(deps)* Update tokio-tracing monorepo by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1087](https://github.com/kristof-mattei/wsdd-rs/pull/1087) ([`b3ea397`](https://github.com/kristof-mattei/wsdd-rs/commit/b3ea397570f462a23cc1271de50b06e906724342))
- *(deps)* Update rust crate tower-http to 0.6.8 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1111](https://github.com/kristof-mattei/wsdd-rs/pull/1111) ([`2c17d1e`](https://github.com/kristof-mattei/wsdd-rs/commit/2c17d1e16b9df6410ec48e3d551d5dd9443f07f9))
- *(deps)* Update rust crate tracing to 0.1.44 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1143](https://github.com/kristof-mattei/wsdd-rs/pull/1143) ([`b187016`](https://github.com/kristof-mattei/wsdd-rs/commit/b187016610d74baf37342f9abead8370008cf28b))
- *(deps)* Update rust crate axum to 0.8.8 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1148](https://github.com/kristof-mattei/wsdd-rs/pull/1148) ([`d562a1f`](https://github.com/kristof-mattei/wsdd-rs/commit/d562a1f18352448e9d1e093423a0a697d13bed03))
- *(deps)* Update rust crate netlink-packet-route to 0.28.0 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1219](https://github.com/kristof-mattei/wsdd-rs/pull/1219) ([`67d25e8`](https://github.com/kristof-mattei/wsdd-rs/commit/67d25e820955b01ac0b985581deac582f15cec15))
- *(deps)* Update rust crate tokio to 1.49.0 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1249](https://github.com/kristof-mattei/wsdd-rs/pull/1249) ([`ed1e8fd`](https://github.com/kristof-mattei/wsdd-rs/commit/ed1e8fd23db2f49de518d2507fdc923172555a4f))
- *(deps)* Update rust crate tokio-util to 0.7.18 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1262](https://github.com/kristof-mattei/wsdd-rs/pull/1262) ([`0df4736`](https://github.com/kristof-mattei/wsdd-rs/commit/0df473682d9743a8b82c79260311472a1168245e))
- *(deps)* Update rust crate url to 2.5.8 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1271](https://github.com/kristof-mattei/wsdd-rs/pull/1271) ([`e5a623d`](https://github.com/kristof-mattei/wsdd-rs/commit/e5a623d398108bb10ca9c273739713cc4333652a))
- *(deps)* Update rust crate libc to 0.2.180 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1290](https://github.com/kristof-mattei/wsdd-rs/pull/1290) ([`6a0306c`](https://github.com/kristof-mattei/wsdd-rs/commit/6a0306c4522b335b75c7385e30537c1ea517faef))
- *(deps)* Update rust crate ringmap to 0.2.3 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1291](https://github.com/kristof-mattei/wsdd-rs/pull/1291) ([`05e7a3f`](https://github.com/kristof-mattei/wsdd-rs/commit/05e7a3f373af7e1489f674488aec931e5d7ab03f))
- *(deps)* Update rust crate xml to 1.2.1 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1314](https://github.com/kristof-mattei/wsdd-rs/pull/1314) ([`c71d0e0`](https://github.com/kristof-mattei/wsdd-rs/commit/c71d0e0c058864285c24ba4ca3180e728ba03990))
- *(deps)* Update rust crate thiserror to 2.0.18 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1362](https://github.com/kristof-mattei/wsdd-rs/pull/1362) ([`a45f6d5`](https://github.com/kristof-mattei/wsdd-rs/commit/a45f6d5ad1d845e35914bc2aa9ec86567afda06d))
- *(deps)* Update rust crate socket2 to 0.6.2 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1384](https://github.com/kristof-mattei/wsdd-rs/pull/1384) ([`47db355`](https://github.com/kristof-mattei/wsdd-rs/commit/47db355aa85df4f4c1adc3ff1448f4774365f71a))
- *(deps)* Update rust crate uuid to 1.20.0 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1393](https://github.com/kristof-mattei/wsdd-rs/pull/1393) ([`4f75076`](https://github.com/kristof-mattei/wsdd-rs/commit/4f750764374beca8d66f7c187bd78ede177c828c))
- *(deps)* Update rust crate zerocopy to v0.8.37 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1397](https://github.com/kristof-mattei/wsdd-rs/pull/1397) ([`d8dcb28`](https://github.com/kristof-mattei/wsdd-rs/commit/d8dcb2808d2a0c6634523d83066fbd3bede76958))
- *(deps)* Update rust crate hyper-util to 0.1.20 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1433](https://github.com/kristof-mattei/wsdd-rs/pull/1433) ([`38f9a23`](https://github.com/kristof-mattei/wsdd-rs/commit/38f9a2353ea6ebb01a92a0e2fa789359b6a01495))
- *(deps)* Update rust crate bytes to 1.11.1 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1441](https://github.com/kristof-mattei/wsdd-rs/pull/1441) ([`46ce7ef`](https://github.com/kristof-mattei/wsdd-rs/commit/46ce7ef50c1c45211283c86457d96d1100a36990))
- *(deps)* Update rust crate time to 0.3.47 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1458](https://github.com/kristof-mattei/wsdd-rs/pull/1458) ([`e689993`](https://github.com/kristof-mattei/wsdd-rs/commit/e6899937ca7931cbd5ebd2a9dec2de463bcd4155))
- *(deps)* Update rust crate reqwest to 0.13.2 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1467](https://github.com/kristof-mattei/wsdd-rs/pull/1467) ([`c8a2b92`](https://github.com/kristof-mattei/wsdd-rs/commit/c8a2b920068738f6d800d135dbc8885d4345a2f1))
- *(deps)* Update rust crate rand to 0.10.0 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1477](https://github.com/kristof-mattei/wsdd-rs/pull/1477) ([`41d3bb2`](https://github.com/kristof-mattei/wsdd-rs/commit/41d3bb25ae1b575d2f820a97ce7b94e8f9d480d3))
- *(deps)* Update rust crate clap to 4.5.58 by [renovate\[bot\]](https://github.com/renovate[bot]) in [#1491](https://github.com/kristof-mattei/wsdd-rs/pull/1491) ([`44dd287`](https://github.com/kristof-mattei/wsdd-rs/commit/44dd287912091724773f2df12ad227609efc4dd6))
- *(upstream)* Devices are stored based on an opaque urn, not a UUID urn by [Kristof Mattei](https://github.com/kristof-mattei) in [#1022](https://github.com/kristof-mattei/wsdd-rs/pull/1022) ([`8622dc1`](https://github.com/kristof-mattei/wsdd-rs/commit/8622dc1857b1561d8503a329d4499a780796d96a))
- Enabled codecov by [Kristof Mattei](https://github.com/kristof-mattei) ([`70a7b60`](https://github.com/kristof-mattei/wsdd-rs/commit/70a7b60de32c66a3c0315f67d0f8278d91fc797a))
- Codecov by [Kristof Mattei](https://github.com/kristof-mattei) ([`1f6458f`](https://github.com/kristof-mattei/wsdd-rs/commit/1f6458f7eeb0ba5dd85d02ebcd67734c4dbd5623))
- Bumped cargo version by [Kristof Mattei](https://github.com/kristof-mattei) ([`f47f7d0`](https://github.com/kristof-mattei/wsdd-rs/commit/f47f7d0d5f7c6ba227002ba705a58f2fdf05aa2b))
- Username.toLowerCase() by [Kristof Mattei](https://github.com/kristof-mattei) ([`3c41052`](https://github.com/kristof-mattei/wsdd-rs/commit/3c410523e2c154652a3564511bbc90fde0710bb3))
- Make sure husky doesn't install on CI servers by [Kristof Mattei](https://github.com/kristof-mattei) ([`6908d84`](https://github.com/kristof-mattei/wsdd-rs/commit/6908d84e175ffab99bd18227bcbd515e0020c778))
- Download grcov from releases, WAY faster by [Kristof Mattei](https://github.com/kristof-mattei) ([`9a8c19b`](https://github.com/kristof-mattei/wsdd-rs/commit/9a8c19b538ae5c3cff200aa2460d03055ee1d14b))
- Don't try extract bz2 as gzip by [Kristof Mattei](https://github.com/kristof-mattei) ([`edd13c8`](https://github.com/kristof-mattei/wsdd-rs/commit/edd13c85f1f11c38e7bd1be2a1e8a4210346797a))
- Arguments go into an array by [Kristof Mattei](https://github.com/kristof-mattei) ([`9c6ff93`](https://github.com/kristof-mattei/wsdd-rs/commit/9c6ff93cb599504352c601e3e9f34790859a86d5))
- 2nd param is dest, not flags, null to infer destination though by [Kristof Mattei](https://github.com/kristof-mattei) ([`6db1ca8`](https://github.com/kristof-mattei/wsdd-rs/commit/6db1ca87785155c6e124dd99782acd5d9967778f))
- Remove duplicated login by [Kristof Mattei](https://github.com/kristof-mattei) ([`03eeddf`](https://github.com/kristof-mattei/wsdd-rs/commit/03eeddf662f5ebafb049c945d052340c8ee0d7e6))
- Split build and push for faster overall times by [Kristof Mattei](https://github.com/kristof-mattei) ([`83d504e`](https://github.com/kristof-mattei/wsdd-rs/commit/83d504eb164a50cdd52f850b144a71b467c3cf04))
- Reduced parent^2 detection complexity by [Kristof Mattei](https://github.com/kristof-mattei) ([`2fab698`](https://github.com/kristof-mattei/wsdd-rs/commit/2fab698158059e4ad8f2c9cc44a553beba68f826))
- Forgot to put back line to add SHA to $env by [Kristof Mattei](https://github.com/kristof-mattei) ([`5e2a12a`](https://github.com/kristof-mattei/wsdd-rs/commit/5e2a12a1eea0baa55a445077396f9468a1a16e3e))
- --quiet isn't quiet by [Kristof Mattei](https://github.com/kristof-mattei) ([`764ef0a`](https://github.com/kristof-mattei/wsdd-rs/commit/764ef0ab2140b0b80cf53b476ba6525b3a873b4e))
- Initialize otherwise EXITCODE is not set on success, and then it still fails 😅 by [Kristof Mattei](https://github.com/kristof-mattei) ([`6658ea7`](https://github.com/kristof-mattei/wsdd-rs/commit/6658ea7799a523b54b122ff6c8d5a33a18e2c7c6))
- Fake commit by [Kristof Mattei](https://github.com/kristof-mattei) ([`80eec6e`](https://github.com/kristof-mattei/wsdd-rs/commit/80eec6ed5bdf245ca071780face928adf95848f4))
- Centralized names by [Kristof Mattei](https://github.com/kristof-mattei) ([`2e2345b`](https://github.com/kristof-mattei/wsdd-rs/commit/2e2345b2f1337ed5c99dea090d94de2b4b932949))
- Removed submodules, going direct by [Kristof Mattei](https://github.com/kristof-mattei) ([`2e2a71c`](https://github.com/kristof-mattei/wsdd-rs/commit/2e2a71c68a23764369cf67dfc485c9a76372dad2))
- Switched to fixed commits for actions by [Kristof Mattei](https://github.com/kristof-mattei) ([`2bd59a8`](https://github.com/kristof-mattei/wsdd-rs/commit/2bd59a85d847c6cbe5ce39038e25666c99086674))
- Fix for too much action... by [Kristof Mattei](https://github.com/kristof-mattei) ([`8256387`](https://github.com/kristof-mattei/wsdd-rs/commit/8256387796424f2cd5066452cf17a32f0cbe8f35))
- Removed needs for docker-build to allow parallel operation by [Kristof Mattei](https://github.com/kristof-mattei) ([`64986f6`](https://github.com/kristof-mattei/wsdd-rs/commit/64986f67e074439c1433011d5b27eafc725c35e4))
- Remove be by [Kristof Mattei](https://github.com/kristof-mattei) ([`21d027b`](https://github.com/kristof-mattei/wsdd-rs/commit/21d027bdf904697f96c9fe4adfe91fd2cf081d4f))
- Reduce docker tag complexity by [Kristof Mattei](https://github.com/kristof-mattei) ([`d187184`](https://github.com/kristof-mattei/wsdd-rs/commit/d187184277fadc66b6c7027624ecb9340c1e2fd9))
- Aspiring comments by [Kristof Mattei](https://github.com/kristof-mattei) ([`791bbed`](https://github.com/kristof-mattei/wsdd-rs/commit/791bbedad194c189fb9e35389f1c265c94df29da))
- ToUpper() by [Kristof Mattei](https://github.com/kristof-mattei) ([`81ba43c`](https://github.com/kristof-mattei/wsdd-rs/commit/81ba43cd7ba41aad25165e5e2232dad00476b3a7))
- Added skip-tags to prevent it from pushing tags by [Kristof Mattei](https://github.com/kristof-mattei) ([`3806f32`](https://github.com/kristof-mattei/wsdd-rs/commit/3806f32e8b0e56462a525744feb93954a15e562e))
- Dry run still verifies push permissions by [Kristof Mattei](https://github.com/kristof-mattei) ([`57b2cde`](https://github.com/kristof-mattei/wsdd-rs/commit/57b2cde87e49ce10c0e9b9b082eb0174409a2b0f))
- Even dry-run wants a token by [Kristof Mattei](https://github.com/kristof-mattei) ([`a1349fc`](https://github.com/kristof-mattei/wsdd-rs/commit/a1349fc215d87c4f5220496ae841c56776c9067f))
- Handle script dependency by [Kristof Mattei](https://github.com/kristof-mattei) ([`54be1b9`](https://github.com/kristof-mattei/wsdd-rs/commit/54be1b982120c880256a061895f15784d11752d9))
- Corrected library usage by [Kristof Mattei](https://github.com/kristof-mattei) ([`ed8e289`](https://github.com/kristof-mattei/wsdd-rs/commit/ed8e289589a490b61dc229021fc860d1d52fbb89))
- Forgot .rest by [Kristof Mattei](https://github.com/kristof-mattei) ([`2cb78e7`](https://github.com/kristof-mattei/wsdd-rs/commit/2cb78e791ee76ef95925e61a4f7988fc427bdde2))
- Variable correction by [Kristof Mattei](https://github.com/kristof-mattei) ([`7e0baaa`](https://github.com/kristof-mattei/wsdd-rs/commit/7e0baaa911c814c430ee69d43edfe3433c189aec))
- Create reports directory, otherwise tool complains by [Kristof Mattei](https://github.com/kristof-mattei) ([`15ef2e8`](https://github.com/kristof-mattei/wsdd-rs/commit/15ef2e83b9aff72e8986656d457e9439c2d1b7ba))
- Capture the rest, not the value called 'rest' by [Kristof Mattei](https://github.com/kristof-mattei) ([`222ef7c`](https://github.com/kristof-mattei/wsdd-rs/commit/222ef7c6edd6c3011d8d70cb0af0ae6319899842))
- Renamed for clarity by [Kristof Mattei](https://github.com/kristof-mattei) ([`319817f`](https://github.com/kristof-mattei/wsdd-rs/commit/319817fac4290114976eab8c87102278c8b87440))
- Locked node version by [Kristof Mattei](https://github.com/kristof-mattei) ([`5a7acea`](https://github.com/kristof-mattei/wsdd-rs/commit/5a7aceafe7488f93450bbeb494f400e5ef60193f))
- Reran npm install with npm 8 to update package-lock by [Kristof Mattei](https://github.com/kristof-mattei) ([`2f51f25`](https://github.com/kristof-mattei/wsdd-rs/commit/2f51f25cf9aec79943511b87b12d57e40224b6c3))
- Added npm to dependabot by [Kristof Mattei](https://github.com/kristof-mattei) ([`f99a1cb`](https://github.com/kristof-mattei/wsdd-rs/commit/f99a1cbce03151e38279c081b2becd4478a5f87b))
- A change in build scripts should cause a full rebuild by [Kristof Mattei](https://github.com/kristof-mattei) ([`4e3da47`](https://github.com/kristof-mattei/wsdd-rs/commit/4e3da4743be7b4043d46cd10c2f9a05c60c4fc1b))
- Use environment variable to get cargo location by [Kristof Mattei](https://github.com/kristof-mattei) ([`c57b6db`](https://github.com/kristof-mattei/wsdd-rs/commit/c57b6dbcf20fabf1cbbc3cb946e656855acf992d))
- Corrected environment variable by [Kristof Mattei](https://github.com/kristof-mattei) ([`40527e4`](https://github.com/kristof-mattei/wsdd-rs/commit/40527e48765c4a99008d3207173de249c1de0b81))
- Updated cargo cache to use tilde again by [Kristof Mattei](https://github.com/kristof-mattei) ([`e650509`](https://github.com/kristof-mattei/wsdd-rs/commit/e650509c93198c1ca654b7ad46bf0f672b6f101a))
- See if we can cache the whole .cargo directory by [Kristof Mattei](https://github.com/kristof-mattei) ([`54d824f`](https://github.com/kristof-mattei/wsdd-rs/commit/54d824f82fd2e12457feaeb08ed259d15960f33f))
- Updated concurrency key by [Kristof Mattei](https://github.com/kristof-mattei) ([`eda182b`](https://github.com/kristof-mattei/wsdd-rs/commit/eda182b9fd074b2f515ad546d2ac15ef450c9141))
- Leverage setup-node's ability to read from .nvmrc by [Kristof Mattei](https://github.com/kristof-mattei) ([`f78dc4c`](https://github.com/kristof-mattei/wsdd-rs/commit/f78dc4ce7a4008e34e43a367be283327926f8581))
- Added missing data by [Kristof Mattei](https://github.com/kristof-mattei) ([`230c651`](https://github.com/kristof-mattei/wsdd-rs/commit/230c651afffa59e575e6d231d3334314df9179f3))
- Alltargets for tarpaulin by [Kristof Mattei](https://github.com/kristof-mattei) ([`3ba7006`](https://github.com/kristof-mattei/wsdd-rs/commit/3ba7006cd3bf3d027a0485aced51810837f41333))
- Install tarpaulin from source by [Kristof Mattei](https://github.com/kristof-mattei) ([`9f1966c`](https://github.com/kristof-mattei/wsdd-rs/commit/9f1966ce22f42e508d223a35ee4b651768fc2786))
- Synced tool invocation parameters by [Kristof Mattei](https://github.com/kristof-mattei) ([`8417c23`](https://github.com/kristof-mattei/wsdd-rs/commit/8417c23b540cd56be8123b85a0796b12ada21740))
- Bumped rust version by [Kristof Mattei](https://github.com/kristof-mattei) ([`c84b022`](https://github.com/kristof-mattei/wsdd-rs/commit/c84b02218ea3256f0138944b6939860a48236d7f))
- Added rust-toolchain, symlinked to rust-toolchain.toml by [Kristof Mattei](https://github.com/kristof-mattei) ([`cac0b9a`](https://github.com/kristof-mattei/wsdd-rs/commit/cac0b9aac7d25396a442e45dc3279ad9dd183eee))
- Getting toolchain file to work by [Kristof Mattei](https://github.com/kristof-mattei) ([`15ae1ab`](https://github.com/kristof-mattei/wsdd-rs/commit/15ae1abfbcc6472cd29039c4ef13c720966b5520))
- Try with profile and toolchain specified here by [Kristof Mattei](https://github.com/kristof-mattei) ([`05991b7`](https://github.com/kristof-mattei/wsdd-rs/commit/05991b716bed23ab70dfc1c6d8cdbfc83489e408))
- Infer components from rust-toolchain.toml by [Kristof Mattei](https://github.com/kristof-mattei) ([`e8aa97d`](https://github.com/kristof-mattei/wsdd-rs/commit/e8aa97da616b81fc8fbdfff829f6b820cac90513))
- Corrected build dependencies, all-done work be a success if docker-build failed by [Kristof Mattei](https://github.com/kristof-mattei) ([`ee3789d`](https://github.com/kristof-mattei/wsdd-rs/commit/ee3789db3225903b09255799f34df000d4b79462))
- The world is ok by [Kristof Mattei](https://github.com/kristof-mattei) ([`b9c1196`](https://github.com/kristof-mattei/wsdd-rs/commit/b9c119625d8f140e0e249ff5fcdafa55db969c0b))
- Fixed wrong needs name by [Kristof Mattei](https://github.com/kristof-mattei) ([`977e159`](https://github.com/kristof-mattei/wsdd-rs/commit/977e1592730e0ac018d1d6e1c7dfcc3a41ff4bfb))
- Set up toolchain manually by [Kristof Mattei](https://github.com/kristof-mattei) ([`f5f92d6`](https://github.com/kristof-mattei/wsdd-rs/commit/f5f92d6794df30cf70f7ad9963cd00c2367f1591))
- -y to accept defaults by [Kristof Mattei](https://github.com/kristof-mattei) ([`9280bfc`](https://github.com/kristof-mattei/wsdd-rs/commit/9280bfc01863ebac2baa024c28a447e2cc52098d))
- Don't fail tarpaulin when a test fails by [Kristof Mattei](https://github.com/kristof-mattei) ([`b065efa`](https://github.com/kristof-mattei/wsdd-rs/commit/b065efadf1e005dcc2c4c4ed8a7ddc74627bcf1b))
- Rebuild when NPM packages change by [Kristof Mattei](https://github.com/kristof-mattei) ([`43b4a7f`](https://github.com/kristof-mattei/wsdd-rs/commit/43b4a7fcce073b3ab19ea9d44d2cc8a3189dc285))
- Add commit linting by [Kristof Mattei](https://github.com/kristof-mattei) ([`141820a`](https://github.com/kristof-mattei/wsdd-rs/commit/141820aabf5b6a5823bb6c1080304797884187c5))
- Npm cleanup by [Kristof Mattei](https://github.com/kristof-mattei) ([`12b30b3`](https://github.com/kristof-mattei/wsdd-rs/commit/12b30b3877504b61ec1157e9fc3350ad1f219830))
- Reduced complexity tied to semantic release because cog doesn't need it by [Kristof Mattei](https://github.com/kristof-mattei) ([`21ed988`](https://github.com/kristof-mattei/wsdd-rs/commit/21ed98844785b0addf90a083e624e26aa92e08d8))
- Set git user and email so that cog bump works by [Kristof Mattei](https://github.com/kristof-mattei) ([`01efb04`](https://github.com/kristof-mattei/wsdd-rs/commit/01efb04af74d945bd368152b9281f4ab2d551209))
- Set the right variable by [Kristof Mattei](https://github.com/kristof-mattei) ([`18978f8`](https://github.com/kristof-mattei/wsdd-rs/commit/18978f8e875aec0a31553f3ab5dd6d6d998b44f8))
- Ensure we're logged in to use the registry cache by [Kristof Mattei](https://github.com/kristof-mattei) ([`994a73c`](https://github.com/kristof-mattei/wsdd-rs/commit/994a73c7c3d49280a7f5b7f6110859bafb7ba1c2))
- Reordered cache restore and toolchain setup by [Kristof Mattei](https://github.com/kristof-mattei) ([`5f08e37`](https://github.com/kristof-mattei/wsdd-rs/commit/5f08e374bcb75cc7d1eccd519884f069d05ce758))
- Try coveralls by [Kristof Mattei](https://github.com/kristof-mattei) ([`2e06476`](https://github.com/kristof-mattei/wsdd-rs/commit/2e06476d20cb459d068c9b6daf1f4e2725559835))
- Try coveralls by [Kristof Mattei](https://github.com/kristof-mattei) ([`d7196c5`](https://github.com/kristof-mattei/wsdd-rs/commit/d7196c57c7fa793db927c58dadf8cf6c28bd7a67))
- Renamed step name by [Kristof Mattei](https://github.com/kristof-mattei) ([`a7044ff`](https://github.com/kristof-mattei/wsdd-rs/commit/a7044ff77cf15d48660acb46621237e2aad81c82))
- Remove cache exclusion by [Kristof Mattei](https://github.com/kristof-mattei) ([`baee94e`](https://github.com/kristof-mattei/wsdd-rs/commit/baee94e4f6a90a8696c1e62b43c3d187083ab477))
- Use built-in rustup by [Kristof Mattei](https://github.com/kristof-mattei) ([`1b2d13b`](https://github.com/kristof-mattei/wsdd-rs/commit/1b2d13b9889b833b3616e825e49714bdfcde2cc8))
- Removed unneeded linting file by [Kristof Mattei](https://github.com/kristof-mattei) ([`7a6b3ed`](https://github.com/kristof-mattei/wsdd-rs/commit/7a6b3ed5d44dad4c4eb1360a73016200e4b10834))
- Merged configuration into 1 by [Kristof Mattei](https://github.com/kristof-mattei) ([`db6004a`](https://github.com/kristof-mattei/wsdd-rs/commit/db6004ac753af69521dbb529916b5c9f0fdc293e))
- Updated to 2021 edition by [Kristof Mattei](https://github.com/kristof-mattei) ([`cee0bd0`](https://github.com/kristof-mattei/wsdd-rs/commit/cee0bd0a17664f00947cc0d4bfe56fc178bcf9fe))
- Restored packages configuration by [Kristof Mattei](https://github.com/kristof-mattei) ([`506eac8`](https://github.com/kristof-mattei/wsdd-rs/commit/506eac86ff59359bf45758ca4182eeea3069fdbf))
- Missing package by [Kristof Mattei](https://github.com/kristof-mattei) ([`a20bc10`](https://github.com/kristof-mattei/wsdd-rs/commit/a20bc107500b531f2e1b23d45ab86063ab125225))
- Lock down sha256 of docker images by [Kristof Mattei](https://github.com/kristof-mattei) ([`659aadd`](https://github.com/kristof-mattei/wsdd-rs/commit/659aadd292af52bade19aeebc00747c8ee3c808d))
- Grcov intstead of tarpaulin by [Kristof Mattei](https://github.com/kristof-mattei) ([`d8f1fe1`](https://github.com/kristof-mattei/wsdd-rs/commit/d8f1fe173d6fe3efaa5aa2bb77ae0d988296c51b))
- Filename was wrong + comment update + rust-version bump by [Kristof Mattei](https://github.com/kristof-mattei) ([`4371418`](https://github.com/kristof-mattei/wsdd-rs/commit/4371418d7fd70cd8faaee6d77b98c932905339b5))
- Corrected title by [Kristof Mattei](https://github.com/kristof-mattei) ([`b3b0cb6`](https://github.com/kristof-mattei/wsdd-rs/commit/b3b0cb62e4b96f95daef20bc0d1ec6143e5d2e97))
- Merge steps for testbased coverage by [Kristof Mattei](https://github.com/kristof-mattei) ([`a7b74e1`](https://github.com/kristof-mattei/wsdd-rs/commit/a7b74e1637ac50f4165507f491278386cb986244))
- Install llvm tools by [Kristof Mattei](https://github.com/kristof-mattei) ([`3d5b63b`](https://github.com/kristof-mattei/wsdd-rs/commit/3d5b63b77c7c0b431c4f547c7b429a5266703637))
- Typo in env variable by [Kristof Mattei](https://github.com/kristof-mattei) ([`d4e47fa`](https://github.com/kristof-mattei/wsdd-rs/commit/d4e47faa41b598137d3e60418a7f4d9d8f8a0921))
- Code climate test reporter by [Kristof Mattei](https://github.com/kristof-mattei) ([`9c58b72`](https://github.com/kristof-mattei/wsdd-rs/commit/9c58b72f8b04698b8ef901e4e19ae642f3c99e8e))
- Use correct subcommand by [Kristof Mattei](https://github.com/kristof-mattei) ([`96fa7aa`](https://github.com/kristof-mattei/wsdd-rs/commit/96fa7aa0d712a2d8feb188ad28587b5f0e697de1))
- Remove dependency on build to run on main by [Kristof Mattei](https://github.com/kristof-mattei) ([`0a6b0c6`](https://github.com/kristof-mattei/wsdd-rs/commit/0a6b0c66405b44a17ba512cb8f56f64ee4420c9f))
- Tag -> sha by [Kristof Mattei](https://github.com/kristof-mattei) ([`7be092d`](https://github.com/kristof-mattei/wsdd-rs/commit/7be092dfdf25244113b8695cf94e7edae3a4ec23))
- Filter out lcov by [Kristof Mattei](https://github.com/kristof-mattei) ([`60e9e4e`](https://github.com/kristof-mattei/wsdd-rs/commit/60e9e4eb97e40080a4c4ec563c27675404e370a9))
- Also keep tests by [Kristof Mattei](https://github.com/kristof-mattei) ([`a746b08`](https://github.com/kristof-mattei/wsdd-rs/commit/a746b08a460aafa5b984303dc4527ef0046dcbe8))
- Add linebreak by [Kristof Mattei](https://github.com/kristof-mattei) ([`4712a1f`](https://github.com/kristof-mattei/wsdd-rs/commit/4712a1f6df2e3005b70e49cc4d6a097d0645a455))
- Set code climate filter by [Kristof Mattei](https://github.com/kristof-mattei) ([`e171505`](https://github.com/kristof-mattei/wsdd-rs/commit/e17150556571145f9295d3f6ed46eb372485b262))
- No need to bring in action just for this by [Kristof Mattei](https://github.com/kristof-mattei) ([`faa92dc`](https://github.com/kristof-mattei/wsdd-rs/commit/faa92dc31731b248339b30e9c2c583164f37afce))
- Removed spaces by [Kristof Mattei](https://github.com/kristof-mattei) ([`15a0f18`](https://github.com/kristof-mattei/wsdd-rs/commit/15a0f18752a64ce109f269bd8eb362334982b327))
- Auto dependabot merge by [Kristof Mattei](https://github.com/kristof-mattei) ([`cdc772a`](https://github.com/kristof-mattei/wsdd-rs/commit/cdc772a475f030e5135f22ced30af4a74129b8b2))
- Ignore merge commit linting by [Kristof Mattei](https://github.com/kristof-mattei) ([`314180a`](https://github.com/kristof-mattei/wsdd-rs/commit/314180a6a826335dfab4d4425fc29b474871ab33))
- Instrument coverage is stable! by [Kristof Mattei](https://github.com/kristof-mattei) ([`cd2a8e6`](https://github.com/kristof-mattei/wsdd-rs/commit/cd2a8e618131056b33df7711cac1da6d7e267e9c))
- Switch to auto config by [Kristof Mattei](https://github.com/kristof-mattei) ([`71ec2d9`](https://github.com/kristof-mattei/wsdd-rs/commit/71ec2d96c2778dc3c8c9359840b7c43f18323f44))
- Remove fixes by [Kristof Mattei](https://github.com/kristof-mattei) ([`e90953e`](https://github.com/kristof-mattei/wsdd-rs/commit/e90953e4eba7037818de69e8067faa244f6259a0))
- Add user by [Kristof Mattei](https://github.com/kristof-mattei) ([`4e414de`](https://github.com/kristof-mattei/wsdd-rs/commit/4e414de196055df363eb355b100ba5d6e7cb4a06))
- Set the right user by [Kristof Mattei](https://github.com/kristof-mattei) ([`c82af71`](https://github.com/kristof-mattei/wsdd-rs/commit/c82af712a81c84e773764916c281274377d150e0))
- Set permissions by [Kristof Mattei](https://github.com/kristof-mattei) ([`d3c9dcf`](https://github.com/kristof-mattei/wsdd-rs/commit/d3c9dcfea41224b596e87672338c66bf5f98f78e))
- Try centralized renovate config by [Kristof Mattei](https://github.com/kristof-mattei) ([`973829b`](https://github.com/kristof-mattei/wsdd-rs/commit/973829b723a20cdd4b5c5f9d0bf3477cc8d421e2))
- Download binstall to /tmp to avoid additional untracked files by [Kristof Mattei](https://github.com/kristof-mattei) ([`eb3d325`](https://github.com/kristof-mattei/wsdd-rs/commit/eb3d3252dabeeb48c960995a46bb13b4df71796d))
- Binstall now wants stuff with a capital by [Kristof Mattei](https://github.com/kristof-mattei) ([`4e862db`](https://github.com/kristof-mattei/wsdd-rs/commit/4e862dbb4fcd5577e2ab36ebf2ba3ceb755eb122))
- Don't copy paste by [Kristof Mattei](https://github.com/kristof-mattei) ([`d9ed65e`](https://github.com/kristof-mattei/wsdd-rs/commit/d9ed65e9c1ac8e3ffd77a33f5f0956637ee90302))
- Lowercase package fmt by [Kristof Mattei](https://github.com/kristof-mattei) ([`d464837`](https://github.com/kristof-mattei/wsdd-rs/commit/d4648375d819651c86216d8b2d3f511622f91d82))
- Fix schema by [Kristof Mattei](https://github.com/kristof-mattei) ([`2363092`](https://github.com/kristof-mattei/wsdd-rs/commit/23630924a373ca06ffed352f8574516afb7e0cda))
- Don't require reviews by [Kristof Mattei](https://github.com/kristof-mattei) ([`921c419`](https://github.com/kristof-mattei/wsdd-rs/commit/921c4193b6dd2b37af2487072117c7586bbc37c3))
- Force signed commits by [Kristof Mattei](https://github.com/kristof-mattei) ([`9c408fd`](https://github.com/kristof-mattei/wsdd-rs/commit/9c408fdef65a9dbe2599402b5654de69ed9cfbcc))
- Update rules by [Kristof Mattei](https://github.com/kristof-mattei) ([`db556a8`](https://github.com/kristof-mattei/wsdd-rs/commit/db556a800db25f534302a594a120632d709b8a2f))
- Set the correct tag by [Kristof Mattei](https://github.com/kristof-mattei) ([`273291f`](https://github.com/kristof-mattei/wsdd-rs/commit/273291fe484addf894f8ddc3c13889b140389103))
- Deny stuff, nobody reads warnings by [Kristof Mattei](https://github.com/kristof-mattei) ([`20a9980`](https://github.com/kristof-mattei/wsdd-rs/commit/20a998015fee19324cf08f8893bb260c69aff3a3))
- Semgrep from container by [Kristof Mattei](https://github.com/kristof-mattei) ([`de3c82d`](https://github.com/kristof-mattei/wsdd-rs/commit/de3c82ddb3ec7fc91b63376ab3db0dfcbd6cfd48))
- Set tag & sha256 by [Kristof Mattei](https://github.com/kristof-mattei) ([`7b6e267`](https://github.com/kristof-mattei/wsdd-rs/commit/7b6e267179f85e2615185826d42f1ac74b1cb14d))
- Group imports by [Kristof Mattei](https://github.com/kristof-mattei) ([`a561eab`](https://github.com/kristof-mattei/wsdd-rs/commit/a561eabca180fbdebe301f830f2bcd3139887134))
- Quotes by [Kristof Mattei](https://github.com/kristof-mattei) ([`91c129c`](https://github.com/kristof-mattei/wsdd-rs/commit/91c129c1d09e29453c37024514cfdda0b3407c87))
- Comment out nightly function, add match | by [Kristof Mattei](https://github.com/kristof-mattei) ([`d0c9366`](https://github.com/kristof-mattei/wsdd-rs/commit/d0c936698945e3733e598e229ba117b44557d822))
- No leading pipes by [Kristof Mattei](https://github.com/kristof-mattei) ([`1010233`](https://github.com/kristof-mattei/wsdd-rs/commit/101023383a45998b4e0ed2a1dbd86f5681f7a73f))
- Correct cocogitto again with binstall by [Kristof Mattei](https://github.com/kristof-mattei) ([`6d58aa7`](https://github.com/kristof-mattei/wsdd-rs/commit/6d58aa766b57ca79248ddfffaa2e405efda60fb2))
- Google -> probot by [Kristof Mattei](https://github.com/kristof-mattei) ([`23ac95c`](https://github.com/kristof-mattei/wsdd-rs/commit/23ac95cd6c81f0b0f32accf434f4a50d5c48e65b))
- Allow overrides by [Kristof Mattei](https://github.com/kristof-mattei) ([`33769f0`](https://github.com/kristof-mattei/wsdd-rs/commit/33769f0d2f9451e5411470dc2dfc3b278b036229))
- Add other settings by [Kristof Mattei](https://github.com/kristof-mattei) ([`f520994`](https://github.com/kristof-mattei/wsdd-rs/commit/f520994518d0f5e13e59ec7c593c76da65062b02))
- Set-output is deprecated by [Kristof Mattei](https://github.com/kristof-mattei) ([`8b69dd4`](https://github.com/kristof-mattei/wsdd-rs/commit/8b69dd437a5cec1f3dd7e256be22658338bcbb03))
- Set correct nextest config by [Kristof Mattei](https://github.com/kristof-mattei) ([`2447503`](https://github.com/kristof-mattei/wsdd-rs/commit/2447503724f960fb66a723705e52810e169ae2aa))
- Use up to date action by [Kristof Mattei](https://github.com/kristof-mattei) ([`47190c9`](https://github.com/kristof-mattei/wsdd-rs/commit/47190c9524d3029fe2a3dedc570e1b88d2f63105))
- Separate before and after cache by [Kristof Mattei](https://github.com/kristof-mattei) ([`82f9775`](https://github.com/kristof-mattei/wsdd-rs/commit/82f97756352773948e9a4572f2740831d5bf9f2c))
- Settings by [Kristof Mattei](https://github.com/kristof-mattei) ([`769ba7d`](https://github.com/kristof-mattei/wsdd-rs/commit/769ba7d6fab0e5833e503b669531a1c9018c15a6))
- Formatting by [Kristof Mattei](https://github.com/kristof-mattei) ([`a6c47ee`](https://github.com/kristof-mattei/wsdd-rs/commit/a6c47ee700414a12bb6ee60a8a3d9bcdd28b7194))
- Formatting by [Kristof Mattei](https://github.com/kristof-mattei) ([`f71fbed`](https://github.com/kristof-mattei/wsdd-rs/commit/f71fbed5f1ac288c4d25462fbcd013dcca7a9ba0))
- Snake in comments is causing parsing failures by [Kristof Mattei](https://github.com/kristof-mattei) ([`69d278d`](https://github.com/kristof-mattei/wsdd-rs/commit/69d278dee797be71e67582b6ac0275853d1f5898))
- Use cocogitto bump, and support no new version generated by [Kristof Mattei](https://github.com/kristof-mattei) ([`68a37df`](https://github.com/kristof-mattei/wsdd-rs/commit/68a37dfdadd533d41497cdfed2cdff70716df06e))
- Prevent cog throwing an error which causes script termination by [Kristof Mattei](https://github.com/kristof-mattei) ([`a0e6468`](https://github.com/kristof-mattei/wsdd-rs/commit/a0e6468e9491beccaed2ac227f9f6c93bec69bc4))
- Set latest tag by [Kristof Mattei](https://github.com/kristof-mattei) ([`1870e1d`](https://github.com/kristof-mattei/wsdd-rs/commit/1870e1da3545c8fee6f6026ba6cece373316c1c4))
- Switch to editorconfig by [Kristof Mattei](https://github.com/kristof-mattei) ([`02402b7`](https://github.com/kristof-mattei/wsdd-rs/commit/02402b75b91fc52f36a1140d67f95460670a5f11))
- Allow uninlined format args by [Kristof Mattei](https://github.com/kristof-mattei) ([`203df05`](https://github.com/kristof-mattei/wsdd-rs/commit/203df05f519b8fa8d6f0f89044320194726ed5ca))
- Add update script by [Kristof Mattei](https://github.com/kristof-mattei) ([`bb08a31`](https://github.com/kristof-mattei/wsdd-rs/commit/bb08a315ab8b2269cc5d848c821a75b1ad79e97d))
- Make clippy more annoying by [Kristof Mattei](https://github.com/kristof-mattei) ([`af9bc12`](https://github.com/kristof-mattei/wsdd-rs/commit/af9bc12597c1236c3a642570c3c4fb526f5668b1))
- Hack version (?) by [Kristof Mattei](https://github.com/kristof-mattei) ([`58ff338`](https://github.com/kristof-mattei/wsdd-rs/commit/58ff338a043dc581440936114e8e0005a00a938c))
- Remove version, doesn't work for container > image by [Kristof Mattei](https://github.com/kristof-mattei) ([`2ef1e88`](https://github.com/kristof-mattei/wsdd-rs/commit/2ef1e883d0411aeaad4d0ea9e4a925bcd73a4ac1))
- Set rangeStrategy by [Kristof Mattei](https://github.com/kristof-mattei) ([`752da2c`](https://github.com/kristof-mattei/wsdd-rs/commit/752da2c3898fddaa537083430da3d0fd31d5a5cd))
- Unset rangeStrategy, move to the renovate base config by [Kristof Mattei](https://github.com/kristof-mattei) ([`2dae343`](https://github.com/kristof-mattei/wsdd-rs/commit/2dae3431cfeda8a8ef5c6b78a69f0e32b02db894))
- Editorconfig settings for shell files by [Kristof Mattei](https://github.com/kristof-mattei) ([`72d74b7`](https://github.com/kristof-mattei/wsdd-rs/commit/72d74b755522d30b07a00202ddf6e23138a9b1cb))
- Pin clippy by [Kristof Mattei](https://github.com/kristof-mattei) ([`bd33a24`](https://github.com/kristof-mattei/wsdd-rs/commit/bd33a2469072c2430b02694ebfe406f956de3862))
- Yeet code climate by [Kristof Mattei](https://github.com/kristof-mattei) ([`0ff8087`](https://github.com/kristof-mattei/wsdd-rs/commit/0ff8087a8aca74832292d787329cb2c30d3cddb7))
- Lock down with version and digest by [Kristof Mattei](https://github.com/kristof-mattei) ([`ea6cda5`](https://github.com/kristof-mattei/wsdd-rs/commit/ea6cda5aff2e89af491654668c95edef6231898c))
- More formatting enforcement by [Kristof Mattei](https://github.com/kristof-mattei) ([`4825d45`](https://github.com/kristof-mattei/wsdd-rs/commit/4825d45eac04d98c8b20870657fb8346ef5636a3))
- Allow for building / not building docker container by [Kristof Mattei](https://github.com/kristof-mattei) ([`9a91217`](https://github.com/kristof-mattei/wsdd-rs/commit/9a91217a67620dcae3d4a9dbe5f71712c97aa03c))
- Ascii idents only to prevent idents starting with characters my keyboard can't handle by [Kristof Mattei](https://github.com/kristof-mattei) ([`0b7f646`](https://github.com/kristof-mattei/wsdd-rs/commit/0b7f6469dbd30ad44508f836277282860cad6cbd))
- Allow disable container retagging by [Kristof Mattei](https://github.com/kristof-mattei) ([`8e39b39`](https://github.com/kristof-mattei/wsdd-rs/commit/8e39b39694931df1716d2b79dafcfd7348de04f0))
- Updated cache ids by [Kristof Mattei](https://github.com/kristof-mattei) ([`75f6e51`](https://github.com/kristof-mattei/wsdd-rs/commit/75f6e51d56f491eabd2038688a4348f421eaad34))
- Comment indent by [Kristof Mattei](https://github.com/kristof-mattei) ([`aff7168`](https://github.com/kristof-mattei/wsdd-rs/commit/aff7168b45600424fed73fb582001cf55c2e2cd3))
- Don't retag when we don't build a container by [Kristof Mattei](https://github.com/kristof-mattei) ([`fe1a006`](https://github.com/kristof-mattei/wsdd-rs/commit/fe1a006c3d9e9d95f0d8cef01555d3a4c303e92a))
- Set maximum backtrace by [Kristof Mattei](https://github.com/kristof-mattei) ([`cd44fe2`](https://github.com/kristof-mattei/wsdd-rs/commit/cd44fe2ab070d930dea9b1040a5e57ec9276ed34))
- Also do RUST_BACKTRACE=full for debugging by [Kristof Mattei](https://github.com/kristof-mattei) ([`fde9619`](https://github.com/kristof-mattei/wsdd-rs/commit/fde9619668b4eb33ad41e0265c8ff5cae164001e))
- Build all with tests too by [Kristof Mattei](https://github.com/kristof-mattei) ([`2fdf062`](https://github.com/kristof-mattei/wsdd-rs/commit/2fdf062917c86c9ffebbd81b3b9bb8720aa841ef))
- Trace for all, not just the app by [Kristof Mattei](https://github.com/kristof-mattei) ([`e92d8c0`](https://github.com/kristof-mattei/wsdd-rs/commit/e92d8c04661c0a06a6932a701ba7fc4e0f731fc2))
- Default is to use color-eyre by [Kristof Mattei](https://github.com/kristof-mattei) ([`9ec7951`](https://github.com/kristof-mattei/wsdd-rs/commit/9ec795182352fc168b18cd5a9fd623b1930494f3))
- Trace for run and test by [Kristof Mattei](https://github.com/kristof-mattei) ([`57bb0f1`](https://github.com/kristof-mattei/wsdd-rs/commit/57bb0f18bcf3c360eca25ee5aeeb61ac37000d46))
- Add update-name script by [Kristof Mattei](https://github.com/kristof-mattei) ([`57e5023`](https://github.com/kristof-mattei/wsdd-rs/commit/57e502335d9e4f409054ed5ecfb7d1ad8ab1d2d9))
- Coveralls as CodeCov keeps on failing by [Kristof Mattei](https://github.com/kristof-mattei) ([`fab1710`](https://github.com/kristof-mattei/wsdd-rs/commit/fab171080b3de6c51c4bc7531699841534366f8a))
- Specify version, Renovate will pin it by [Kristof Mattei](https://github.com/kristof-mattei) ([`2a44ecb`](https://github.com/kristof-mattei/wsdd-rs/commit/2a44ecbc3cbca50f1fddaf65ec4633b762384ef1))
- Make BUILD_DOCKER_CONTAINER configurable from variables by [Kristof Mattei](https://github.com/kristof-mattei) ([`5ab39f5`](https://github.com/kristof-mattei/wsdd-rs/commit/5ab39f5f95c94aec0291d15c83e10f466fa659e4))
- Env -> vars by [Kristof Mattei](https://github.com/kristof-mattei) ([`a4ef4d5`](https://github.com/kristof-mattei/wsdd-rs/commit/a4ef4d59898bea126c2531a76799c0ba557ff2c7))
- Get application name automatically by [Kristof Mattei](https://github.com/kristof-mattei) ([`5f71149`](https://github.com/kristof-mattei/wsdd-rs/commit/5f71149c9c86a79155fe7180c8fc7e154febbca3))
- Remove unneeded newline by [Kristof Mattei](https://github.com/kristof-mattei) ([`4a3fe57`](https://github.com/kristof-mattei/wsdd-rs/commit/4a3fe575e0eb6d3a254a5041ccba662ddcbcbdcd))
- We don't use .idea config by [Kristof Mattei](https://github.com/kristof-mattei) ([`4d22e96`](https://github.com/kristof-mattei/wsdd-rs/commit/4d22e96241230cf0406dfc2cb3199b38acd2bad3))
- Better defaults by [Kristof Mattei](https://github.com/kristof-mattei) ([`0c8b4a7`](https://github.com/kristof-mattei/wsdd-rs/commit/0c8b4a74b7e969af7b5b696ba9300b0b6cd31a85))
- Consolidate clippy & rust config on top of main, all the rest causes duplication by [Kristof Mattei](https://github.com/kristof-mattei) ([`e158e41`](https://github.com/kristof-mattei/wsdd-rs/commit/e158e41a05171aadc4a36bed4f40685e9f15a8fc))
- Don't show progress by [Kristof Mattei](https://github.com/kristof-mattei) ([`2be0887`](https://github.com/kristof-mattei/wsdd-rs/commit/2be088747fc874dad816ed60d0e49dbf3390e0bb))
- Workflow_dispatch does not take a branch by [Kristof Mattei](https://github.com/kristof-mattei) ([`7cb9b28`](https://github.com/kristof-mattei/wsdd-rs/commit/7cb9b2833bc904c936e96cb57d091262d3246933))
- Fix new version by [Kristof Mattei](https://github.com/kristof-mattei) ([`ef697ab`](https://github.com/kristof-mattei/wsdd-rs/commit/ef697abfef681fa7d69f7baa93c9c76b77b3548c))
- Add placeholder for env variable by [Kristof Mattei](https://github.com/kristof-mattei) ([`4bb5340`](https://github.com/kristof-mattei/wsdd-rs/commit/4bb534066cf1c3471e352cc5c8eb80ea3af113d5))
- Move semantic-release config file as per https://github.com/semantic-release/semantic-release/releases/tag/v23.0.0 by [Kristof Mattei](https://github.com/kristof-mattei) ([`e77b9d1`](https://github.com/kristof-mattei/wsdd-rs/commit/e77b9d10a3019ff3c00f28ed49eb6cf4faeb5f1c))
- Mixed up config name order by [Kristof Mattei](https://github.com/kristof-mattei) ([`6976f89`](https://github.com/kristof-mattei/wsdd-rs/commit/6976f89fbd6f5774047fa42c1dff717e2a37e0e5))
- Simplified tags by [Kristof Mattei](https://github.com/kristof-mattei) ([`5c2e4f9`](https://github.com/kristof-mattei/wsdd-rs/commit/5c2e4f911c20a994d2c70cbb9105e1ebb156c6ae))
- Cleanup by [Kristof Mattei](https://github.com/kristof-mattei) ([`80a9dda`](https://github.com/kristof-mattei/wsdd-rs/commit/80a9dda3495b1f1142304906a9246b8f6072c0ec))
- Don't set shell, not needed in semgrep container by [Kristof Mattei](https://github.com/kristof-mattei) ([`de4ab4c`](https://github.com/kristof-mattei/wsdd-rs/commit/de4ab4c42e490e7e5a5ce2a6af342659f9ef3a49))
- Separate scan and fixup, as the scan container doesn't have bash / jq anymore by [Kristof Mattei](https://github.com/kristof-mattei) ([`4e59581`](https://github.com/kristof-mattei/wsdd-rs/commit/4e595812651951b3e762d8abe0ef7dac61ff6156))
- Only upload sarif file itself by [Kristof Mattei](https://github.com/kristof-mattei) ([`0629d45`](https://github.com/kristof-mattei/wsdd-rs/commit/0629d45d07730960d087feed26c941ee1d7fa0a6))
- Set unpack folder, not filepath by [Kristof Mattei](https://github.com/kristof-mattei) ([`3612966`](https://github.com/kristof-mattei/wsdd-rs/commit/36129662df205055eedb8fd73e62a4dbeb08e323))
- Platform name by [Kristof Mattei](https://github.com/kristof-mattei) ([`d8cf974`](https://github.com/kristof-mattei/wsdd-rs/commit/d8cf9747ae7b1c14fa7f70b1f7f612d342d1e31a))
- Filepaths were wrong by [Kristof Mattei](https://github.com/kristof-mattei) ([`6d1f131`](https://github.com/kristof-mattei/wsdd-rs/commit/6d1f131d50f29b4e9f58a3ab29cc83da7dd3c0e2))
- Use artifact v4 settings by [Kristof Mattei](https://github.com/kristof-mattei) ([`d8c091d`](https://github.com/kristof-mattei/wsdd-rs/commit/d8c091de62781eac1789ad4a11889e3fa4559414))
- Correctly build musl by [Kristof Mattei](https://github.com/kristof-mattei) ([`c712945`](https://github.com/kristof-mattei/wsdd-rs/commit/c7129451d3a7618b0304bcf78471f5fd14811bf2))
- Try something else by [Kristof Mattei](https://github.com/kristof-mattei) ([`0efe974`](https://github.com/kristof-mattei/wsdd-rs/commit/0efe9741d77cf9f7ca93f38255aa91e7dcf670af))
- Report tests to codecov for tracking by [Kristof Mattei](https://github.com/kristof-mattei) in [#100](https://github.com/kristof-mattei/wsdd-rs/pull/100) ([`cc1ccdd`](https://github.com/kristof-mattei/wsdd-rs/commit/cc1ccdd729170ab4f8fddc1660911caf587fc3ad))
- Prettier 3.4.1 by [Kristof Mattei](https://github.com/kristof-mattei) ([`c340c1a`](https://github.com/kristof-mattei/wsdd-rs/commit/c340c1ac628ca5c1db4a345df6c9dda9eff7b00d))
- Prettier 3.41.0 by [Kristof Mattei](https://github.com/kristof-mattei) ([`64aa76c`](https://github.com/kristof-mattei/wsdd-rs/commit/64aa76cc522d7ee28a38bfffee53dc789abe4c12))
- Restore needed workflows by [Kristof Mattei](https://github.com/kristof-mattei) ([`72180e8`](https://github.com/kristof-mattei/wsdd-rs/commit/72180e8239e1a85a892f7713d8986bb9ad34f55c))
- Build container from scratch by [Kristof Mattei](https://github.com/kristof-mattei) ([`250217a`](https://github.com/kristof-mattei/wsdd-rs/commit/250217a80fa10d152f21f31c6031ce45039b32ce))
- Use socket2 methods instead of manual mreq (and my order was wrong) by [Kristof Mattei](https://github.com/kristof-mattei) ([`d7fafd3`](https://github.com/kristof-mattei/wsdd-rs/commit/d7fafd3c1a7f45d427acc6ad2a16d88ac4685cb2))
- Swap mreqn parameters by [Kristof Mattei](https://github.com/kristof-mattei) ([`7f759e0`](https://github.com/kristof-mattei/wsdd-rs/commit/7f759e0e2e27f7cdc63921fb77293ae4916143af))
- Yolo by [Kristof Mattei](https://github.com/kristof-mattei) in [#377](https://github.com/kristof-mattei/wsdd-rs/pull/377) ([`3136434`](https://github.com/kristof-mattei/wsdd-rs/commit/3136434e96d2a407f62b41dfd1d94dcdea3469cc))
- Start of splitting futures by [Kristof Mattei](https://github.com/kristof-mattei) in [#379](https://github.com/kristof-mattei/wsdd-rs/pull/379) ([`8dddcec`](https://github.com/kristof-mattei/wsdd-rs/commit/8dddcec3f113d9828c29eb3670b315e77af2159b))
- Explicitely enable tracing by [Kristof Mattei](https://github.com/kristof-mattei) in [#379](https://github.com/kristof-mattei/wsdd-rs/pull/379) ([`76df54d`](https://github.com/kristof-mattei/wsdd-rs/commit/76df54dfc8e943f570469669b96f3b25dfb1a59f))
- Be polite by [Kristof Mattei](https://github.com/kristof-mattei) in [#379](https://github.com/kristof-mattei/wsdd-rs/pull/379) ([`e7faad5`](https://github.com/kristof-mattei/wsdd-rs/commit/e7faad580b99866cbbac26af31d3771c5aaa1f09))
- Work on writing better abstraction around socket sending & receiving by [Kristof Mattei](https://github.com/kristof-mattei) ([`0b34714`](https://github.com/kristof-mattei/wsdd-rs/commit/0b34714fa616a3e92eff27d7e77b7da127630597))
- Trim uuid by [Kristof Mattei](https://github.com/kristof-mattei) in [#394](https://github.com/kristof-mattei/wsdd-rs/pull/394) ([`4e46a9b`](https://github.com/kristof-mattei/wsdd-rs/commit/4e46a9b36eed734f8548822966c0299ca8055b40))
- Update reference files by [Kristof Mattei](https://github.com/kristof-mattei) in [#397](https://github.com/kristof-mattei/wsdd-rs/pull/397) ([`2ce2a78`](https://github.com/kristof-mattei/wsdd-rs/commit/2ce2a78be79f62e4288052d1e7fac09e53ae301a))
- Use typed error for header errors by [Kristof Mattei](https://github.com/kristof-mattei) in [#398](https://github.com/kristof-mattei/wsdd-rs/pull/398) ([`0344c6b`](https://github.com/kristof-mattei/wsdd-rs/commit/0344c6b834f9a5566c496cc7025901db81b47ba6))
- Fmt by [Kristof Mattei](https://github.com/kristof-mattei) in [#400](https://github.com/kristof-mattei/wsdd-rs/pull/400) ([`425629b`](https://github.com/kristof-mattei/wsdd-rs/commit/425629b08ddee4750e96724b04d4a6b364a00381))
- Split more errors by [Kristof Mattei](https://github.com/kristof-mattei) in [#401](https://github.com/kristof-mattei/wsdd-rs/pull/401) ([`a43b5c5`](https://github.com/kristof-mattei/wsdd-rs/commit/a43b5c5e88d86619995521c092f79faeddd9c3ae))
- Remove @actions/tool-cache by [Kristof Mattei](https://github.com/kristof-mattei) ([`3889143`](https://github.com/kristof-mattei/wsdd-rs/commit/3889143b5e053e5d63835407138decb395314a13))
- Also set tokio_unstable on build by [Kristof Mattei](https://github.com/kristof-mattei) in [#414](https://github.com/kristof-mattei/wsdd-rs/pull/414) ([`f8b64ea`](https://github.com/kristof-mattei/wsdd-rs/commit/f8b64eaff857d678c814194cd4e94c7b31571b9d))
- Start tracking lldb debug helper by [Kristof Mattei](https://github.com/kristof-mattei) in [#473](https://github.com/kristof-mattei/wsdd-rs/pull/473) ([`b662ffa`](https://github.com/kristof-mattei/wsdd-rs/commit/b662ffa8c38b08c5f3d276e6e58646013a051efd))
- Disable clippy 1.87.0 let_and_return by [Kristof Mattei](https://github.com/kristof-mattei) in [#504](https://github.com/kristof-mattei/wsdd-rs/pull/504) ([`9246d86`](https://github.com/kristof-mattei/wsdd-rs/commit/9246d861995c87085c04618a8619320afdbd771d))
- Add runner.arch to the cache keys by [Kristof Mattei](https://github.com/kristof-mattei) in [#504](https://github.com/kristof-mattei/wsdd-rs/pull/504) ([`64b63e2`](https://github.com/kristof-mattei/wsdd-rs/commit/64b63e2f99501f0208e54f3d1d35e19990751cec))
- Set correct cache key for the docker step by [Kristof Mattei](https://github.com/kristof-mattei) in [#504](https://github.com/kristof-mattei/wsdd-rs/pull/504) ([`bb875b8`](https://github.com/kristof-mattei/wsdd-rs/commit/bb875b8d038162d657082014a7070edb573cae92))
- Don't install binstall, cargo-edit doesn't have a package anyway by [Kristof Mattei](https://github.com/kristof-mattei) in [#504](https://github.com/kristof-mattei/wsdd-rs/pull/504) ([`377a21e`](https://github.com/kristof-mattei/wsdd-rs/commit/377a21ec73fd822d22099945fb196dcb89b75cc4))
- Remove incorrec exit by [Kristof Mattei](https://github.com/kristof-mattei) in [#512](https://github.com/kristof-mattei/wsdd-rs/pull/512) ([`3791382`](https://github.com/kristof-mattei/wsdd-rs/commit/379138240224b860cf69d1249f93cacc8c847b6e))
- Switch to prettier's mjs setup, widen limit for non-json files by [Kristof Mattei](https://github.com/kristof-mattei) in [#516](https://github.com/kristof-mattei/wsdd-rs/pull/516) ([`15954b2`](https://github.com/kristof-mattei/wsdd-rs/commit/15954b23a004049eb88cbce34cc69bd231dce81e))
- Correct dpkg-architecture architecture check by [Kristof Mattei](https://github.com/kristof-mattei) in [#520](https://github.com/kristof-mattei/wsdd-rs/pull/520) ([`83055c9`](https://github.com/kristof-mattei/wsdd-rs/commit/83055c9bba144255202d4d12658323903be69d53))
- Install with locked to prevent cargo from updating deps during cargo install by [Kristof Mattei](https://github.com/kristof-mattei) in [#537](https://github.com/kristof-mattei/wsdd-rs/pull/537) ([`bdb7e91`](https://github.com/kristof-mattei/wsdd-rs/commit/bdb7e91b3054f6ef902f1c87870118ff035638e3))
- Allow -> expect, remove unused by [Kristof Mattei](https://github.com/kristof-mattei) in [#539](https://github.com/kristof-mattei/wsdd-rs/pull/539) ([`9a9e2a3`](https://github.com/kristof-mattei/wsdd-rs/commit/9a9e2a33dd3e388da72536665c3b215e9653718b))
- Cache per arch, as these overwrite each other by [Kristof Mattei](https://github.com/kristof-mattei) in [#555](https://github.com/kristof-mattei/wsdd-rs/pull/555) ([`90bb69a`](https://github.com/kristof-mattei/wsdd-rs/commit/90bb69af3c0d082b4cea18a161b99e34d61cd5fc))
- Dir, path, I don't know anymore by [Kristof Mattei](https://github.com/kristof-mattei) in [#555](https://github.com/kristof-mattei/wsdd-rs/pull/555) ([`4bfa22d`](https://github.com/kristof-mattei/wsdd-rs/commit/4bfa22d121e114bb8fbb8435ec90735f4f30466c))
- Line continuation by [Kristof Mattei](https://github.com/kristof-mattei) in [#555](https://github.com/kristof-mattei/wsdd-rs/pull/555) ([`8239c41`](https://github.com/kristof-mattei/wsdd-rs/commit/8239c4108c487acea05461ebe09f69887a3bd597))
- Uppercase by [Kristof Mattei](https://github.com/kristof-mattei) in [#555](https://github.com/kristof-mattei/wsdd-rs/pull/555) ([`e70a0ca`](https://github.com/kristof-mattei/wsdd-rs/commit/e70a0ca8dda3bc0126f539a945a0477ab6c8c875))
- Grab pointer without intermediate reference by [Kristof Mattei](https://github.com/kristof-mattei) in [#576](https://github.com/kristof-mattei/wsdd-rs/pull/576) ([`c09a260`](https://github.com/kristof-mattei/wsdd-rs/commit/c09a260b2fecfb060400015722ed7b0e7c6b1c09))
- Remove no-deps by [Kristof Mattei](https://github.com/kristof-mattei) in [#581](https://github.com/kristof-mattei/wsdd-rs/pull/581) ([`80518c0`](https://github.com/kristof-mattei/wsdd-rs/commit/80518c0b1875c34158846e16e7de58d7b422b6e9))
- Reduce permissions by [Kristof Mattei](https://github.com/kristof-mattei) in [#591](https://github.com/kristof-mattei/wsdd-rs/pull/591) ([`54b4398`](https://github.com/kristof-mattei/wsdd-rs/commit/54b4398e66ee00c3e8f2254b9479d7ff79b29026))
- Manually build Rust for codeql as per our standard build by [Kristof Mattei](https://github.com/kristof-mattei) in [#591](https://github.com/kristof-mattei/wsdd-rs/pull/591) ([`af9390e`](https://github.com/kristof-mattei/wsdd-rs/commit/af9390ee873ba6968417c2749569cc630214ca7e))
- Build-mode `manual` is not supported for Rust by [Kristof Mattei](https://github.com/kristof-mattei) in [#591](https://github.com/kristof-mattei/wsdd-rs/pull/591) ([`7659499`](https://github.com/kristof-mattei/wsdd-rs/commit/76594994e616ebef734f5a7c275c5a19249d5d52))
- Pnpm by [Kristof Mattei](https://github.com/kristof-mattei) in [#598](https://github.com/kristof-mattei/wsdd-rs/pull/598) ([`229ffad`](https://github.com/kristof-mattei/wsdd-rs/commit/229ffad2a4bb0deb7f0c2d4fa954c84691262494))
- Ignore pnpm-lock.yaml format by [Kristof Mattei](https://github.com/kristof-mattei) in [#598](https://github.com/kristof-mattei/wsdd-rs/pull/598) ([`34ee806`](https://github.com/kristof-mattei/wsdd-rs/commit/34ee80670cf28b511be17ca61fdb52d0eb463ce4))
- Ensure cargo.lock is up to date by [Kristof Mattei](https://github.com/kristof-mattei) in [#602](https://github.com/kristof-mattei/wsdd-rs/pull/602) ([`75f241b`](https://github.com/kristof-mattei/wsdd-rs/commit/75f241bf01868d419fa383572650b891c06cacc6))
- Cargo.lock wasn't updated correctly by [Kristof Mattei](https://github.com/kristof-mattei) in [#601](https://github.com/kristof-mattei/wsdd-rs/pull/601) ([`bd0f35b`](https://github.com/kristof-mattei/wsdd-rs/commit/bd0f35b63a754ef272daf25e3756806c27f74713))
- Remove unused script by [Kristof Mattei](https://github.com/kristof-mattei) in [#603](https://github.com/kristof-mattei/wsdd-rs/pull/603) ([`f8aa057`](https://github.com/kristof-mattei/wsdd-rs/commit/f8aa05727ba3a31d557bb9287eccf147edc8827d))
- Also set style_edition by [Kristof Mattei](https://github.com/kristof-mattei) in [#603](https://github.com/kristof-mattei/wsdd-rs/pull/603) ([`172d6ab`](https://github.com/kristof-mattei/wsdd-rs/commit/172d6ab04a50b2f19415ec0b64726b6d6d773db5))
- Infer edition from Cargo.toml by [Kristof Mattei](https://github.com/kristof-mattei) in [#603](https://github.com/kristof-mattei/wsdd-rs/pull/603) ([`f1d0742`](https://github.com/kristof-mattei/wsdd-rs/commit/f1d0742fa46c850b4c983d5c6e378108bd22e942))
- Schema by [Kristof Mattei](https://github.com/kristof-mattei) in [#603](https://github.com/kristof-mattei/wsdd-rs/pull/603) ([`df22c46`](https://github.com/kristof-mattei/wsdd-rs/commit/df22c4616102dd6af00cd2f8993cf6d955467c99))
- Fix clone_on_ref_ptr violation by [Kristof Mattei](https://github.com/kristof-mattei) in [#603](https://github.com/kristof-mattei/wsdd-rs/pull/603) ([`8ffdd5e`](https://github.com/kristof-mattei/wsdd-rs/commit/8ffdd5e72f2a3df18c442212cf0120606600f8e9))
- Also ignore samply output by [Kristof Mattei](https://github.com/kristof-mattei) in [#608](https://github.com/kristof-mattei/wsdd-rs/pull/608) ([`87357c9`](https://github.com/kristof-mattei/wsdd-rs/commit/87357c9d0439fd731cb818c830898947a3735025))
- Simplify license, use MIT license instead of BSD, simplify package.json by [Kristof Mattei](https://github.com/kristof-mattei) in [#608](https://github.com/kristof-mattei/wsdd-rs/pull/608) ([`da64573`](https://github.com/kristof-mattei/wsdd-rs/commit/da64573e286744b1e812856b7d8cb8e27d600447))
- Validate toml & sh & ... formatting as part of PR process by [Kristof Mattei](https://github.com/kristof-mattei) in [#608](https://github.com/kristof-mattei/wsdd-rs/pull/608) ([`69f84c6`](https://github.com/kristof-mattei/wsdd-rs/commit/69f84c6436c864b272611f8629b1dbda46560e45))
- Ignore Cargo.lock from being formatted by [Kristof Mattei](https://github.com/kristof-mattei) in [#608](https://github.com/kristof-mattei/wsdd-rs/pull/608) ([`e721512`](https://github.com/kristof-mattei/wsdd-rs/commit/e72151217ff0eb6b92d4a15dfd11aeba8ee2687d))
- Restore package.json 2 tab width by [Kristof Mattei](https://github.com/kristof-mattei) in [#608](https://github.com/kristof-mattei/wsdd-rs/pull/608) ([`f8851e3`](https://github.com/kristof-mattei/wsdd-rs/commit/f8851e36b4f0f8795b4a945211e673f3aa8dcb55))
- Reorder by [Kristof Mattei](https://github.com/kristof-mattei) in [#608](https://github.com/kristof-mattei/wsdd-rs/pull/608) ([`d0080cd`](https://github.com/kristof-mattei/wsdd-rs/commit/d0080cde013c86eab0087d897024be4ab18df1ae))
- Remove unused env that comes in via variables by [Kristof Mattei](https://github.com/kristof-mattei) in [#609](https://github.com/kristof-mattei/wsdd-rs/pull/609) ([`adf0cd7`](https://github.com/kristof-mattei/wsdd-rs/commit/adf0cd7117034c106eac21c2384bfa282d4271b8))
- Set correct guard name by [Kristof Mattei](https://github.com/kristof-mattei) in [#609](https://github.com/kristof-mattei/wsdd-rs/pull/609) ([`3131d66`](https://github.com/kristof-mattei/wsdd-rs/commit/3131d663eac696ac0d1ed2aa522051f1218e8067))
- Cleanup unused lints by [Kristof Mattei](https://github.com/kristof-mattei) in [#618](https://github.com/kristof-mattei/wsdd-rs/pull/618) ([`5a38041`](https://github.com/kristof-mattei/wsdd-rs/commit/5a38041fe40daa98087753ea9c3a2a4cab2a842e))
- We know that sort order when iterating over hash-type isn't guaranteed by [Kristof Mattei](https://github.com/kristof-mattei) in [#618](https://github.com/kristof-mattei/wsdd-rs/pull/618) ([`82a22ac`](https://github.com/kristof-mattei/wsdd-rs/commit/82a22acb0bf4caf05e96785c69f69db94a7f07fa))
- More lints by [Kristof Mattei](https://github.com/kristof-mattei) in [#618](https://github.com/kristof-mattei/wsdd-rs/pull/618) ([`e562ace`](https://github.com/kristof-mattei/wsdd-rs/commit/e562acef7ca073c669410bb2cff39fd05446442d))
- No more openssl, properly this time by [Kristof Mattei](https://github.com/kristof-mattei) in [#618](https://github.com/kristof-mattei/wsdd-rs/pull/618) ([`7458103`](https://github.com/kristof-mattei/wsdd-rs/commit/745810307a514fe777d7088c52bf2d814bf97dbe))
- Allow cargo features selection by [Kristof Mattei](https://github.com/kristof-mattei) in [#629](https://github.com/kristof-mattei/wsdd-rs/pull/629) ([`bb52f2f`](https://github.com/kristof-mattei/wsdd-rs/commit/bb52f2fe772f0cbed2ae63ebcd109f7b10d08597))
- FeaTures by [Kristof Mattei](https://github.com/kristof-mattei) in [#629](https://github.com/kristof-mattei/wsdd-rs/pull/629) ([`6372af0`](https://github.com/kristof-mattei/wsdd-rs/commit/6372af04da9b9ce338e2ec2d12e00f3fedbb2ec5))
- Missing read permissions in test and report by [Kristof Mattei](https://github.com/kristof-mattei) in [#629](https://github.com/kristof-mattei/wsdd-rs/pull/629) ([`3f8f6a5`](https://github.com/kristof-mattei/wsdd-rs/commit/3f8f6a51b3ce1be82b2c165f75353c4e9b222ae4))
- Use gcc-13 by [Kristof Mattei](https://github.com/kristof-mattei) in [#677](https://github.com/kristof-mattei/wsdd-rs/pull/677) ([`1895649`](https://github.com/kristof-mattei/wsdd-rs/commit/1895649c670b4e5f6beed4b30eea9ef920a43bf2))
- Use gcc 14 by [Kristof Mattei](https://github.com/kristof-mattei) in [#677](https://github.com/kristof-mattei/wsdd-rs/pull/677) ([`f28a0d0`](https://github.com/kristof-mattei/wsdd-rs/commit/f28a0d067f885d0d5357f04da2a4e247e3e15dff))
- Use the github token to ensure we can download by [Kristof Mattei](https://github.com/kristof-mattei) in [#692](https://github.com/kristof-mattei/wsdd-rs/pull/692) ([`f6ecce7`](https://github.com/kristof-mattei/wsdd-rs/commit/f6ecce72871eba2bd3d8386da8afc525f803942d))
- Write the IP in hex which is SO much better by [Kristof Mattei](https://github.com/kristof-mattei) in [#695](https://github.com/kristof-mattei/wsdd-rs/pull/695) ([`d2b87ea`](https://github.com/kristof-mattei/wsdd-rs/commit/d2b87ea4ba59d297cad83c1df2e8d34c2447bc5e))
- Remove redundant clone by [Kristof Mattei](https://github.com/kristof-mattei) in [#699](https://github.com/kristof-mattei/wsdd-rs/pull/699) ([`edb62cc`](https://github.com/kristof-mattei/wsdd-rs/commit/edb62cca4f355302e9bd8892c6ea68f3d4a9b325))
- Remove debugging prettifier from codebase by [Kristof Mattei](https://github.com/kristof-mattei) in [#702](https://github.com/kristof-mattei/wsdd-rs/pull/702) ([`42eddcf`](https://github.com/kristof-mattei/wsdd-rs/commit/42eddcfb5c134e4e636eaef7d93293821938bc81))
- Resolve message doesn't contain an AppSequence by [Kristof Mattei](https://github.com/kristof-mattei) in [#703](https://github.com/kristof-mattei/wsdd-rs/pull/703) ([`2bd85f3`](https://github.com/kristof-mattei/wsdd-rs/commit/2bd85f32b29af699cc61c1973d37b0b25bafb4b9))
- Add wsd namespace for resolve message by [Kristof Mattei](https://github.com/kristof-mattei) in [#706](https://github.com/kristof-mattei/wsdd-rs/pull/706) ([`3367341`](https://github.com/kristof-mattei/wsdd-rs/commit/336734150908f3fc6f40d9c1261a9d23111456d5))
- Remove redundant clone by [Kristof Mattei](https://github.com/kristof-mattei) in [#706](https://github.com/kristof-mattei/wsdd-rs/pull/706) ([`143247c`](https://github.com/kristof-mattei/wsdd-rs/commit/143247cb6fc4db1b73567d748f1bf3c03e9229ee))
- Add probe examples by [Kristof Mattei](https://github.com/kristof-mattei) in [#725](https://github.com/kristof-mattei/wsdd-rs/pull/725) ([`bb06a1e`](https://github.com/kristof-mattei/wsdd-rs/commit/bb06a1e23493dbebe078a65358a4ebd3b3c8392c))
- Probes don't have host (`AppSequence`) headers by [Kristof Mattei](https://github.com/kristof-mattei) in [#726](https://github.com/kristof-mattei/wsdd-rs/pull/726) ([`788745f`](https://github.com/kristof-mattei/wsdd-rs/commit/788745f2c6973e75d00ff9e44a9e270ded5c897f))
- Set full version by [Kristof Mattei](https://github.com/kristof-mattei) in [#712](https://github.com/kristof-mattei/wsdd-rs/pull/712) ([`5535b81`](https://github.com/kristof-mattei/wsdd-rs/commit/5535b81f32546a474b3efcc5a96158bf47311133))
- Build multi-platform docker images by [Kristof Mattei](https://github.com/kristof-mattei) in [#712](https://github.com/kristof-mattei/wsdd-rs/pull/712) ([`5342da1`](https://github.com/kristof-mattei/wsdd-rs/commit/5342da175081a5dd495b3039e06cea73011ee475))
- Pre-cache by [Kristof Mattei](https://github.com/kristof-mattei) in [#714](https://github.com/kristof-mattei/wsdd-rs/pull/714) ([`e35eb20`](https://github.com/kristof-mattei/wsdd-rs/commit/e35eb2015728b1f7e1c210e89bacbbc18ff96c2e))
- Copilot instructions by [Kristof Mattei](https://github.com/kristof-mattei) in [#720](https://github.com/kristof-mattei/wsdd-rs/pull/720) ([`a494929`](https://github.com/kristof-mattei/wsdd-rs/commit/a4949293d72a56254fd14699807855ee539a787e))
- Fetch per arch, locked, and explicit import by [Kristof Mattei](https://github.com/kristof-mattei) in [#720](https://github.com/kristof-mattei/wsdd-rs/pull/720) ([`399084a`](https://github.com/kristof-mattei/wsdd-rs/commit/399084afecc27cbc36fe204c6804d036d4a98834))
- Src in registry should not be cached by [Kristof Mattei](https://github.com/kristof-mattei) in [#720](https://github.com/kristof-mattei/wsdd-rs/pull/720) ([`5c4d96c`](https://github.com/kristof-mattei/wsdd-rs/commit/5c4d96cd47b47d95fce5e7bdf614c73ccb193f05))
- Lock fetch by [Kristof Mattei](https://github.com/kristof-mattei) in [#720](https://github.com/kristof-mattei/wsdd-rs/pull/720) ([`d7ac9da`](https://github.com/kristof-mattei/wsdd-rs/commit/d7ac9da6eba1e8c34be075a95a107496f24f7181))
- Bring ARG together by [Kristof Mattei](https://github.com/kristof-mattei) in [#720](https://github.com/kristof-mattei/wsdd-rs/pull/720) ([`cc62162`](https://github.com/kristof-mattei/wsdd-rs/commit/cc621629fd8c447546f8bb2391bda7cf1ff7e858))
- Disable cache dependencies for docker build, the downloading of ./target takes up too much space, and we're not building anyway by [Kristof Mattei](https://github.com/kristof-mattei) in [#720](https://github.com/kristof-mattei/wsdd-rs/pull/720) ([`a6b9b6f`](https://github.com/kristof-mattei/wsdd-rs/commit/a6b9b6fd4afc687635b0c2dd4f2be81c19476344))
- Shrink what we cache by [Kristof Mattei](https://github.com/kristof-mattei) in [#720](https://github.com/kristof-mattei/wsdd-rs/pull/720) ([`a71972a`](https://github.com/kristof-mattei/wsdd-rs/commit/a71972a001a23b800efb383affc9bc0c5356da7c))
- Fmt doesn't need target by [Kristof Mattei](https://github.com/kristof-mattei) in [#720](https://github.com/kristof-mattei/wsdd-rs/pull/720) ([`0d9005c`](https://github.com/kristof-mattei/wsdd-rs/commit/0d9005c5f324e604141694007df0b24bfc2cff61))
- Download binstall based on runner arch by [Kristof Mattei](https://github.com/kristof-mattei) in [#720](https://github.com/kristof-mattei/wsdd-rs/pull/720) ([`1307db8`](https://github.com/kristof-mattei/wsdd-rs/commit/1307db8f053679f68b0ace029d056730980eedda))
- Hashbrown 0.16.0 by [Kristof Mattei](https://github.com/kristof-mattei) in [#723](https://github.com/kristof-mattei/wsdd-rs/pull/723) ([`8f3685d`](https://github.com/kristof-mattei/wsdd-rs/commit/8f3685df96d59d6245aad067307bf2bf5208fec7))
- Use timeout without casting by [Kristof Mattei](https://github.com/kristof-mattei) in [#728](https://github.com/kristof-mattei/wsdd-rs/pull/728) ([`92d41ec`](https://github.com/kristof-mattei/wsdd-rs/commit/92d41ec11ff5224fe2ebdb1ff08a62ceae5ab3e3))
- Use correct method by [Kristof Mattei](https://github.com/kristof-mattei) in [#730](https://github.com/kristof-mattei/wsdd-rs/pull/730) ([`625585a`](https://github.com/kristof-mattei/wsdd-rs/commit/625585a93bef27e244a9c535b7108721fa5cf92f))
- Client can now handle directed traffic by [Kristof Mattei](https://github.com/kristof-mattei) in [#731](https://github.com/kristof-mattei/wsdd-rs/pull/731) ([`95b1323`](https://github.com/kristof-mattei/wsdd-rs/commit/95b1323cf6f43a7b913b9a690c7d366ed7f161a4))
- Use correct method by [Kristof Mattei](https://github.com/kristof-mattei) in [#729](https://github.com/kristof-mattei/wsdd-rs/pull/729) ([`28720f0`](https://github.com/kristof-mattei/wsdd-rs/commit/28720f0c5d932ed49fd0c45d818ccf145406d5af))
- Update docs by [Kristof Mattei](https://github.com/kristof-mattei) in [#729](https://github.com/kristof-mattei/wsdd-rs/pull/729) ([`e70056c`](https://github.com/kristof-mattei/wsdd-rs/commit/e70056c82d97878bfe5ef7176768e0eab93d4b1a))
- Remove incorrect lint by [Kristof Mattei](https://github.com/kristof-mattei) in [#731](https://github.com/kristof-mattei/wsdd-rs/pull/731) ([`ea69820`](https://github.com/kristof-mattei/wsdd-rs/commit/ea6982088d0719f64bc80198a906784f05bcc6b6))
- Pass in owned arc by [Kristof Mattei](https://github.com/kristof-mattei) in [#737](https://github.com/kristof-mattei/wsdd-rs/pull/737) ([`fd00340`](https://github.com/kristof-mattei/wsdd-rs/commit/fd0034021e681379017dac8a68a63ac334dea80c))
- Pretty assertions for testing by [Kristof Mattei](https://github.com/kristof-mattei) in [#739](https://github.com/kristof-mattei/wsdd-rs/pull/739) ([`4c34e9f`](https://github.com/kristof-mattei/wsdd-rs/commit/4c34e9fc950e45c4ca4adc219ffc650409b971eb))
- Dedup by [Kristof Mattei](https://github.com/kristof-mattei) in [#741](https://github.com/kristof-mattei/wsdd-rs/pull/741) ([`4e1195a`](https://github.com/kristof-mattei/wsdd-rs/commit/4e1195a00808c91062d18c89865dd665ff80663a))
- Update test names for clarity by [Kristof Mattei](https://github.com/kristof-mattei) in [#744](https://github.com/kristof-mattei/wsdd-rs/pull/744) ([`f81aabb`](https://github.com/kristof-mattei/wsdd-rs/commit/f81aabb2d1a3d562f0d6245328c373e9eec8bd78))
- Made test work in isolation by [Kristof Mattei](https://github.com/kristof-mattei) in [#743](https://github.com/kristof-mattei/wsdd-rs/pull/743) ([`5f3c210`](https://github.com/kristof-mattei/wsdd-rs/commit/5f3c2101c418b47b7b9e9b612fdb1aece66fe816))
- We test against the used count, not the next count by [Kristof Mattei](https://github.com/kristof-mattei) in [#744](https://github.com/kristof-mattei/wsdd-rs/pull/744) ([`e3ebb3d`](https://github.com/kristof-mattei/wsdd-rs/commit/e3ebb3d90cd3603039696d3f186b4e213ff3530c))
- Rename variable for consistency & clarity by [Kristof Mattei](https://github.com/kristof-mattei) in [#746](https://github.com/kristof-mattei/wsdd-rs/pull/746) ([`b6ba495`](https://github.com/kristof-mattei/wsdd-rs/commit/b6ba495c6553fc5e93fe69048fd2f4f5d9567e5a))
- Formatting by [Kristof Mattei](https://github.com/kristof-mattei) in [#745](https://github.com/kristof-mattei/wsdd-rs/pull/745) ([`ebc65bb`](https://github.com/kristof-mattei/wsdd-rs/commit/ebc65bba5861a208efa09b3b1d0d79052d404552))
- We lost the pr-<number>-latest tag by [Kristof Mattei](https://github.com/kristof-mattei) in [#755](https://github.com/kristof-mattei/wsdd-rs/pull/755) ([`78eb251`](https://github.com/kristof-mattei/wsdd-rs/commit/78eb2517abc67f51409de808583dcacf75544dd8))
- Restore missed raw tag by [Kristof Mattei](https://github.com/kristof-mattei) in [#755](https://github.com/kristof-mattei/wsdd-rs/pull/755) ([`cc2ea20`](https://github.com/kristof-mattei/wsdd-rs/commit/cc2ea20087e8ec53794c650a0c330b23f69fb589))
- Separate cache package by [Kristof Mattei](https://github.com/kristof-mattei) in [#755](https://github.com/kristof-mattei/wsdd-rs/pull/755) ([`b14d54a`](https://github.com/kristof-mattei/wsdd-rs/commit/b14d54ac88e7ff177857235b4d0067b86aa7b202))
- Use semver version. by [Kristof Mattei](https://github.com/kristof-mattei) in [#759](https://github.com/kristof-mattei/wsdd-rs/pull/759) ([`f7fa495`](https://github.com/kristof-mattei/wsdd-rs/commit/f7fa495682e4910b99bf39850988cecd6eb6e7c2))
- Single exception, moving to location by [Kristof Mattei](https://github.com/kristof-mattei) in [#778](https://github.com/kristof-mattei/wsdd-rs/pull/778) ([`f94dc2c`](https://github.com/kristof-mattei/wsdd-rs/commit/f94dc2c5f8e813a176d72cdf5972c6d4ca8835e2))
- Remove redundant lifetimes by [Kristof Mattei](https://github.com/kristof-mattei) in [#780](https://github.com/kristof-mattei/wsdd-rs/pull/780) ([`524124d`](https://github.com/kristof-mattei/wsdd-rs/commit/524124dda233bbc56c8244a8735814241f43d2fc))
- Fmt by [Kristof Mattei](https://github.com/kristof-mattei) in [#780](https://github.com/kristof-mattei/wsdd-rs/pull/780) ([`db9d594`](https://github.com/kristof-mattei/wsdd-rs/commit/db9d594e10f84418041530a4a69c9ac66cb1a33a))
- Remove needless pass by value by [Kristof Mattei](https://github.com/kristof-mattei) in [#781](https://github.com/kristof-mattei/wsdd-rs/pull/781) ([`2f5f084`](https://github.com/kristof-mattei/wsdd-rs/commit/2f5f0840b752c3f9a3566c53164a2af2cad81ff0))
- Remove manual let else by [Kristof Mattei](https://github.com/kristof-mattei) in [#782](https://github.com/kristof-mattei/wsdd-rs/pull/782) ([`b706937`](https://github.com/kristof-mattei/wsdd-rs/commit/b7069379291c003358bef4b540f7fc2e7cdec3b6))
- Err -> error by [Kristof Mattei](https://github.com/kristof-mattei) in [#783](https://github.com/kristof-mattei/wsdd-rs/pull/783) ([`6c88583`](https://github.com/kristof-mattei/wsdd-rs/commit/6c88583a9f9f82a78a710c76f21344c6b0718395))
- Split functions into what they do (launch the task vs actual impl) by [Kristof Mattei](https://github.com/kristof-mattei) in [#784](https://github.com/kristof-mattei/wsdd-rs/pull/784) ([`e97defb`](https://github.com/kristof-mattei/wsdd-rs/commit/e97defbc6b3780ccc5baf18112345469fe6d3db5))
- Directly parse duration by [Kristof Mattei](https://github.com/kristof-mattei) in [#787](https://github.com/kristof-mattei/wsdd-rs/pull/787) ([`734f404`](https://github.com/kristof-mattei/wsdd-rs/commit/734f404625dc1de00a2fa32911109cd988232fd4))
- Directly parse duration by [Kristof Mattei](https://github.com/kristof-mattei) in [#786](https://github.com/kristof-mattei/wsdd-rs/pull/786) ([`7a9a2e4`](https://github.com/kristof-mattei/wsdd-rs/commit/7a9a2e452f739a8f606a13d53f78915da64b9073))
- Split the hostname correctly by [Kristof Mattei](https://github.com/kristof-mattei) in [#787](https://github.com/kristof-mattei/wsdd-rs/pull/787) ([`54f06e8`](https://github.com/kristof-mattei/wsdd-rs/commit/54f06e872a2005cfd76b1c57edef1fdcfc88a4fe))
- Clean up reason, spaces, newlines by [Kristof Mattei](https://github.com/kristof-mattei) in [#788](https://github.com/kristof-mattei/wsdd-rs/pull/788) ([`a6b6225`](https://github.com/kristof-mattei/wsdd-rs/commit/a6b6225519a2f277fe692a49a5594512a36babfd))
- Set sha for pnpm by [Kristof Mattei](https://github.com/kristof-mattei) in [#791](https://github.com/kristof-mattei/wsdd-rs/pull/791) ([`eb3e312`](https://github.com/kristof-mattei/wsdd-rs/commit/eb3e3126b017db2a4482f00cb5097f53cd852a1e))
- Pick up --verbose counts and convert to level by [Kristof Mattei](https://github.com/kristof-mattei) in [#793](https://github.com/kristof-mattei/wsdd-rs/pull/793) ([`f163f2b`](https://github.com/kristof-mattei/wsdd-rs/commit/f163f2b7218653a579904ab4c895be3f54c6e937))
- Use clap's --version and -V handling by [Kristof Mattei](https://github.com/kristof-mattei) in [#794](https://github.com/kristof-mattei/wsdd-rs/pull/794) ([`eb65dbe`](https://github.com/kristof-mattei/wsdd-rs/commit/eb65dbea72a4f02a76c9275337d4adc4bbb85fd5))
- Get shortlog and add to config, we don't use it yet by [Kristof Mattei](https://github.com/kristof-mattei) in [#798](https://github.com/kristof-mattei/wsdd-rs/pull/798) ([`1d579fa`](https://github.com/kristof-mattei/wsdd-rs/commit/1d579fae80f0925a960b277593b3f9a826d4e5e7))
- No need for display order by [Kristof Mattei](https://github.com/kristof-mattei) in [#796](https://github.com/kristof-mattei/wsdd-rs/pull/796) ([`0c605de`](https://github.com/kristof-mattei/wsdd-rs/commit/0c605de0d21f56b49e7e2007f495449cb0fd4a7f))
- Admin can bypass by [Kristof Mattei](https://github.com/kristof-mattei) in [#800](https://github.com/kristof-mattei/wsdd-rs/pull/800) ([`872a8bf`](https://github.com/kristof-mattei/wsdd-rs/commit/872a8bf3a220c13f61cfaed5fc72862363e033ce))
- Clippy 1.90 fixes by [Kristof Mattei](https://github.com/kristof-mattei) in [#801](https://github.com/kristof-mattei/wsdd-rs/pull/801) ([`a4cb70f`](https://github.com/kristof-mattei/wsdd-rs/commit/a4cb70f565ef84c7b0a13960f72a9da2878f2b93))
- Macro to await linux-only signals by [Kristof Mattei](https://github.com/kristof-mattei) in [#802](https://github.com/kristof-mattei/wsdd-rs/pull/802) ([`c6e68fd`](https://github.com/kristof-mattei/wsdd-rs/commit/c6e68fd3572027156861ab8a3ab61a91bd75c82e))
- Image as well because renovate is slow by [Kristof Mattei](https://github.com/kristof-mattei) in [#803](https://github.com/kristof-mattei/wsdd-rs/pull/803) ([`b2a2c2d`](https://github.com/kristof-mattei/wsdd-rs/commit/b2a2c2d675d902775baa61a96ee7c47e9ab0106c))
- Use git-cliff to get next version by [Kristof Mattei](https://github.com/kristof-mattei) in [#807](https://github.com/kristof-mattei/wsdd-rs/pull/807) ([`0be0460`](https://github.com/kristof-mattei/wsdd-rs/commit/0be04606cccbb69b08ba47233de310b0fb290469))
- Ignore .git by [Kristof Mattei](https://github.com/kristof-mattei) in [#807](https://github.com/kristof-mattei/wsdd-rs/pull/807) ([`8293ae3`](https://github.com/kristof-mattei/wsdd-rs/commit/8293ae364ac6a820b9745564ba83b206b2f969a5))
- Breaking doesn't make us go from 0->1 by default by [Kristof Mattei](https://github.com/kristof-mattei) in [#808](https://github.com/kristof-mattei/wsdd-rs/pull/808) ([`b6c3182`](https://github.com/kristof-mattei/wsdd-rs/commit/b6c3182ca96730a0d6adb3cea886d4dabc39b8d4))
- Cleanup script by [Kristof Mattei](https://github.com/kristof-mattei) in [#820](https://github.com/kristof-mattei/wsdd-rs/pull/820) ([`9b6dc8b`](https://github.com/kristof-mattei/wsdd-rs/commit/9b6dc8bf460824cb8510719e191a5d5cb03b9f93))
- Removed erroneous space, added name by [Kristof Mattei](https://github.com/kristof-mattei) in [#820](https://github.com/kristof-mattei/wsdd-rs/pull/820) ([`fbed64f`](https://github.com/kristof-mattei/wsdd-rs/commit/fbed64f4e620ab45862d7ed38b1b8cc5477662eb))
- Clean up build-cache as well, and run every day by [Kristof Mattei](https://github.com/kristof-mattei) in [#821](https://github.com/kristof-mattei/wsdd-rs/pull/821) ([`1d6a0a4`](https://github.com/kristof-mattei/wsdd-rs/commit/1d6a0a4181be25b94c08af55da3d69f4c4846e69))
- Also delete from build cache if expired (right now 30 days) by [Kristof Mattei](https://github.com/kristof-mattei) in [#822](https://github.com/kristof-mattei/wsdd-rs/pull/822) ([`70b2624`](https://github.com/kristof-mattei/wsdd-rs/commit/70b2624ed0eae2e920c0a0733faa8b4531c85557))
- Moved header printing to separate function by [Kristof Mattei](https://github.com/kristof-mattei) in [#838](https://github.com/kristof-mattei/wsdd-rs/pull/838) ([`13c994c`](https://github.com/kristof-mattei/wsdd-rs/commit/13c994c4847099324d3bd45027052a577274bea0))
- Update eror message for better reflect what goes wrong by [Kristof Mattei](https://github.com/kristof-mattei) in [#841](https://github.com/kristof-mattei/wsdd-rs/pull/841) ([`e33942d`](https://github.com/kristof-mattei/wsdd-rs/commit/e33942df5a9c9b6bb766fcbb30e95c212ad288dd))
- Rename variable for clarity by [Kristof Mattei](https://github.com/kristof-mattei) in [#841](https://github.com/kristof-mattei/wsdd-rs/pull/841) ([`2a21db9`](https://github.com/kristof-mattei/wsdd-rs/commit/2a21db9ed0d11b235a2178e98435aad7ae3f63c7))
- Continued wsd device extraction by [Kristof Mattei](https://github.com/kristof-mattei) in [#841](https://github.com/kristof-mattei/wsdd-rs/pull/841) ([`f4217f4`](https://github.com/kristof-mattei/wsdd-rs/commit/f4217f41271f11423e3dbf0fd6cde383d480baf4))
- Incorrect enum member name by [Kristof Mattei](https://github.com/kristof-mattei) in [#842](https://github.com/kristof-mattei/wsdd-rs/pull/842) ([`8337848`](https://github.com/kristof-mattei/wsdd-rs/commit/8337848e82f481eb2b15e912d59db7ffa0131f6f))
- Remove unneeded borrow by [Kristof Mattei](https://github.com/kristof-mattei) in [#842](https://github.com/kristof-mattei/wsdd-rs/pull/842) ([`c7d6ead`](https://github.com/kristof-mattei/wsdd-rs/commit/c7d6ead73185c194c251433d15479bb3bce855c2))
- Consume `read_text` from `crate::xml` by [Kristof Mattei](https://github.com/kristof-mattei) in [#842](https://github.com/kristof-mattei/wsdd-rs/pull/842) ([`0cb7fbd`](https://github.com/kristof-mattei/wsdd-rs/commit/0cb7fbdb3b9f16e5171157492e665be55b74e8a7))
- Work regardless of `trim_whitespace` or `whitespace_to_characters` by [Kristof Mattei](https://github.com/kristof-mattei) in [#842](https://github.com/kristof-mattei/wsdd-rs/pull/842) ([`03eb712`](https://github.com/kristof-mattei/wsdd-rs/commit/03eb712f3a0d33b2d6da4f6d2ded6c022771fbc7))
- Write xaddr with display, not debug by [Kristof Mattei](https://github.com/kristof-mattei) in [#848](https://github.com/kristof-mattei/wsdd-rs/pull/848) ([`0986133`](https://github.com/kristof-mattei/wsdd-rs/commit/0986133ce07341150b12490191fbaa4f79c4b403))
- Generate probe in correct namespace by [Kristof Mattei](https://github.com/kristof-mattei) in [#855](https://github.com/kristof-mattei/wsdd-rs/pull/855) ([`7f197a7`](https://github.com/kristof-mattei/wsdd-rs/commit/7f197a71e944e7d321b4ae034ce7f25dbeced810))
- Set user and chroot BEFORE alunching any tasks by [Kristof Mattei](https://github.com/kristof-mattei) in [#862](https://github.com/kristof-mattei/wsdd-rs/pull/862) ([`4ee4f01`](https://github.com/kristof-mattei/wsdd-rs/commit/4ee4f01455ae558c61c69e379031069173a7d009))
- Be explicit by [Kristof Mattei](https://github.com/kristof-mattei) in [#862](https://github.com/kristof-mattei/wsdd-rs/pull/862) ([`9c897ff`](https://github.com/kristof-mattei/wsdd-rs/commit/9c897ffb445dbb5947725d9c0534fd44ded3ad1a))
- Launch main code also as a task by [Kristof Mattei](https://github.com/kristof-mattei) in [#863](https://github.com/kristof-mattei/wsdd-rs/pull/863) ([`92c6947`](https://github.com/kristof-mattei/wsdd-rs/commit/92c6947513da4c95c3169596fe4a5d43d56802d9))
- Remove xml from dev-dependencies as we depend on it in normal deps by [Kristof Mattei](https://github.com/kristof-mattei) in [#868](https://github.com/kristof-mattei/wsdd-rs/pull/868) ([`9d69519`](https://github.com/kristof-mattei/wsdd-rs/commit/9d69519280f98c79c9f0ee149361fc3bdb3db707))
- Test probe by [Kristof Mattei](https://github.com/kristof-mattei) in [#871](https://github.com/kristof-mattei/wsdd-rs/pull/871) ([`07c5098`](https://github.com/kristof-mattei/wsdd-rs/commit/07c509837d3e7fe5098c85ea971e41859c0b282d))
- Use default by [Kristof Mattei](https://github.com/kristof-mattei) in [#872](https://github.com/kristof-mattei/wsdd-rs/pull/872) ([`2174963`](https://github.com/kristof-mattei/wsdd-rs/commit/2174963b6d12d1e1061dfc2028749c349dceafe9))
- Back to new() by [Kristof Mattei](https://github.com/kristof-mattei) in [#871](https://github.com/kristof-mattei/wsdd-rs/pull/871) ([`8439d2f`](https://github.com/kristof-mattei/wsdd-rs/commit/8439d2fc0ed863e15da2922ff779867efb9d2541))
- Goodbye old comments by [Kristof Mattei](https://github.com/kristof-mattei) in [#874](https://github.com/kristof-mattei/wsdd-rs/pull/874) ([`32f8080`](https://github.com/kristof-mattei/wsdd-rs/commit/32f8080a755b7172a232217df6612e6ad6a4c61a))
- Typo by [Kristof Mattei](https://github.com/kristof-mattei) in [#884](https://github.com/kristof-mattei/wsdd-rs/pull/884) ([`8b3fc05`](https://github.com/kristof-mattei/wsdd-rs/commit/8b3fc0502f3c7fbedf0b074df55b888d31d19038))
- Set branch name correctly by [Kristof Mattei](https://github.com/kristof-mattei) in [#884](https://github.com/kristof-mattei/wsdd-rs/pull/884) ([`eee1a49`](https://github.com/kristof-mattei/wsdd-rs/commit/eee1a492d969296a498655a26167d57a13fcf50d))
- Raw_command now includes the newline by [Kristof Mattei](https://github.com/kristof-mattei) in [#891](https://github.com/kristof-mattei/wsdd-rs/pull/891) ([`57bdceb`](https://github.com/kristof-mattei/wsdd-rs/commit/57bdceb2b0ab9b8686966d5105fa6243fe6d0648))
- Update error messages by [Kristof Mattei](https://github.com/kristof-mattei) in [#891](https://github.com/kristof-mattei/wsdd-rs/pull/891) ([`45f4ec2`](https://github.com/kristof-mattei/wsdd-rs/commit/45f4ec248c5752e45cfc471ae9565a69eab03ae9))
- Remove unneeded arc by [Kristof Mattei](https://github.com/kristof-mattei) in [#916](https://github.com/kristof-mattei/wsdd-rs/pull/916) ([`c9551a6`](https://github.com/kristof-mattei/wsdd-rs/commit/c9551a6e4e09cd212a6e0d02ae2a4618266a99bf))
- Renamed functions to be more clear by [Kristof Mattei](https://github.com/kristof-mattei) in [#919](https://github.com/kristof-mattei/wsdd-rs/pull/919) ([`96ed55f`](https://github.com/kristof-mattei/wsdd-rs/commit/96ed55f94576a51e5d276be38c40e98eea3c1e3f))
- Removed unneeded async move + await by [Kristof Mattei](https://github.com/kristof-mattei) in [#919](https://github.com/kristof-mattei/wsdd-rs/pull/919) ([`a1964cc`](https://github.com/kristof-mattei/wsdd-rs/commit/a1964cc88f7db05604611d4900312314758da11f))
- Update language to be in-line with Python version by [Kristof Mattei](https://github.com/kristof-mattei) in [#919](https://github.com/kristof-mattei/wsdd-rs/pull/919) ([`a461e79`](https://github.com/kristof-mattei/wsdd-rs/commit/a461e7970ceb3cc3051be8e7385c7bbd76c5e915))
- Renamed functions to be more clear by [Kristof Mattei](https://github.com/kristof-mattei) in [#918](https://github.com/kristof-mattei/wsdd-rs/pull/918) ([`18d7004`](https://github.com/kristof-mattei/wsdd-rs/commit/18d7004b494545594c58e994db97e4aefe400b42))
- Removed unneeded async move + await by [Kristof Mattei](https://github.com/kristof-mattei) in [#918](https://github.com/kristof-mattei/wsdd-rs/pull/918) ([`69c3346`](https://github.com/kristof-mattei/wsdd-rs/commit/69c3346729a70d70e6fdef305c533b4f52129c17))
- Update language to be in-line with Python version by [Kristof Mattei](https://github.com/kristof-mattei) in [#918](https://github.com/kristof-mattei/wsdd-rs/pull/918) ([`b80e012`](https://github.com/kristof-mattei/wsdd-rs/commit/b80e012207f65b97e445805b93fa60d320ea2d60))
- Err -> error by [Kristof Mattei](https://github.com/kristof-mattei) in [#919](https://github.com/kristof-mattei/wsdd-rs/pull/919) ([`0ea5932`](https://github.com/kristof-mattei/wsdd-rs/commit/0ea5932bcf40516ce962c0d4f708bce9ffaeb5fa))
- Made network_handler the receiver of stop and start by [Kristof Mattei](https://github.com/kristof-mattei) in [#902](https://github.com/kristof-mattei/wsdd-rs/pull/902) ([`19ceec5`](https://github.com/kristof-mattei/wsdd-rs/commit/19ceec5ac6b83a63daf0c69d10d7208e2d7a71b6))
- Relax by [Kristof Mattei](https://github.com/kristof-mattei) in [#902](https://github.com/kristof-mattei/wsdd-rs/pull/902) ([`7446123`](https://github.com/kristof-mattei/wsdd-rs/commit/74461237520807f874343663a31bc4ed69fdf8e5))
- Remove unwrap by [Kristof Mattei](https://github.com/kristof-mattei) in [#924](https://github.com/kristof-mattei/wsdd-rs/pull/924) ([`7c4f490`](https://github.com/kristof-mattei/wsdd-rs/commit/7c4f49047746a64e24b0bee207a1ccc0dbd94345))
- Rename sockets for clarity by [Kristof Mattei](https://github.com/kristof-mattei) in [#924](https://github.com/kristof-mattei/wsdd-rs/pull/924) ([`565003f`](https://github.com/kristof-mattei/wsdd-rs/commit/565003fb0ef01caac696bca05ec6f21a8d4cc7a2))
- Bind to the interface via name, not address by [Kristof Mattei](https://github.com/kristof-mattei) in [#927](https://github.com/kristof-mattei/wsdd-rs/pull/927) ([`3bba6e3`](https://github.com/kristof-mattei/wsdd-rs/commit/3bba6e341507245fbea9b0357f6216df33c1ac14))
- Comments by [Kristof Mattei](https://github.com/kristof-mattei) in [#927](https://github.com/kristof-mattei/wsdd-rs/pull/927) ([`9b96ccd`](https://github.com/kristof-mattei/wsdd-rs/commit/9b96ccdfff9de63424d4106d122b036d3b9db790))
- Ensure test works by binding on lo by [Kristof Mattei](https://github.com/kristof-mattei) in [#927](https://github.com/kristof-mattei/wsdd-rs/pull/927) ([`b4dd987`](https://github.com/kristof-mattei/wsdd-rs/commit/b4dd9876265321c5704b325a1385573160ef6f33))
- Lower python, 3.14 behaves differently wrt event loops by [Kristof Mattei](https://github.com/kristof-mattei) in [#934](https://github.com/kristof-mattei/wsdd-rs/pull/934) ([`0dd333a`](https://github.com/kristof-mattei/wsdd-rs/commit/0dd333a94879bbe675064ee583f2bcbe8af18003))
- Properly parse types & pub:Computer by [Kristof Mattei](https://github.com/kristof-mattei) in [#941](https://github.com/kristof-mattei/wsdd-rs/pull/941) ([`d146251`](https://github.com/kristof-mattei/wsdd-rs/commit/d1462510a40726b031ba441b49694776fc0e8df0))
- Added linebreak, clarified comments by [Kristof Mattei](https://github.com/kristof-mattei) in [#941](https://github.com/kristof-mattei/wsdd-rs/pull/941) ([`9fd2bf9`](https://github.com/kristof-mattei/wsdd-rs/commit/9fd2bf9fb272d4bcd576ad86428b01f9e10dc0de))
- Name<'_> is easier than &OwnedName by [Kristof Mattei](https://github.com/kristof-mattei) in [#940](https://github.com/kristof-mattei/wsdd-rs/pull/940) ([`2f4ffee`](https://github.com/kristof-mattei/wsdd-rs/commit/2f4ffee0524b1690575527b7231b1ce2fa5f4684))
- Rename types for clarity by [Kristof Mattei](https://github.com/kristof-mattei) in [#941](https://github.com/kristof-mattei/wsdd-rs/pull/941) ([`ddc6dd9`](https://github.com/kristof-mattei/wsdd-rs/commit/ddc6dd9daa063bc8491a9542b74639300e4baa66))
- Clone items, not the hashmap by [Kristof Mattei](https://github.com/kristof-mattei) in [#941](https://github.com/kristof-mattei/wsdd-rs/pull/941) ([`ad11c36`](https://github.com/kristof-mattei/wsdd-rs/commit/ad11c36cb23655af6b6516bdd26ec98d57035775))
- Allocate string and build it first, and then send it all together to minimize syscalls by [Kristof Mattei](https://github.com/kristof-mattei) in [#941](https://github.com/kristof-mattei/wsdd-rs/pull/941) ([`5c0383e`](https://github.com/kristof-mattei/wsdd-rs/commit/5c0383e94d597cd87282cd4a3f4d0dfa0fe95ce2))
- Renamed type by [Kristof Mattei](https://github.com/kristof-mattei) in [#941](https://github.com/kristof-mattei/wsdd-rs/pull/941) ([`664543d`](https://github.com/kristof-mattei/wsdd-rs/commit/664543dc5307375b5fcbc0cdcde0d64be124025e))
- Removed unneeded variable by [Kristof Mattei](https://github.com/kristof-mattei) in [#941](https://github.com/kristof-mattei/wsdd-rs/pull/941) ([`dd40f5f`](https://github.com/kristof-mattei/wsdd-rs/commit/dd40f5fac6a27b40f62850da282b47daf3c6ff15))
- Prevent alloc by [Kristof Mattei](https://github.com/kristof-mattei) in [#941](https://github.com/kristof-mattei/wsdd-rs/pull/941) ([`d760031`](https://github.com/kristof-mattei/wsdd-rs/commit/d7600317f80620c6572cefefff586f34d11f5086))
- Move appending to deeper scope for clarity by [Kristof Mattei](https://github.com/kristof-mattei) in [#941](https://github.com/kristof-mattei/wsdd-rs/pull/941) ([`8344b70`](https://github.com/kristof-mattei/wsdd-rs/commit/8344b7025c2ea69dc9439eb87e2979fbac181351))
- Move generic fn out of soap by [Kristof Mattei](https://github.com/kristof-mattei) in [#942](https://github.com/kristof-mattei/wsdd-rs/pull/942) ([`f342f3e`](https://github.com/kristof-mattei/wsdd-rs/commit/f342f3efd3e924c6205129aa8a4967a69b6c1c6b))
- Removed Cow that is never a reference, which allowed removal of a whole bunch of lifetimes by [Kristof Mattei](https://github.com/kristof-mattei) in [#943](https://github.com/kristof-mattei/wsdd-rs/pull/943) ([`898da80`](https://github.com/kristof-mattei/wsdd-rs/commit/898da807ed80a2de96f9929063dd0a3a584f73e8))
- Remove unneeded elided lifetime by [Kristof Mattei](https://github.com/kristof-mattei) in [#943](https://github.com/kristof-mattei/wsdd-rs/pull/943) ([`fc520ea`](https://github.com/kristof-mattei/wsdd-rs/commit/fc520eaee9d1325298e21533219c2febe64517db))
- Full version by [Kristof Mattei](https://github.com/kristof-mattei) in [#946](https://github.com/kristof-mattei/wsdd-rs/pull/946) ([`95902e1`](https://github.com/kristof-mattei/wsdd-rs/commit/95902e1100aca1c5fc03d4c4b73e4fb6d12d7751))
- Improve xml errors by checking depth by [Kristof Mattei](https://github.com/kristof-mattei) in [#949](https://github.com/kristof-mattei/wsdd-rs/pull/949) ([`77ce807`](https://github.com/kristof-mattei/wsdd-rs/commit/77ce807ca5077238b9443f2417a4eb195a6d8909))
- Host has no delay by [Kristof Mattei](https://github.com/kristof-mattei) in [#951](https://github.com/kristof-mattei/wsdd-rs/pull/951) ([`ead65d5`](https://github.com/kristof-mattei/wsdd-rs/commit/ead65d5dad1ae74a4366b88f2a76434f77607d60))
- Don't yell when failure of sending is due to shutting down by [Kristof Mattei](https://github.com/kristof-mattei) in [#949](https://github.com/kristof-mattei/wsdd-rs/pull/949) ([`3c9de5f`](https://github.com/kristof-mattei/wsdd-rs/commit/3c9de5f7b748fe95c71ceb7ce5344e79a6989bfc))
- Improve error message by [Kristof Mattei](https://github.com/kristof-mattei) in [#949](https://github.com/kristof-mattei/wsdd-rs/pull/949) ([`5b86b3d`](https://github.com/kristof-mattei/wsdd-rs/commit/5b86b3d96fcb6ae335baa75107353ca02fbf1910))
- Improve closing element detection by [Kristof Mattei](https://github.com/kristof-mattei) in [#949](https://github.com/kristof-mattei/wsdd-rs/pull/949) ([`e5b7dc1`](https://github.com/kristof-mattei/wsdd-rs/commit/e5b7dc1df31b38add4d75f7aa3689a74800eb663))
- Use socket2 socket instead of doing it manually by [Kristof Mattei](https://github.com/kristof-mattei) in [#949](https://github.com/kristof-mattei/wsdd-rs/pull/949) ([`88717e6`](https://github.com/kristof-mattei/wsdd-rs/commit/88717e63e5589341c21675e8fd16f03f387c9b5c))
- Move vec alloc outside of loop and reuse by [Kristof Mattei](https://github.com/kristof-mattei) in [#949](https://github.com/kristof-mattei/wsdd-rs/pull/949) ([`e60f19e`](https://github.com/kristof-mattei/wsdd-rs/commit/e60f19e146f4aa2bed02ee5c7c00c551125f58f3))
- No clue how this sneaked in by [Kristof Mattei](https://github.com/kristof-mattei) in [#949](https://github.com/kristof-mattei/wsdd-rs/pull/949) ([`b9ff7f2`](https://github.com/kristof-mattei/wsdd-rs/commit/b9ff7f2ec0d86f7770ceee6a6ca228cf4d39962d))
- Explain why address is bad by [Kristof Mattei](https://github.com/kristof-mattei) in [#949](https://github.com/kristof-mattei/wsdd-rs/pull/949) ([`af21d38`](https://github.com/kristof-mattei/wsdd-rs/commit/af21d389e7a3e64c4b61792ae6c67640410e3fc8))
- Comments by [Kristof Mattei](https://github.com/kristof-mattei) in [#949](https://github.com/kristof-mattei/wsdd-rs/pull/949) ([`8572eaf`](https://github.com/kristof-mattei/wsdd-rs/commit/8572eafca7a2851e69a02549d7a0fb539e6ed69c))
- Update variable name for clarification by [Kristof Mattei](https://github.com/kristof-mattei) in [#949](https://github.com/kristof-mattei/wsdd-rs/pull/949) ([`4085e3a`](https://github.com/kristof-mattei/wsdd-rs/commit/4085e3a80320b4ba64f3da73982da40b6e728cce))
- Remove blanket `multiple_unsafe_ops_per_block` allow by [Kristof Mattei](https://github.com/kristof-mattei) in [#956](https://github.com/kristof-mattei/wsdd-rs/pull/956) ([`3ea371b`](https://github.com/kristof-mattei/wsdd-rs/commit/3ea371becbf077caa12da178f8ad86706584af8e))
- Update comment by [Kristof Mattei](https://github.com/kristof-mattei) in [#956](https://github.com/kristof-mattei/wsdd-rs/pull/956) ([`346e9fb`](https://github.com/kristof-mattei/wsdd-rs/commit/346e9fbd16c7ce120d1b6d3f8b8537a0a2675c2e))
- Launch http before wsd host and added by [Kristof Mattei](https://github.com/kristof-mattei) in [#957](https://github.com/kristof-mattei/wsdd-rs/pull/957) ([`93b1a65`](https://github.com/kristof-mattei/wsdd-rs/commit/93b1a65e34090a443108e906598cc8222b796270))
- Remove hardcoded target by [Kristof Mattei](https://github.com/kristof-mattei) in [#957](https://github.com/kristof-mattei/wsdd-rs/pull/957) ([`fb5c6b7`](https://github.com/kristof-mattei/wsdd-rs/commit/fb5c6b76d70f0c801a88b67c900648d8dd00ee4c))
- Make http server binding failure fallable by [Kristof Mattei](https://github.com/kristof-mattei) in [#957](https://github.com/kristof-mattei/wsdd-rs/pull/957) ([`33ffe2d`](https://github.com/kristof-mattei/wsdd-rs/commit/33ffe2db52db26d8776bd6a7ab4e9bd73b847fb7))
- Use actual config values by [Kristof Mattei](https://github.com/kristof-mattei) in [#957](https://github.com/kristof-mattei/wsdd-rs/pull/957) ([`632fcfb`](https://github.com/kristof-mattei/wsdd-rs/commit/632fcfb2d191fb50e03fed45f3f515e181a47f82))
- Comments by [Kristof Mattei](https://github.com/kristof-mattei) in [#957](https://github.com/kristof-mattei/wsdd-rs/pull/957) ([`acc9025`](https://github.com/kristof-mattei/wsdd-rs/commit/acc90256ca6143c7ebf3069186a596fc56359c76))
- Log socket addr when shutting down by [Kristof Mattei](https://github.com/kristof-mattei) in [#958](https://github.com/kristof-mattei/wsdd-rs/pull/958) ([`2246ca6`](https://github.com/kristof-mattei/wsdd-rs/commit/2246ca6673f9fb34b3d66c93d42d158a4979d8eb))
- Collect ConnectInfo by [Kristof Mattei](https://github.com/kristof-mattei) in [#958](https://github.com/kristof-mattei/wsdd-rs/pull/958) ([`2d62dc3`](https://github.com/kristof-mattei/wsdd-rs/commit/2d62dc33ed7ad2eaf0d346f58c6d25bae847cbf2))
- Don't append content-type header, set it by [Kristof Mattei](https://github.com/kristof-mattei) in [#958](https://github.com/kristof-mattei/wsdd-rs/pull/958) ([`d866f20`](https://github.com/kristof-mattei/wsdd-rs/commit/d866f2012bc8ffc449b47e25e61416903801251e))
- Deref not needed by [Kristof Mattei](https://github.com/kristof-mattei) in [#958](https://github.com/kristof-mattei/wsdd-rs/pull/958) ([`f587fda`](https://github.com/kristof-mattei/wsdd-rs/commit/f587fdaa120926728ac53d540cd27fcc070c8adc))
- Update variant message by [Kristof Mattei](https://github.com/kristof-mattei) in [#964](https://github.com/kristof-mattei/wsdd-rs/pull/964) ([`038ba20`](https://github.com/kristof-mattei/wsdd-rs/commit/038ba2018651aba5bfc144ed2068b96f2a74d572))
- Updated some cargo settings by [Kristof Mattei](https://github.com/kristof-mattei) in [#967](https://github.com/kristof-mattei/wsdd-rs/pull/967) ([`f6160d4`](https://github.com/kristof-mattei/wsdd-rs/commit/f6160d4250aa054e7b78eea5bcb8d1def4928237))
- Update assert message by [Kristof Mattei](https://github.com/kristof-mattei) ([`2d7cd35`](https://github.com/kristof-mattei/wsdd-rs/commit/2d7cd358104231ae945a8c64760c7f69ba6c9d67))
- Regenerate launch.json by [Kristof Mattei](https://github.com/kristof-mattei) in [#973](https://github.com/kristof-mattei/wsdd-rs/pull/973) ([`401c374`](https://github.com/kristof-mattei/wsdd-rs/commit/401c374aacc2a2d46c65dad30537dace5f8f5849))
- String_to_string is deprecated and fails in 1.91.0 by [Kristof Mattei](https://github.com/kristof-mattei) in [#973](https://github.com/kristof-mattei/wsdd-rs/pull/973) ([`ebfba18`](https://github.com/kristof-mattei/wsdd-rs/commit/ebfba184701e819f7b0700d0e86b55c06f20c55c))
- Regenerate launch.json by [Kristof Mattei](https://github.com/kristof-mattei) in [#973](https://github.com/kristof-mattei/wsdd-rs/pull/973) ([`bf8b4b3`](https://github.com/kristof-mattei/wsdd-rs/commit/bf8b4b3d753ab0690b1670efa31370df4e837f94))
- Update build_env by [Kristof Mattei](https://github.com/kristof-mattei) in [#973](https://github.com/kristof-mattei/wsdd-rs/pull/973) ([`75149fe`](https://github.com/kristof-mattei/wsdd-rs/commit/75149fea98ba64e5679877bf4669c25ebdfac96a))
- Limit amount of concurrent builds to reduce pressure by [Kristof Mattei](https://github.com/kristof-mattei) in [#995](https://github.com/kristof-mattei/wsdd-rs/pull/995) ([`8f67f94`](https://github.com/kristof-mattei/wsdd-rs/commit/8f67f94909e191e8ba75a2d21f8d415d779ef5a5))
- Retry final docker push by [Kristof Mattei](https://github.com/kristof-mattei) in [#997](https://github.com/kristof-mattei/wsdd-rs/pull/997) ([`c49e870`](https://github.com/kristof-mattei/wsdd-rs/commit/c49e870692a536f7f261fb47ef14b1921aac16ab))
- Remove redundant buffer assignment by [Kristof Mattei](https://github.com/kristof-mattei) in [#1000](https://github.com/kristof-mattei/wsdd-rs/pull/1000) ([`fe27ebd`](https://github.com/kristof-mattei/wsdd-rs/commit/fe27ebd293d56991e24a54c4317be5013782ca47))
- Always error out when we can't send the command by [Kristof Mattei](https://github.com/kristof-mattei) in [#1003](https://github.com/kristof-mattei/wsdd-rs/pull/1003) ([`9358254`](https://github.com/kristof-mattei/wsdd-rs/commit/935825468a4603fc05bbd9257e097d2263a1b3d6))
- Clippy warning by [Kristof Mattei](https://github.com/kristof-mattei) in [#1004](https://github.com/kristof-mattei/wsdd-rs/pull/1004) ([`2d30e9e`](https://github.com/kristof-mattei/wsdd-rs/commit/2d30e9efdf0931c43fb3ea385722150835c8d688))
- Remove redundant graceful variable by [Kristof Mattei](https://github.com/kristof-mattei) in [#1004](https://github.com/kristof-mattei/wsdd-rs/pull/1004) ([`7b608b5`](https://github.com/kristof-mattei/wsdd-rs/commit/7b608b555cb52bdf7314c906d44990bb234ca5a3))
- Comment by [Kristof Mattei](https://github.com/kristof-mattei) in [#1004](https://github.com/kristof-mattei/wsdd-rs/pull/1004) ([`6d99dee`](https://github.com/kristof-mattei/wsdd-rs/commit/6d99dee906bae15032736309472f0813bf8fff3b))
- Separate more with child token by [Kristof Mattei](https://github.com/kristof-mattei) in [#1004](https://github.com/kristof-mattei/wsdd-rs/pull/1004) ([`0880b3c`](https://github.com/kristof-mattei/wsdd-rs/commit/0880b3cd5ca32994ae3ed4118aa576a3ac840170))
- Remove redundant variable, add comments by [Kristof Mattei](https://github.com/kristof-mattei) in [#1005](https://github.com/kristof-mattei/wsdd-rs/pull/1005) ([`4d3e193`](https://github.com/kristof-mattei/wsdd-rs/commit/4d3e193feccc8ede676464563846f11ea547131c))
- Separate start listener by [Kristof Mattei](https://github.com/kristof-mattei) in [#1008](https://github.com/kristof-mattei/wsdd-rs/pull/1008) ([`998a5c6`](https://github.com/kristof-mattei/wsdd-rs/commit/998a5c67cb9311e5de978dff9656f8df82d53a7e))
- More timeout defense by [Kristof Mattei](https://github.com/kristof-mattei) in [#1011](https://github.com/kristof-mattei/wsdd-rs/pull/1011) ([`06820af`](https://github.com/kristof-mattei/wsdd-rs/commit/06820afdccce9bdc8cac5aa8e1c7e6178f647f43))
- Add name to sender task by [Kristof Mattei](https://github.com/kristof-mattei) in [#1004](https://github.com/kristof-mattei/wsdd-rs/pull/1004) ([`8c0efb4`](https://github.com/kristof-mattei/wsdd-rs/commit/8c0efb414d652490d67b4daffefa7af37ca0bf33))
- Typos by [Kristof Mattei](https://github.com/kristof-mattei) in [#1004](https://github.com/kristof-mattei/wsdd-rs/pull/1004) ([`3fc10e7`](https://github.com/kristof-mattei/wsdd-rs/commit/3fc10e7656eb7d1b1cf48ad12517789236480d63))
- Use Duration instead of a u128 by [Kristof Mattei](https://github.com/kristof-mattei) in [#1013](https://github.com/kristof-mattei/wsdd-rs/pull/1013) ([`5fdaf89`](https://github.com/kristof-mattei/wsdd-rs/commit/5fdaf89dbb660d8e74e87653f87bd71f43c90382))
- Document why sockets are separate by [Kristof Mattei](https://github.com/kristof-mattei) in [#1023](https://github.com/kristof-mattei/wsdd-rs/pull/1023) ([`6231296`](https://github.com/kristof-mattei/wsdd-rs/commit/62312964ca55c4fc49a06d854ed3d51354b0b125))
- Bump packages by [Kristof Mattei](https://github.com/kristof-mattei) in [#1015](https://github.com/kristof-mattei/wsdd-rs/pull/1015) ([`acc864c`](https://github.com/kristof-mattei/wsdd-rs/commit/acc864c0faeaa76c0334408d057fab32a5950fc3))
- Simplify `add_endpoint_reference` as we know all the different cases it can be invoked by [Kristof Mattei](https://github.com/kristof-mattei) in [#1024](https://github.com/kristof-mattei/wsdd-rs/pull/1024) ([`dad215f`](https://github.com/kristof-mattei/wsdd-rs/commit/dad215f7dba5817ad2ccdb440beaccec090e0127))
- Rename to match meaning by [Kristof Mattei](https://github.com/kristof-mattei) in [#1022](https://github.com/kristof-mattei/wsdd-rs/pull/1022) ([`8c78f81`](https://github.com/kristof-mattei/wsdd-rs/commit/8c78f81aad8b65701a2cffe5224d0a58cb932580))
- Disable collapsible-if lint, it decreases legibility by [Kristof Mattei](https://github.com/kristof-mattei) in [#1028](https://github.com/kristof-mattei/wsdd-rs/pull/1028) ([`2274bcd`](https://github.com/kristof-mattei/wsdd-rs/commit/2274bcd883877479f663fe526ed3732d91ad606e))
- Move the attestation to a separate job for easier retries by [Kristof Mattei](https://github.com/kristof-mattei) in [#1028](https://github.com/kristof-mattei/wsdd-rs/pull/1028) ([`11bb234`](https://github.com/kristof-mattei/wsdd-rs/commit/11bb2345f62fcfdac4946c53581ce05e423bfdb5))
- Separate push and inspection by [Kristof Mattei](https://github.com/kristof-mattei) in [#1028](https://github.com/kristof-mattei/wsdd-rs/pull/1028) ([`91903f9`](https://github.com/kristof-mattei/wsdd-rs/commit/91903f95b8d84a6726caffef9aadbd7ba2773697))
- No attestation for building initial images by [Kristof Mattei](https://github.com/kristof-mattei) in [#1033](https://github.com/kristof-mattei/wsdd-rs/pull/1033) ([`f174a10`](https://github.com/kristof-mattei/wsdd-rs/commit/f174a10ad48b6d4ea02b685854966ffc18d08f3f))
- Correctly unroll document when no `Host` found by [Kristof Mattei](https://github.com/kristof-mattei) in [#1042](https://github.com/kristof-mattei/wsdd-rs/pull/1042) ([`7e64a33`](https://github.com/kristof-mattei/wsdd-rs/commit/7e64a3392f53b5467608651f3d4b7b51f9909866))
- Be explicit that sd_listen_fds takes an i32 by [Kristof Mattei](https://github.com/kristof-mattei) in [#1036](https://github.com/kristof-mattei/wsdd-rs/pull/1036) ([`46920d1`](https://github.com/kristof-mattei/wsdd-rs/commit/46920d1d8d36161cce36d85a7e0238f53e44f11d))
- Push image with imagetools create by [Kristof Mattei](https://github.com/kristof-mattei) in [#1051](https://github.com/kristof-mattei/wsdd-rs/pull/1051) ([`9e58649`](https://github.com/kristof-mattei/wsdd-rs/commit/9e586493dfd7fac05e70787914d50cdc43fd95a2))
- ExitCode instead of std::process::exit by [Kristof Mattei](https://github.com/kristof-mattei) in [#1036](https://github.com/kristof-mattei/wsdd-rs/pull/1036) ([`2c51b82`](https://github.com/kristof-mattei/wsdd-rs/commit/2c51b82a055b1bffe43f7d05e32a71042eadc061))
- Properly log when `listen_fds` fails by [Kristof Mattei](https://github.com/kristof-mattei) in [#1036](https://github.com/kristof-mattei/wsdd-rs/pull/1036) ([`25c8829`](https://github.com/kristof-mattei/wsdd-rs/commit/25c88299bd8f2d6efe32d4e2239bcd23116fcb35))
- Use the reflected libc name instead of the mapped name by [Kristof Mattei](https://github.com/kristof-mattei) in [#1036](https://github.com/kristof-mattei/wsdd-rs/pull/1036) ([`070572d`](https://github.com/kristof-mattei/wsdd-rs/commit/070572d6b2ba4e06d6e805da4ae80ffb6738c6b7))
- Error is as a negative errno-style message by [Kristof Mattei](https://github.com/kristof-mattei) in [#1036](https://github.com/kristof-mattei/wsdd-rs/pull/1036) ([`2cbf801`](https://github.com/kristof-mattei/wsdd-rs/commit/2cbf8017b78855c885f4bf06f47afa4c5d24a551))
- Only accept the `fd` if it's a Unix socket & TCP by [Kristof Mattei](https://github.com/kristof-mattei) in [#1036](https://github.com/kristof-mattei/wsdd-rs/pull/1036) ([`d50c452`](https://github.com/kristof-mattei/wsdd-rs/commit/d50c452c5d1bb278ba511ebc607bf234fcf1f02c))
- Untagged containers is broken, they are actually multiplatform sources, but not detected as such by [Kristof Mattei](https://github.com/kristof-mattei) in [#1058](https://github.com/kristof-mattei/wsdd-rs/pull/1058) ([`8138918`](https://github.com/kristof-mattei/wsdd-rs/commit/8138918a0acae18f6c62ff126b5ae89c482d72cf))
- Re-enable attestation by [Kristof Mattei](https://github.com/kristof-mattei) in [#1058](https://github.com/kristof-mattei/wsdd-rs/pull/1058) ([`b0bd3e1`](https://github.com/kristof-mattei/wsdd-rs/commit/b0bd3e1d07a88c229cace8f93fb7cc0f6f0ba534))
- Build container without systemd support by [Kristof Mattei](https://github.com/kristof-mattei) in [#1036](https://github.com/kristof-mattei/wsdd-rs/pull/1036) ([`26a035b`](https://github.com/kristof-mattei/wsdd-rs/commit/26a035b7bb54a2020e05f501fe66cde7f2d05874))
- Install systemd to ensure we can build by [Kristof Mattei](https://github.com/kristof-mattei) in [#1036](https://github.com/kristof-mattei/wsdd-rs/pull/1036) ([`aca4511`](https://github.com/kristof-mattei/wsdd-rs/commit/aca45115f35685f0be015edeea620ef5c9d6173f))
- Move libsystemd-dev install to separate step, update before installing by [Kristof Mattei](https://github.com/kristof-mattei) in [#1140](https://github.com/kristof-mattei/wsdd-rs/pull/1140) ([`c567e9e`](https://github.com/kristof-mattei/wsdd-rs/commit/c567e9efb58cc0dda00adf3324188487495c681f))
- On the non-happy path, avoid converting the urn to string twice by [Kristof Mattei](https://github.com/kristof-mattei) in [#1151](https://github.com/kristof-mattei/wsdd-rs/pull/1151) ([`b08fe71`](https://github.com/kristof-mattei/wsdd-rs/commit/b08fe712c05dfe340f55316e5ed643abff1b21ae))
- Don't unwrap when splitting the action, but gracefully stop by [Kristof Mattei](https://github.com/kristof-mattei) in [#1152](https://github.com/kristof-mattei/wsdd-rs/pull/1152) ([`f8a2830`](https://github.com/kristof-mattei/wsdd-rs/commit/f8a2830880bbf2df83f938a58212cbe2f8cfdad6))
- Allow scopes element, but ignore when present by [Kristof Mattei](https://github.com/kristof-mattei) in [#1153](https://github.com/kristof-mattei/wsdd-rs/pull/1153) ([`fe9e9b7`](https://github.com/kristof-mattei/wsdd-rs/commit/fe9e9b7336aac089ab8a5647ca5d25c13d3eefae))
- Parse client's address to Urn ensuring we compare the underlying Uuid, and not its textual representation by [Kristof Mattei](https://github.com/kristof-mattei) in [#1157](https://github.com/kristof-mattei/wsdd-rs/pull/1157) ([`d1ea8c4`](https://github.com/kristof-mattei/wsdd-rs/commit/d1ea8c427ffb3e3b42f989311af4460abe84f8f4))
- Allow > 1 types being probed by client by [Kristof Mattei](https://github.com/kristof-mattei) in [#1156](https://github.com/kristof-mattei/wsdd-rs/pull/1156) ([`7dc2932`](https://github.com/kristof-mattei/wsdd-rs/commit/7dc2932a5b78017831e0fab0945016007bfebc6f))
- Prevent depth from going out of bounds by [Kristof Mattei](https://github.com/kristof-mattei) in [#1164](https://github.com/kristof-mattei/wsdd-rs/pull/1164) ([`e251878`](https://github.com/kristof-mattei/wsdd-rs/commit/e251878aa537a15b1dc89aac848b67b8d3c551d6))
- Simplify read_text to only read text, anything else (child elements etc) is an error by [Kristof Mattei](https://github.com/kristof-mattei) in [#1162](https://github.com/kristof-mattei/wsdd-rs/pull/1162) ([`4e48fd5`](https://github.com/kristof-mattei/wsdd-rs/commit/4e48fd55595a87efe93280c51c4de70e25bc5787))
- Prevent from popping EndElements further than where we started by [Kristof Mattei](https://github.com/kristof-mattei) in [#1168](https://github.com/kristof-mattei/wsdd-rs/pull/1168) ([`24df7c0`](https://github.com/kristof-mattei/wsdd-rs/commit/24df7c0662420bbb7721a3f39479e37e4a6deec0))
- Error underflow reference by [Kristof Mattei](https://github.com/kristof-mattei) in [#1173](https://github.com/kristof-mattei/wsdd-rs/pull/1173) ([`8d99382`](https://github.com/kristof-mattei/wsdd-rs/commit/8d99382a42fff344c0b4e63c8a70c3c57f2d06b2))
- Prevent underflow + add test by [Kristof Mattei](https://github.com/kristof-mattei) in [#1173](https://github.com/kristof-mattei/wsdd-rs/pull/1173) ([`8b00b4a`](https://github.com/kristof-mattei/wsdd-rs/commit/8b00b4af442d4dce7673c4bf71d5c6ffad72e444))
- Check depth by [Kristof Mattei](https://github.com/kristof-mattei) in [#1177](https://github.com/kristof-mattei/wsdd-rs/pull/1177) ([`02f92e1`](https://github.com/kristof-mattei/wsdd-rs/commit/02f92e1d88aadcf22df0cf130ee96c1cb767a9ee))
- A resolve message not addressed to us is not an error by [Kristof Mattei](https://github.com/kristof-mattei) in [#1194](https://github.com/kristof-mattei/wsdd-rs/pull/1194) ([`76787d6`](https://github.com/kristof-mattei/wsdd-rs/commit/76787d63dd11588f28b29c73b2ab8d6b5f1b59f8))
- Don't error when the type is not supported, just warn by [Kristof Mattei](https://github.com/kristof-mattei) in [#1203](https://github.com/kristof-mattei/wsdd-rs/pull/1203) ([`a01dc4e`](https://github.com/kristof-mattei/wsdd-rs/commit/a01dc4ee5a8ad1a23f31b6ad83d24c67e03c5a31))
- When parsing a Probe's Types, ensure that we match against the full namespace, not the prefix by [Kristof Mattei](https://github.com/kristof-mattei) in [#1207](https://github.com/kristof-mattei/wsdd-rs/pull/1207) ([`aa9cc69`](https://github.com/kristof-mattei/wsdd-rs/commit/aa9cc69d525b7de46cde733e465a4fdd6b3dc394))
- Added comments, logs & fixed todo by [Kristof Mattei](https://github.com/kristof-mattei) in [#1220](https://github.com/kristof-mattei/wsdd-rs/pull/1220) ([`aa02734`](https://github.com/kristof-mattei/wsdd-rs/commit/aa02734aacc2988e8d0f2c7bf6f5b9af688eec5e))
- Consolidate functions by [Kristof Mattei](https://github.com/kristof-mattei) in [#1223](https://github.com/kristof-mattei/wsdd-rs/pull/1223) ([`4283fdc`](https://github.com/kristof-mattei/wsdd-rs/commit/4283fdc9f9b32fe1ad8405758214398177c836bf))
- More cleanup by [Kristof Mattei](https://github.com/kristof-mattei) in [#1226](https://github.com/kristof-mattei/wsdd-rs/pull/1226) ([`25c0d92`](https://github.com/kristof-mattei/wsdd-rs/commit/25c0d9254f0c8edaac8287782879bd48fbbc948d))
- More cleanup by [Kristof Mattei](https://github.com/kristof-mattei) in [#1227](https://github.com/kristof-mattei/wsdd-rs/pull/1227) ([`4656128`](https://github.com/kristof-mattei/wsdd-rs/commit/465612811cc7b8ac0c2068afe9027bb8306bd751))
- Less event logging for fatal errors by [Kristof Mattei](https://github.com/kristof-mattei) in [#1232](https://github.com/kristof-mattei/wsdd-rs/pull/1232) ([`f61d318`](https://github.com/kristof-mattei/wsdd-rs/commit/f61d31831dd35111cc551a4062b11062a577a43e))
- Querying the http server with the same message ID keeps on working by [Kristof Mattei](https://github.com/kristof-mattei) in [#1234](https://github.com/kristof-mattei/wsdd-rs/pull/1234) ([`7b07f20`](https://github.com/kristof-mattei/wsdd-rs/commit/7b07f2012c4adbce038651ccd4075c2656183e8e))
- Remove redundant lifetime elision by [Kristof Mattei](https://github.com/kristof-mattei) in [#1235](https://github.com/kristof-mattei/wsdd-rs/pull/1235) ([`29f5a20`](https://github.com/kristof-mattei/wsdd-rs/commit/29f5a20929c8c1365988d8865fbd6f576689f1e0))
- Use the XAddr's invariant all the way by [Kristof Mattei](https://github.com/kristof-mattei) in [#1236](https://github.com/kristof-mattei/wsdd-rs/pull/1236) ([`6609afa`](https://github.com/kristof-mattei/wsdd-rs/commit/6609afa1bebb0963dcbaafe3cea696cbf077dfdf))
- Don't use tuple, use struct by [Kristof Mattei](https://github.com/kristof-mattei) in [#1241](https://github.com/kristof-mattei/wsdd-rs/pull/1241) ([`edfec2b`](https://github.com/kristof-mattei/wsdd-rs/commit/edfec2bf9aeba02b8f3aa2e449d06df9d86cdd04))
- Explode tuple by [Kristof Mattei](https://github.com/kristof-mattei) in [#1241](https://github.com/kristof-mattei/wsdd-rs/pull/1241) ([`cdaf59f`](https://github.com/kristof-mattei/wsdd-rs/commit/cdaf59fd4fbdbbec3ef3e5b3d1d41b5d16ddfc91))
- More types by [Kristof Mattei](https://github.com/kristof-mattei) in [#1241](https://github.com/kristof-mattei/wsdd-rs/pull/1241) ([`3dd11cb`](https://github.com/kristof-mattei/wsdd-rs/commit/3dd11cbe28423ca3dcd24a5daf8d468e55a03b9d))
- Better logging by [Kristof Mattei](https://github.com/kristof-mattei) in [#1241](https://github.com/kristof-mattei/wsdd-rs/pull/1241) ([`52a45bf`](https://github.com/kristof-mattei/wsdd-rs/commit/52a45bfa08f281bd5145a1979e444d41928e3704))
- Remove variables from string by [Kristof Mattei](https://github.com/kristof-mattei) in [#1241](https://github.com/kristof-mattei/wsdd-rs/pull/1241) ([`8f7ca3c`](https://github.com/kristof-mattei/wsdd-rs/commit/8f7ca3c541a8ee864de42da86043aeca3e7564a7))
- Clients also store their own device-uri by [Kristof Mattei](https://github.com/kristof-mattei) in [#1242](https://github.com/kristof-mattei/wsdd-rs/pull/1242) ([`05c56cf`](https://github.com/kristof-mattei/wsdd-rs/commit/05c56cf5e7099d1ae9094e1f54eee46e48f1fbaf))
- Also use UnicastMessage type for the http server by [Kristof Mattei](https://github.com/kristof-mattei) in [#1243](https://github.com/kristof-mattei/wsdd-rs/pull/1243) ([`2e499bc`](https://github.com/kristof-mattei/wsdd-rs/commit/2e499bcd455ac20fee13e4877cf15d8cb24e9c1e))
- Don't constrain the Wrapper to a BufReader by [Kristof Mattei](https://github.com/kristof-mattei) in [#1250](https://github.com/kristof-mattei/wsdd-rs/pull/1250) ([`8cc0955`](https://github.com/kristof-mattei/wsdd-rs/commit/8cc0955b0c82956b68e8504388b48dd50a7b4ce9))
- Remove find_descendants, easier to just call it twice in a row by [Kristof Mattei](https://github.com/kristof-mattei) in [#1255](https://github.com/kristof-mattei/wsdd-rs/pull/1255) ([`e249414`](https://github.com/kristof-mattei/wsdd-rs/commit/e2494146035b19b6a39b31b0980a748e2a31250c))
- Ban more names by [Kristof Mattei](https://github.com/kristof-mattei) in [#1257](https://github.com/kristof-mattei/wsdd-rs/pull/1257) ([`7b3546f`](https://github.com/kristof-mattei/wsdd-rs/commit/7b3546fe8d76d630b7b7dddd55b1f889da6ab98e))
- Import all constants via `constants::`, not directly by [Kristof Mattei](https://github.com/kristof-mattei) in [#1258](https://github.com/kristof-mattei/wsdd-rs/pull/1258) ([`c7e71e3`](https://github.com/kristof-mattei/wsdd-rs/commit/c7e71e3012596094bf4a25f9b9ec39e805f85933))
- Add depth checking for header parsing by [Kristof Mattei](https://github.com/kristof-mattei) in [#1259](https://github.com/kristof-mattei/wsdd-rs/pull/1259) ([`621b7fc`](https://github.com/kristof-mattei/wsdd-rs/commit/621b7fc08c2628e282ba17f8f6bbaae7b224c83d))
- Better trailing whitespace detection by [Kristof Mattei](https://github.com/kristof-mattei) in [#1265](https://github.com/kristof-mattei/wsdd-rs/pull/1265) ([`44314e3`](https://github.com/kristof-mattei/wsdd-rs/commit/44314e394f10fc6a8f196e397b1486300e7c46f9))
- --- -> -- by [Kristof Mattei](https://github.com/kristof-mattei) in [#1265](https://github.com/kristof-mattei/wsdd-rs/pull/1265) ([`e1601e9`](https://github.com/kristof-mattei/wsdd-rs/commit/e1601e9cfb9abe118727643794e4164771e349d7))
- Split responsibilities by [Kristof Mattei](https://github.com/kristof-mattei) in [#1263](https://github.com/kristof-mattei/wsdd-rs/pull/1263) ([`4ed0ea9`](https://github.com/kristof-mattei/wsdd-rs/commit/4ed0ea9ed6de9275740ba1cefdf8f82d2cacd13c))
- Make spellcheck mandatory by [Kristof Mattei](https://github.com/kristof-mattei) in [#1266](https://github.com/kristof-mattei/wsdd-rs/pull/1266) ([`1eae461`](https://github.com/kristof-mattei/wsdd-rs/commit/1eae4611b34bcf58630fbe8457e9ebc1cee26e0f))
- More " by [Kristof Mattei](https://github.com/kristof-mattei) in [#1266](https://github.com/kristof-mattei/wsdd-rs/pull/1266) ([`e9630d4`](https://github.com/kristof-mattei/wsdd-rs/commit/e9630d4e66b7212a52ce156218ac06ca56b2f85d))
- Simplify installs by [Kristof Mattei](https://github.com/kristof-mattei) in [#1266](https://github.com/kristof-mattei/wsdd-rs/pull/1266) ([`9444a11`](https://github.com/kristof-mattei/wsdd-rs/commit/9444a1152476575d51e514c3166da394c4fd30ef))
- Update dictionary terms by [Kristof Mattei](https://github.com/kristof-mattei) in [#1267](https://github.com/kristof-mattei/wsdd-rs/pull/1267) ([`144635d`](https://github.com/kristof-mattei/wsdd-rs/commit/144635d97f4a64b58a3c8ff1443c2ed526bd5d58))
- Make spellcheck mandatory by [Kristof Mattei](https://github.com/kristof-mattei) in [#1268](https://github.com/kristof-mattei/wsdd-rs/pull/1268) ([`c88f4d1`](https://github.com/kristof-mattei/wsdd-rs/commit/c88f4d121ed0d18202dcafaa5c06b23e92d250b0))
- Clone -> to_owned for better intend by [Kristof Mattei](https://github.com/kristof-mattei) in [#1275](https://github.com/kristof-mattei/wsdd-rs/pull/1275) ([`1eadf81`](https://github.com/kristof-mattei/wsdd-rs/commit/1eadf813edcb6575d00ab63c69d29c25250cfa35))
- Use a different name than `message` as `message` is the default one from `tracing` by [Kristof Mattei](https://github.com/kristof-mattei) in [#1281](https://github.com/kristof-mattei/wsdd-rs/pull/1281) ([`867c8c1`](https://github.com/kristof-mattei/wsdd-rs/commit/867c8c1d9a72584131ea329bb9f060b43fdcb9d3))
- Whitespace by [Kristof Mattei](https://github.com/kristof-mattei) ([`5c91d67`](https://github.com/kristof-mattei/wsdd-rs/commit/5c91d671152243fea51a4aa53c5738d53a02122b))
- Depth checking shouldn't validate structure, it's done by the crate by [Kristof Mattei](https://github.com/kristof-mattei) in [#1279](https://github.com/kristof-mattei/wsdd-rs/pull/1279) ([`2db33fd`](https://github.com/kristof-mattei/wsdd-rs/commit/2db33fd3df5abb7b8cd4cdbb16ca496b5f296628))
- One less map by [Kristof Mattei](https://github.com/kristof-mattei) in [#1283](https://github.com/kristof-mattei/wsdd-rs/pull/1283) ([`360c300`](https://github.com/kristof-mattei/wsdd-rs/commit/360c300cb66e446a9117e6679a3918f674081fe9))
- Depth checking was missing in `extract_wsdp_props` by [Kristof Mattei](https://github.com/kristof-mattei) in [#1285](https://github.com/kristof-mattei/wsdd-rs/pull/1285) ([`493b395`](https://github.com/kristof-mattei/wsdd-rs/commit/493b3954713c94149aad1ce45715991bd5b012f8))
- Install ca-certificates to enable https endpoints by [Kristof Mattei](https://github.com/kristof-mattei) in [#1299](https://github.com/kristof-mattei/wsdd-rs/pull/1299) ([`7126c5a`](https://github.com/kristof-mattei/wsdd-rs/commit/7126c5a8fe19374f17255b9b770f84e0934a2961))
- Use a macro to encapsulate down-casting `size_of` by [Kristof Mattei](https://github.com/kristof-mattei) in [#1307](https://github.com/kristof-mattei/wsdd-rs/pull/1307) ([`70bbc13`](https://github.com/kristof-mattei/wsdd-rs/commit/70bbc13c0ce870e0b83f8625b2df1ff48b1020bb))
- Move function outside of macro so it auto-formats by [Kristof Mattei](https://github.com/kristof-mattei) in [#1309](https://github.com/kristof-mattei/wsdd-rs/pull/1309) ([`d09bced`](https://github.com/kristof-mattei/wsdd-rs/commit/d09bcede2a4af3a9ab40a2dd1c364f9ae2a6038c))
- Only request state for ip version we want by [Kristof Mattei](https://github.com/kristof-mattei) in [#1304](https://github.com/kristof-mattei/wsdd-rs/pull/1304) ([`18ca05a`](https://github.com/kristof-mattei/wsdd-rs/commit/18ca05a15757bc1c330c1323847dfdc688fdc6d5))
- Comments by [Kristof Mattei](https://github.com/kristof-mattei) in [#1317](https://github.com/kristof-mattei/wsdd-rs/pull/1317) ([`169b9df`](https://github.com/kristof-mattei/wsdd-rs/commit/169b9df6eb5b6000ed6a00fce7174fb09754e8d7))
- Separate macros by [Kristof Mattei](https://github.com/kristof-mattei) in [#1318](https://github.com/kristof-mattei/wsdd-rs/pull/1318) ([`aa3f899`](https://github.com/kristof-mattei/wsdd-rs/commit/aa3f8996d7b062375da1858f399418279db31805))
- Clean up moved macro by [Kristof Mattei](https://github.com/kristof-mattei) in [#1319](https://github.com/kristof-mattei/wsdd-rs/pull/1319) ([`d728246`](https://github.com/kristof-mattei/wsdd-rs/commit/d72824680aea90a9070665e449508e9fff3fb2ac))
- Always-update-name, but only log first-time by [Kristof Mattei](https://github.com/kristof-mattei) in [#1327](https://github.com/kristof-mattei/wsdd-rs/pull/1327) ([`84c8105`](https://github.com/kristof-mattei/wsdd-rs/commit/84c81051ab9ef5a816246f91dd548862335c4793))
- Add help by [Kristof Mattei](https://github.com/kristof-mattei) in [#1329](https://github.com/kristof-mattei/wsdd-rs/pull/1329) ([`7117f94`](https://github.com/kristof-mattei/wsdd-rs/commit/7117f94326df2b048677df1b3bd2a9769a028e27))
- Don't display milliseconds / nanoseconds / ... by [Kristof Mattei](https://github.com/kristof-mattei) in [#1328](https://github.com/kristof-mattei/wsdd-rs/pull/1328) ([`2d4d440`](https://github.com/kristof-mattei/wsdd-rs/commit/2d4d44020fdab3622de8311a1da3a9828358ec9e))
- Improve comment by [Kristof Mattei](https://github.com/kristof-mattei) in [#1338](https://github.com/kristof-mattei/wsdd-rs/pull/1338) ([`145e3bc`](https://github.com/kristof-mattei/wsdd-rs/commit/145e3bc889425c558e62ea1ed826539c47d26c2c))
- Shutdown extraction by [Kristof Mattei](https://github.com/kristof-mattei) in [#1349](https://github.com/kristof-mattei/wsdd-rs/pull/1349) ([`286458a`](https://github.com/kristof-mattei/wsdd-rs/commit/286458a00d6745134a9c583b4149ed2836548522))
- Exclude tests that don't work in miri by [Kristof Mattei](https://github.com/kristof-mattei) in [#1355](https://github.com/kristof-mattei/wsdd-rs/pull/1355) ([`554751f`](https://github.com/kristof-mattei/wsdd-rs/commit/554751f6a598cb82882f18d79bb42ffb8c611241))
- Change flag by [Kristof Mattei](https://github.com/kristof-mattei) in [#1361](https://github.com/kristof-mattei/wsdd-rs/pull/1361) ([`4b5c73d`](https://github.com/kristof-mattei/wsdd-rs/commit/4b5c73d3f61073f48c82f7c73ffe066ed34eca5d))
- Trace hyper-util by [Kristof Mattei](https://github.com/kristof-mattei) in [#1367](https://github.com/kristof-mattei/wsdd-rs/pull/1367) ([`2a0204a`](https://github.com/kristof-mattei/wsdd-rs/commit/2a0204a331e831027c94ab29803076abe473c236))
- Use slim by [Kristof Mattei](https://github.com/kristof-mattei) in [#1387](https://github.com/kristof-mattei/wsdd-rs/pull/1387) ([`d592167`](https://github.com/kristof-mattei/wsdd-rs/commit/d5921679e2109283e49fb99be46c0ebd21013f66))
- Clippy lint by [Kristof Mattei](https://github.com/kristof-mattei) in [#1387](https://github.com/kristof-mattei/wsdd-rs/pull/1387) ([`d2322d1`](https://github.com/kristof-mattei/wsdd-rs/commit/d2322d1567f3a3c485888c7c50a88af7f241b92d))
- Separate netlink by [Kristof Mattei](https://github.com/kristof-mattei) in [#1424](https://github.com/kristof-mattei/wsdd-rs/pull/1424) ([`83338e3`](https://github.com/kristof-mattei/wsdd-rs/commit/83338e3b9ceca7f39b3101d74733e0cf7d336697))
- Move tests by [Kristof Mattei](https://github.com/kristof-mattei) in [#1428](https://github.com/kristof-mattei/wsdd-rs/pull/1428) ([`e85f780`](https://github.com/kristof-mattei/wsdd-rs/commit/e85f780f64c8f2a40786a5e82d9d14118f02f4cc))
- Add derives to ensure no padding by [Kristof Mattei](https://github.com/kristof-mattei) in [#1429](https://github.com/kristof-mattei/wsdd-rs/pull/1429) ([`119622c`](https://github.com/kristof-mattei/wsdd-rs/commit/119622c874b42dc769de09b324acc06d2f436695))
- Elide by [Kristof Mattei](https://github.com/kristof-mattei) in [#1429](https://github.com/kristof-mattei/wsdd-rs/pull/1429) ([`61d6dc2`](https://github.com/kristof-mattei/wsdd-rs/commit/61d6dc22557a0aa55ef347f76374026f3ae0cfef))
- Allow deref on SendPtr by [Kristof Mattei](https://github.com/kristof-mattei) in [#1434](https://github.com/kristof-mattei/wsdd-rs/pull/1434) ([`1803eef`](https://github.com/kristof-mattei/wsdd-rs/commit/1803eef9a0780ed74f9cb32da0243d629a2ed3df))
- More task names, added ext trait to easily launch task with name on `TaskTracker` by [Kristof Mattei](https://github.com/kristof-mattei) in [#1439](https://github.com/kristof-mattei/wsdd-rs/pull/1439) ([`a1319d7`](https://github.com/kristof-mattei/wsdd-rs/commit/a1319d78a586ebe7034e85c3cfb0715cd661bfb2))
- Add utility type to show socket addr by [Kristof Mattei](https://github.com/kristof-mattei) in [#1442](https://github.com/kristof-mattei/wsdd-rs/pull/1442) ([`ceb8c5a`](https://github.com/kristof-mattei/wsdd-rs/commit/ceb8c5a4e4cd7f7a0569762c9e89a7916af553c0))
- Remove redundant logging statements by [Kristof Mattei](https://github.com/kristof-mattei) in [#1444](https://github.com/kristof-mattei/wsdd-rs/pull/1444) ([`796c975`](https://github.com/kristof-mattei/wsdd-rs/commit/796c9759ed1e83450cdeefb181616d9d50a3ba45))
- Enable tokio console by [Kristof Mattei](https://github.com/kristof-mattei) in [#1445](https://github.com/kristof-mattei/wsdd-rs/pull/1445) ([`6181e4c`](https://github.com/kristof-mattei/wsdd-rs/commit/6181e4c7991cf2b3795b78a01cea14e514687474))
- Move zerocopy structs to separate crates by [Kristof Mattei](https://github.com/kristof-mattei) in [#1446](https://github.com/kristof-mattei/wsdd-rs/pull/1446) ([`00dfd0f`](https://github.com/kristof-mattei/wsdd-rs/commit/00dfd0fef4537fd4d1f92a1e640fa91d90861c3b))
- Disable non_ascii_idents for zerocopy by [Kristof Mattei](https://github.com/kristof-mattei) in [#1448](https://github.com/kristof-mattei/wsdd-rs/pull/1448) ([`86f75fe`](https://github.com/kristof-mattei/wsdd-rs/commit/86f75fe2b6112c2bad2b84c93052a45fbac326e9))
- Use apt-get instaed of apt, as we're not supposed to use apt in scripts by [Kristof Mattei](https://github.com/kristof-mattei) in [#1456](https://github.com/kristof-mattei/wsdd-rs/pull/1456) ([`4e73341`](https://github.com/kristof-mattei/wsdd-rs/commit/4e73341deee8d0e1f7134b2fbcba1c2075b011fd))
- Copying a directory copies the contents into the destination, so we have to repeat the name, meaning we cannot mix it with files by [Kristof Mattei](https://github.com/kristof-mattei) in [#1456](https://github.com/kristof-mattei/wsdd-rs/pull/1456) ([`4e5cf88`](https://github.com/kristof-mattei/wsdd-rs/commit/4e5cf882676b9d2382754fa70f4e081d64d992a2))
- Add . by [Kristof Mattei](https://github.com/kristof-mattei) in [#1456](https://github.com/kristof-mattei/wsdd-rs/pull/1456) ([`bfa3e2b`](https://github.com/kristof-mattei/wsdd-rs/commit/bfa3e2b4fedd8868d07a67c99fd918af43bec31e))
- Don't wait for codecov, it sometimes blocks by [Kristof Mattei](https://github.com/kristof-mattei) in [#1472](https://github.com/kristof-mattei/wsdd-rs/pull/1472) ([`62f2501`](https://github.com/kristof-mattei/wsdd-rs/commit/62f250176d914b20cc8ddc1f9ac45dd1835b48f3))
- `TARGETARCH` is already the arch, the `//\//-` was for `TARGETPLATFORM` by [Kristof Mattei](https://github.com/kristof-mattei) in [#1472](https://github.com/kristof-mattei/wsdd-rs/pull/1472) ([`3b8ca47`](https://github.com/kristof-mattei/wsdd-rs/commit/3b8ca4789fa67ba8503dd0837f48378be974d3c9))
- Reorganize crates by [Kristof Mattei](https://github.com/kristof-mattei) in [#1472](https://github.com/kristof-mattei/wsdd-rs/pull/1472) ([`db451c3`](https://github.com/kristof-mattei/wsdd-rs/commit/db451c334731fa8931f104bf4baad02643a27519))
- Quotes for safety by [Kristof Mattei](https://github.com/kristof-mattei) in [#1472](https://github.com/kristof-mattei/wsdd-rs/pull/1472) ([`f623589`](https://github.com/kristof-mattei/wsdd-rs/commit/f62358982e5c848e077d9527bc9a12390d3523e5))
- Version casing by [Kristof Mattei](https://github.com/kristof-mattei) in [#1472](https://github.com/kristof-mattei/wsdd-rs/pull/1472) ([`ea0d1c8`](https://github.com/kristof-mattei/wsdd-rs/commit/ea0d1c8bf7171c98e68aeeb5311e3c0cd3973fc7))
- Spellcheck builds from source, so cache cargo by [Kristof Mattei](https://github.com/kristof-mattei) in [#1472](https://github.com/kristof-mattei/wsdd-rs/pull/1472) ([`0d5f4da`](https://github.com/kristof-mattei/wsdd-rs/commit/0d5f4da8842d65c1d3f93d02f9fc9955b43f6893))
- Generically touch files by [Kristof Mattei](https://github.com/kristof-mattei) in [#1472](https://github.com/kristof-mattei/wsdd-rs/pull/1472) ([`705a937`](https://github.com/kristof-mattei/wsdd-rs/commit/705a93703d97c71240e8ae3f0bafecccd52e28f2))
- Don't hang should there be a question by [Kristof Mattei](https://github.com/kristof-mattei) in [#1472](https://github.com/kristof-mattei/wsdd-rs/pull/1472) ([`9d3998f`](https://github.com/kristof-mattei/wsdd-rs/commit/9d3998f0f8da57e3b903a0c0692b9f9e816e94f6))
- Be explicit about copying as a file by [Kristof Mattei](https://github.com/kristof-mattei) in [#1474](https://github.com/kristof-mattei/wsdd-rs/pull/1474) ([`fbf153f`](https://github.com/kristof-mattei/wsdd-rs/commit/fbf153fa9467a304906144d0c8e7e9bf05b5c3b0))
- Missing mold by [Kristof Mattei](https://github.com/kristof-mattei) in [#1474](https://github.com/kristof-mattei/wsdd-rs/pull/1474) ([`24d2d64`](https://github.com/kristof-mattei/wsdd-rs/commit/24d2d64bacda3238c932f1d080504ea2785cb4a8))
- Generically touch files by [Kristof Mattei](https://github.com/kristof-mattei) in [#1474](https://github.com/kristof-mattei/wsdd-rs/pull/1474) ([`087abda`](https://github.com/kristof-mattei/wsdd-rs/commit/087abdaad3bd02f274f25c6b7a9b417b93fafd71))
- Don't hang should there be a question by [Kristof Mattei](https://github.com/kristof-mattei) in [#1474](https://github.com/kristof-mattei/wsdd-rs/pull/1474) ([`61daade`](https://github.com/kristof-mattei/wsdd-rs/commit/61daade12a64cdfd76ff4455a70e85be94204ef1))
- Fix touch not relying on /bin/bash by [Kristof Mattei](https://github.com/kristof-mattei) in [#1474](https://github.com/kristof-mattei/wsdd-rs/pull/1474) ([`ca5f315`](https://github.com/kristof-mattei/wsdd-rs/commit/ca5f3154fa175d6f179cb60d7c225db0a0014925))
- Use cancel instead of always by [Kristof Mattei](https://github.com/kristof-mattei) in [#1476](https://github.com/kristof-mattei/wsdd-rs/pull/1476) ([`c9baab4`](https://github.com/kristof-mattei/wsdd-rs/commit/c9baab421df6d6cbfab5fc1e898dd97f135edde0))
- Success cannot be cancelled by [Kristof Mattei](https://github.com/kristof-mattei) in [#1482](https://github.com/kristof-mattei/wsdd-rs/pull/1482) ([`ff32f1f`](https://github.com/kristof-mattei/wsdd-rs/commit/ff32f1f2a5249a9fd1fa9f4c99d8edef8127f737))
- Re-enable container cleanup by [Kristof Mattei](https://github.com/kristof-mattei) in [#1482](https://github.com/kristof-mattei/wsdd-rs/pull/1482) ([`3681a0b`](https://github.com/kristof-mattei/wsdd-rs/commit/3681a0bca2c2ad0057c77917856e91c1ade74587))
- Use frozen by [Kristof Mattei](https://github.com/kristof-mattei) in [#1486](https://github.com/kristof-mattei/wsdd-rs/pull/1486) ([`b83181e`](https://github.com/kristof-mattei/wsdd-rs/commit/b83181e3a58ca79f8ffd24d1de3361d4325b27e9))
- Quotes & reorder by [Kristof Mattei](https://github.com/kristof-mattei) in [#1486](https://github.com/kristof-mattei/wsdd-rs/pull/1486) ([`4d3399d`](https://github.com/kristof-mattei/wsdd-rs/commit/4d3399dfbaec8bcf300acca43fdd72e9ad27dbd8))
- Name by [Kristof Mattei](https://github.com/kristof-mattei) in [#1486](https://github.com/kristof-mattei/wsdd-rs/pull/1486) ([`dc479a1`](https://github.com/kristof-mattei/wsdd-rs/commit/dc479a1ba61a84416c7e6c31c6ff297b474c9f68))
- Copy into cache by [Kristof Mattei](https://github.com/kristof-mattei) in [#1486](https://github.com/kristof-mattei/wsdd-rs/pull/1486) ([`3de174a`](https://github.com/kristof-mattei/wsdd-rs/commit/3de174a45d3275b82def24db1eecc8d2d36ac52a))
- The subsequent rust builds need to come from the warmed up cache, and nothing else by [Kristof Mattei](https://github.com/kristof-mattei) in [#1486](https://github.com/kristof-mattei/wsdd-rs/pull/1486) ([`2236525`](https://github.com/kristof-mattei/wsdd-rs/commit/2236525cd347dfd60455884374e0781256aab014))
- More caches by [Kristof Mattei](https://github.com/kristof-mattei) in [#1486](https://github.com/kristof-mattei/wsdd-rs/pull/1486) ([`df84e19`](https://github.com/kristof-mattei/wsdd-rs/commit/df84e1901142303569f4360152934c207ea90bfc))
- Trait name by [Kristof Mattei](https://github.com/kristof-mattei) in [#1477](https://github.com/kristof-mattei/wsdd-rs/pull/1477) ([`897c988`](https://github.com/kristof-mattei/wsdd-rs/commit/897c988dba6134dfa334adc1241207406e7dcd8d))
- Ensure the build fails when the detect changes task fails by [Kristof Mattei](https://github.com/kristof-mattei) in [#1495](https://github.com/kristof-mattei/wsdd-rs/pull/1495) ([`6a6d4c9`](https://github.com/kristof-mattei/wsdd-rs/commit/6a6d4c959d983c819c2d75037b57e70da3ac6c7f))
- Also depend on calculate-version by [Kristof Mattei](https://github.com/kristof-mattei) in [#1495](https://github.com/kristof-mattei/wsdd-rs/pull/1495) ([`1e633b6`](https://github.com/kristof-mattei/wsdd-rs/commit/1e633b6795d6f4f5ce99d6de5c146151ddaf9d63))
- Add `env_vars`, set name by [Kristof Mattei](https://github.com/kristof-mattei) in [#1495](https://github.com/kristof-mattei/wsdd-rs/pull/1495) ([`712dfd2`](https://github.com/kristof-mattei/wsdd-rs/commit/712dfd2bbc1b0d0c9ffd613a6a9174e05b590c46))
- Disable flags when not needed by [Kristof Mattei](https://github.com/kristof-mattei) in [#1495](https://github.com/kristof-mattei/wsdd-rs/pull/1495) ([`6d2faf0`](https://github.com/kristof-mattei/wsdd-rs/commit/6d2faf0a5ce7dddc927dcf37d26b1935e6e8e297))
- Formatting by [Kristof Mattei](https://github.com/kristof-mattei) in [#1495](https://github.com/kristof-mattei/wsdd-rs/pull/1495) ([`62ee9cf`](https://github.com/kristof-mattei/wsdd-rs/commit/62ee9cf47b5b4754efa0bf6b6fca92c0e6b5ca9f))
- Only check for the ones we want by [Kristof Mattei](https://github.com/kristof-mattei) in [#1498](https://github.com/kristof-mattei/wsdd-rs/pull/1498) ([`97cb207`](https://github.com/kristof-mattei/wsdd-rs/commit/97cb2077a83e6aa7abaf791fb1e66a78762be754))
- Remove target caching in the miri build by [Kristof Mattei](https://github.com/kristof-mattei) in [#1499](https://github.com/kristof-mattei/wsdd-rs/pull/1499) ([`784f1f6`](https://github.com/kristof-mattei/wsdd-rs/commit/784f1f6d4797d7e1ea4b12e8837b9cdf0388f8f3))
- Remove semgrep, it's useless by [Kristof Mattei](https://github.com/kristof-mattei) in [#1503](https://github.com/kristof-mattei/wsdd-rs/pull/1503) ([`ab83edc`](https://github.com/kristof-mattei/wsdd-rs/commit/ab83edcd3f5b0ed0aaa87a74c863ca4f45bfb2cc))
- Don't leave the reader in the current element by [Kristof Mattei](https://github.com/kristof-mattei) in [#1509](https://github.com/kristof-mattei/wsdd-rs/pull/1509) ([`117b0ba`](https://github.com/kristof-mattei/wsdd-rs/commit/117b0ba3e1c08dc72f10f4e544415998a1b34f9a))
- Handle `XmlEvent::EndDocument` by [Kristof Mattei](https://github.com/kristof-mattei) in [#1510](https://github.com/kristof-mattei/wsdd-rs/pull/1510) ([`03bf8bb`](https://github.com/kristof-mattei/wsdd-rs/commit/03bf8bb3ce805eabb4a510ff3b4e18d51cc57f3d))
- Versions have v-prefix by [Kristof Mattei](https://github.com/kristof-mattei) in [#1516](https://github.com/kristof-mattei/wsdd-rs/pull/1516) ([`75f32fe`](https://github.com/kristof-mattei/wsdd-rs/commit/75f32fef1fc511587187c93475915de1266351a4))

### 🧪 Testing

- Sign with GPG signature by [Kristof Mattei](https://github.com/kristof-mattei) ([`979cd32`](https://github.com/kristof-mattei/wsdd-rs/commit/979cd322c6433c7f9200ed36c0deb84ab02b0706))
- Sign with GPG signature by [Kristof Mattei](https://github.com/kristof-mattei) ([`63d0aa2`](https://github.com/kristof-mattei/wsdd-rs/commit/63d0aa281c26653cb62b1e7416fc047fe72c589a))
- Flow by [Kristof Mattei](https://github.com/kristof-mattei) ([`9e940fb`](https://github.com/kristof-mattei/wsdd-rs/commit/9e940fbe55fa07e3b24358b023720ba2d73d8c86))
- Print changelog.md by [Kristof Mattei](https://github.com/kristof-mattei) ([`ce90089`](https://github.com/kristof-mattei/wsdd-rs/commit/ce900894ee712c58c14955ec4bfa9b90b0c050e8))
- Failure test by [Kristof Mattei](https://github.com/kristof-mattei) ([`fc23c01`](https://github.com/kristof-mattei/wsdd-rs/commit/fc23c01aee19e787bf952f9ce9b2205e62ff15cc))
- Trigger build by [Kristof Mattei](https://github.com/kristof-mattei) ([`8ea2267`](https://github.com/kristof-mattei/wsdd-rs/commit/8ea226738eb615fce0abdffc37ef8cd01c6fabe6))

### ⚙️ Miscellaneous Tasks

- *(ci)* Add step that builds cargo-edit and cargo-get before the docker build. Docker build will then pick up cached version by [Kristof Mattei](https://github.com/kristof-mattei) in [#818](https://github.com/kristof-mattei/wsdd-rs/pull/818) ([`a0c20d6`](https://github.com/kristof-mattei/wsdd-rs/commit/a0c20d6543ef13d301721a66f75250cfeacc491a))
- *(ci)* Add comment ensuring the non-standard action gets updated by [Kristof Mattei](https://github.com/kristof-mattei) in [#818](https://github.com/kristof-mattei/wsdd-rs/pull/818) ([`af60f14`](https://github.com/kristof-mattei/wsdd-rs/commit/af60f143907c0fc3a3e1ddcc37ccc02784e0394e))
- *(ci)* Split builds again for speed by [Kristof Mattei](https://github.com/kristof-mattei) in [#818](https://github.com/kristof-mattei/wsdd-rs/pull/818) ([`a33e1ab`](https://github.com/kristof-mattei/wsdd-rs/commit/a33e1ab61073a555dd707ca7cfc0d1efa275ef6f))
- *(ci)* Reduce platforms for qemu by [Kristof Mattei](https://github.com/kristof-mattei) in [#818](https://github.com/kristof-mattei/wsdd-rs/pull/818) ([`e67fe57`](https://github.com/kristof-mattei/wsdd-rs/commit/e67fe57673bcdb67648141144b6fb077d3df3e0e))
- *(ci)* Use github-scripts@v8 by [Kristof Mattei](https://github.com/kristof-mattei) in [#818](https://github.com/kristof-mattei/wsdd-rs/pull/818) ([`7495be9`](https://github.com/kristof-mattei/wsdd-rs/commit/7495be94fc8a75dfcfef52a5deb5dd76f096825a))
- *(ci)* Add machete by [Kristof Mattei](https://github.com/kristof-mattei) in [#822](https://github.com/kristof-mattei/wsdd-rs/pull/822) ([`08bd0ef`](https://github.com/kristof-mattei/wsdd-rs/commit/08bd0efd204b4b7ba7994ce4f9bfb985e0692cc0))
- *(ci)* Enforce machete by [Kristof Mattei](https://github.com/kristof-mattei) in [#822](https://github.com/kristof-mattei/wsdd-rs/pull/822) ([`38c2d3b`](https://github.com/kristof-mattei/wsdd-rs/commit/38c2d3b8949c898688c4edeca898da735d6f90cd))
- *(ci)* Rename format to machete by [Kristof Mattei](https://github.com/kristof-mattei) in [#822](https://github.com/kristof-mattei/wsdd-rs/pull/822) ([`d8e6d9f`](https://github.com/kristof-mattei/wsdd-rs/commit/d8e6d9f0ef133cee5f38e5c6641e79a26d99cfaf))
- *(ci)* Enforce nightly fmt by [Kristof Mattei](https://github.com/kristof-mattei) in [#896](https://github.com/kristof-mattei/wsdd-rs/pull/896) ([`3ec2ad1`](https://github.com/kristof-mattei/wsdd-rs/commit/3ec2ad14ee4b4dd97b161ce62d37871f42f78dd7))
- *(ci)* Kill enforcement of nightly fmt by [Kristof Mattei](https://github.com/kristof-mattei) in [#896](https://github.com/kristof-mattei/wsdd-rs/pull/896) ([`ba7dfda`](https://github.com/kristof-mattei/wsdd-rs/commit/ba7dfdaedabe7840657c288075ee4796fd31faf4))
- *(ci)* Make coverage optional by [Kristof Mattei](https://github.com/kristof-mattei) in [#1300](https://github.com/kristof-mattei/wsdd-rs/pull/1300) ([`3400180`](https://github.com/kristof-mattei/wsdd-rs/commit/34001803940dedc56564b839d4abf55ab6d94299))
- *(coverage)* Added more tests for max_size_deque by [Kristof Mattei](https://github.com/kristof-mattei) in [#875](https://github.com/kristof-mattei/wsdd-rs/pull/875) ([`6c20909`](https://github.com/kristof-mattei/wsdd-rs/commit/6c209096fed78fed44e7d62c52a3db7560711670))
- *(coverage)* Increased coverage by [Kristof Mattei](https://github.com/kristof-mattei) in [#877](https://github.com/kristof-mattei/wsdd-rs/pull/877) ([`744a892`](https://github.com/kristof-mattei/wsdd-rs/commit/744a892227c33c291590a825383a97ea5ea57a6e))
- *(coverage)* Try coveralls by [Kristof Mattei](https://github.com/kristof-mattei) in [#882](https://github.com/kristof-mattei/wsdd-rs/pull/882) ([`65bd104`](https://github.com/kristof-mattei/wsdd-rs/commit/65bd104ebff242078b3e0cd3d10447c0f010da46))
- *(coverage)* Increased coverage by [Kristof Mattei](https://github.com/kristof-mattei) in [#885](https://github.com/kristof-mattei/wsdd-rs/pull/885) ([`dcdb91b`](https://github.com/kristof-mattei/wsdd-rs/commit/dcdb91b903a51469f118dd973e1fb0bce79904c2))
- *(coverage)* Increased coverage by [Kristof Mattei](https://github.com/kristof-mattei) in [#886](https://github.com/kristof-mattei/wsdd-rs/pull/886) ([`3ba95ff`](https://github.com/kristof-mattei/wsdd-rs/commit/3ba95ffc98312ddfc77e1d54f172236c787d1eea))
- *(coverage)* Increased coverage by [Kristof Mattei](https://github.com/kristof-mattei) in [#887](https://github.com/kristof-mattei/wsdd-rs/pull/887) ([`f9d049f`](https://github.com/kristof-mattei/wsdd-rs/commit/f9d049f9cf6c6bfa08d8c097608cabb5721abecd))
- *(coverage)* Increased coverage by [Kristof Mattei](https://github.com/kristof-mattei) in [#888](https://github.com/kristof-mattei/wsdd-rs/pull/888) ([`b945437`](https://github.com/kristof-mattei/wsdd-rs/commit/b945437377042db99e0e4bd87d1f279d628013a8))
- *(coverage)* Increased coverage by [Kristof Mattei](https://github.com/kristof-mattei) in [#893](https://github.com/kristof-mattei/wsdd-rs/pull/893) ([`c6fb3bb`](https://github.com/kristof-mattei/wsdd-rs/commit/c6fb3bba1fbbbf0b83c7980e39c24bb64f2560a3))
- *(coverage)* Increased coverage by [Kristof Mattei](https://github.com/kristof-mattei) in [#894](https://github.com/kristof-mattei/wsdd-rs/pull/894) ([`6acdbab`](https://github.com/kristof-mattei/wsdd-rs/commit/6acdbabe0a34be5cf618e81fe801e9b69c195c5f))
- *(fmt)* Fmt by [Kristof Mattei](https://github.com/kristof-mattei) in [#818](https://github.com/kristof-mattei/wsdd-rs/pull/818) ([`f7b0a11`](https://github.com/kristof-mattei/wsdd-rs/commit/f7b0a1189c2e2b834199e2fc876b95aa63c8a246))
- *(fmt)* Fmt by [Kristof Mattei](https://github.com/kristof-mattei) in [#890](https://github.com/kristof-mattei/wsdd-rs/pull/890) ([`f5f0445`](https://github.com/kristof-mattei/wsdd-rs/commit/f5f0445f5a28d74a709a625b09203021cc60dd50))
- *(fmt)* Fmt by [Kristof Mattei](https://github.com/kristof-mattei) in [#889](https://github.com/kristof-mattei/wsdd-rs/pull/889) ([`3127622`](https://github.com/kristof-mattei/wsdd-rs/commit/3127622bd617796592f739475df3ef1a4dab7beb))
- *(release)* Release v1.5.0 by rust\-seed\-release\[bot\] in [#807](https://github.com/kristof-mattei/wsdd-rs/pull/807) ([`5504d10`](https://github.com/kristof-mattei/wsdd-rs/commit/5504d10df91b765fac320a1ae903bc761017728c))
- *(release)* Release 0.0.1 by rust\-seed\-release\[bot\] in [#1033](https://github.com/kristof-mattei/wsdd-rs/pull/1033) ([`a075d2d`](https://github.com/kristof-mattei/wsdd-rs/commit/a075d2d69cd0202de3d42c8a888ca14b49e0051f))
- *(release)* Release 0.0.1 by wsdd\-rs\-release\[bot\] ([`447feac`](https://github.com/kristof-mattei/wsdd-rs/commit/447feac9fc5ec3db231e7aa0973559e424eac5da))
- *(release)* Release v0.0.1 by wsdd\-rs\-release\[bot\] ([`05e9425`](https://github.com/kristof-mattei/wsdd-rs/commit/05e94258c8daca4550b38a71f1610fe089bfb439))
- *(test)* We expect this to be the second message (0 indexed) by [Kristof Mattei](https://github.com/kristof-mattei) in [#855](https://github.com/kristof-mattei/wsdd-rs/pull/855) ([`6a28f7f`](https://github.com/kristof-mattei/wsdd-rs/commit/6a28f7fbc2ccba1f26d8c693c6299fb718325801))
- *(test)* Set actual scope on interface by [Kristof Mattei](https://github.com/kristof-mattei) in [#873](https://github.com/kristof-mattei/wsdd-rs/pull/873) ([`b9904db`](https://github.com/kristof-mattei/wsdd-rs/commit/b9904dba5fe2d0dda9f50570cca842b82996320a))
- *(version)* V1.2.0 by [github\-actions](https://github.com/invalid-email-address) ([`1dbbec6`](https://github.com/kristof-mattei/wsdd-rs/commit/1dbbec608864c5cb559a90d8904996011daef52c))
- *(version)* V1.3.0 by [github\-actions](https://github.com/invalid-email-address) in [#512](https://github.com/kristof-mattei/wsdd-rs/pull/512) ([`bee1b83`](https://github.com/kristof-mattei/wsdd-rs/commit/bee1b83e6cfe1afd6286073fc1bb38787c0ba48e))
- *(version)* V1.3.1 by [github\-actions](https://github.com/invalid-email-address) in [#512](https://github.com/kristof-mattei/wsdd-rs/pull/512) ([`096c422`](https://github.com/kristof-mattei/wsdd-rs/commit/096c4229799cecace867a1de699a7f65eefe59bb))
- *(version)* V1.4.0 by [github\-actions](https://github.com/invalid-email-address) in [#807](https://github.com/kristof-mattei/wsdd-rs/pull/807) ([`d2b999b`](https://github.com/kristof-mattei/wsdd-rs/commit/d2b999b17175f8686884477736fc1412eb32928f))
- Copy tags with docker tags again by [Kristof Mattei](https://github.com/kristof-mattei) ([`8ffcf1e`](https://github.com/kristof-mattei/wsdd-rs/commit/8ffcf1ed1de7a080abcea97328b049bf909a1dba))
- Spelling correction by [Kristof Mattei](https://github.com/kristof-mattei) ([`78e52a8`](https://github.com/kristof-mattei/wsdd-rs/commit/78e52a882d3cc7e22e17e4457e870f9b3b7534d2))
- Removed unneeded print by [Kristof Mattei](https://github.com/kristof-mattei) ([`045ea6c`](https://github.com/kristof-mattei/wsdd-rs/commit/045ea6c8ecceed3918dd2c5307cbae9e56ff1864))
- Added comment for future me <insert 88mph joke> by [Kristof Mattei](https://github.com/kristof-mattei) ([`1c4c032`](https://github.com/kristof-mattei/wsdd-rs/commit/1c4c0321a161d6719796b0724a13eb754b2125c8))
- Renamed files by [Kristof Mattei](https://github.com/kristof-mattei) ([`e34981a`](https://github.com/kristof-mattei/wsdd-rs/commit/e34981a3a8506a261ad818f45ea726e3d2e20e7c))
- Debugging changelog printing issues by [Kristof Mattei](https://github.com/kristof-mattei) ([`cf9a3de`](https://github.com/kristof-mattei/wsdd-rs/commit/cf9a3de23bf33ea746cd56d0c50b15b3825aca52))
- Fix linebreaks by [Kristof Mattei](https://github.com/kristof-mattei) ([`25900e3`](https://github.com/kristof-mattei/wsdd-rs/commit/25900e3490df1800b89ed40ad727f64a74ef8252))
- Forgot dependency by [Kristof Mattei](https://github.com/kristof-mattei) ([`24064f8`](https://github.com/kristof-mattei/wsdd-rs/commit/24064f83d4cb48e7b908485d1a1c0104e6b07bc4))
- Fix space by [Kristof Mattei](https://github.com/kristof-mattei) ([`023334b`](https://github.com/kristof-mattei/wsdd-rs/commit/023334b405aabed437cbb00a6f9152f259f30830))
- Added final step by [Kristof Mattei](https://github.com/kristof-mattei) ([`ea08b74`](https://github.com/kristof-mattei/wsdd-rs/commit/ea08b74d52466ba5ae07af106737e036b27ce0b1))
- Update README.md by [Kristof Mattei](https://github.com/kristof-mattei) ([`f043d40`](https://github.com/kristof-mattei/wsdd-rs/commit/f043d40421a8e5836e2b18711e751965e67103ae))
- Updated name everywhere by [Kristof Mattei](https://github.com/kristof-mattei) ([`e0da1df`](https://github.com/kristof-mattei/wsdd-rs/commit/e0da1dfbaab56c5bfe15145abab04ddfbd05539c))
- Bumped rust numbers everywhere by [Kristof Mattei](https://github.com/kristof-mattei) ([`a0577b5`](https://github.com/kristof-mattei/wsdd-rs/commit/a0577b5c76c2c590f7ec371dab5669b648b31bf9))
- Fixed name by [Kristof Mattei](https://github.com/kristof-mattei) ([`eb13981`](https://github.com/kristof-mattei/wsdd-rs/commit/eb13981ac036fa28dfe7f8df5665d28ef071aab2))
- Consolidated npm usage by [Kristof Mattei](https://github.com/kristof-mattei) ([`146c18f`](https://github.com/kristof-mattei/wsdd-rs/commit/146c18fa3ddc6c63cd2fa1e32a9cfefaf346ffa2))
- Cleanup un-used script by [Kristof Mattei](https://github.com/kristof-mattei) ([`e8ab324`](https://github.com/kristof-mattei/wsdd-rs/commit/e8ab3245bc3ac74a7bd96844047c68ee789f18b4))
- Foundation for correct version numbers by [Kristof Mattei](https://github.com/kristof-mattei) ([`82fe6c5`](https://github.com/kristof-mattei/wsdd-rs/commit/82fe6c562db8fcc81eed9ff614346e1dcb6ca8e3))
- Set version number of Rust binary at build time by [Kristof Mattei](https://github.com/kristof-mattei) ([`5746431`](https://github.com/kristof-mattei/wsdd-rs/commit/57464314eadd600e6ceb395041d8ba6f33c3afb5))
- Reduce unneeded builds by [Kristof Mattei](https://github.com/kristof-mattei) ([`ed49297`](https://github.com/kristof-mattei/wsdd-rs/commit/ed49297faf6c0300cbfe42ae5b4b5d7fcfbbf091))
- Add dry-run to make sure we don't publish preemptively by [Kristof Mattei](https://github.com/kristof-mattei) ([`5285cee`](https://github.com/kristof-mattei/wsdd-rs/commit/5285cee32977ef1ada378dc306c20b9c5f08ccb5))
- Ensure checkout so that we have a package-lock by [Kristof Mattei](https://github.com/kristof-mattei) ([`4eeb52e`](https://github.com/kristof-mattei/wsdd-rs/commit/4eeb52e02e4eb3c18f39edadbdafe4ed3b47b2fb))
- Remove spurious ) by [Kristof Mattei](https://github.com/kristof-mattei) ([`5a81c7e`](https://github.com/kristof-mattei/wsdd-rs/commit/5a81c7e34b0dbe620524c8399eb6a4f56083084c))
- I used the wrong script by [Kristof Mattei](https://github.com/kristof-mattei) ([`7dcc44d`](https://github.com/kristof-mattei/wsdd-rs/commit/7dcc44d2c43e506d4b436c1fdf43bd9cabf3da33))
- Flip aroud switches until we find the right combination by [Kristof Mattei](https://github.com/kristof-mattei) ([`1c225f6`](https://github.com/kristof-mattei/wsdd-rs/commit/1c225f6c17d71594ab8fbb751d5de52df0d821d1))
- Hack the semantic-release by [Kristof Mattei](https://github.com/kristof-mattei) ([`65bd2eb`](https://github.com/kristof-mattei/wsdd-rs/commit/65bd2ebb3aeea525700fab234db4499581e11fa8))
- Semantic-release doesn't like refs/pulls/12/merge, surrounding with quotes to test by [Kristof Mattei](https://github.com/kristof-mattei) ([`c3acbf5`](https://github.com/kristof-mattei/wsdd-rs/commit/c3acbf55e23ecd55e4d280efdfc3bb1d7ccfa834))
- Just trying to get  this to work by [Kristof Mattei](https://github.com/kristof-mattei) ([`b5478dd`](https://github.com/kristof-mattei/wsdd-rs/commit/b5478dd32304377204c6d7b8960ac877f5af19f4))
- Can't go without --no-ci by [Kristof Mattei](https://github.com/kristof-mattei) ([`29fbe92`](https://github.com/kristof-mattei/wsdd-rs/commit/29fbe92afa714985de7f0c6fc8c779a8caaeca04))
- Try get last tag by [Kristof Mattei](https://github.com/kristof-mattei) ([`a37253e`](https://github.com/kristof-mattei/wsdd-rs/commit/a37253eb904612f60e0a6e4ea2a891cf7a76e051))
- Removed duplicate version id by [Kristof Mattei](https://github.com/kristof-mattei) ([`97ee09a`](https://github.com/kristof-mattei/wsdd-rs/commit/97ee09a29da6ccedb4591b9cd91d1520506cad58))
- Better way to check out the head? by [Kristof Mattei](https://github.com/kristof-mattei) ([`04c1587`](https://github.com/kristof-mattei/wsdd-rs/commit/04c1587aea423444d50b9b63ebd78a74b5ec895c))
- Work around semantic-release restrictions by [Kristof Mattei](https://github.com/kristof-mattei) ([`63a6315`](https://github.com/kristof-mattei/wsdd-rs/commit/63a63159018ab9b7806dd669768fcfdc06f6c6b1))
- Hack around semantic-release some more by [Kristof Mattei](https://github.com/kristof-mattei) ([`3bd1a9c`](https://github.com/kristof-mattei/wsdd-rs/commit/3bd1a9c0f70f33abdc0f51b68ddb6b02cfa298af))
- Wrong script name by [Kristof Mattei](https://github.com/kristof-mattei) ([`517cb82`](https://github.com/kristof-mattei/wsdd-rs/commit/517cb822538623679fcd57d5aaba79317038ee97))
- Skip tag, we don't want to give this one rights to push by [Kristof Mattei](https://github.com/kristof-mattei) ([`278546c`](https://github.com/kristof-mattei/wsdd-rs/commit/278546c990fc0937d60403b661ac555cee8a966d))
- Give more permissions for dry-run by [Kristof Mattei](https://github.com/kristof-mattei) ([`1d5cbf0`](https://github.com/kristof-mattei/wsdd-rs/commit/1d5cbf0ba44ead2afaa0e94bf967155758e8577d))
- Testing new flow by [Kristof Mattei](https://github.com/kristof-mattei) ([`8d9c25a`](https://github.com/kristof-mattei/wsdd-rs/commit/8d9c25a2ff7b97357fd5f385eaf5cf801995d2f4))
- Fix publish script by [Kristof Mattei](https://github.com/kristof-mattei) ([`68bb738`](https://github.com/kristof-mattei/wsdd-rs/commit/68bb738d6d2f86e71f91588e1c5fe2f4ccc45a62))
- Check for changes by [Kristof Mattei](https://github.com/kristof-mattei) ([`39f071c`](https://github.com/kristof-mattei/wsdd-rs/commit/39f071cd709181ee79f9e42869332af34a142da1))
- Restructure, remove unneeded submodule pull by [Kristof Mattei](https://github.com/kristof-mattei) ([`cfebd29`](https://github.com/kristof-mattei/wsdd-rs/commit/cfebd2921b7e87dec2003216c88e2e0efb58dcd7))
- Fix condition by [Kristof Mattei](https://github.com/kristof-mattei) ([`02df130`](https://github.com/kristof-mattei/wsdd-rs/commit/02df1304baa8a2b096b8e0f29b93eaf6faa552e6))
- Split steps by [Kristof Mattei](https://github.com/kristof-mattei) ([`95bf3b6`](https://github.com/kristof-mattei/wsdd-rs/commit/95bf3b6a5c85f11cfb08c9594369d58bd7a9188c))
- Reduced complexity of filter by [Kristof Mattei](https://github.com/kristof-mattei) ([`20f398c`](https://github.com/kristof-mattei/wsdd-rs/commit/20f398c8adbd47f93754d42298ca2a59c808bf6b))
- Beautified titles by [Kristof Mattei](https://github.com/kristof-mattei) ([`00b5d37`](https://github.com/kristof-mattei/wsdd-rs/commit/00b5d37f9dde952c90c8684fe7d2dec900d1e341))
- Updated task name by [Kristof Mattei](https://github.com/kristof-mattei) ([`10882f2`](https://github.com/kristof-mattei/wsdd-rs/commit/10882f2f181ae6d5e441dc8327c37ac729671261))
- Prevent clippy from running twice by [Kristof Mattei](https://github.com/kristof-mattei) ([`5db45b9`](https://github.com/kristof-mattei/wsdd-rs/commit/5db45b9964d66de7d9d5377748158bdd624b5bbf))
- Aligned commandline parameters by [Kristof Mattei](https://github.com/kristof-mattei) ([`fd9d518`](https://github.com/kristof-mattei/wsdd-rs/commit/fd9d51865bd14d729d49d15a6de25fb53a42c869))
- Expanded clippy warnings by [Kristof Mattei](https://github.com/kristof-mattei) ([`01272f6`](https://github.com/kristof-mattei/wsdd-rs/commit/01272f622b1a588f3fb064c82203222da3f29252))
- Also run pedantic and cargo test on push by [Kristof Mattei](https://github.com/kristof-mattei) ([`23ba6db`](https://github.com/kristof-mattei/wsdd-rs/commit/23ba6db09d220e17608aa43ab4ffe903507f2ada))
- Also run test-and-report on main to update 'main' coverage by [Kristof Mattei](https://github.com/kristof-mattei) ([`07cab02`](https://github.com/kristof-mattei/wsdd-rs/commit/07cab02c61478f168aa0fc7984a2dc5e79265ef1))
- Also run clippy when merged to main to track progress by [Kristof Mattei](https://github.com/kristof-mattei) ([`bccc597`](https://github.com/kristof-mattei/wsdd-rs/commit/bccc59739a8d274a06f093a2b625b09195d03ce0))
- Create LICENSE by [Kristof Mattei](https://github.com/kristof-mattei) ([`9662fd0`](https://github.com/kristof-mattei/wsdd-rs/commit/9662fd0bc59b52956cd6b30e26e6c5d4854ead9a))
- Respect cargo.lock when doing cargo install by [Kristof Mattei](https://github.com/kristof-mattei) ([`20b7f38`](https://github.com/kristof-mattei/wsdd-rs/commit/20b7f38541eb2641b99ede169a18b4323deae8b2))
- Fixed the name by [Kristof Mattei](https://github.com/kristof-mattei) ([`7166635`](https://github.com/kristof-mattei/wsdd-rs/commit/716663523d3c1e3d10b86a6b477298fa70196312))
- Remove outdated comment by [Kristof Mattei](https://github.com/kristof-mattei) ([`88369f7`](https://github.com/kristof-mattei/wsdd-rs/commit/88369f7ade36328e1b5156841a8127358c4a69a3))
- Switch to cog by [Kristof Mattei](https://github.com/kristof-mattei) ([`d9dc537`](https://github.com/kristof-mattei/wsdd-rs/commit/d9dc537936181daea34d14a6958064ff9c507eea))
- Switch to cog wip by [Kristof Mattei](https://github.com/kristof-mattei) ([`70bc0fe`](https://github.com/kristof-mattei/wsdd-rs/commit/70bc0fee3bec0b60d2eabd27999c80b43018bd92))
- Use registry cache by [Kristof Mattei](https://github.com/kristof-mattei) ([`6e66668`](https://github.com/kristof-mattei/wsdd-rs/commit/6e66668788e41a33e2efa36edf74297e83e58a13))
- Typo, docker -> Docker by [Kristof Mattei](https://github.com/kristof-mattei) ([`8571cd7`](https://github.com/kristof-mattei/wsdd-rs/commit/8571cd7fd8d6153eb75bef254aaa2e7ae8a1dc0f))
- Use built-in rustup by [Kristof Mattei](https://github.com/kristof-mattei) ([`e3a791a`](https://github.com/kristof-mattei/wsdd-rs/commit/e3a791a527a9f0e5b8a7696dd310d08f394ca4ce))
- Set the checkout name by [Kristof Mattei](https://github.com/kristof-mattei) ([`a8a45b4`](https://github.com/kristof-mattei/wsdd-rs/commit/a8a45b4f6ff2ef4783a60d0ddf99a519069e9f0a))
- Fixed rustup update warning about rustfmt and cargo-fmt by [Kristof Mattei](https://github.com/kristof-mattei) ([`bb187f3`](https://github.com/kristof-mattei/wsdd-rs/commit/bb187f384fb1042f363b9d756afc7aa64f5c852b))
- No need to run clippy on push to main by [Kristof Mattei](https://github.com/kristof-mattei) ([`44890f7`](https://github.com/kristof-mattei/wsdd-rs/commit/44890f764e814f9d99b92f43fd720cb2ab3998f3))
- Updated generated cache name by [Kristof Mattei](https://github.com/kristof-mattei) ([`4aa7084`](https://github.com/kristof-mattei/wsdd-rs/commit/4aa7084bddacb70518081f6a5872d4896f3bfd81))
- Removed todo that's not gonna happen by [Kristof Mattei](https://github.com/kristof-mattei) ([`5205794`](https://github.com/kristof-mattei/wsdd-rs/commit/5205794394c05e1f65333e4936def18162a8db0d))
- Set nice name by [Kristof Mattei](https://github.com/kristof-mattei) ([`22f0bca`](https://github.com/kristof-mattei/wsdd-rs/commit/22f0bcaf26b62359c2afd18cfad6fb280baf3d85))
- Removed unneeded comments by [Kristof Mattei](https://github.com/kristof-mattei) ([`dca69dc`](https://github.com/kristof-mattei/wsdd-rs/commit/dca69dc3ea2cbacb0a490e011c8c5a385ebf7c51))
- Exclude rustfmt and cargo-fmt from the cache as rustup doesn't like that by [Kristof Mattei](https://github.com/kristof-mattei) ([`d95f77f`](https://github.com/kristof-mattei/wsdd-rs/commit/d95f77ffd16ffa56db736e564928aa4726a7c224))
- Use built-in rustup by [Kristof Mattei](https://github.com/kristof-mattei) ([`5a98432`](https://github.com/kristof-mattei/wsdd-rs/commit/5a9843252f358198ac7b43bb06825052e7be3fa7))
- Exclude rustfmt and cargo-fmt from the cache as rustup doesn't like that by [Kristof Mattei](https://github.com/kristof-mattei) ([`2c04592`](https://github.com/kristof-mattei/wsdd-rs/commit/2c04592da28a24dc92b3f1025345654ed51d84cb))
- Run prettier by [Kristof Mattei](https://github.com/kristof-mattei) ([`46ff0fb`](https://github.com/kristof-mattei/wsdd-rs/commit/46ff0fb4c6b3f3509f42798b1b9adbd59617f0b4))
- Don't clean before clippy, not needed by [Kristof Mattei](https://github.com/kristof-mattei) ([`253afc2`](https://github.com/kristof-mattei/wsdd-rs/commit/253afc287d6ce9aafd9d906066a54410270ef80e))
- Don't consider it 'all-done' when anything is cancelled by [Kristof Mattei](https://github.com/kristof-mattei) ([`4fdc19d`](https://github.com/kristof-mattei/wsdd-rs/commit/4fdc19df0990801ebaf40f25fa955eb22f3f1946))
- Also rebuild on cargo.lock changes by [Kristof Mattei](https://github.com/kristof-mattei) ([`b196ad4`](https://github.com/kristof-mattei/wsdd-rs/commit/b196ad45b3b648f7588091e083df970f896b8185))
- Updated npm packages by [Kristof Mattei](https://github.com/kristof-mattei) ([`79e5129`](https://github.com/kristof-mattei/wsdd-rs/commit/79e5129e640c62201cc72d4807e3ff44a8ad2033))
- Also bump rust-toolchain to rust 1.58.1 by [Kristof Mattei](https://github.com/kristof-mattei) ([`1f91934`](https://github.com/kristof-mattei/wsdd-rs/commit/1f919341edc6d1538f96ae02ec832424ea0a9395))
- Cleaned up rustfmt, added 2 settings by [Kristof Mattei](https://github.com/kristof-mattei) ([`b484519`](https://github.com/kristof-mattei/wsdd-rs/commit/b484519b041b4336e93bbc556d202f70f68bf73e))
- Set test comment mode by [Kristof Mattei](https://github.com/kristof-mattei) ([`137affd`](https://github.com/kristof-mattei/wsdd-rs/commit/137affd7ddec571febf32f235fa26ac8702da2eb))
- Formatting! by [Kristof Mattei](https://github.com/kristof-mattei) ([`f2ab063`](https://github.com/kristof-mattei/wsdd-rs/commit/f2ab06359a1a980404bf2aebd013e43aef804662))
- Don't create new comment, recycle! by [Kristof Mattei](https://github.com/kristof-mattei) ([`c3a7cb4`](https://github.com/kristof-mattei/wsdd-rs/commit/c3a7cb4dd9fa46c893969e84e42c5b673e7adb8b))
- Fixed title by [Kristof Mattei](https://github.com/kristof-mattei) ([`14bdc49`](https://github.com/kristof-mattei/wsdd-rs/commit/14bdc49a2c8135972be93fef36a425bd9b094c80))
- Correctly report test failure by [Kristof Mattei](https://github.com/kristof-mattei) ([`6250142`](https://github.com/kristof-mattei/wsdd-rs/commit/6250142008a5f74fad09c6088fa64ec87d5c49a5))
- Also update cargo & toolchain by [Kristof Mattei](https://github.com/kristof-mattei) ([`291be2a`](https://github.com/kristof-mattei/wsdd-rs/commit/291be2aa3dd1d15c726686b0dd71ff2e35bff341))
- Fail done properly by [Kristof Mattei](https://github.com/kristof-mattei) ([`9a420bf`](https://github.com/kristof-mattei/wsdd-rs/commit/9a420bf23ae315b64a7a0d20734de30db6ac01df))
- Made task file rust-analyzer compliant by [Kristof Mattei](https://github.com/kristof-mattei) ([`6f244be`](https://github.com/kristof-mattei/wsdd-rs/commit/6f244beea8c5c8232b66f51bb1dcd0d42759d223))
- Spacing and remove verbose by [Kristof Mattei](https://github.com/kristof-mattei) ([`abceeeb`](https://github.com/kristof-mattei/wsdd-rs/commit/abceeeb0e023cd1629df3540fe5f9d310b8dbd36))
- Add release test script by [Kristof Mattei](https://github.com/kristof-mattei) ([`0918c90`](https://github.com/kristof-mattei/wsdd-rs/commit/0918c90afafcb26396983767979f08dc46d5d7c0))
- Consolidated extensions by [Kristof Mattei](https://github.com/kristof-mattei) ([`7ebc90c`](https://github.com/kristof-mattei/wsdd-rs/commit/7ebc90c506e2570c0ec92145c4b4a6d23270c2cf))
- Add title (name) to step by [Kristof Mattei](https://github.com/kristof-mattei) ([`8f4396d`](https://github.com/kristof-mattei/wsdd-rs/commit/8f4396d247c865897e0088c6af23a54a0affef7c))
- Docker images names should always be lowercase by [Kristof Mattei](https://github.com/kristof-mattei) ([`9932b72`](https://github.com/kristof-mattei/wsdd-rs/commit/9932b72ad08d8a5eeacc0946b1fc367320c9e19f))
- Add shell name and consolidated format by [Kristof Mattei](https://github.com/kristof-mattei) ([`00ca5d7`](https://github.com/kristof-mattei/wsdd-rs/commit/00ca5d7c67d31eed62556cdcf12b0a77318a0be4))
- Delete unneeded file by [Kristof Mattei](https://github.com/kristof-mattei) ([`4734616`](https://github.com/kristof-mattei/wsdd-rs/commit/4734616fc8be237c5ee89130cd942fa971ad767f))
- Update packages by [Kristof Mattei](https://github.com/kristof-mattei) ([`c39ff7e`](https://github.com/kristof-mattei/wsdd-rs/commit/c39ff7e8cc8032f91fa8d765d600a1acce21e3de))
- Clean up semgrep file, update package-lock by [Kristof Mattei](https://github.com/kristof-mattei) ([`df7e1e4`](https://github.com/kristof-mattei/wsdd-rs/commit/df7e1e4d3942aa0f3b703de1c14005093ef41dec))
- Crlf to lf by [Kristof Mattei](https://github.com/kristof-mattei) ([`fdca795`](https://github.com/kristof-mattei/wsdd-rs/commit/fdca795c627dbed981e6ed02fe4287c37b29d169))
- Install latest semgrep by [Kristof Mattei](https://github.com/kristof-mattei) ([`b720d30`](https://github.com/kristof-mattei/wsdd-rs/commit/b720d30449d174b74e1ed3fa184d4c1e9e69f255))
- Use token to get more rules by [Kristof Mattei](https://github.com/kristof-mattei) ([`342529b`](https://github.com/kristof-mattei/wsdd-rs/commit/342529ba015edca81583186343b7d93949f5ac76))
- Try to speed up by using binstall by [Kristof Mattei](https://github.com/kristof-mattei) ([`ddf6fc7`](https://github.com/kristof-mattei/wsdd-rs/commit/ddf6fc7bb52110b4da4d67c3e380ed915442d848))
- And more 1.62 by [Kristof Mattei](https://github.com/kristof-mattei) ([`f048ac0`](https://github.com/kristof-mattei/wsdd-rs/commit/f048ac05a5aaed0f6a39ae632d7595c352acfaf1))
- Fix the binary names by [Kristof Mattei](https://github.com/kristof-mattei) ([`e700aaa`](https://github.com/kristof-mattei/wsdd-rs/commit/e700aaaae4cd095ab196892fb19e86cac143b8bf))
- Spacing, made lint-commits also use binstall by [Kristof Mattei](https://github.com/kristof-mattei) ([`c4daf59`](https://github.com/kristof-mattei/wsdd-rs/commit/c4daf591677669b2603f25019f5176dc850bbbe8))
- Updated file property to junit_files as per https://github.com/EnricoMi/publish-unit-test-result-action/pull/285 by [Kristof Mattei](https://github.com/kristof-mattei) ([`73a0ad7`](https://github.com/kristof-mattei/wsdd-rs/commit/73a0ad75fdb21be7081eb628fc2d8da728355629))
- Remove duplicate `USER`, not needed by [Kristof Mattei](https://github.com/kristof-mattei) ([`2bc87f5`](https://github.com/kristof-mattei/wsdd-rs/commit/2bc87f5cdc946847eef2f215f9316a45ec840f3b))
- Enable renovate by [Kristof Mattei](https://github.com/kristof-mattei) ([`741b4bd`](https://github.com/kristof-mattei/wsdd-rs/commit/741b4bd48ce77da72268caddf460cba3fe7ea75e))
- Explicitly set token to avoid failed uploads by [Kristof Mattei](https://github.com/kristof-mattei) ([`45e6bcf`](https://github.com/kristof-mattei/wsdd-rs/commit/45e6bcfbb31f1e1219db97bf65da1c33fdc64961))
- Disable coveralls, it's acting up by [Kristof Mattei](https://github.com/kristof-mattei) ([`e8ff3d3`](https://github.com/kristof-mattei/wsdd-rs/commit/e8ff3d3eca52fc746ef5ad8120071d9619f0b17e))
- Also include rust-specific configs by [Kristof Mattei](https://github.com/kristof-mattei) ([`0888cb2`](https://github.com/kristof-mattei/wsdd-rs/commit/0888cb2abb68acd808d532186220ebabe986de36))
- Fixed double update typo by [Kristof Mattei](https://github.com/kristof-mattei) ([`bc15a92`](https://github.com/kristof-mattei/wsdd-rs/commit/bc15a92e9c4eb0910f44a9368bbae281c5a4eb91))
- Testing renovate's custom file updater by [Kristof Mattei](https://github.com/kristof-mattei) ([`7918b9c`](https://github.com/kristof-mattei/wsdd-rs/commit/7918b9c204a40bd5b5ce19c8d3ad6abb61f2e148))
- Restored codecov, remove executable modifier by [Kristof Mattei](https://github.com/kristof-mattei) ([`b45eb0f`](https://github.com/kristof-mattei/wsdd-rs/commit/b45eb0f353f1928990d23fd54996ed97b70e1c61))
- Disable coveralls & codecov by [Kristof Mattei](https://github.com/kristof-mattei) ([`c43c49a`](https://github.com/kristof-mattei/wsdd-rs/commit/c43c49a500d053d5c1d2a5861a8ffa8d44281093))
- Put versions so that renovate can tag correctly by [Kristof Mattei](https://github.com/kristof-mattei) ([`dce5fd5`](https://github.com/kristof-mattei/wsdd-rs/commit/dce5fd57af8aa1a1a7722f4bfedc42e7be29a306))
- Remove variable from dockerfile by [Kristof Mattei](https://github.com/kristof-mattei) ([`1a47885`](https://github.com/kristof-mattei/wsdd-rs/commit/1a478854622fd3426534ebceac142ac2b633eaf5))
- Try codecov again by [Kristof Mattei](https://github.com/kristof-mattei) ([`f53b8db`](https://github.com/kristof-mattei/wsdd-rs/commit/f53b8dbce2882cfdbff917b4ee2261bc7fa47ad2))
- Node v18 by [Kristof Mattei](https://github.com/kristof-mattei) ([`33b78ea`](https://github.com/kristof-mattei/wsdd-rs/commit/33b78ea423dedd7d25bfc96395aa1f532347afa3))
- Bump package-lock.json by [Kristof Mattei](https://github.com/kristof-mattei) ([`1e0d6eb`](https://github.com/kristof-mattei/wsdd-rs/commit/1e0d6eb569c0928fc17eba447bf64a4fe6e4f809))
- Ensure we take the longest tag, v1.0.0 instead of v1 by [Kristof Mattei](https://github.com/kristof-mattei) ([`f9d106a`](https://github.com/kristof-mattei/wsdd-rs/commit/f9d106a78779f14e61abea3416341a0801268a3b))
- Updated devcontainer config by [Kristof Mattei](https://github.com/kristof-mattei) ([`fd84775`](https://github.com/kristof-mattei/wsdd-rs/commit/fd84775429513a4be51795a717b780eb303fcfdc))
- Move to node 20, make backtrace always compile release as we don't care about their internals by [Kristof Mattei](https://github.com/kristof-mattei) ([`47ce350`](https://github.com/kristof-mattei/wsdd-rs/commit/47ce350ee2b385ddb05e0f04271950fa344b11a1))
- Use lints by [Kristof Mattei](https://github.com/kristof-mattei) ([`3f9d4ef`](https://github.com/kristof-mattei/wsdd-rs/commit/3f9d4ef710834eb82812c2cba60986df58494117))
- DENY uninlined format args by [Kristof Mattei](https://github.com/kristof-mattei) ([`9a8e100`](https://github.com/kristof-mattei/wsdd-rs/commit/9a8e1007eba0101c9aa5cbefb1e1edcfb2bb5f2c))
- ALLOW uninlined format args by [Kristof Mattei](https://github.com/kristof-mattei) ([`73e964d`](https://github.com/kristof-mattei/wsdd-rs/commit/73e964d65776a2eed8c71af0ab734b9ef517f2ea))
- Remove redundant quotes by [Kristof Mattei](https://github.com/kristof-mattei) ([`50c419b`](https://github.com/kristof-mattei/wsdd-rs/commit/50c419b558e160a602b69911a6356fb2f875ced9))
- Bump uninlined format args priority by [Kristof Mattei](https://github.com/kristof-mattei) ([`61e818b`](https://github.com/kristof-mattei/wsdd-rs/commit/61e818b5e0f6f209e8f28d601e99ff98d3b922ea))
- Add mold, use lints by [Kristof Mattei](https://github.com/kristof-mattei) ([`7a06c47`](https://github.com/kristof-mattei/wsdd-rs/commit/7a06c474c0b4fcb9df8099bd46a933872d017b8c))
- Restore backtrace always optimize by [Kristof Mattei](https://github.com/kristof-mattei) ([`9f2d778`](https://github.com/kristof-mattei/wsdd-rs/commit/9f2d77895397e064a3b86e0e75624318181d3f27))
- Fix typo by [Kristof Mattei](https://github.com/kristof-mattei) ([`3bc4758`](https://github.com/kristof-mattei/wsdd-rs/commit/3bc4758d422559eab53724774bda44684c585eb3))
- Pin mold by [Kristof Mattei](https://github.com/kristof-mattei) ([`6222e7a`](https://github.com/kristof-mattei/wsdd-rs/commit/6222e7a5d096509d7b714b152c1dbfc4a5f32692))
- Disable function-next-line formatting, it looks weird by [Kristof Mattei](https://github.com/kristof-mattei) ([`1eb4dd2`](https://github.com/kristof-mattei/wsdd-rs/commit/1eb4dd2f28f2e6955ba36f09e464e6891b6d4c2c))
- Rename nextversion to next_version by [Kristof Mattei](https://github.com/kristof-mattei) ([`4821da4`](https://github.com/kristof-mattei/wsdd-rs/commit/4821da4b016aa974cffaf974c43165b504c1f125))
- Ensure run and debug from main add the right LOG settings by [Kristof Mattei](https://github.com/kristof-mattei) ([`d271883`](https://github.com/kristof-mattei/wsdd-rs/commit/d27188314fa89fdcac88034f612d5bce6a13bcb4))
- Console isn't useful, updated casing of levels by [Kristof Mattei](https://github.com/kristof-mattei) ([`0cb31d5`](https://github.com/kristof-mattei/wsdd-rs/commit/0cb31d5840aaf7672d71398a96e119fbc9d9a722))
- No trailing commas in json by [Kristof Mattei](https://github.com/kristof-mattei) ([`a7b01be`](https://github.com/kristof-mattei/wsdd-rs/commit/a7b01be89742c69a3a671fba6f674d7895cec524))
- Use internal console, not the terminal for debugging by [Kristof Mattei](https://github.com/kristof-mattei) ([`33e467c`](https://github.com/kristof-mattei/wsdd-rs/commit/33e467c0afbef21f88e46190f86ad01431cb41aa))
- Fix startColumn/endColumn being 0. Is invalid. Normalize json file for diffing, ignore output. Diff is expected by [Kristof Mattei](https://github.com/kristof-mattei) ([`d37020f`](https://github.com/kristof-mattei/wsdd-rs/commit/d37020fdd19bd9f2d7348fd7b9553dd0921afa6f))
- Explicitely set prettierrc's path by [Kristof Mattei](https://github.com/kristof-mattei) ([`3787f7f`](https://github.com/kristof-mattei/wsdd-rs/commit/3787f7f1842f1b72aad3ad93a86af660c438f138))
- Align title by [Kristof Mattei](https://github.com/kristof-mattei) ([`0a560bf`](https://github.com/kristof-mattei/wsdd-rs/commit/0a560bf62205abac716b75abe3a54d1776fbca81))
- Checkout to satisfy the codeql tool by [Kristof Mattei](https://github.com/kristof-mattei) ([`d6f858a`](https://github.com/kristof-mattei/wsdd-rs/commit/d6f858a3a1f026bb0c219e0dfdc199f3b3676af6))
- Rename semgrep job to make it register with semgrep by [Kristof Mattei](https://github.com/kristof-mattei) ([`9720764`](https://github.com/kristof-mattei/wsdd-rs/commit/9720764f82f17f202c8886bd638cf0faa36c4897))
- Use semgrep action, not container by [Kristof Mattei](https://github.com/kristof-mattei) ([`738b8de`](https://github.com/kristof-mattei/wsdd-rs/commit/738b8deb1606266e1106577b3f61231efe5b2d4c))
- Back to container, the action is outdated by [Kristof Mattei](https://github.com/kristof-mattei) ([`dc2bd52`](https://github.com/kristof-mattei/wsdd-rs/commit/dc2bd5258b484556d1600145067aa2a1fdb20d56))
- Add category by [Kristof Mattei](https://github.com/kristof-mattei) ([`df3df77`](https://github.com/kristof-mattei/wsdd-rs/commit/df3df77ba61c070a904f3d2f721cb245a0ac6ad9))
- Semgrep 1 job by [Kristof Mattei](https://github.com/kristof-mattei) ([`5c6c2ee`](https://github.com/kristof-mattei/wsdd-rs/commit/5c6c2ee8527a899ec058e6194fea015c957e23a9))
- Fix filename by [Kristof Mattei](https://github.com/kristof-mattei) ([`3802280`](https://github.com/kristof-mattei/wsdd-rs/commit/3802280c2239d9a4174a315ccd172cfe8fc7f181))
- Allow warnings in test by [Kristof Mattei](https://github.com/kristof-mattei) ([`83d3bb2`](https://github.com/kristof-mattei/wsdd-rs/commit/83d3bb205342485cf9f3ff8f87c20cd1a9df616e))
- Allow warnings in test by [Kristof Mattei](https://github.com/kristof-mattei) ([`e49075f`](https://github.com/kristof-mattei/wsdd-rs/commit/e49075f2c6d6ab5b98e0d81304a2a6acad966c8a))
- Set checks with new API by [Kristof Mattei](https://github.com/kristof-mattei) ([`8361952`](https://github.com/kristof-mattei/wsdd-rs/commit/83619524f171939a235a921255eea4f52c4e9e07))
- Fix ] typo by [Kristof Mattei](https://github.com/kristof-mattei) ([`3648333`](https://github.com/kristof-mattei/wsdd-rs/commit/3648333faa3377507bef44aa89fdbc06882293d3))
- Try codecov by [Kristof Mattei](https://github.com/kristof-mattei) ([`e1dd293`](https://github.com/kristof-mattei/wsdd-rs/commit/e1dd29358d55d597f95fa4053b76a7a99b1154f7))
- Support for ARM64 by [Kristof Mattei](https://github.com/kristof-mattei) ([`8658748`](https://github.com/kristof-mattei/wsdd-rs/commit/865874837be48194e825e92178951bdd7859d744))
- Try OCI by [Kristof Mattei](https://github.com/kristof-mattei) ([`d40e4f7`](https://github.com/kristof-mattei/wsdd-rs/commit/d40e4f7901c299a5429579c484e5fbc3c24716dc))
- Build with matrix by [Kristof Mattei](https://github.com/kristof-mattei) ([`87566ad`](https://github.com/kristof-mattei/wsdd-rs/commit/87566adcc016b050b52b7749ce47183f7d78e791))
- Also add rust target to name by [Kristof Mattei](https://github.com/kristof-mattei) ([`fa11cb5`](https://github.com/kristof-mattei/wsdd-rs/commit/fa11cb5b76646809cd5de6451a07818bec922b93))
- Correct params by [Kristof Mattei](https://github.com/kristof-mattei) ([`3b4513c`](https://github.com/kristof-mattei/wsdd-rs/commit/3b4513c6dfd7d46a21b41594173de731f9139ece))
- Debugging by [Kristof Mattei](https://github.com/kristof-mattei) ([`89153e2`](https://github.com/kristof-mattei/wsdd-rs/commit/89153e203b481aa34552ffdb093e608138b5bc10))
- Export docker by [Kristof Mattei](https://github.com/kristof-mattei) ([`5cff099`](https://github.com/kristof-mattei/wsdd-rs/commit/5cff0993fca0e1a278b63e91059474efe6853486))
- Prettier by [Kristof Mattei](https://github.com/kristof-mattei) ([`abe1135`](https://github.com/kristof-mattei/wsdd-rs/commit/abe113575b1383bb35be5849d65ced7b7bf7b240))
- Linker for aarch64 by [Kristof Mattei](https://github.com/kristof-mattei) ([`112a197`](https://github.com/kristof-mattei/wsdd-rs/commit/112a19734f542c4ce61a93e1e1d365dbc4b0619d))
- Copy in linker into docker container by [Kristof Mattei](https://github.com/kristof-mattei) ([`57ff932`](https://github.com/kristof-mattei/wsdd-rs/commit/57ff9320ee1aa210641ea66041351a3d308cd9a0))
- Arm64 by [Kristof Mattei](https://github.com/kristof-mattei) ([`9510d6d`](https://github.com/kristof-mattei/wsdd-rs/commit/9510d6d00bbb8b67a8317f3e452fc5fda93b0036))
- Minor build changes, formatting by [Kristof Mattei](https://github.com/kristof-mattei) ([`8b1e9f8`](https://github.com/kristof-mattei/wsdd-rs/commit/8b1e9f8aa2e6a37c268dd7587d0912d251afdea4))
- Fix typo by [Kristof Mattei](https://github.com/kristof-mattei) ([`3a3e968`](https://github.com/kristof-mattei/wsdd-rs/commit/3a3e96855b5eadc81a2d0704a1c4de6569d721a5))
- Also rebuild when .nvmrc changes by [Kristof Mattei](https://github.com/kristof-mattei) ([`6155455`](https://github.com/kristof-mattei/wsdd-rs/commit/61554551d015d07fb230e09d8d5e33da2cfd1e54))
- Always run reporting, even when no changes as reports are mandatory by [Kristof Mattei](https://github.com/kristof-mattei) ([`c86f535`](https://github.com/kristof-mattei/wsdd-rs/commit/c86f5353d6813262e0bf327dbe2db641f87d363c))
- Disable codecov running plugins, disable codecov searching by [Kristof Mattei](https://github.com/kristof-mattei) ([`c946f90`](https://github.com/kristof-mattei/wsdd-rs/commit/c946f90a1a119f7f97f1e2830c2c55eef3050c6a))
- Add linebreaks in the if statements, otherwise the vscode parser gets upset by [Kristof Mattei](https://github.com/kristof-mattei) ([`79ecc87`](https://github.com/kristof-mattei/wsdd-rs/commit/79ecc8745e7629e60c75b1990aae2850543eb4d0))
- Remove unneeded id by [Kristof Mattei](https://github.com/kristof-mattei) ([`81b3536`](https://github.com/kristof-mattei/wsdd-rs/commit/81b35367789ed5722e391766ed52dd73b02ac259))
- Change name by [Kristof Mattei](https://github.com/kristof-mattei) ([`7bcbcb6`](https://github.com/kristof-mattei/wsdd-rs/commit/7bcbcb6b9a667327f8b239b4f49743efc6e55130))
- Separate the name so the rename script doesn't update it by [Kristof Mattei](https://github.com/kristof-mattei) ([`db3de07`](https://github.com/kristof-mattei/wsdd-rs/commit/db3de077fe7c68dfd00b94332eb776c889abc19b))
- Enforce_admins should be null if you want to disable it... by [Kristof Mattei](https://github.com/kristof-mattei) ([`97a3c84`](https://github.com/kristof-mattei/wsdd-rs/commit/97a3c846ebfaa2489bb7af87f4149ec7b9276efc))
- Formatting by [Kristof Mattei](https://github.com/kristof-mattei) ([`40fb5bb`](https://github.com/kristof-mattei/wsdd-rs/commit/40fb5bb3829c9aaac61a6e3de2db6d9407385c0f))
- Syntax consistency, as -> AS by [Kristof Mattei](https://github.com/kristof-mattei) in [#100](https://github.com/kristof-mattei/wsdd-rs/pull/100) ([`ba8d334`](https://github.com/kristof-mattei/wsdd-rs/commit/ba8d3344466d98c4ddd2260291cecbe946c7c9ec))
- Formatting by [Kristof Mattei](https://github.com/kristof-mattei) in [#100](https://github.com/kristof-mattei/wsdd-rs/pull/100) ([`773e45a`](https://github.com/kristof-mattei/wsdd-rs/commit/773e45a7839624fef2056ed1e7f4e37339860f23))
- Rewrite in progress by [Kristof Mattei](https://github.com/kristof-mattei) ([`fbec117`](https://github.com/kristof-mattei/wsdd-rs/commit/fbec117ae61bea17cabf6ed4096900430fe046f0))
- Remove unneeded .ci by [Kristof Mattei](https://github.com/kristof-mattei) ([`3be9c19`](https://github.com/kristof-mattei/wsdd-rs/commit/3be9c19e347578b89a0c2e9b3448e5df3e9aeaee))
- Formatting by [Kristof Mattei](https://github.com/kristof-mattei) ([`978f4b2`](https://github.com/kristof-mattei/wsdd-rs/commit/978f4b2a669b1d2f6ab3d9e7d738ab2b87516be4))
- Enable more lints by [Kristof Mattei](https://github.com/kristof-mattei) ([`4cb6bb7`](https://github.com/kristof-mattei/wsdd-rs/commit/4cb6bb7967f130408917be3a75e19421c5fedb86))
- Ensure we have oras by [Kristof Mattei](https://github.com/kristof-mattei) ([`adb17dd`](https://github.com/kristof-mattei/wsdd-rs/commit/adb17dd3071a0f100b7f9b25d5ee79b2af0594da))
- Fix title by [Kristof Mattei](https://github.com/kristof-mattei) ([`1ecfb70`](https://github.com/kristof-mattei/wsdd-rs/commit/1ecfb70f8778f65098b117403bbc1574a2f6a017))
- Install cargo-binstall from updated url by [Kristof Mattei](https://github.com/kristof-mattei) ([`8172e7f`](https://github.com/kristof-mattei/wsdd-rs/commit/8172e7fe5a8996eb4b499ccd4ee443f7e5ee2cca))
- Package cleanup by [Kristof Mattei](https://github.com/kristof-mattei) ([`0d5c138`](https://github.com/kristof-mattei/wsdd-rs/commit/0d5c1386881454c6cf91e2e889545f14aa5c1037))
- Format files, exclude python cache by [Kristof Mattei](https://github.com/kristof-mattei) ([`6841340`](https://github.com/kristof-mattei/wsdd-rs/commit/68413402fc2e62f690d4fd4efe8232c7618edf02))
- More progress on rewriting by [Kristof Mattei](https://github.com/kristof-mattei) ([`19cd4b5`](https://github.com/kristof-mattei/wsdd-rs/commit/19cd4b59c91163676728dfaab1efdf4da48f60db))
- More progress on rewriting by [Kristof Mattei](https://github.com/kristof-mattei) ([`681cf40`](https://github.com/kristof-mattei/wsdd-rs/commit/681cf40d35cb66862c9e8ee6281f1a4175e4e5a5))
- Progress by [Kristof Mattei](https://github.com/kristof-mattei) ([`60d0d16`](https://github.com/kristof-mattei/wsdd-rs/commit/60d0d1609aad0e546d541e50661215d26f98bf83))
- Rust 1.85.0 by [Kristof Mattei](https://github.com/kristof-mattei) ([`fbf3934`](https://github.com/kristof-mattei/wsdd-rs/commit/fbf3934cb204abfe589926f3537ebcc51d55e17d))
- Format dockerfile by [Kristof Mattei](https://github.com/kristof-mattei) in [#346](https://github.com/kristof-mattei/wsdd-rs/pull/346) ([`edb1f30`](https://github.com/kristof-mattei/wsdd-rs/commit/edb1f309e3326acbad14b3b83aea65b53e12e506))
- Fmt also 1.85.0 by [Kristof Mattei](https://github.com/kristof-mattei) in [#346](https://github.com/kristof-mattei/wsdd-rs/pull/346) ([`c9488e3`](https://github.com/kristof-mattei/wsdd-rs/commit/c9488e384c6ac0816b2a02574f18e0e54eff3b12))
- Use vec! with Option, slightly easier to read by [Kristof Mattei](https://github.com/kristof-mattei) ([`e2e20ac`](https://github.com/kristof-mattei/wsdd-rs/commit/e2e20ac1b8491da1a924ebe5f4bb05a4290c8449))
- Remove oras by [Kristof Mattei](https://github.com/kristof-mattei) in [#350](https://github.com/kristof-mattei/wsdd-rs/pull/350) ([`8eceae9`](https://github.com/kristof-mattei/wsdd-rs/commit/8eceae99297f4f5900549ef08f6105df530069cb))
- Forgot `push` by [Kristof Mattei](https://github.com/kristof-mattei) in [#350](https://github.com/kristof-mattei/wsdd-rs/pull/350) ([`6842ab4`](https://github.com/kristof-mattei/wsdd-rs/commit/6842ab4e26a3417520d3334da6fd542d1d240871))
- Push by tag, not filepath... by [Kristof Mattei](https://github.com/kristof-mattei) in [#350](https://github.com/kristof-mattei/wsdd-rs/pull/350) ([`cb03a00`](https://github.com/kristof-mattei/wsdd-rs/commit/cb03a00f208e2e3116f048bc6dcd42615933d90d))
- Add logging, try remove unneeded (?) buildx by [Kristof Mattei](https://github.com/kristof-mattei) in [#350](https://github.com/kristof-mattei/wsdd-rs/pull/350) ([`baafce6`](https://github.com/kristof-mattei/wsdd-rs/commit/baafce66428bb303013f3dbc2760556cbbeca150))
- Progress by [Kristof Mattei](https://github.com/kristof-mattei) ([`c28f227`](https://github.com/kristof-mattei/wsdd-rs/commit/c28f227fc45950563cd6692670fabb5d324840aa))
- Fix for rustup 1.28.0 not installing needed toolchain by default by [Kristof Mattei](https://github.com/kristof-mattei) in [#370](https://github.com/kristof-mattei/wsdd-rs/pull/370) ([`9f283b7`](https://github.com/kristof-mattei/wsdd-rs/commit/9f283b736f6e0f03ac8c2afaa2fda5cbbb86896d))
- Install rust-fmt by [Kristof Mattei](https://github.com/kristof-mattei) in [#370](https://github.com/kristof-mattei/wsdd-rs/pull/370) ([`234465e`](https://github.com/kristof-mattei/wsdd-rs/commit/234465e358cc52c0fead88af8f2116bac0f632b7))
- Use working-directory by [Kristof Mattei](https://github.com/kristof-mattei) in [#370](https://github.com/kristof-mattei/wsdd-rs/pull/370) ([`e7e90d5`](https://github.com/kristof-mattei/wsdd-rs/commit/e7e90d51a297e56a3fabc95ee2ade32c4150bb57))
- Set working-directory by [Kristof Mattei](https://github.com/kristof-mattei) in [#370](https://github.com/kristof-mattei/wsdd-rs/pull/370) ([`f657766`](https://github.com/kristof-mattei/wsdd-rs/commit/f657766fd5b75716fa316bd1ad90c5d7c32e975b))
- Ensure we restore symlinks by [Kristof Mattei](https://github.com/kristof-mattei) in [#370](https://github.com/kristof-mattei/wsdd-rs/pull/370) ([`ceede20`](https://github.com/kristof-mattei/wsdd-rs/commit/ceede20c91e783b56d32c109e7e989834ea38cfe))
- Build container by [Kristof Mattei](https://github.com/kristof-mattei) in [#380](https://github.com/kristof-mattei/wsdd-rs/pull/380) ([`3b9e665`](https://github.com/kristof-mattei/wsdd-rs/commit/3b9e66594e774fbebabf174f0bcad1de28ddcd56))
- More constants by [Kristof Mattei](https://github.com/kristof-mattei) ([`973e888`](https://github.com/kristof-mattei/wsdd-rs/commit/973e8883f3ad4c02f3d20a2c333ec31c04781241))
- Added generic body parser by [Kristof Mattei](https://github.com/kristof-mattei) ([`5c06b41`](https://github.com/kristof-mattei/wsdd-rs/commit/5c06b418a903b9118744bc695ec4b96d4b0d8e54))
- Cleaned up file, renamed for clarity by [Kristof Mattei](https://github.com/kristof-mattei) ([`c18756b`](https://github.com/kristof-mattei/wsdd-rs/commit/c18756bfe4cedd0878fc8be030a45e13d50fadb7))
- Allow passing in type by [Kristof Mattei](https://github.com/kristof-mattei) ([`3eea874`](https://github.com/kristof-mattei/wsdd-rs/commit/3eea87445041c5dda6ffd8f34a31a07f29e7ba57))
- Add resolve, probe handlers, allow for retrieval of built message's message id by [Kristof Mattei](https://github.com/kristof-mattei) ([`c77014a`](https://github.com/kristof-mattei/wsdd-rs/commit/c77014ad621c518dff2941969ad3b85aa2df9047))
- Delay sending hello by [Kristof Mattei](https://github.com/kristof-mattei) ([`3385802`](https://github.com/kristof-mattei/wsdd-rs/commit/33858021b45badd64fa4db3e4fb9fa83dd82d3d8))
- Initial version of client by [Kristof Mattei](https://github.com/kristof-mattei) ([`0f48b89`](https://github.com/kristof-mattei/wsdd-rs/commit/0f48b895529f1fddcdb0cde035251a773e2afe23))
- Extract handled message list to shared place by [Kristof Mattei](https://github.com/kristof-mattei) ([`319ed4f`](https://github.com/kristof-mattei/wsdd-rs/commit/319ed4f299897f1a584dd007bb08cc3479eb2d2d))
- Remove (crate), we're not a lib by [Kristof Mattei](https://github.com/kristof-mattei) ([`be51ac0`](https://github.com/kristof-mattei/wsdd-rs/commit/be51ac0d17d5b694d12d287c8876b59fbe67b8ee))
- Expand docs by [Kristof Mattei](https://github.com/kristof-mattei) ([`93c04cc`](https://github.com/kristof-mattei/wsdd-rs/commit/93c04cc753ebd41cd3a909bb3eeaf9e59d5fa4a9))
- Added hello with xsd to prove its correct by [Kristof Mattei](https://github.com/kristof-mattei) ([`f2be343`](https://github.com/kristof-mattei/wsdd-rs/commit/f2be3435d4580f24385e2f2bad3b538818b0bf94))
- Fmt by [Kristof Mattei](https://github.com/kristof-mattei) ([`5100e0a`](https://github.com/kristof-mattei/wsdd-rs/commit/5100e0a3f066108aa3a60c6c23d59ffc105dbc5f))
- Progress on xml parsing by [Kristof Mattei](https://github.com/kristof-mattei) ([`77cc46f`](https://github.com/kristof-mattei/wsdd-rs/commit/77cc46f3957ad17707bb76eb65d6c3d757bbfab1))
- Add template clippy.toml by [Kristof Mattei](https://github.com/kristof-mattei) ([`307cbdb`](https://github.com/kristof-mattei/wsdd-rs/commit/307cbdb563c89194cf50119410509e4f4030659b))
- Remove incorrect comment by [Kristof Mattei](https://github.com/kristof-mattei) ([`82a8d6d`](https://github.com/kristof-mattei/wsdd-rs/commit/82a8d6d47279919c074137571d5901367e9826d3))
- Ignore generated changelog by [Kristof Mattei](https://github.com/kristof-mattei) ([`9084f3f`](https://github.com/kristof-mattei/wsdd-rs/commit/9084f3fe60d2794d98ca6fff47428c169a8f3f80))
- Http server skeleton by [Kristof Mattei](https://github.com/kristof-mattei) in [#421](https://github.com/kristof-mattei/wsdd-rs/pull/421) ([`74074f0`](https://github.com/kristof-mattei/wsdd-rs/commit/74074f03563c4f67ce917aa4c21547602dbc834d))
- Fix spurious await, fix missing await by [Kristof Mattei](https://github.com/kristof-mattei) in [#421](https://github.com/kristof-mattei/wsdd-rs/pull/421) ([`5e6a565`](https://github.com/kristof-mattei/wsdd-rs/commit/5e6a565cfb6acad9125b08534f1b8a8a2c4ab9e1))
- Progress http-server by [Kristof Mattei](https://github.com/kristof-mattei) in [#432](https://github.com/kristof-mattei/wsdd-rs/pull/432) ([`5853496`](https://github.com/kristof-mattei/wsdd-rs/commit/5853496a5eaafbe213d9b08c98b51b1f41f60072))
- Clippy 1.86 fixes by [Kristof Mattei](https://github.com/kristof-mattei) in [#434](https://github.com/kristof-mattei/wsdd-rs/pull/434) ([`1ba9e82`](https://github.com/kristof-mattei/wsdd-rs/commit/1ba9e82c8de2d8fd2ba93018639ec3683e95c9e6))
- Clippy 1.86 fixes by [Kristof Mattei](https://github.com/kristof-mattei) in [#435](https://github.com/kristof-mattei/wsdd-rs/pull/435) ([`86028aa`](https://github.com/kristof-mattei/wsdd-rs/commit/86028aa67c6c277525a822b36fe43bf1e7f4bba1))
- Disable required signatures by [Kristof Mattei](https://github.com/kristof-mattei) in [#436](https://github.com/kristof-mattei/wsdd-rs/pull/436) ([`445e425`](https://github.com/kristof-mattei/wsdd-rs/commit/445e4253a7dcbe8fac577cdcaff328466590abe1))
- Prepare for upstream merge by [Kristof Mattei](https://github.com/kristof-mattei) in [#473](https://github.com/kristof-mattei/wsdd-rs/pull/473) ([`54ecb3c`](https://github.com/kristof-mattei/wsdd-rs/commit/54ecb3cd94d78821745ff857660d97d409388ace))
- Set default debug visualizer by [Kristof Mattei](https://github.com/kristof-mattei) in [#473](https://github.com/kristof-mattei/wsdd-rs/pull/473) ([`6941793`](https://github.com/kristof-mattei/wsdd-rs/commit/69417931ad3e2506dbee9732bef5b1ef9649c885))
- Update debug setup by [Kristof Mattei](https://github.com/kristof-mattei) in [#473](https://github.com/kristof-mattei/wsdd-rs/pull/473) ([`59756b7`](https://github.com/kristof-mattei/wsdd-rs/commit/59756b712762276d2032290b7d24f3a9e900d059))
- Formatting by [Kristof Mattei](https://github.com/kristof-mattei) in [#473](https://github.com/kristof-mattei/wsdd-rs/pull/473) ([`a41e50f`](https://github.com/kristof-mattei/wsdd-rs/commit/a41e50fde3e06f2e2172a38fde07f518748923c7))
- Disable let_and_return by [Kristof Mattei](https://github.com/kristof-mattei) ([`5c07fd8`](https://github.com/kristof-mattei/wsdd-rs/commit/5c07fd84c7e20b87255c41e2868cb8abe5333b5d))
- Disable clippy warning by [Kristof Mattei](https://github.com/kristof-mattei) ([`dbb2ffe`](https://github.com/kristof-mattei/wsdd-rs/commit/dbb2ffe7593fd461dda5db14552c08a60689a7a1))
- Change wording by [Kristof Mattei](https://github.com/kristof-mattei) in [#504](https://github.com/kristof-mattei/wsdd-rs/pull/504) ([`34fb4cf`](https://github.com/kristof-mattei/wsdd-rs/commit/34fb4cf3eda6724b074e3ce877a733dfaf8780cf))
- Formatting by [Kristof Mattei](https://github.com/kristof-mattei) in [#504](https://github.com/kristof-mattei/wsdd-rs/pull/504) ([`f3dde64`](https://github.com/kristof-mattei/wsdd-rs/commit/f3dde6447ec7fc4eadd646da761b872e21fdd6a2))
- I686 is 32-bit, we need 64-bit by [Kristof Mattei](https://github.com/kristof-mattei) in [#512](https://github.com/kristof-mattei/wsdd-rs/pull/512) ([`e57dbf8`](https://github.com/kristof-mattei/wsdd-rs/commit/e57dbf819b37fe82bab231af7c693a8bb32cc04c))
- Remove need for build & targetplatform in scripts by [Kristof Mattei](https://github.com/kristof-mattei) in [#512](https://github.com/kristof-mattei/wsdd-rs/pull/512) ([`13b8275`](https://github.com/kristof-mattei/wsdd-rs/commit/13b827509a357046309726f116cdfb611753d266))
- More precise coverage, don't include test/** by [Kristof Mattei](https://github.com/kristof-mattei) in [#512](https://github.com/kristof-mattei/wsdd-rs/pull/512) ([`83002c7`](https://github.com/kristof-mattei/wsdd-rs/commit/83002c72807cf5ffe0b77fcc16f7353eeefe46fe))
- Make wget more robust by [Kristof Mattei](https://github.com/kristof-mattei) in [#512](https://github.com/kristof-mattei/wsdd-rs/pull/512) ([`a7e1e60`](https://github.com/kristof-mattei/wsdd-rs/commit/a7e1e60645a975d9787f1681273af3b8b22326fc))
- Remove customization, packages now work oob with binstall by [Kristof Mattei](https://github.com/kristof-mattei) in [#512](https://github.com/kristof-mattei/wsdd-rs/pull/512) ([`c85dd07`](https://github.com/kristof-mattei/wsdd-rs/commit/c85dd0741ff01084504eb2d18c53efcb57a5f37b))
- Convention: bash variable names are lowercase by [Kristof Mattei](https://github.com/kristof-mattei) in [#512](https://github.com/kristof-mattei/wsdd-rs/pull/512) ([`dc27ba1`](https://github.com/kristof-mattei/wsdd-rs/commit/dc27ba1dc0d30acc3765a6369749891823bf5a70))
- Consolidation of scripts by [Kristof Mattei](https://github.com/kristof-mattei) in [#512](https://github.com/kristof-mattei/wsdd-rs/pull/512) ([`0a075f6`](https://github.com/kristof-mattei/wsdd-rs/commit/0a075f6204c8e468fa8027314dc89ed552b5d839))
- Move away from env, use output by [Kristof Mattei](https://github.com/kristof-mattei) in [#512](https://github.com/kristof-mattei/wsdd-rs/pull/512) ([`a6a7b2c`](https://github.com/kristof-mattei/wsdd-rs/commit/a6a7b2c240dfc8f005740d3b15b9a1e5473f7a4d))
- Even more variables by [Kristof Mattei](https://github.com/kristof-mattei) in [#512](https://github.com/kristof-mattei/wsdd-rs/pull/512) ([`64866e5`](https://github.com/kristof-mattei/wsdd-rs/commit/64866e5bc5547d3b4ef13329f07708f59a0c1c6b))
- Fix output by [Kristof Mattei](https://github.com/kristof-mattei) in [#512](https://github.com/kristof-mattei/wsdd-rs/pull/512) ([`39aecb7`](https://github.com/kristof-mattei/wsdd-rs/commit/39aecb7f88547541cb73a0daea054cba7bafc37f))
- Group variables in single step by [Kristof Mattei](https://github.com/kristof-mattei) in [#512](https://github.com/kristof-mattei/wsdd-rs/pull/512) ([`793b007`](https://github.com/kristof-mattei/wsdd-rs/commit/793b0079596c261547767c8e939b31d12345e336))
- Set revision explicitely by [Kristof Mattei](https://github.com/kristof-mattei) in [#512](https://github.com/kristof-mattei/wsdd-rs/pull/512) ([`1ca21b9`](https://github.com/kristof-mattei/wsdd-rs/commit/1ca21b9c350223869f42f51e85cf6311b2ca7307))
- Fix strip-components, it caused nothing to be placed by [Kristof Mattei](https://github.com/kristof-mattei) in [#512](https://github.com/kristof-mattei/wsdd-rs/pull/512) ([`b88f13c`](https://github.com/kristof-mattei/wsdd-rs/commit/b88f13c48b7a68493819786d1c7e3ddf70e81526))
- Move scripts by [Kristof Mattei](https://github.com/kristof-mattei) in [#520](https://github.com/kristof-mattei/wsdd-rs/pull/520) ([`242ce77`](https://github.com/kristof-mattei/wsdd-rs/commit/242ce77b6b07062f09cecc116df82720af27fb2f))
- Fix typo by [Kristof Mattei](https://github.com/kristof-mattei) in [#520](https://github.com/kristof-mattei/wsdd-rs/pull/520) ([`0ac7ffb`](https://github.com/kristof-mattei/wsdd-rs/commit/0ac7ffb096832c33b15a2369f9a101849c342ffb))
- Upgrade before installing by [Kristof Mattei](https://github.com/kristof-mattei) in [#548](https://github.com/kristof-mattei/wsdd-rs/pull/548) ([`8887b23`](https://github.com/kristof-mattei/wsdd-rs/commit/8887b2380320aaf84268ac9f199b6b453b47c893))
- Fix deprecation warning by [Kristof Mattei](https://github.com/kristof-mattei) in [#548](https://github.com/kristof-mattei/wsdd-rs/pull/548) ([`837157b`](https://github.com/kristof-mattei/wsdd-rs/commit/837157b57a19dfefa416576f38b7d597030d9d83))
- Don't prompt to accept commit when no conflicts by [Kristof Mattei](https://github.com/kristof-mattei) in [#548](https://github.com/kristof-mattei/wsdd-rs/pull/548) ([`e0677f8`](https://github.com/kristof-mattei/wsdd-rs/commit/e0677f83c9c49b189b96f5136b327f722de0e85c))
- Caching doesn't need the runner's OS by [Kristof Mattei](https://github.com/kristof-mattei) in [#555](https://github.com/kristof-mattei/wsdd-rs/pull/555) ([`f6c6e07`](https://github.com/kristof-mattei/wsdd-rs/commit/f6c6e07f96ef39a9927b6959976115a69d1a4c88))
- Disable telemetry, use oidc by [Kristof Mattei](https://github.com/kristof-mattei) in [#555](https://github.com/kristof-mattei/wsdd-rs/pull/555) ([`0b862de`](https://github.com/kristof-mattei/wsdd-rs/commit/0b862dea6cb59aa90c377cdf2a622c68a4a1e57a))
- Add coveralls by [Kristof Mattei](https://github.com/kristof-mattei) in [#555](https://github.com/kristof-mattei/wsdd-rs/pull/555) ([`e9fe37b`](https://github.com/kristof-mattei/wsdd-rs/commit/e9fe37b857938501c790abd7c63eb99633a73b8e))
- Split command, remove prefix by [Kristof Mattei](https://github.com/kristof-mattei) in [#555](https://github.com/kristof-mattei/wsdd-rs/pull/555) ([`61fb123`](https://github.com/kristof-mattei/wsdd-rs/commit/61fb1236d3451146507548f0efab8e5a4eb590c5))
- Testing by [Kristof Mattei](https://github.com/kristof-mattei) in [#555](https://github.com/kristof-mattei/wsdd-rs/pull/555) ([`3de7372`](https://github.com/kristof-mattei/wsdd-rs/commit/3de73727c81184cd5f2f492d27a6664d4519a314))
- Cargo binstall defaults to cargo install when not found by [Kristof Mattei](https://github.com/kristof-mattei) in [#555](https://github.com/kristof-mattei/wsdd-rs/pull/555) ([`61cf619`](https://github.com/kristof-mattei/wsdd-rs/commit/61cf6192a81156d3e81026058d4f4e8c0cdf54b8))
- Alphabet by [Kristof Mattei](https://github.com/kristof-mattei) in [#555](https://github.com/kristof-mattei/wsdd-rs/pull/555) ([`e6d1bef`](https://github.com/kristof-mattei/wsdd-rs/commit/e6d1beffdac232a3f25358804bd22539db56cca5))
- Formatting by [Kristof Mattei](https://github.com/kristof-mattei) in [#556](https://github.com/kristof-mattei/wsdd-rs/pull/556) ([`6fb033f`](https://github.com/kristof-mattei/wsdd-rs/commit/6fb033fbb4458100673639f29835a6af0496b5a0))
- Disable raw-entry & allocator-api2 (they were enabled by default by hashbrown) by [Kristof Mattei](https://github.com/kristof-mattei) in [#559](https://github.com/kristof-mattei/wsdd-rs/pull/559) ([`ccb665a`](https://github.com/kristof-mattei/wsdd-rs/commit/ccb665a8c0362eb71e7b506eb18bf614b82699ff))
- Shuffle stuff around by [Kristof Mattei](https://github.com/kristof-mattei) in [#564](https://github.com/kristof-mattei/wsdd-rs/pull/564) ([`cd283f4`](https://github.com/kristof-mattei/wsdd-rs/commit/cd283f4470b10eb7509b6c4634e20548b4d74f43))
- Disable multiple_crate_versions, it's just noise by [Kristof Mattei](https://github.com/kristof-mattei) in [#568](https://github.com/kristof-mattei/wsdd-rs/pull/568) ([`c9dee4b`](https://github.com/kristof-mattei/wsdd-rs/commit/c9dee4bc1e7e8d99750843b3883ed8b327062655))
- Update comment by [Kristof Mattei](https://github.com/kristof-mattei) in [#568](https://github.com/kristof-mattei/wsdd-rs/pull/568) ([`0ddb54f`](https://github.com/kristof-mattei/wsdd-rs/commit/0ddb54f6ec28a11d5839f9d47f7cb0732b4b16b7))
- Cleanup by [Kristof Mattei](https://github.com/kristof-mattei) in [#578](https://github.com/kristof-mattei/wsdd-rs/pull/578) ([`f113c99`](https://github.com/kristof-mattei/wsdd-rs/commit/f113c99f22a429bf6f743289129a5d0a3ea69f15))
- Don't push image cargo build/test/... failed by [Kristof Mattei](https://github.com/kristof-mattei) in [#578](https://github.com/kristof-mattei/wsdd-rs/pull/578) ([`bbc21d0`](https://github.com/kristof-mattei/wsdd-rs/commit/bbc21d076d767fe5fa393f782b7dcc43b63d831d))
- Fix dockerfile instruction order by [Kristof Mattei](https://github.com/kristof-mattei) in [#578](https://github.com/kristof-mattei/wsdd-rs/pull/578) ([`6013577`](https://github.com/kristof-mattei/wsdd-rs/commit/6013577f1f0615e0cf8d1c861c5b3bcc0d421df9))
- Cleanup by [Kristof Mattei](https://github.com/kristof-mattei) in [#591](https://github.com/kristof-mattei/wsdd-rs/pull/591) ([`1135c86`](https://github.com/kristof-mattei/wsdd-rs/commit/1135c86230b38095743a9cb189064872fcb3a51a))
- Rust doesn't support manual mode, no need to pre-build by [Kristof Mattei](https://github.com/kristof-mattei) in [#594](https://github.com/kristof-mattei/wsdd-rs/pull/594) ([`e932a61`](https://github.com/kristof-mattei/wsdd-rs/commit/e932a6182bc42113faf8ff9aecc9a3c551897236))
- Remove glob from path by [Kristof Mattei](https://github.com/kristof-mattei) in [#594](https://github.com/kristof-mattei/wsdd-rs/pull/594) ([`faf30f8`](https://github.com/kristof-mattei/wsdd-rs/commit/faf30f8f10ecc0d43c0d07f1fed5883694f5ef2d))
- Settings update by [Kristof Mattei](https://github.com/kristof-mattei) in [#595](https://github.com/kristof-mattei/wsdd-rs/pull/595) ([`be03d72`](https://github.com/kristof-mattei/wsdd-rs/commit/be03d72b4def3a601986845cd063edd915e71daa))
- Enable clone_on_ref_ptr by [Kristof Mattei](https://github.com/kristof-mattei) in [#603](https://github.com/kristof-mattei/wsdd-rs/pull/603) ([`1afa75c`](https://github.com/kristof-mattei/wsdd-rs/commit/1afa75c15ffd8409cacab55724fbdeb171bef55e))
- Cleanup by [Kristof Mattei](https://github.com/kristof-mattei) in [#607](https://github.com/kristof-mattei/wsdd-rs/pull/607) ([`146c27d`](https://github.com/kristof-mattei/wsdd-rs/commit/146c27dc94d80bb1a3dfc3fa2a3459c3ea29d7cd))
- Fmt by [Kristof Mattei](https://github.com/kristof-mattei) in [#608](https://github.com/kristof-mattei/wsdd-rs/pull/608) ([`e28e2d9`](https://github.com/kristof-mattei/wsdd-rs/commit/e28e2d9467de13ed7431bbcd0bed16f960057b69))
- Also format toml by [Kristof Mattei](https://github.com/kristof-mattei) in [#608](https://github.com/kristof-mattei/wsdd-rs/pull/608) ([`aebaeae`](https://github.com/kristof-mattei/wsdd-rs/commit/aebaeae7a9cd79ead5a4bd64e7c5f5633bca43a8))
- Simplify prettierconfig by [Kristof Mattei](https://github.com/kristof-mattei) in [#608](https://github.com/kristof-mattei/wsdd-rs/pull/608) ([`15da060`](https://github.com/kristof-mattei/wsdd-rs/commit/15da060278add228c90f65f822279a0f93e43ed2))
- Move deps, disable as_conversions, too broad by [Kristof Mattei](https://github.com/kristof-mattei) in [#618](https://github.com/kristof-mattei/wsdd-rs/pull/618) ([`4a48efe`](https://github.com/kristof-mattei/wsdd-rs/commit/4a48efeafbb4224b6ef154e50a203e5696263c6d))
- Don't cache in lint-configs by [Kristof Mattei](https://github.com/kristof-mattei) in [#630](https://github.com/kristof-mattei/wsdd-rs/pull/630) ([`ab37d2f`](https://github.com/kristof-mattei/wsdd-rs/commit/ab37d2fb61fef6b4a462c1686faa77fbdcccb6f9))
- Disable codecov, fails too often by [Kristof Mattei](https://github.com/kristof-mattei) in [#639](https://github.com/kristof-mattei/wsdd-rs/pull/639) ([`252a089`](https://github.com/kristof-mattei/wsdd-rs/commit/252a089765ee5872923b20f2d3b26f8e6b5dc41c))
- Remove unneeded newline by [Kristof Mattei](https://github.com/kristof-mattei) in [#651](https://github.com/kristof-mattei/wsdd-rs/pull/651) ([`66e19b3`](https://github.com/kristof-mattei/wsdd-rs/commit/66e19b3bfb7a4371b072ac7c8dc51db797bfa730))
- More robust downloading of crane by [Kristof Mattei](https://github.com/kristof-mattei) in [#652](https://github.com/kristof-mattei/wsdd-rs/pull/652) ([`c306637`](https://github.com/kristof-mattei/wsdd-rs/commit/c3066375bd8abf949146bc69e873acd4c4ca99a5))
- Pass download format to binstall for cocogitto by [Kristof Mattei](https://github.com/kristof-mattei) in [#654](https://github.com/kristof-mattei/wsdd-rs/pull/654) ([`2e173f6`](https://github.com/kristof-mattei/wsdd-rs/commit/2e173f61f09b1b338bff01edee10e1fed0f63540))
- Disable oldstyle branch protection by [Kristof Mattei](https://github.com/kristof-mattei) in [#672](https://github.com/kristof-mattei/wsdd-rs/pull/672) ([`a6a851a`](https://github.com/kristof-mattei/wsdd-rs/commit/a6a851a1f84c80ee58e3294c132601bb4f330892))
- Delete old-style protection by [Kristof Mattei](https://github.com/kristof-mattei) in [#672](https://github.com/kristof-mattei/wsdd-rs/pull/672) ([`a754f7d`](https://github.com/kristof-mattei/wsdd-rs/commit/a754f7dce43b3d534a364df25fcec53df3196f96))
- Use musl all the way by [Kristof Mattei](https://github.com/kristof-mattei) in [#679](https://github.com/kristof-mattei/wsdd-rs/pull/679) ([`828d679`](https://github.com/kristof-mattei/wsdd-rs/commit/828d67953e2be358e3565197feb91ec127cb2da2))
- Better safety by [Kristof Mattei](https://github.com/kristof-mattei) in [#687](https://github.com/kristof-mattei/wsdd-rs/pull/687) ([`92e5fd0`](https://github.com/kristof-mattei/wsdd-rs/commit/92e5fd0f740ba85bc13e4d51768f3d782951b759))
- Copilot instructions by [Kristof Mattei](https://github.com/kristof-mattei) in [#694](https://github.com/kristof-mattei/wsdd-rs/pull/694) ([`b3489a0`](https://github.com/kristof-mattei/wsdd-rs/commit/b3489a0c73131ba3e9d81009d2d28789fafdf347))
- Add more todos by [Kristof Mattei](https://github.com/kristof-mattei) in [#698](https://github.com/kristof-mattei/wsdd-rs/pull/698) ([`99ee445`](https://github.com/kristof-mattei/wsdd-rs/commit/99ee445f2e9fc130d5bc3dc07a4d04b162eeb131))
- Fmt by [Kristof Mattei](https://github.com/kristof-mattei) in [#697](https://github.com/kristof-mattei/wsdd-rs/pull/697) ([`ea87ab0`](https://github.com/kristof-mattei/wsdd-rs/commit/ea87ab059fd32e0723c0f1e09d3a010d2330999f))
- Fmt by [Kristof Mattei](https://github.com/kristof-mattei) in [#706](https://github.com/kristof-mattei/wsdd-rs/pull/706) ([`c219fe8`](https://github.com/kristof-mattei/wsdd-rs/commit/c219fe8f8231b2a6a0845c3a90facef5fe1dbb79))
- Resolve comparison by [Kristof Mattei](https://github.com/kristof-mattei) in [#708](https://github.com/kristof-mattei/wsdd-rs/pull/708) ([`63121e3`](https://github.com/kristof-mattei/wsdd-rs/commit/63121e36ce32f16d94482e284e95c36a693a45d1))
- Remove lldb-prettifier built as part of repo, use shared config by [Kristof Mattei](https://github.com/kristof-mattei) in [#712](https://github.com/kristof-mattei/wsdd-rs/pull/712) ([`8a7e110`](https://github.com/kristof-mattei/wsdd-rs/commit/8a7e110376c9a57b26a0a3ab9540b466394a8290))
- Fmt by [Kristof Mattei](https://github.com/kristof-mattei) in [#712](https://github.com/kristof-mattei/wsdd-rs/pull/712) ([`3d4e946`](https://github.com/kristof-mattei/wsdd-rs/commit/3d4e9462ada1800d8c22b210ba56ce28758770ec))
- Remove submodule folder by [Kristof Mattei](https://github.com/kristof-mattei) in [#714](https://github.com/kristof-mattei/wsdd-rs/pull/714) ([`f6e5d3a`](https://github.com/kristof-mattei/wsdd-rs/commit/f6e5d3a28c8efe2dcae9575945860a54e710d410))
- Sort by [Kristof Mattei](https://github.com/kristof-mattei) in [#720](https://github.com/kristof-mattei/wsdd-rs/pull/720) ([`c757c8d`](https://github.com/kristof-mattei/wsdd-rs/commit/c757c8de56467f6c8f45b8825684605c4435da47))
- Typo by [Kristof Mattei](https://github.com/kristof-mattei) in [#720](https://github.com/kristof-mattei/wsdd-rs/pull/720) ([`cded012`](https://github.com/kristof-mattei/wsdd-rs/commit/cded012f14f816d0e1878e4abf0225bbc22b5925))
- Rename variable by [Kristof Mattei](https://github.com/kristof-mattei) in [#745](https://github.com/kristof-mattei/wsdd-rs/pull/745) ([`1ae65bf`](https://github.com/kristof-mattei/wsdd-rs/commit/1ae65bfc44d20830bd31852dfaf39343adb20954))
- Get-response-template by [Kristof Mattei](https://github.com/kristof-mattei) in [#752](https://github.com/kristof-mattei/wsdd-rs/pull/752) ([`1b6124d`](https://github.com/kristof-mattei/wsdd-rs/commit/1b6124de2b15dd4a3ceb9c22b73dc6c0433bc147))
- Rename fn for clarity by [Kristof Mattei](https://github.com/kristof-mattei) in [#789](https://github.com/kristof-mattei/wsdd-rs/pull/789) ([`ea5e3e7`](https://github.com/kristof-mattei/wsdd-rs/commit/ea5e3e77674d7fd17b0d68f772fa0faf151d6ddf))
- Change how event is written separating text from variables by [Kristof Mattei](https://github.com/kristof-mattei) in [#795](https://github.com/kristof-mattei/wsdd-rs/pull/795) ([`702c9c0`](https://github.com/kristof-mattei/wsdd-rs/commit/702c9c0c059bfaa31cd1c227f87f0836fa17fba0))
- Update comments by [Kristof Mattei](https://github.com/kristof-mattei) in [#844](https://github.com/kristof-mattei/wsdd-rs/pull/844) ([`78a6a69`](https://github.com/kristof-mattei/wsdd-rs/commit/78a6a69ce00ea003b39ada0b3244f7e02b160807))
- Use slim-trixie instead of trixie by [Kristof Mattei](https://github.com/kristof-mattei) in [#818](https://github.com/kristof-mattei/wsdd-rs/pull/818) ([`ecd2b0e`](https://github.com/kristof-mattei/wsdd-rs/commit/ecd2b0e978c392b1ed12726877de4e78f19980e7))
- Cleanup by [Kristof Mattei](https://github.com/kristof-mattei) in [#820](https://github.com/kristof-mattei/wsdd-rs/pull/820) ([`fb181c3`](https://github.com/kristof-mattei/wsdd-rs/commit/fb181c3e899c70d21a4d0081ebf2ddf44192012e))
- Don't show progress by [Kristof Mattei](https://github.com/kristof-mattei) in [#820](https://github.com/kristof-mattei/wsdd-rs/pull/820) ([`e08f1a3`](https://github.com/kristof-mattei/wsdd-rs/commit/e08f1a3f42403d0c564f2672cffea0c22709897a))
- Prebuild -> pre-build by [Kristof Mattei](https://github.com/kristof-mattei) in [#834](https://github.com/kristof-mattei/wsdd-rs/pull/834) ([`9cd7f51`](https://github.com/kristof-mattei/wsdd-rs/commit/9cd7f51513126a751427be4f4e5cfa2fe9a2a875))
- Fmt by [Kristof Mattei](https://github.com/kristof-mattei) in [#834](https://github.com/kristof-mattei/wsdd-rs/pull/834) ([`54866c7`](https://github.com/kristof-mattei/wsdd-rs/commit/54866c7e83be6676c455beba5ff83f92985c25ac))
- Prevent allocation by [Kristof Mattei](https://github.com/kristof-mattei) in [#842](https://github.com/kristof-mattei/wsdd-rs/pull/842) ([`b94723e`](https://github.com/kristof-mattei/wsdd-rs/commit/b94723e71d9a72bfbcdade179284494e161d5fb7))
- `String` has a proper default by [Kristof Mattei](https://github.com/kristof-mattei) in [#842](https://github.com/kristof-mattei/wsdd-rs/pull/842) ([`642fd6c`](https://github.com/kristof-mattei/wsdd-rs/commit/642fd6c3d6bf0512a51790da4043837513ab4b96))
- Comment by [Kristof Mattei](https://github.com/kristof-mattei) in [#854](https://github.com/kristof-mattei/wsdd-rs/pull/854) ([`ac58de5`](https://github.com/kristof-mattei/wsdd-rs/commit/ac58de565ae4a0c1a91715d6d4815c4d69378504))
- More host tests by [Kristof Mattei](https://github.com/kristof-mattei) in [#855](https://github.com/kristof-mattei/wsdd-rs/pull/855) ([`6e31463`](https://github.com/kristof-mattei/wsdd-rs/commit/6e314634fdda0751bb97d0fd5f47c7c2ec32fcd3))
- Clean up comments by [Kristof Mattei](https://github.com/kristof-mattei) in [#855](https://github.com/kristof-mattei/wsdd-rs/pull/855) ([`67ba9b6`](https://github.com/kristof-mattei/wsdd-rs/commit/67ba9b6113f0505b9e5333b55515a95180fafb00))
- Test script for local coverage display by [Kristof Mattei](https://github.com/kristof-mattei) in [#875](https://github.com/kristof-mattei/wsdd-rs/pull/875) ([`7b5c4c8`](https://github.com/kristof-mattei/wsdd-rs/commit/7b5c4c86b06f19f7de581cadcf5da7d4e0488522))
- Fmt by [Kristof Mattei](https://github.com/kristof-mattei) in [#875](https://github.com/kristof-mattei/wsdd-rs/pull/875) ([`45191d3`](https://github.com/kristof-mattei/wsdd-rs/commit/45191d341eca72c645a44e59e825d50ea03a76ba))
- Test script for local coverage display by [Kristof Mattei](https://github.com/kristof-mattei) in [#876](https://github.com/kristof-mattei/wsdd-rs/pull/876) ([`37ee7be`](https://github.com/kristof-mattei/wsdd-rs/commit/37ee7bed77437a8f2ce2d3a7f1d72b9cbbd77bbf))
- Fmt by [Kristof Mattei](https://github.com/kristof-mattei) in [#876](https://github.com/kristof-mattei/wsdd-rs/pull/876) ([`dc64562`](https://github.com/kristof-mattei/wsdd-rs/commit/dc6456255c2f810edf5d774400065f5e9edcd1a5))
- Cleanup comments by [Kristof Mattei](https://github.com/kristof-mattei) in [#886](https://github.com/kristof-mattei/wsdd-rs/pull/886) ([`c5ce2e2`](https://github.com/kristof-mattei/wsdd-rs/commit/c5ce2e243cbb484a1545a81619bf27914589ca94))
- More const by [Kristof Mattei](https://github.com/kristof-mattei) in [#891](https://github.com/kristof-mattei/wsdd-rs/pull/891) ([`ccf2220`](https://github.com/kristof-mattei/wsdd-rs/commit/ccf222009018a5ff39a18f6387c4e5db874fe818))
- Full (semantic) version by [Kristof Mattei](https://github.com/kristof-mattei) in [#906](https://github.com/kristof-mattei/wsdd-rs/pull/906) ([`57c3c2b`](https://github.com/kristof-mattei/wsdd-rs/commit/57c3c2b3941327f56dd19f67d44bfdb784084103))
- Remove implemented comments by [Kristof Mattei](https://github.com/kristof-mattei) in [#917](https://github.com/kristof-mattei/wsdd-rs/pull/917) ([`07c472a`](https://github.com/kristof-mattei/wsdd-rs/commit/07c472ae33318c3986afcec3d0ec1442c1e15e56))
- Rename sender to tx, and receiver to rx by [Kristof Mattei](https://github.com/kristof-mattei) in [#920](https://github.com/kristof-mattei/wsdd-rs/pull/920) ([`abe71cb`](https://github.com/kristof-mattei/wsdd-rs/commit/abe71cb8cbb50c4d4564859b2e2e93f82d031254))
- Move files for clarity by [Kristof Mattei](https://github.com/kristof-mattei) in [#923](https://github.com/kristof-mattei/wsdd-rs/pull/923) ([`a2b2ff0`](https://github.com/kristof-mattei/wsdd-rs/commit/a2b2ff06a49e31eca002feadc8d3ed05f9d14beb))
- Cleanup by [Kristof Mattei](https://github.com/kristof-mattei) ([`f32b131`](https://github.com/kristof-mattei/wsdd-rs/commit/f32b13165a79cb917ef5045b0b9c7d018490ebfa))
- Move parameters comment to function it belongs to by [Kristof Mattei](https://github.com/kristof-mattei) in [#926](https://github.com/kristof-mattei/wsdd-rs/pull/926) ([`32d78d1`](https://github.com/kristof-mattei/wsdd-rs/commit/32d78d19904af50bdba77bc3dceae94446d81c98))
- Update comments by [Kristof Mattei](https://github.com/kristof-mattei) in [#928](https://github.com/kristof-mattei/wsdd-rs/pull/928) ([`7a15317`](https://github.com/kristof-mattei/wsdd-rs/commit/7a15317329dd984f0ec3942113ace01aaa8f8307))
- Fix test by [Kristof Mattei](https://github.com/kristof-mattei) in [#941](https://github.com/kristof-mattei/wsdd-rs/pull/941) ([`b8d0706`](https://github.com/kristof-mattei/wsdd-rs/commit/b8d0706722a7d6c37aa2690ae30462f02ddff3f6))
- Typo by [Kristof Mattei](https://github.com/kristof-mattei) in [#941](https://github.com/kristof-mattei/wsdd-rs/pull/941) ([`29f015d`](https://github.com/kristof-mattei/wsdd-rs/commit/29f015d0c36076fd2ae3197ce4db93421313f3b0))
- Improved error quality by [Kristof Mattei](https://github.com/kristof-mattei) in [#949](https://github.com/kristof-mattei/wsdd-rs/pull/949) ([`37dc4f2`](https://github.com/kristof-mattei/wsdd-rs/commit/37dc4f2f49f38f4e104b47a8810dfcf0dad73223))
- Update text by [Kristof Mattei](https://github.com/kristof-mattei) in [#957](https://github.com/kristof-mattei/wsdd-rs/pull/957) ([`0571b35`](https://github.com/kristof-mattei/wsdd-rs/commit/0571b35a54f796bf6c2fdca004005ce9f6350b25))
- Cleanup by [Kristof Mattei](https://github.com/kristof-mattei) in [#958](https://github.com/kristof-mattei/wsdd-rs/pull/958) ([`6f60b01`](https://github.com/kristof-mattei/wsdd-rs/commit/6f60b017c359259e24289d94e5eaf76bbd74cf8d))
- Update lints, keep the ones we allow to allow for tracking new ones by [Kristof Mattei](https://github.com/kristof-mattei) in [#973](https://github.com/kristof-mattei/wsdd-rs/pull/973) ([`357ce57`](https://github.com/kristof-mattei/wsdd-rs/commit/357ce572bc03bd7e2c9810b8216e8d36006b47c9))
- Update lints by [Kristof Mattei](https://github.com/kristof-mattei) in [#973](https://github.com/kristof-mattei/wsdd-rs/pull/973) ([`df8ba12`](https://github.com/kristof-mattei/wsdd-rs/commit/df8ba122d9772796479bfaf7b1ef1440219f20e8))
- Fix lifetime extension error by [Kristof Mattei](https://github.com/kristof-mattei) in [#976](https://github.com/kristof-mattei/wsdd-rs/pull/976) ([`0bdb419`](https://github.com/kristof-mattei/wsdd-rs/commit/0bdb419d12fed9a0a9687dcb2f313b5a24986366))
- Cleanup by [Kristof Mattei](https://github.com/kristof-mattei) in [#978](https://github.com/kristof-mattei/wsdd-rs/pull/978) ([`aba543d`](https://github.com/kristof-mattei/wsdd-rs/commit/aba543da2ffa3b7e1a3f42641683af7579b26c7c))
- Use ffi by [Kristof Mattei](https://github.com/kristof-mattei) in [#982](https://github.com/kristof-mattei/wsdd-rs/pull/982) ([`e4579b7`](https://github.com/kristof-mattei/wsdd-rs/commit/e4579b7c34e3bc3b40b55ed146100d0e71952488))
- Rename variable by [Kristof Mattei](https://github.com/kristof-mattei) in [#983](https://github.com/kristof-mattei/wsdd-rs/pull/983) ([`c874bcf`](https://github.com/kristof-mattei/wsdd-rs/commit/c874bcf55ec464d8d63b3b48ad8ae5fe2eb4756a))
- Move netlink request by [Kristof Mattei](https://github.com/kristof-mattei) in [#984](https://github.com/kristof-mattei/wsdd-rs/pull/984) ([`5bdc176`](https://github.com/kristof-mattei/wsdd-rs/commit/5bdc176ab9d41ebfe6a4926c7ed838c362edb88b))
- Move lints closer to where they are thrown by [Kristof Mattei](https://github.com/kristof-mattei) in [#985](https://github.com/kristof-mattei/wsdd-rs/pull/985) ([`cb1778a`](https://github.com/kristof-mattei/wsdd-rs/commit/cb1778afe1fc6cae170ebc26495ec2ffc451f959))
- Rename for clarity by [Kristof Mattei](https://github.com/kristof-mattei) in [#985](https://github.com/kristof-mattei/wsdd-rs/pull/985) ([`d1f681f`](https://github.com/kristof-mattei/wsdd-rs/commit/d1f681f670952bb3fc95f51ecd4c3db7ea7af152))
- Ensure both jobs have a setup docker and setup buildx by [Kristof Mattei](https://github.com/kristof-mattei) in [#992](https://github.com/kristof-mattei/wsdd-rs/pull/992) ([`b780ecc`](https://github.com/kristof-mattei/wsdd-rs/commit/b780eccdf762e5996ab2ee2a96a733345b4b9f2a))
- Allow parallel by [Kristof Mattei](https://github.com/kristof-mattei) in [#995](https://github.com/kristof-mattei/wsdd-rs/pull/995) ([`ebf9517`](https://github.com/kristof-mattei/wsdd-rs/commit/ebf95176c678741fa9387c70a82d2b7441f6054d))
- _sender -> _tx by [Kristof Mattei](https://github.com/kristof-mattei) in [#1004](https://github.com/kristof-mattei/wsdd-rs/pull/1004) ([`e7ed18d`](https://github.com/kristof-mattei/wsdd-rs/commit/e7ed18d44bb46cd07d4baeee47e9751e0a9492a8))
- _sender -> _tx by [Kristof Mattei](https://github.com/kristof-mattei) in [#1009](https://github.com/kristof-mattei/wsdd-rs/pull/1009) ([`66ee523`](https://github.com/kristof-mattei/wsdd-rs/commit/66ee52390f44ec7153af739ae61efd3373653721))
- Wait for http server to shut down by [Kristof Mattei](https://github.com/kristof-mattei) in [#1004](https://github.com/kristof-mattei/wsdd-rs/pull/1004) ([`d7c653b`](https://github.com/kristof-mattei/wsdd-rs/commit/d7c653b5a775385f66f2474f2e03c0239c9979f5))
- Update comments by [Kristof Mattei](https://github.com/kristof-mattei) in [#1004](https://github.com/kristof-mattei/wsdd-rs/pull/1004) ([`d0153a7`](https://github.com/kristof-mattei/wsdd-rs/commit/d0153a731d09de7bde2734e8d914dba8b07cad02))
- Just cleanup by [Kristof Mattei](https://github.com/kristof-mattei) in [#1012](https://github.com/kristof-mattei/wsdd-rs/pull/1012) ([`be0d736`](https://github.com/kristof-mattei/wsdd-rs/commit/be0d736c3bcf18d032b59a2d163bc168ea17fff2))
- Reorder ListDevices command handler member/param order by [Kristof Mattei](https://github.com/kristof-mattei) in [#1025](https://github.com/kristof-mattei/wsdd-rs/pull/1025) ([`620767e`](https://github.com/kristof-mattei/wsdd-rs/commit/620767e6e1a99cad77745ae1baee6e645a4f0657))
- Cleanup by [Kristof Mattei](https://github.com/kristof-mattei) in [#1022](https://github.com/kristof-mattei/wsdd-rs/pull/1022) ([`92d2204`](https://github.com/kristof-mattei/wsdd-rs/commit/92d2204dd91cbdaec9880d1623e7899d688798cb))
- Add comments, remove inferrable types by [Kristof Mattei](https://github.com/kristof-mattei) in [#1029](https://github.com/kristof-mattei/wsdd-rs/pull/1029) ([`4529b96`](https://github.com/kristof-mattei/wsdd-rs/commit/4529b96c011272fd7dedf51ea3c5da28fb499959))
- Update from upstream by [Kristof Mattei](https://github.com/kristof-mattei) ([`4392d67`](https://github.com/kristof-mattei/wsdd-rs/commit/4392d67fed5047ee651590a088bfcee6a2bc6c15))
- Ensure tasks are cleaned up correctly by [Kristof Mattei](https://github.com/kristof-mattei) in [#1032](https://github.com/kristof-mattei/wsdd-rs/pull/1032) ([`2332f42`](https://github.com/kristof-mattei/wsdd-rs/commit/2332f42a1b2828db2e8fc54bd5922af224f95913))
- Ensure Wrapper is used the same by [Kristof Mattei](https://github.com/kristof-mattei) in [#1040](https://github.com/kristof-mattei/wsdd-rs/pull/1040) ([`438d449`](https://github.com/kristof-mattei/wsdd-rs/commit/438d449fe9918e85182532a548637825e072e234))
- Rename fn by [Kristof Mattei](https://github.com/kristof-mattei) in [#1041](https://github.com/kristof-mattei/wsdd-rs/pull/1041) ([`18c598f`](https://github.com/kristof-mattei/wsdd-rs/commit/18c598f3e669ffd3e402759929d25d00e8865a75))
- Removed unused depth value by [Kristof Mattei](https://github.com/kristof-mattei) in [#1041](https://github.com/kristof-mattei/wsdd-rs/pull/1041) ([`6bf739a`](https://github.com/kristof-mattei/wsdd-rs/commit/6bf739a7aaa18acc0b7e0f2e2ea09a040a25e4d6))
- Import latest version of wsdd.py, but we're not doing the SunOS implementation just yet by [Kristof Mattei](https://github.com/kristof-mattei) in [#1056](https://github.com/kristof-mattei/wsdd-rs/pull/1056) ([`01f447c`](https://github.com/kristof-mattei/wsdd-rs/commit/01f447c3b2a245566541a7610a6038eff7c37b3f))
- Bump packages by [Kristof Mattei](https://github.com/kristof-mattei) in [#1058](https://github.com/kristof-mattei/wsdd-rs/pull/1058) ([`d5e02b8`](https://github.com/kristof-mattei/wsdd-rs/commit/d5e02b88b52bf68099259d608c78be8f4acb5fc8))
- Use full version by [Kristof Mattei](https://github.com/kristof-mattei) in [#1066](https://github.com/kristof-mattei/wsdd-rs/pull/1066) ([`fa93dac`](https://github.com/kristof-mattei/wsdd-rs/commit/fa93dac1584633b1fa4220a9190d7862541ebb9e))
- Use full version by [Kristof Mattei](https://github.com/kristof-mattei) in [#1066](https://github.com/kristof-mattei/wsdd-rs/pull/1066) ([`8c4c444`](https://github.com/kristof-mattei/wsdd-rs/commit/8c4c444ffac801dd72db7804dd15b53ef09f49fd))
- Bump packages by [Kristof Mattei](https://github.com/kristof-mattei) in [#1066](https://github.com/kristof-mattei/wsdd-rs/pull/1066) ([`7bf548a`](https://github.com/kristof-mattei/wsdd-rs/commit/7bf548a4a1e77373517fa933b848a498ae052ee7))
- Log when there was a failure retrieving the fds from systemd by [Kristof Mattei](https://github.com/kristof-mattei) in [#1036](https://github.com/kristof-mattei/wsdd-rs/pull/1036) ([`6bd87f5`](https://github.com/kristof-mattei/wsdd-rs/commit/6bd87f5a637987a0ba0a2bca58beb06eb7b3b564))
- Add documentation link by [Kristof Mattei](https://github.com/kristof-mattei) in [#1036](https://github.com/kristof-mattei/wsdd-rs/pull/1036) ([`2eca745`](https://github.com/kristof-mattei/wsdd-rs/commit/2eca745505aaeb9294112ecb3ccc4892a35f3d28))
- Log invalid socket type/domain error by [Kristof Mattei](https://github.com/kristof-mattei) in [#1036](https://github.com/kristof-mattei/wsdd-rs/pull/1036) ([`4976ec8`](https://github.com/kristof-mattei/wsdd-rs/commit/4976ec888da4b9260a88fb26c166bf046fb559d2))
- Update from upstream by [Kristof Mattei](https://github.com/kristof-mattei) in [#1109](https://github.com/kristof-mattei/wsdd-rs/pull/1109) ([`edcdb51`](https://github.com/kristof-mattei/wsdd-rs/commit/edcdb517441fc3eee9ec2a72c4cab81992ad57da))
- Squash incoming commits, don't pollute history by [Kristof Mattei](https://github.com/kristof-mattei) in [#1110](https://github.com/kristof-mattei/wsdd-rs/pull/1110) ([`a884a35`](https://github.com/kristof-mattei/wsdd-rs/commit/a884a353507118f35d9184117ababfbf8937cd94))
- Back to the good old merge by [Kristof Mattei](https://github.com/kristof-mattei) in [#1110](https://github.com/kristof-mattei/wsdd-rs/pull/1110) ([`c0cbd14`](https://github.com/kristof-mattei/wsdd-rs/commit/c0cbd14804d02d9b17a22849a3e4398e1f88a294))
- Restore script by [Kristof Mattei](https://github.com/kristof-mattei) in [#1110](https://github.com/kristof-mattei/wsdd-rs/pull/1110) ([`8c6e3fb`](https://github.com/kristof-mattei/wsdd-rs/commit/8c6e3fbbcb292e3b9710c774615074e4677e25c2))
- Bump packages by [Kristof Mattei](https://github.com/kristof-mattei) in [#1110](https://github.com/kristof-mattei/wsdd-rs/pull/1110) ([`9a8e21a`](https://github.com/kristof-mattei/wsdd-rs/commit/9a8e21a2af34b3ad79bd78a9286cfd6e8fc839fa))
- Long version by [Kristof Mattei](https://github.com/kristof-mattei) in [#1126](https://github.com/kristof-mattei/wsdd-rs/pull/1126) ([`ef85f83`](https://github.com/kristof-mattei/wsdd-rs/commit/ef85f8391dae73caa9deb5c8e101fe3308db7162))
- Fix title by [Kristof Mattei](https://github.com/kristof-mattei) in [#1126](https://github.com/kristof-mattei/wsdd-rs/pull/1126) ([`0b10ac2`](https://github.com/kristof-mattei/wsdd-rs/commit/0b10ac21b7cae91c02076e5ec460824000647429))
- Add exception for non-semver github actions, allowing full-semver all, and non-semver for packages like `mold` by [Kristof Mattei](https://github.com/kristof-mattei) in [#1131](https://github.com/kristof-mattei/wsdd-rs/pull/1131) ([`00a3f26`](https://github.com/kristof-mattei/wsdd-rs/commit/00a3f266f3e3e8c0fe320bc6a3cebd5bba3d8b5f))
- Write in full semver by [Kristof Mattei](https://github.com/kristof-mattei) in [#1132](https://github.com/kristof-mattei/wsdd-rs/pull/1132) ([`56b70c0`](https://github.com/kristof-mattei/wsdd-rs/commit/56b70c089d3ed211e71a3fba8ad00bc4b12f30e5))
- Add exception for non-semver github actions, allowing full-semver all, and non-semver for packages like `mold` by [Kristof Mattei](https://github.com/kristof-mattei) in [#1137](https://github.com/kristof-mattei/wsdd-rs/pull/1137) ([`edb13d4`](https://github.com/kristof-mattei/wsdd-rs/commit/edb13d461d4eff96d4aa18a1d477a918b873dedd))
- Codecov/test-results-action is deprecated by [Kristof Mattei](https://github.com/kristof-mattei) in [#1137](https://github.com/kristof-mattei/wsdd-rs/pull/1137) ([`70c85b7`](https://github.com/kristof-mattei/wsdd-rs/commit/70c85b746c742287c76ef854155617e9f71dab39))
- Require `pre-build-cargo-edit` success or skip, but not failure by [Kristof Mattei](https://github.com/kristof-mattei) in [#1137](https://github.com/kristof-mattei/wsdd-rs/pull/1137) ([`bf0e7a3`](https://github.com/kristof-mattei/wsdd-rs/commit/bf0e7a3456b37d17418708a8d07a4a991a3156a0))
- Attestation needs `artifact-metadata: write` by [Kristof Mattei](https://github.com/kristof-mattei) in [#1150](https://github.com/kristof-mattei/wsdd-rs/pull/1150) ([`978f466`](https://github.com/kristof-mattei/wsdd-rs/commit/978f466c545b5bede1ebf9ded92dcd7921f1b7c1))
- Rename var for clarity by [Kristof Mattei](https://github.com/kristof-mattei) in [#1160](https://github.com/kristof-mattei/wsdd-rs/pull/1160) ([`e372fac`](https://github.com/kristof-mattei/wsdd-rs/commit/e372fac074d9d490177600379b4f20ce44dfa854))
- Reduce feature flags enabled for axum by [Kristof Mattei](https://github.com/kristof-mattei) in [#1161](https://github.com/kristof-mattei/wsdd-rs/pull/1161) ([`9d7f136`](https://github.com/kristof-mattei/wsdd-rs/commit/9d7f136ee026277e42c3d78d442c239b807f19a1))
- Make the namespace optional by [Kristof Mattei](https://github.com/kristof-mattei) in [#1163](https://github.com/kristof-mattei/wsdd-rs/pull/1163) ([`4d43f5c`](https://github.com/kristof-mattei/wsdd-rs/commit/4d43f5c9ed471f686390f1f8c95b88650edda088))
- Ensure all xmlevent matches look same by [Kristof Mattei](https://github.com/kristof-mattei) in [#1165](https://github.com/kristof-mattei/wsdd-rs/pull/1165) ([`8672fec`](https://github.com/kristof-mattei/wsdd-rs/commit/8672fec7e4cd29fff82ba576106355fe510069be))
- Use better result matching by [Kristof Mattei](https://github.com/kristof-mattei) in [#1170](https://github.com/kristof-mattei/wsdd-rs/pull/1170) ([`84cd594`](https://github.com/kristof-mattei/wsdd-rs/commit/84cd594fdd6b13d6e88dcb409e9d364429a016f3))
- Use pretty_assertion's assert_matches! by [Kristof Mattei](https://github.com/kristof-mattei) in [#1171](https://github.com/kristof-mattei/wsdd-rs/pull/1171) ([`9ffa8e9`](https://github.com/kristof-mattei/wsdd-rs/commit/9ffa8e9c3584fe9f18cef85800202b534aa176e7))
- More tests by [Kristof Mattei](https://github.com/kristof-mattei) in [#1173](https://github.com/kristof-mattei/wsdd-rs/pull/1173) ([`d8b5977`](https://github.com/kristof-mattei/wsdd-rs/commit/d8b597702bc4be46d0caa5ebd413d8e623c7de9d))
- Rename test files for clarity by [Kristof Mattei](https://github.com/kristof-mattei) in [#1175](https://github.com/kristof-mattei/wsdd-rs/pull/1175) ([`c7b7d24`](https://github.com/kristof-mattei/wsdd-rs/commit/c7b7d242fbd2b984241b495fc156f4288847b4c9))
- Use consistency by [Kristof Mattei](https://github.com/kristof-mattei) in [#1176](https://github.com/kristof-mattei/wsdd-rs/pull/1176) ([`cfe3b33`](https://github.com/kristof-mattei/wsdd-rs/commit/cfe3b332be40e2e91eac1744767bcc44fa425c53))
- Codecov badge by [Kristof Mattei](https://github.com/kristof-mattei) in [#1180](https://github.com/kristof-mattei/wsdd-rs/pull/1180) ([`3f0ccdc`](https://github.com/kristof-mattei/wsdd-rs/commit/3f0ccdcc529cc51ed32f521e56e1ebbc08d5c037))
- Use xml's `Name` by [Kristof Mattei](https://github.com/kristof-mattei) in [#1181](https://github.com/kristof-mattei/wsdd-rs/pull/1181) ([`26a9260`](https://github.com/kristof-mattei/wsdd-rs/commit/26a9260bedfe9cc942676586ba2025ba9098eef2))
- Display tests for network-address by [Kristof Mattei](https://github.com/kristof-mattei) in [#1183](https://github.com/kristof-mattei/wsdd-rs/pull/1183) ([`479bc8e`](https://github.com/kristof-mattei/wsdd-rs/commit/479bc8e9d58e059dc7539ffe7c89243f57e48ed8))
- Equality tests for network-address by [Kristof Mattei](https://github.com/kristof-mattei) in [#1183](https://github.com/kristof-mattei/wsdd-rs/pull/1183) ([`040d111`](https://github.com/kristof-mattei/wsdd-rs/commit/040d1111a13f22f3b869ea619ae625caf2923f36))
- Test with xml generated by Windows by [Kristof Mattei](https://github.com/kristof-mattei) in [#1187](https://github.com/kristof-mattei/wsdd-rs/pull/1187) ([`a38adc5`](https://github.com/kristof-mattei/wsdd-rs/commit/a38adc57c849e4f112317071de3d59bdc0d3d48d))
- Lower verbosity to TRACE as this actually occurs a lot when searching for the next element by [Kristof Mattei](https://github.com/kristof-mattei) in [#1189](https://github.com/kristof-mattei/wsdd-rs/pull/1189) ([`fdad583`](https://github.com/kristof-mattei/wsdd-rs/commit/fdad583708d6569156a0065cdcd2938ec60833ac))
- Pass correct URL by [Kristof Mattei](https://github.com/kristof-mattei) in [#1190](https://github.com/kristof-mattei/wsdd-rs/pull/1190) ([`d921393`](https://github.com/kristof-mattei/wsdd-rs/commit/d9213935ae5b281cfe0abd9eef58b36591289db4))
- Generalize device `new` by [Kristof Mattei](https://github.com/kristof-mattei) in [#1191](https://github.com/kristof-mattei/wsdd-rs/pull/1191) ([`21d6e45`](https://github.com/kristof-mattei/wsdd-rs/commit/21d6e458ac4d37d0442b898a3444ad9c7383918b))
- Xml allows more than just `' '` as a separator by [Kristof Mattei](https://github.com/kristof-mattei) in [#1192](https://github.com/kristof-mattei/wsdd-rs/pull/1192) ([`c93c178`](https://github.com/kristof-mattei/wsdd-rs/commit/c93c17833b755cd5d80a8a3cba04f31219199a65))
- Don't crash thread when multicast handler fails to initialize by [Kristof Mattei](https://github.com/kristof-mattei) in [#1197](https://github.com/kristof-mattei/wsdd-rs/pull/1197) ([`b11719a`](https://github.com/kristof-mattei/wsdd-rs/commit/b11719a7f5c043953809fb9f3e10d6cfe0a38927))
- Todo in comments by [Kristof Mattei](https://github.com/kristof-mattei) in [#1198](https://github.com/kristof-mattei/wsdd-rs/pull/1198) ([`fd6a13c`](https://github.com/kristof-mattei/wsdd-rs/commit/fd6a13c84a36dcbd8fc9b71995a72221e64c1de7))
- Try native-tls by [Kristof Mattei](https://github.com/kristof-mattei) in [#1208](https://github.com/kristof-mattei/wsdd-rs/pull/1208) ([`c290f59`](https://github.com/kristof-mattei/wsdd-rs/commit/c290f595c5cc97f7048a0f82e0bb83aecb794ea0))
- Remove coveralls by [Kristof Mattei](https://github.com/kristof-mattei) in [#1210](https://github.com/kristof-mattei/wsdd-rs/pull/1210) ([`fe13fc4`](https://github.com/kristof-mattei/wsdd-rs/commit/fe13fc462a9fbce24e6f2f393d4ec065bb349872))
- Switch to uuid v7 everywhere by [Kristof Mattei](https://github.com/kristof-mattei) in [#1211](https://github.com/kristof-mattei/wsdd-rs/pull/1211) ([`23f3f54`](https://github.com/kristof-mattei/wsdd-rs/commit/23f3f5487ca95d9393c2d26ec006c523df5302e6))
- Removed unneeded comment by [Kristof Mattei](https://github.com/kristof-mattei) in [#1220](https://github.com/kristof-mattei/wsdd-rs/pull/1220) ([`6f406fb`](https://github.com/kristof-mattei/wsdd-rs/commit/6f406fb758e50dbacfeeb5a50ee4d0eb6afc70ac))
- Rename for clarity by [Kristof Mattei](https://github.com/kristof-mattei) in [#1231](https://github.com/kristof-mattei/wsdd-rs/pull/1231) ([`148a22f`](https://github.com/kristof-mattei/wsdd-rs/commit/148a22ff3e889e8ffd4d8dd62df6bc021e77d825))
- Split function by [Kristof Mattei](https://github.com/kristof-mattei) in [#1241](https://github.com/kristof-mattei/wsdd-rs/pull/1241) ([`200f01f`](https://github.com/kristof-mattei/wsdd-rs/commit/200f01f4bc188f308778c027d75feef1e456597c))
- Macro cleanup by [Kristof Mattei](https://github.com/kristof-mattei) in [#1241](https://github.com/kristof-mattei/wsdd-rs/pull/1241) ([`0bdb14f`](https://github.com/kristof-mattei/wsdd-rs/commit/0bdb14ffacb9d95079be105549e9018f6655c605))
- Extract fn by [Kristof Mattei](https://github.com/kristof-mattei) in [#1278](https://github.com/kristof-mattei/wsdd-rs/pull/1278) ([`fc569a4`](https://github.com/kristof-mattei/wsdd-rs/commit/fc569a465e738f2f97e3100e41aadee145131a2f))
- Fix fmt by [Kristof Mattei](https://github.com/kristof-mattei) in [#1282](https://github.com/kristof-mattei/wsdd-rs/pull/1282) ([`0b1d7f6`](https://github.com/kristof-mattei/wsdd-rs/commit/0b1d7f67510c89956a609f747a9d4d6434e122d6))
- Flatten if by [Kristof Mattei](https://github.com/kristof-mattei) in [#1287](https://github.com/kristof-mattei/wsdd-rs/pull/1287) ([`e8f3fe1`](https://github.com/kristof-mattei/wsdd-rs/commit/e8f3fe124df42b271c0eae9b0a3dbf6a73d4ec85))
- Rename for clarity by [Kristof Mattei](https://github.com/kristof-mattei) in [#1289](https://github.com/kristof-mattei/wsdd-rs/pull/1289) ([`2bb4049`](https://github.com/kristof-mattei/wsdd-rs/commit/2bb40497d1a1ea33d4f100bbee9fb9cb8c1ed749))
- Don't enable signals when runnign with miri by [Kristof Mattei](https://github.com/kristof-mattei) in [#1301](https://github.com/kristof-mattei/wsdd-rs/pull/1301) ([`2e25eb0`](https://github.com/kristof-mattei/wsdd-rs/commit/2e25eb01a50a930c46197dc4b8e26020b37b2005))
- Ban `e` as well by [Kristof Mattei](https://github.com/kristof-mattei) in [#1350](https://github.com/kristof-mattei/wsdd-rs/pull/1350) ([`241b0d4`](https://github.com/kristof-mattei/wsdd-rs/commit/241b0d40023479e260ae2d5e71f45fb665ef3277))
- Flatten by [Kristof Mattei](https://github.com/kristof-mattei) in [#1435](https://github.com/kristof-mattei/wsdd-rs/pull/1435) ([`fc93572`](https://github.com/kristof-mattei/wsdd-rs/commit/fc93572b26681438afcfc9955f8505effa2e69c0))
- Separate into different files by [Kristof Mattei](https://github.com/kristof-mattei) in [#1436](https://github.com/kristof-mattei/wsdd-rs/pull/1436) ([`e3fed36`](https://github.com/kristof-mattei/wsdd-rs/commit/e3fed36d9e96df2f905573a953d311ead26bb689))
- Remove debug line by [Kristof Mattei](https://github.com/kristof-mattei) in [#1472](https://github.com/kristof-mattei/wsdd-rs/pull/1472) ([`6a52ed9`](https://github.com/kristof-mattei/wsdd-rs/commit/6a52ed9a45931dd5e4f7b8222607cdcdd2a20596))
- Bump packages by [Kristof Mattei](https://github.com/kristof-mattei) in [#1475](https://github.com/kristof-mattei/wsdd-rs/pull/1475) ([`b089e05`](https://github.com/kristof-mattei/wsdd-rs/commit/b089e05d082876a08ebaeba1c16d50d5ccf249e5))
- Bump packages by [Kristof Mattei](https://github.com/kristof-mattei) in [#1486](https://github.com/kristof-mattei/wsdd-rs/pull/1486) ([`399dea8`](https://github.com/kristof-mattei/wsdd-rs/commit/399dea81b4cbe59d73e3b7accc22895f63886674))
- Rename by [Kristof Mattei](https://github.com/kristof-mattei) in [#1507](https://github.com/kristof-mattei/wsdd-rs/pull/1507) ([`f4e3b17`](https://github.com/kristof-mattei/wsdd-rs/commit/f4e3b17d41ad65c42cbc549eef09a12d80ce1fcb))
- Simplify fn by [Kristof Mattei](https://github.com/kristof-mattei) in [#1508](https://github.com/kristof-mattei/wsdd-rs/pull/1508) ([`a993c30`](https://github.com/kristof-mattei/wsdd-rs/commit/a993c306e3dc1c7991303ee1b4870cfd2a6be92f))
- Simplify requested_type_match check by [Kristof Mattei](https://github.com/kristof-mattei) in [#1508](https://github.com/kristof-mattei/wsdd-rs/pull/1508) ([`7f2033b`](https://github.com/kristof-mattei/wsdd-rs/commit/7f2033bdee8d802b579161d86256b628b1a60cc0))
<!-- generated by git-cliff -->
