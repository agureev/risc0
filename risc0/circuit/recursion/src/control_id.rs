// Copyright 2025 RISC Zero, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use risc0_zkp::core::digest::Digest;
use risc0_zkp::digest;

/// Smallest cycle limit, as a power of two (po2), supported as a lift program.
pub const MIN_LIFT_PO2: usize = 14;

/// Control IDs allowed in the default set of recursion programs. Includes control IDs for the base
/// set of recursion programs, and each power-of-two of the rv32im circuit, using Poseidon2.
pub const ALLOWED_CONTROL_IDS: &[Digest] = &[
    digest!("3b0b1e62d8be39642ce7f34062ff4a4e1ff46622542ba91d06cae64365a2aa24"), // recursion identity.zkr
    digest!("f1addd0c33a437283c5d3844f815a93e6925f61a47449734f160594636d5e864"), // recursion join.zkr
    digest!("b1d0e35d9f9c22735041e6146703d75aefc372581cc1fd2629125339f62b0e32"), // recursion join_povw.zkr
    digest!("1287e826b0c3534a606fae6b6f85d21dfa17b936525adb178dcc4d4049a39620"), // recursion join_unwrap_povw.zkr
    digest!("ee7dec49be2aeb286eef325f6bf13120ec2cb058052c105c6652ac1f68e9a310"), // recursion lift_rv32im_v2_14.zkr
    digest!("a357ab04f941d734da28ee27d7fee315fcb8dd19f64ea9479d545f2ee277da14"), // recursion lift_rv32im_v2_15.zkr
    digest!("3ebcdc42964eb1333005e56f8928c044b5ad1f2effbd806d2d251f2793b3940d"), // recursion lift_rv32im_v2_16.zkr
    digest!("7230062cd5540135b2fae643e768de385675fc71698d5b3b08ffa911c090d04b"), // recursion lift_rv32im_v2_17.zkr
    digest!("73af002492919600c10cc70a5d9456674974ca0086f39f509877664d7d11dd36"), // recursion lift_rv32im_v2_18.zkr
    digest!("2ce8ab0a805d763b2be2224fff08f53c41800a1996a43b2d4ec8b53ecfa71037"), // recursion lift_rv32im_v2_19.zkr
    digest!("ed6af03aff22173e4fc1e95d42230104dd7bd46b5fdf241b73c5dc219972e444"), // recursion lift_rv32im_v2_20.zkr
    digest!("c0b71605cb37bd72253a5c03a153061c4fce8925b50e5a280c12340c549d6f15"), // recursion lift_rv32im_v2_20_keccak_14.zkr
    digest!("2a84c412d07c302e1d902853411b075b0313664b4db6c9211a17fc1c606aae14"), // recursion lift_rv32im_v2_20_keccak_15.zkr
    digest!("49b9340bd9c55525a806cf012cb23b44ab19de115047d26c3c524505df11955b"), // recursion lift_rv32im_v2_20_keccak_16.zkr
    digest!("bd936771856d300b14cfa3542f1dbb0618f5e812db383973dd8f9a3b9165a56a"), // recursion lift_rv32im_v2_20_keccak_17.zkr
    digest!("f9bbe5445831ac3f79aa753a31b4a824cf56635d7e760a1f00c5f41d61d4b474"), // recursion lift_rv32im_v2_20_keccak_18.zkr
    digest!("f2bbfa001db057269ff83c47a6116c6ddb17d7403182db57e635b845ab955951"), // recursion lift_rv32im_v2_21.zkr
    digest!("3c4684048bd858308f278b422efe866dbbd7c34b36fdd833c15fbb1f256c645f"), // recursion lift_rv32im_v2_21_keccak_14.zkr
    digest!("af2d71103af7897446d2ca42ecee1f56e1d10f50ba9b7437bcda986c7719df69"), // recursion lift_rv32im_v2_21_keccak_15.zkr
    digest!("f46c116b2c4cf152be309c5c580a7663afb59b74ed2fc50733ac3b700a47f058"), // recursion lift_rv32im_v2_21_keccak_16.zkr
    digest!("a46c8101b5ef69470adc2e0b15c57b350285a427abf52642c1f39c11c8b80d32"), // recursion lift_rv32im_v2_21_keccak_17.zkr
    digest!("a2aca956de634a0789fe843811e82c64165ada67868e456c24a5851cea34f721"), // recursion lift_rv32im_v2_21_keccak_18.zkr
    digest!("3227031312e47f37ff5f21385ae7e241baf66457dcce6226d4d25b3205c1772f"), // recursion lift_rv32im_v2_22.zkr
    digest!("ac806d6d7017dd102a87ce729d48fb6af8dbae72dd8d1a252a0fb35acb882706"), // recursion lift_rv32im_v2_povw_14.zkr
    digest!("c52968748b1e56668d4cf00fba87e8207c78db284b764455c6fef754c2e2ea54"), // recursion lift_rv32im_v2_povw_15.zkr
    digest!("1c0a7d6bc6a19f724ff5f1220646af4b44e02b4ef600e4504b4241257f539349"), // recursion lift_rv32im_v2_povw_16.zkr
    digest!("403ff611f8080559d41a0e3b70e93c3e4cdfa62d6a8ff0360da247667676953d"), // recursion lift_rv32im_v2_povw_17.zkr
    digest!("6d5a3505a7e4ae3a011d1759f4124f63d93b7723d8aa7931f5914b0e2e810470"), // recursion lift_rv32im_v2_povw_18.zkr
    digest!("5d823b4ec0bf3f470dfa0b4d06094135f7540d126a9e94454d00b73297304611"), // recursion lift_rv32im_v2_povw_19.zkr
    digest!("fe740c1fb5268437ead88d229739a63808dc3d779affb966d1382e5c42496403"), // recursion lift_rv32im_v2_povw_20.zkr
    digest!("497a6b17ff25013355f892278bca274924373b019b8fcb1f34a54b669ceeb145"), // recursion lift_rv32im_v2_povw_21.zkr
    digest!("e0814321692f966ff5753c0d2684d6665903d05e8df15a0101e7bb31d9c95846"), // recursion lift_rv32im_v2_povw_22.zkr
    digest!("fee30f5a96e11a2704dae271df5ae04872b02825ad6a5e6ac554b1423700802a"), // recursion resolve.zkr
    digest!("2e00451705ec31207d193f488377dd13fcd4e64d95e6cf180179140d55150639"), // recursion resolve_keccak_14.zkr
    digest!("84d4c86b6778b419006e6f3cd22ae4229e60ca3236afba12423234277724c173"), // recursion resolve_keccak_15.zkr
    digest!("0727701ac10bc505f756e1535684416fd65ff854cd72ad21b188cc42adcaa75d"), // recursion resolve_keccak_16.zkr
    digest!("8224f3136b3cee45c200343eb2228d290e8ca80b04aa2c755c69702faa10a232"), // recursion resolve_keccak_17.zkr
    digest!("ff599c4c1507250446fd7d23fc88cf444141ee0645f220486370e10b615ece17"), // recursion resolve_keccak_18.zkr
    digest!("155bea6f1960c83f14add521a1f20947a204bd119604114bba270f770393c319"), // recursion resolve_povw.zkr
    digest!("23eb482bd8507143783add0db411eb3152878a467d0a18714110ca428b358136"), // recursion resolve_unwrap_povw.zkr
    digest!("89626160735c1a2f0ae00a48ae13b76054610d48aeb6564e97696f0721ab1136"), // recursion union.zkr
    digest!("03d85d1cd3b5ea2d2828cd6bd7d0d43a464478360a1f8c30a1d7f01d2ec91828"), // recursion unwrap_povw.zkr
    digest!("6aebb074762aba6b43a0d7153fb4523387ad28384a72dc4d4b11a9107c80373b"), // recursion identity.zkr at po2 19
];

/// Root of the Merkle tree constructed from [ALLOWED_CONTROL_IDS], using Poseidon2.
pub const ALLOWED_CONTROL_ROOT: Digest =
    digest!("0fe32905f232ff4edfbad8654da4466e2d951d59b9865344dc75c3123d63e758");

/// Control ID for the identity recursion programs (ZKR), using Poseidon over the BN254 scalar field.
pub const BN254_IDENTITY_CONTROL_ID: Digest =
    digest!("8ae02bbe2b3179579791ac18464cc65eb4ff0d42ddd7cfbda5ec909aef90df2a");

/// Control ID for the identity recursion program (ZKR) run at the wrap height, using Poseidon2.
pub const WRAP_CONTROL_ID: Digest =
    digest!("6aebb074762aba6b43a0d7153fb4523387ad28384a72dc4d4b11a9107c80373b");

/// Control IDs for included recursion programs (ZKRs), using Poseidon2 over BabyBear.
pub const POSEIDON2_CONTROL_IDS: [(&str, Digest); 47] = [
    (
        "identity.zkr",
        digest!("3b0b1e62d8be39642ce7f34062ff4a4e1ff46622542ba91d06cae64365a2aa24"),
    ),
    (
        "join.zkr",
        digest!("f1addd0c33a437283c5d3844f815a93e6925f61a47449734f160594636d5e864"),
    ),
    (
        "join_povw.zkr",
        digest!("b1d0e35d9f9c22735041e6146703d75aefc372581cc1fd2629125339f62b0e32"),
    ),
    (
        "join_unwrap_povw.zkr",
        digest!("1287e826b0c3534a606fae6b6f85d21dfa17b936525adb178dcc4d4049a39620"),
    ),
    (
        "lift_rv32im_v2_14.zkr",
        digest!("ee7dec49be2aeb286eef325f6bf13120ec2cb058052c105c6652ac1f68e9a310"),
    ),
    (
        "lift_rv32im_v2_15.zkr",
        digest!("a357ab04f941d734da28ee27d7fee315fcb8dd19f64ea9479d545f2ee277da14"),
    ),
    (
        "lift_rv32im_v2_16.zkr",
        digest!("3ebcdc42964eb1333005e56f8928c044b5ad1f2effbd806d2d251f2793b3940d"),
    ),
    (
        "lift_rv32im_v2_17.zkr",
        digest!("7230062cd5540135b2fae643e768de385675fc71698d5b3b08ffa911c090d04b"),
    ),
    (
        "lift_rv32im_v2_18.zkr",
        digest!("73af002492919600c10cc70a5d9456674974ca0086f39f509877664d7d11dd36"),
    ),
    (
        "lift_rv32im_v2_19.zkr",
        digest!("2ce8ab0a805d763b2be2224fff08f53c41800a1996a43b2d4ec8b53ecfa71037"),
    ),
    (
        "lift_rv32im_v2_20.zkr",
        digest!("ed6af03aff22173e4fc1e95d42230104dd7bd46b5fdf241b73c5dc219972e444"),
    ),
    (
        "lift_rv32im_v2_20_keccak_14.zkr",
        digest!("c0b71605cb37bd72253a5c03a153061c4fce8925b50e5a280c12340c549d6f15"),
    ),
    (
        "lift_rv32im_v2_20_keccak_15.zkr",
        digest!("2a84c412d07c302e1d902853411b075b0313664b4db6c9211a17fc1c606aae14"),
    ),
    (
        "lift_rv32im_v2_20_keccak_16.zkr",
        digest!("49b9340bd9c55525a806cf012cb23b44ab19de115047d26c3c524505df11955b"),
    ),
    (
        "lift_rv32im_v2_20_keccak_17.zkr",
        digest!("bd936771856d300b14cfa3542f1dbb0618f5e812db383973dd8f9a3b9165a56a"),
    ),
    (
        "lift_rv32im_v2_20_keccak_18.zkr",
        digest!("f9bbe5445831ac3f79aa753a31b4a824cf56635d7e760a1f00c5f41d61d4b474"),
    ),
    (
        "lift_rv32im_v2_21.zkr",
        digest!("f2bbfa001db057269ff83c47a6116c6ddb17d7403182db57e635b845ab955951"),
    ),
    (
        "lift_rv32im_v2_21_keccak_14.zkr",
        digest!("3c4684048bd858308f278b422efe866dbbd7c34b36fdd833c15fbb1f256c645f"),
    ),
    (
        "lift_rv32im_v2_21_keccak_15.zkr",
        digest!("af2d71103af7897446d2ca42ecee1f56e1d10f50ba9b7437bcda986c7719df69"),
    ),
    (
        "lift_rv32im_v2_21_keccak_16.zkr",
        digest!("f46c116b2c4cf152be309c5c580a7663afb59b74ed2fc50733ac3b700a47f058"),
    ),
    (
        "lift_rv32im_v2_21_keccak_17.zkr",
        digest!("a46c8101b5ef69470adc2e0b15c57b350285a427abf52642c1f39c11c8b80d32"),
    ),
    (
        "lift_rv32im_v2_21_keccak_18.zkr",
        digest!("a2aca956de634a0789fe843811e82c64165ada67868e456c24a5851cea34f721"),
    ),
    (
        "lift_rv32im_v2_22.zkr",
        digest!("3227031312e47f37ff5f21385ae7e241baf66457dcce6226d4d25b3205c1772f"),
    ),
    (
        "lift_rv32im_v2_23.zkr",
        digest!("b2bc9d5088359c362ef0cf6177476637a588775b18891605fe96ba41a4980420"),
    ),
    (
        "lift_rv32im_v2_24.zkr",
        digest!("3effaa0fd69e8f1e855e4077f16ab334049cf2274e116f43385b993a3d434874"),
    ),
    (
        "lift_rv32im_v2_povw_14.zkr",
        digest!("ac806d6d7017dd102a87ce729d48fb6af8dbae72dd8d1a252a0fb35acb882706"),
    ),
    (
        "lift_rv32im_v2_povw_15.zkr",
        digest!("c52968748b1e56668d4cf00fba87e8207c78db284b764455c6fef754c2e2ea54"),
    ),
    (
        "lift_rv32im_v2_povw_16.zkr",
        digest!("1c0a7d6bc6a19f724ff5f1220646af4b44e02b4ef600e4504b4241257f539349"),
    ),
    (
        "lift_rv32im_v2_povw_17.zkr",
        digest!("403ff611f8080559d41a0e3b70e93c3e4cdfa62d6a8ff0360da247667676953d"),
    ),
    (
        "lift_rv32im_v2_povw_18.zkr",
        digest!("6d5a3505a7e4ae3a011d1759f4124f63d93b7723d8aa7931f5914b0e2e810470"),
    ),
    (
        "lift_rv32im_v2_povw_19.zkr",
        digest!("5d823b4ec0bf3f470dfa0b4d06094135f7540d126a9e94454d00b73297304611"),
    ),
    (
        "lift_rv32im_v2_povw_20.zkr",
        digest!("fe740c1fb5268437ead88d229739a63808dc3d779affb966d1382e5c42496403"),
    ),
    (
        "lift_rv32im_v2_povw_21.zkr",
        digest!("497a6b17ff25013355f892278bca274924373b019b8fcb1f34a54b669ceeb145"),
    ),
    (
        "lift_rv32im_v2_povw_22.zkr",
        digest!("e0814321692f966ff5753c0d2684d6665903d05e8df15a0101e7bb31d9c95846"),
    ),
    (
        "lift_rv32im_v2_povw_23.zkr",
        digest!("af582e1ff7117b5b696e0133025c710f2579eb5c48c768336229bd53cb98c85b"),
    ),
    (
        "lift_rv32im_v2_povw_24.zkr",
        digest!("48f0af2fee465b3af556a852b9fe5062d837cd765eb41d736b95416764aa5014"),
    ),
    (
        "resolve.zkr",
        digest!("fee30f5a96e11a2704dae271df5ae04872b02825ad6a5e6ac554b1423700802a"),
    ),
    (
        "resolve_keccak_14.zkr",
        digest!("2e00451705ec31207d193f488377dd13fcd4e64d95e6cf180179140d55150639"),
    ),
    (
        "resolve_keccak_15.zkr",
        digest!("84d4c86b6778b419006e6f3cd22ae4229e60ca3236afba12423234277724c173"),
    ),
    (
        "resolve_keccak_16.zkr",
        digest!("0727701ac10bc505f756e1535684416fd65ff854cd72ad21b188cc42adcaa75d"),
    ),
    (
        "resolve_keccak_17.zkr",
        digest!("8224f3136b3cee45c200343eb2228d290e8ca80b04aa2c755c69702faa10a232"),
    ),
    (
        "resolve_keccak_18.zkr",
        digest!("ff599c4c1507250446fd7d23fc88cf444141ee0645f220486370e10b615ece17"),
    ),
    (
        "resolve_povw.zkr",
        digest!("155bea6f1960c83f14add521a1f20947a204bd119604114bba270f770393c319"),
    ),
    (
        "resolve_unwrap_povw.zkr",
        digest!("23eb482bd8507143783add0db411eb3152878a467d0a18714110ca428b358136"),
    ),
    (
        "test_recursion_circuit.zkr",
        digest!("99b97162a909d6692b79c5070f1c4a3b66327d07ffb6cf775538025f8bd11818"),
    ),
    (
        "union.zkr",
        digest!("89626160735c1a2f0ae00a48ae13b76054610d48aeb6564e97696f0721ab1136"),
    ),
    (
        "unwrap_povw.zkr",
        digest!("03d85d1cd3b5ea2d2828cd6bd7d0d43a464478360a1f8c30a1d7f01d2ec91828"),
    ),
];

/// Control IDs for included recursion programs (ZKRs), using SHA-256.
pub const SHA256_CONTROL_IDS: [(&str, Digest); 47] = [
    (
        "identity.zkr",
        digest!("599dbb135a8697236eccc80bc1eb1987eb8ac2f389d3203e8fb2a1710307b110"),
    ),
    (
        "join.zkr",
        digest!("5d9483b75fb7e5bdc7077eb3d66437d8866e638748017eb7c8c69759ab0862b5"),
    ),
    (
        "join_povw.zkr",
        digest!("e609c4afa70bea1050f5373dcfb3683b30fb54931f7140b3fdbbcb873a53f903"),
    ),
    (
        "join_unwrap_povw.zkr",
        digest!("171b6a1e78ba79866fc9cd8f3674051bdc83eb6a4eeb44218cc9c457acce7e82"),
    ),
    (
        "lift_rv32im_v2_14.zkr",
        digest!("fd9b3f9309f61d0752cbb2fca262e9fcf478dc4156098cb3e45d72fed823d627"),
    ),
    (
        "lift_rv32im_v2_15.zkr",
        digest!("bee4c23ee8fe749b432a13e5c0aa13c595f5e205e897f22f75151d60a831ee4c"),
    ),
    (
        "lift_rv32im_v2_16.zkr",
        digest!("ab4a548d1ad5fe641628faba147de4d35b417f6f0fa4ed82845fdb6b1ae145af"),
    ),
    (
        "lift_rv32im_v2_17.zkr",
        digest!("9847987025f9d28c08f45c99899382cc695d32360dcd5770467d4e599b63bdfc"),
    ),
    (
        "lift_rv32im_v2_18.zkr",
        digest!("bcc3e58e016518619b75b140848bd36bfe5f8ee76bcd0b785f8d333515b077b0"),
    ),
    (
        "lift_rv32im_v2_19.zkr",
        digest!("f35049df62a55e97c24eacf1042ce1fd95ab535e7ff9590faeca5845ebbebc68"),
    ),
    (
        "lift_rv32im_v2_20.zkr",
        digest!("c6851ccd775c69b35cabe6310d02387595d6d8382b1b2a31510c7edcd2b33959"),
    ),
    (
        "lift_rv32im_v2_20_keccak_14.zkr",
        digest!("7be23d35aa6e21ef070c7675d401c59dd8c5dafe81179ccfff6257b993f9632e"),
    ),
    (
        "lift_rv32im_v2_20_keccak_15.zkr",
        digest!("bf459142403f9c53ee162c4028ddd707b5edbecf0557045e284f4ee9701c831e"),
    ),
    (
        "lift_rv32im_v2_20_keccak_16.zkr",
        digest!("483fe383ca97d68d6551428c8be109b86d0ad9539a0c7ce16ea27bc8f75e5a65"),
    ),
    (
        "lift_rv32im_v2_20_keccak_17.zkr",
        digest!("10959f017471c169e1bb35dbffe4589be08c64a0c3d2cfa52bb59f1f04845b20"),
    ),
    (
        "lift_rv32im_v2_20_keccak_18.zkr",
        digest!("376a382ee84ad86ca92128c296f3c5d9a20bb8a31cd050cbb1e67498a58c5322"),
    ),
    (
        "lift_rv32im_v2_21.zkr",
        digest!("9a9410b0c30f514f5f2ee72469b99a49e26452b09e8d7df4ec00f67f5579840b"),
    ),
    (
        "lift_rv32im_v2_21_keccak_14.zkr",
        digest!("a9987ebd4598eead224c9dfaed7643422598bcd187c97d8f49d8895bad88f284"),
    ),
    (
        "lift_rv32im_v2_21_keccak_15.zkr",
        digest!("c42b1b1ecb5e6880642ecf60e073bb783e4fef305f27369dcdb9a7d48618d1ef"),
    ),
    (
        "lift_rv32im_v2_21_keccak_16.zkr",
        digest!("009933e851027586f75048ab95498b4bb36cf192e8de2a0fe9ea913371da515a"),
    ),
    (
        "lift_rv32im_v2_21_keccak_17.zkr",
        digest!("ccceae80d9633c912a379bea3ba26bac6015ea2bd8a3d87d97229a96f3ea3c30"),
    ),
    (
        "lift_rv32im_v2_21_keccak_18.zkr",
        digest!("754836ec3d1d016f99fd5109e80cad363816e02a1aacc193fdd725d158a20d55"),
    ),
    (
        "lift_rv32im_v2_22.zkr",
        digest!("b0d2c8225dee1ac6de0a2369ff5ba79a491166d51ee94803bcbccc09d3a8c378"),
    ),
    (
        "lift_rv32im_v2_23.zkr",
        digest!("fc5b213bdb14b3fed92b021de73347ff7a4714d948088c8348437f47ff60ebb9"),
    ),
    (
        "lift_rv32im_v2_24.zkr",
        digest!("336e2cabc2081940487bd6590cf4ee4180bf0329a826c9ced70fd115b298b9bc"),
    ),
    (
        "lift_rv32im_v2_povw_14.zkr",
        digest!("71d403bedf89afbfcf90b6fd2c5899370088a2352593f6022cf655dc5eb3b7aa"),
    ),
    (
        "lift_rv32im_v2_povw_15.zkr",
        digest!("a9580352dd3a8bcc8c982569e92c75522b839271ea9fa32ef18ca2fd6313a967"),
    ),
    (
        "lift_rv32im_v2_povw_16.zkr",
        digest!("ea89e75ccad9d4a4681068158d0c6247d66b1019b585866e57740a089e20b892"),
    ),
    (
        "lift_rv32im_v2_povw_17.zkr",
        digest!("c4ef325f4346b5c1e80f9106fa4ea772e6bcb570a1ecbf987d64c94713b3ca59"),
    ),
    (
        "lift_rv32im_v2_povw_18.zkr",
        digest!("df179ac9cb022051b58e1b14f0edb57280ea2aae4300714c2c291b0c044eba1b"),
    ),
    (
        "lift_rv32im_v2_povw_19.zkr",
        digest!("480ddaefd87b234e9076322be70e2f0eaadaf26027ce8bcb2a865f33d278256f"),
    ),
    (
        "lift_rv32im_v2_povw_20.zkr",
        digest!("4b7be1150bc43191c1504d259a01b3ca61e11a87e88925a0c9e0039f4f59a630"),
    ),
    (
        "lift_rv32im_v2_povw_21.zkr",
        digest!("27b94c1b8c6d1fe3cff7b3b67b569309114d381463583a925d0b86aab59dda22"),
    ),
    (
        "lift_rv32im_v2_povw_22.zkr",
        digest!("fbeb3501fef38f4e69c891861325b75deeff742b79cd984bf2faeeabfddf51a7"),
    ),
    (
        "lift_rv32im_v2_povw_23.zkr",
        digest!("2d59a71af52453cd50eb8be563b3833823ae00f1baed7aef574f6b334443eaa4"),
    ),
    (
        "lift_rv32im_v2_povw_24.zkr",
        digest!("93d56ca10aa23023c669ed5ffeebede0021a69084dd572fb54fa1dff4169a9e2"),
    ),
    (
        "resolve.zkr",
        digest!("96bf15fef6d2e46b1ad8a12ab22eebc55f425aaa50fa0807f6f20d67c26952fd"),
    ),
    (
        "resolve_keccak_14.zkr",
        digest!("d2126f24e211f54861397052f8e672e5a1a802e790d416178583a7b72ac9581f"),
    ),
    (
        "resolve_keccak_15.zkr",
        digest!("520730b2ed50a971d7a6ce6be770fba56d3134e98458ccb72769669f6ed8b5a9"),
    ),
    (
        "resolve_keccak_16.zkr",
        digest!("903b99ddc5752d6518e4e6781f0b2ef23dbcb02c8447824a6c74260e59bcb0bd"),
    ),
    (
        "resolve_keccak_17.zkr",
        digest!("0f7fff52265bb8114d7a2d386674ed0602888659581bce8ea373a36fdf0ad114"),
    ),
    (
        "resolve_keccak_18.zkr",
        digest!("f922db0324ee05ddf32545b5f5bcd529241caa4768928c0693b3cfee9ba48751"),
    ),
    (
        "resolve_povw.zkr",
        digest!("e37a59c7b2591afc1ace672f7526c124cb2a39e272af0c67589fea6a3ff9d282"),
    ),
    (
        "resolve_unwrap_povw.zkr",
        digest!("3367d613ba3f59314d4c3ced83c9bd3bb31259c6ed5462d69d7dfa4f0d345d48"),
    ),
    (
        "test_recursion_circuit.zkr",
        digest!("4b1d775f59f62ee3a6e4ebc50326b034f62b339ae467ccf99cf55c0340758e3d"),
    ),
    (
        "union.zkr",
        digest!("9a0697e86861b376cf44a15055a10508b80c64c924e28ac6bd1bef6296425f7a"),
    ),
    (
        "unwrap_povw.zkr",
        digest!("a76d6e7635e25226f1b76a4bdf3d766f45c1e7ba22e20e12fcaa386a630b6159"),
    ),
];
