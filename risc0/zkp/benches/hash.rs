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

use criterion::{criterion_group, criterion_main, Criterion};
use risc0_core::field::{baby_bear::BabyBearElem, Elem};
use risc0_zkp::core::hash::poseidon2::{poseidon2_mix, CELLS as POSEIDON2_CELLS};

fn benchmark_poseidon2_mix(c: &mut Criterion) {
    let mut rng = rand::rng();
    let mut cells = [BabyBearElem::random(&mut rng); POSEIDON2_CELLS];
    c.bench_function("poseidon2_mix", |b| b.iter(|| poseidon2_mix(&mut cells)));
}

#[cfg(feature = "prove")]
fn benchmark_grinding(c: &mut Criterion) {
    use risc0_zkp::{
        core::{
            digest::{Digest, DIGEST_WORDS},
            hash::{
                poseidon2::Poseidon2HashSuite,
                sha::{Impl, Sha256},
            },
        },
        prove::write_iop::WriteIOP,
    };

    // Both paths visit exactly the same 876,799 candidates.
    let suite = Poseidon2HashSuite::new_suite();
    let commitment = Digest::new([1, 2, 3, 4, 5, 6, 7, 8]);
    let mut group = c.benchmark_group("grind_20_bits");
    group.sample_size(10);
    group.bench_function("hash_words", |b| {
        b.iter(|| {
            let mut rng = suite.rng.new_rng();
            rng.mix(&commitment);
            let mut words = [0; DIGEST_WORDS + 1];
            for word in &mut words[..DIGEST_WORDS] {
                *word = rng.random_elem().as_u32_montgomery().to_le();
            }
            let nonce = (0..=u32::MAX)
                .find(|&nonce| {
                    words[DIGEST_WORDS] = nonce.to_le();
                    let digest = Impl::hash_words(&words);
                    u32::from_be_bytes(digest.as_bytes()[..4].try_into().unwrap()).leading_zeros()
                        >= 20
                })
                .unwrap();
            rng.mix(&Digest::new([
                nonce & 0xffff,
                nonce >> 16,
                0,
                0,
                0,
                0,
                0,
                0,
            ]));
            std::hint::black_box(rng.random_ext_elem())
        })
    });
    group.bench_function("single_block", |b| {
        b.iter(|| {
            let mut iop = WriteIOP::new(suite.rng.as_ref());
            iop.commit(&commitment);
            iop.grind(20);
            std::hint::black_box(iop.random_ext_elem())
        })
    });
}

#[cfg(feature = "prove")]
criterion_group!(benches, benchmark_poseidon2_mix, benchmark_grinding);
#[cfg(not(feature = "prove"))]
criterion_group!(benches, benchmark_poseidon2_mix);
criterion_main!(benches);
