// Copyright 2024 RISC Zero, Inc.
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

use alloc::vec::Vec;

use risc0_core::field::{Elem, Field};
use sha2::digest::generic_array::GenericArray;

use crate::{
    core::{
        digest::{Digest, DIGEST_WORDS},
        hash::{sha::SHA256_INIT, Rng, RngFactory},
    },
    verify::{pow_block, pow_seed, POW_NONCE},
};

fn grind_nonce(seed: &[u32; DIGEST_WORDS], bits: usize) -> u32 {
    let mut block = GenericArray::clone_from_slice(&pow_block(seed, 0));
    let initial = <[u32; DIGEST_WORDS]>::from(SHA256_INIT).map(u32::from_be);
    (0..=u32::MAX)
        .find(|nonce| {
            block[POW_NONCE].copy_from_slice(&nonce.to_le_bytes());
            let mut state = initial;
            sha2::compress256(&mut state, core::slice::from_ref(&block));
            state[0].leading_zeros() as usize >= bits
        })
        .expect("no proof-of-work nonce found")
}

pub struct WriteIOP<F: Field> {
    pub proof: Vec<u32>,
    pub rng: Box<dyn Rng<F>>,
}

impl<F: Field> WriteIOP<F> {
    /// Create a new empty proof
    pub fn new(rng: &dyn RngFactory<F>) -> Self {
        Self {
            proof: Vec::new(),
            rng: rng.new_rng(),
        }
    }

    /// Called by the prover to write some data.
    ///
    /// This data is not cryptographically verifiable on its own,
    /// but is typically committed by a later hash which includes it.
    pub fn write_u32_slice(&mut self, slice: &[u32]) {
        self.proof.extend_from_slice(slice);
    }

    /// Write some field elements to this IOP.
    pub fn write_field_elem_slice<T: Elem>(&mut self, slice: &[T]) {
        self.proof.extend(Elem::as_u32_slice(slice))
    }

    /// Write some plain old data to this IOP.
    pub fn write_pod_slice<T: bytemuck::Pod>(&mut self, slice: &[T]) {
        self.proof.extend(bytemuck::cast_slice(slice))
    }

    /// Called by the prover to commit to some hash (usually data written
    /// earlier or a Merkle root).
    pub fn commit(&mut self, message: &Digest) {
        self.rng.mix(message);
    }

    /// Find a proof-of-work nonce with `bits` leading zero bits, write it,
    /// and commit it.
    pub fn grind(&mut self, bits: usize) {
        if bits == 0 {
            return;
        }
        let seed = pow_seed(self.rng.as_mut());
        let nonce = grind_nonce(&seed, bits);
        let (lo, hi) = (nonce & 0xffff, nonce >> 16);
        self.write_u32_slice(&[lo, hi]);
        self.commit(&Digest::new([lo, hi, 0, 0, 0, 0, 0, 0]));
    }

    /// Get a cryptographically uniform u32
    pub fn random_bits(&mut self, bits: usize) -> u32 {
        self.rng.random_bits(bits)
    }

    /// Get a cryptographically uniform field element
    pub fn random_elem(&mut self) -> F::Elem {
        self.rng.random_elem()
    }

    /// Get a cryptographically uniform extension field element
    pub fn random_ext_elem(&mut self) -> F::ExtElem {
        self.rng.random_ext_elem()
    }
}

#[cfg(test)]
mod tests {
    use risc0_core::field::{
        baby_bear::{BabyBear, BabyBearExtElem},
        Elem as _,
    };

    use super::WriteIOP;
    use crate::{
        core::{
            digest::Digest,
            hash::{
                poseidon2::Poseidon2HashSuite,
                sha::{Impl, Sha256},
                HashSuite,
            },
        },
        verify::{pow_ok, pow_seed, ReadIOP, VerificationError},
    };

    const BITS: usize = 8;

    #[test]
    fn poseidon2_sha256_transcript_vector() {
        // Reference: Zirgen v3.1.0 Poseidon2Rng and Python hashlib.sha256.
        let suite = Poseidon2HashSuite::new_suite();
        let commitment = Digest::new([1, 2, 3, 4, 5, 6, 7, 8]);
        let halves = [24830, 13];
        let mut rng = suite.rng.new_rng();
        rng.mix(&commitment);
        let seed = pow_seed(rng.as_mut());
        assert_eq!(
            seed,
            [
                680270588, 934637837, 1308822563, 137722446, 398290080, 1746087310, 1096426124,
                1999312672,
            ]
        );
        let nonce = halves[0] | halves[1] << 16;
        let bytes: Vec<u8> = seed
            .into_iter()
            .chain([nonce])
            .flat_map(u32::to_le_bytes)
            .collect();
        assert_eq!(
            hex::encode(Impl::hash_bytes(&bytes).as_bytes()),
            "000005561b8d4a1da82f5fafaa9615cbc14f5f14fb17f5ba7db72bb1ccc4142c"
        );
        let mut writer = WriteIOP::new(suite.rng.as_ref());
        writer.commit(&commitment);
        writer.grind(20);
        assert_eq!(writer.proof, halves);
        let mut reader = ReadIOP::new(&halves, suite.rng.as_ref());
        reader.commit(&commitment);
        reader.verify_pow(20).unwrap();
        reader.verify_complete().unwrap();
        let next = reader.random_ext_elem();
        assert_eq!(
            next.to_u32_words(),
            [1939072093, 435284316, 614264803, 1509554673]
        );
        assert_eq!(writer.random_ext_elem(), next);
    }

    // The other grind heights of the schedule, from the transcript of the vector above: the nonce
    // halves, then the next challenge. Zirgen's LezPowTranscript test checks the same vectors.
    #[test]
    fn grind_vectors_at_each_scheduled_height() {
        let suite = Poseidon2HashSuite::new_suite();
        let commitment = Digest::new([1, 2, 3, 4, 5, 6, 7, 8]);
        for (bits, halves, next) in [
            (10, [819, 0], [898837937, 1106143056, 365598287, 1352772543]),
            (
                13,
                [6628, 0],
                [1078585438, 931231116, 271290803, 1856979312],
            ),
            (
                16,
                [21585, 0],
                [1915126297, 860940747, 216591799, 1581377764],
            ),
        ] {
            let mut writer = WriteIOP::new(suite.rng.as_ref());
            writer.commit(&commitment);
            writer.grind(bits);
            assert_eq!(writer.proof, halves, "{bits} bits");
            let mut reader = ReadIOP::new(&halves, suite.rng.as_ref());
            reader.commit(&commitment);
            reader.verify_pow(bits).unwrap();
            assert_eq!(reader.random_ext_elem().to_u32_words(), next, "{bits} bits");
        }
    }

    #[test]
    fn zero_difficulty_leaves_transcript_untouched() {
        let suite = Poseidon2HashSuite::new_suite();
        let mut writer = WriteIOP::new(suite.rng.as_ref());
        let mut reader = ReadIOP::new(&[], suite.rng.as_ref());
        writer.grind(0);
        reader.verify_pow(0).unwrap();
        assert!(writer.proof.is_empty());
        reader.verify_complete().unwrap();
        let next = suite.rng.new_rng().random_ext_elem();
        assert_eq!(writer.random_ext_elem(), next);
        assert_eq!(reader.random_ext_elem(), next);
    }

    fn nonces(suite: &HashSuite<BabyBear>, valid: bool) -> impl Iterator<Item = [u32; 2]> {
        let seed = pow_seed(suite.rng.new_rng().as_mut());
        (0..)
            .filter(move |&nonce| pow_ok(&seed, nonce, BITS) == valid)
            .map(|nonce| [nonce & 0xffff, nonce >> 16])
    }

    fn challenge_after(
        suite: &HashSuite<BabyBear>,
        seal: [u32; 2],
    ) -> Result<BabyBearExtElem, VerificationError> {
        let mut iop = ReadIOP::new(&seal, suite.rng.as_ref());
        iop.verify_pow(BITS)?;
        Ok(iop.random_ext_elem())
    }

    #[test]
    fn grind_matches_verify_pow() {
        let suite = Poseidon2HashSuite::new_suite();
        let mut writer = WriteIOP::new(suite.rng.as_ref());
        writer.grind(BITS);
        let challenge = writer.random_ext_elem();

        let mut reader = ReadIOP::new(&writer.proof, suite.rng.as_ref());
        reader.verify_pow(BITS).unwrap();
        assert_eq!(reader.random_ext_elem(), challenge);
        reader.verify_complete().unwrap();
    }

    #[test]
    fn under_ground_nonce_rejected() {
        let suite = Poseidon2HashSuite::new_suite();
        let seal = nonces(&suite, false).next().unwrap();
        assert_eq!(
            challenge_after(&suite, seal),
            Err(VerificationError::ProofOfWorkInsufficient)
        );
    }

    #[test]
    fn unreduced_nonce_half_rejected() {
        let suite = Poseidon2HashSuite::new_suite();
        assert_eq!(
            challenge_after(&suite, [1 << 16, 0]),
            Err(VerificationError::ReceiptFormatError)
        );
    }

    #[test]
    fn nonce_is_absorbed_before_the_challenge() {
        let suite = Poseidon2HashSuite::new_suite();
        let mut valid = nonces(&suite, true);
        let (a, b) = (valid.next().unwrap(), valid.next().unwrap());
        assert_ne!(
            challenge_after(&suite, a).unwrap(),
            challenge_after(&suite, b).unwrap()
        );
    }
}
