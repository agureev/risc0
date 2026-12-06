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

use crate::{
    core::{
        digest::Digest,
        hash::{Rng, RngFactory},
    },
    verify::{pow_ok, pow_seed},
};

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
        let nonce = (0..=u32::MAX)
            .find(|&nonce| pow_ok(&seed, nonce, bits))
            .expect("no proof-of-work nonce found");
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
    use risc0_core::field::baby_bear::{BabyBear, BabyBearExtElem};

    use super::WriteIOP;
    use crate::{
        core::hash::{poseidon2::Poseidon2HashSuite, HashSuite},
        verify::{pow_ok, pow_seed, ReadIOP, VerificationError},
    };

    const BITS: usize = 8;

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
