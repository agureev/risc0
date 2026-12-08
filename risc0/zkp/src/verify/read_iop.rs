// Copyright 2026 RISC Zero, Inc.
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

use alloc::boxed::Box;

use risc0_core::field::{Elem, Field};

use crate::{
    core::{
        digest::{Digest, DIGEST_WORDS},
        hash::{
            sha::{Impl, Sha256},
            Rng, RngFactory,
        },
    },
    verify::VerificationError,
};

/// Draws the seed a proof-of-work nonce is ground against.
pub(crate) fn pow_seed<F: Field>(rng: &mut dyn Rng<F>) -> [u32; DIGEST_WORDS] {
    core::array::from_fn(|_| F::Elem::as_u32_slice(core::slice::from_ref(&rng.random_elem()))[0])
}

/// Whether SHA-256(seed ‖ nonce) starts with `bits` zero bits.
pub(crate) fn pow_ok(seed: &[u32; DIGEST_WORDS], nonce: u32, bits: usize) -> bool {
    let mut input = [0; DIGEST_WORDS + 1];
    input[..DIGEST_WORDS].copy_from_slice(&seed.map(u32::to_le));
    input[DIGEST_WORDS] = nonce.to_le();
    let digest = Impl::hash_words(&input);
    let head = u32::from_be_bytes(digest.as_bytes()[..4].try_into().unwrap());
    head.leading_zeros() as usize >= bits
}

pub struct ReadIOP<'a, F: Field> {
    proof: &'a [u32],
    rng: Box<dyn Rng<F>>,
}

impl<'a, F: Field> ReadIOP<'a, F> {
    pub fn new(proof: &'a [u32], rng: &dyn RngFactory<F>) -> Self {
        ReadIOP {
            proof,
            rng: rng.new_rng(),
        }
    }

    pub fn read_u32s(&mut self, n: usize) -> Result<&'a [u32], VerificationError> {
        let Some(u32s) = self.proof.split_off(..n) else {
            tracing::debug!(
                "Tried to read {n} u32s from seal; seal length remaining {}",
                self.proof.len()
            );
            return Err(VerificationError::ReceiptFormatError);
        };
        Ok(u32s)
    }

    /// Read some field elements from this IOP, and check to make sure
    /// they're not INVALID.
    pub fn read_field_elem_slice<T: Elem>(
        &mut self,
        n: usize,
    ) -> Result<&'a [T], VerificationError> {
        let u32s = self.read_u32s(n * T::WORDS)?;
        T::try_from_u32_slice(u32s).map_err(|e| {
            tracing::debug!("casting seal elems to field slice failed: {e}");
            VerificationError::ReceiptFormatError
        })
    }

    /// Read some plain old data from this IOP without doing any
    /// validation.  Prefer to use read_field_elem_slice if reading
    /// field elements.
    pub fn read_pod_slice<T: bytemuck::Pod>(
        &mut self,
        n: usize,
    ) -> Result<&'a [T], VerificationError> {
        let read_size = n * core::mem::size_of::<T>() / core::mem::size_of::<u32>();
        let u32s = self.read_u32s(read_size)?;
        bytemuck::try_cast_slice(u32s).map_err(|e| {
            tracing::debug!("casting seal elems to slice failed: {e}");
            VerificationError::ReceiptFormatError
        })
    }

    pub fn commit(&mut self, digest: &Digest) {
        self.rng.mix(digest);
    }

    /// Read the prover's proof-of-work nonce, check it, and commit it.
    pub fn verify_pow(&mut self, bits: usize) -> Result<(), VerificationError> {
        if bits == 0 {
            return Ok(());
        }
        let seed = pow_seed(self.rng.as_mut());
        let &[lo, hi] = self.read_u32s(2)? else {
            unreachable!("read_u32s returned the wrong number of words");
        };
        if lo >> 16 != 0 || hi >> 16 != 0 {
            return Err(VerificationError::ReceiptFormatError);
        }
        if !pow_ok(&seed, lo | hi << 16, bits) {
            return Err(VerificationError::ProofOfWorkInsufficient);
        }
        self.commit(&Digest::new([lo, hi, 0, 0, 0, 0, 0, 0]));
        Ok(())
    }

    /// Checks that the entire data of the IOP has been read.
    pub fn verify_complete(&self) -> Result<(), VerificationError> {
        if !self.proof.is_empty() {
            tracing::debug!(
                "verify_complete called with {} words remaining in seal",
                self.proof.len()
            );
            return Err(VerificationError::ReceiptFormatError);
        }
        Ok(())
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
