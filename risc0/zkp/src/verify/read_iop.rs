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
use core::ops::Range;

use risc0_core::field::{Elem, Field};

use crate::{
    core::{
        digest::{Digest, DIGEST_WORDS},
        hash::{
            sha::{Impl, Sha256, SHA256_INIT},
            Rng, RngFactory,
        },
    },
    verify::VerificationError,
};

/// Draws the seed a proof-of-work nonce is ground against.
pub(crate) fn pow_seed<F: Field>(rng: &mut dyn Rng<F>) -> [u32; DIGEST_WORDS] {
    core::array::from_fn(|_| F::Elem::as_u32_slice(core::slice::from_ref(&rng.random_elem()))[0])
}

/// Where the nonce sits in the proof-of-work block.
pub(crate) const POW_NONCE: Range<usize> = 32..36;

/// The single SHA-256 block of a proof-of-work message: the seed's eight raw little-endian words
/// and the little-endian nonce, then SHA-256 padding with the big-endian bit length.
pub(crate) fn pow_block(seed: &[u32; DIGEST_WORDS], nonce: u32) -> [u8; 64] {
    let mut block = [0; 64];
    for (slot, word) in block[..POW_NONCE.start].chunks_exact_mut(4).zip(seed) {
        slot.copy_from_slice(&word.to_le_bytes());
    }
    block[POW_NONCE].copy_from_slice(&nonce.to_le_bytes());
    block[POW_NONCE.end] = 0x80;
    block[56..].copy_from_slice(&(POW_NONCE.end as u64 * 8).to_be_bytes());
    block
}

/// Whether SHA-256(seed ‖ nonce) starts with `bits` zero bits.
pub(crate) fn pow_ok(seed: &[u32; DIGEST_WORDS], nonce: u32, bits: usize) -> bool {
    let block = pow_block(seed, nonce);
    let (low, high) = block.split_at(32);
    let digest = Impl::compress(
        &SHA256_INIT,
        &Digest::try_from(low).unwrap(),
        &Digest::try_from(high).unwrap(),
    );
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
