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

use anyhow::{Context as _, Result};
use risc0_circuit_recursion_sys::{RawPreflightTrace, StepMode};
use risc0_core::scope;
use risc0_zkp::{
    adapter::{CircuitInfo as _, TapsProvider as _},
    field::{
        baby_bear::{BabyBear, BabyBearElem, BabyBearExtElem},
        Elem as _,
    },
    hal::Hal,
};

use crate::{CircuitImpl, CIRCUIT};

use super::{preflight::Preflight, CircuitAccumulator, CircuitWitnessGenerator, Program};

pub(crate) struct WitnessGenerator<H: Hal> {
    blinding_rows: usize,
    work_cycles: u32,
    total_cycles: u32,
    pub global: H::Buffer<H::Elem>,
    pub ctrl: H::Buffer<H::Elem>,
    pub data: H::Buffer<H::Elem>,
    pub accum: H::Buffer<H::Elem>,
}

impl<H> WitnessGenerator<H>
where
    H: Hal<Field = BabyBear, Elem = BabyBearElem, ExtElem = BabyBearExtElem>,
{
    pub fn new<C: CircuitWitnessGenerator<H>>(
        hal: &H,
        circuit_hal: &C,
        zkr: &Program,
        preflight: &Preflight,
    ) -> Result<Self> {
        scope!("witgen");

        let total_cycles = 1 << zkr.po2;
        let blinding_rows = super::blinding_rows(zkr.po2);

        let global = vec![BabyBearElem::INVALID; CircuitImpl::OUTPUT_SIZE];
        let global = hal.copy_from_elem("global", &global);

        let mut ctrl = vec![BabyBearElem::ZERO; total_cycles * CIRCUIT.ctrl_size()];

        // populate the ctrl buffer
        let ctrl_size = CIRCUIT.ctrl_size();
        assert_eq!(ctrl_size, zkr.code_size);
        for i in 0..zkr.code_rows() {
            for j in 0..ctrl_size {
                ctrl[j * total_cycles + i] = zkr.code[i * ctrl_size + j];
            }
        }
        let ctrl = hal.copy_from_elem("ctrl", &ctrl);

        let data = hal.alloc_elem_init(
            "data",
            total_cycles * CIRCUIT.data_size(),
            BabyBearElem::INVALID,
        );
        let accum = hal.alloc_elem_init(
            "accum",
            total_cycles * CIRCUIT.accum_size(),
            BabyBearElem::INVALID,
        );

        let work_cycles = zkr.code_rows() as u32;
        let raw_trace = RawPreflightTrace {
            wom: preflight.trace.wom.as_ptr(),
            cycles: preflight.trace.cycles.as_ptr(),
            iops: preflight.trace.iops.as_ptr(),
            num_woms: preflight.trace.wom.len() as u32,
            num_cycles: work_cycles,
            num_iops: preflight.trace.iops.len() as u32,
        };

        circuit_hal
            .generate_witness(
                StepMode::Parallel,
                total_cycles as u32,
                &raw_trace,
                &ctrl,
                &data,
                &global,
            )
            .context("witness generation failure")?;

        scope!("noise", {
            Self::blind_columns(hal, &data, CIRCUIT.data_size(), total_cycles, blinding_rows);
        });

        // Zero out 'invalid' entries in data and output.
        scope!("zeroize", {
            hal.eltwise_zeroize_elem(&data);
            hal.eltwise_zeroize_elem(&global);
        });

        Ok(Self {
            blinding_rows,
            work_cycles,
            total_cycles: total_cycles as u32,
            global,
            ctrl,
            data,
            accum,
        })
    }

    fn blind_columns(
        hal: &H,
        buffer: &H::Buffer<H::Elem>,
        columns: usize,
        cycles: usize,
        rows: usize,
    ) {
        use rand::RngCore;
        use risc0_zkp::field::baby_bear::P;
        // The prover can rejection-sample. Raw Montgomery residues below P
        // are in bijection with field elements. Draw afresh for every cell.
        let mut rng = rand::rng();
        let noise: Vec<_> = (0..columns * rows)
            .map(|_| loop {
                let word = rng.next_u32() >> 1;
                if word < P {
                    break BabyBearElem::new_raw(word);
                }
            })
            .collect();
        hal.eltwise_copy_elem_slice(
            buffer,
            &noise,
            columns,
            rows,
            0,
            rows,
            cycles - rows,
            cycles,
        );
    }

    pub fn accum<C: CircuitAccumulator<H>>(
        &self,
        hal: &H,
        circuit_hal: &C,
        mix: &[BabyBearElem],
    ) -> Result<H::Buffer<H::Elem>> {
        scope!("accum");

        let mix = hal.copy_from_elem("mix", mix);

        scope!("noise", {
            Self::blind_columns(
                hal,
                &self.accum,
                CIRCUIT.accum_size(),
                self.total_cycles as usize,
                self.blinding_rows,
            );
        });

        circuit_hal.accumulate(
            self.work_cycles,
            self.total_cycles,
            &self.ctrl,
            &self.global,
            &self.data,
            &mix,
            &self.accum,
        )?;

        scope!("zeroize", {
            hal.eltwise_zeroize_elem(&self.accum);
            hal.eltwise_zeroize_elem(&self.global);
        });

        Ok(mix)
    }
}

#[cfg(test)]
mod tests {
    use super::WitnessGenerator;
    use risc0_zkp::{
        core::hash::poseidon2::Poseidon2HashSuite,
        field::{baby_bear::BabyBearElem, Elem as _},
        hal::{cpu::CpuHal, Hal as _},
    };

    #[test]
    fn blinding_fills_only_the_reserved_rows_of_each_column() {
        let hal = CpuHal::new(Poseidon2HashSuite::new_suite());
        let (columns, cycles, rows) = (3, 32, 8);
        let mask = || {
            let buffer = hal.alloc_elem_init("mask test", columns * cycles, BabyBearElem::INVALID);
            WitnessGenerator::blind_columns(&hal, &buffer, columns, cycles, rows);
            let values = buffer.as_slice();
            let mut masks = Vec::with_capacity(columns * rows);
            for column in values.chunks_exact(cycles) {
                let (active, blind) = column.split_at(cycles - rows);
                assert!(active.iter().all(|x| !x.is_valid()));
                assert!(blind.iter().all(|x| x.is_reduced()));
                masks.extend_from_slice(blind);
            }
            masks
        };
        assert_ne!(mask(), mask());
    }
}
