// Count the padded trace rows one execution commits the prover to. Nothing is proved.
use std::{cell::RefCell, env, fs, rc::Rc};

use anyhow::{Context, Result, ensure};
use risc0_zkvm::{
    CoprocessorCallback, ExecutorEnv, ProveKeccakRequest, RECURSION_PO2, default_executor,
};

#[derive(Default, Clone)]
struct KeccakBatches(Rc<RefCell<Vec<usize>>>);

impl CoprocessorCallback for KeccakBatches {
    fn prove_keccak(&mut self, request: ProveKeccakRequest) -> Result<()> {
        self.0.borrow_mut().push(request.po2);
        Ok(())
    }
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    ensure!(
        args.len() == 3,
        "expected guest binary, input and segment limit"
    );
    let limit: u32 = args[2].to_str().context("invalid segment limit")?.parse()?;
    let batches = KeccakBatches::default();
    let session = default_executor().execute(
        ExecutorEnv::builder()
            .segment_limit_po2(limit)
            .write_slice(&fs::read(&args[1])?)
            .coprocessor_callback(batches.clone())
            .build()?,
        &fs::read(&args[0])?,
    )?;
    let segments: Vec<_> = session.segments.iter().map(|seg| seg.po2).collect();
    let keccak = batches.0.borrow();
    // A lift per segment and per Keccak batch, a join per further segment, a union per further
    // batch and one resolve when there is a batch. Other assumptions are not counted.
    let recursions = 2 * (segments.len() + keccak.len()) - 1;
    let rv32im: u64 = segments.iter().map(|po2| 1u64 << po2).sum();
    let keccak_rows: u64 = keccak.iter().map(|po2| 1u64 << po2).sum();
    let recursion = (recursions as u64) << RECURSION_PO2;
    println!("segment_po2={segments:?} keccak_po2={keccak:?} recursion_proofs={recursions}");
    println!(
        "padded_rows rv32im={rv32im} keccak={keccak_rows} recursion={recursion} total={}",
        rv32im + keccak_rows + recursion
    );
    Ok(())
}
