// Count the padded trace rows one execution commits the prover to. Nothing is proved.
use std::{cell::RefCell, env, fs, rc::Rc};

use anyhow::{Context, Result, ensure};
use risc0_circuit_recursion::{LIFT_KECCAK_SEGMENT_PO2S, RECURSION_WRAP_PO2};
use risc0_zkvm::{
    AssumptionReceipt, CoprocessorCallback, ExecutorEnv, ExecutorImpl, NullSegmentRef,
    ProveKeccakRequest, RECURSION_PO2,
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
    let mut segments = Vec::new();
    let session = ExecutorImpl::from_elf(
        ExecutorEnv::builder()
            .segment_limit_po2(limit)
            .write_slice(&fs::read(&args[1])?)
            .coprocessor_callback(batches.clone())
            .build()?,
        &fs::read(&args[0])?,
    )?
    .run_with_callback(|segment| {
        segments.push(segment.po2());
        Ok(Box::new(NullSegmentRef))
    })?;
    // Every unresolved assumption of a provable session is the Keccak root.
    ensure!(
        session
            .assumptions
            .iter()
            .filter(|(_, receipt)| matches!(receipt, AssumptionReceipt::Unresolved(_)))
            .count()
            <= 1,
        "the counter does not model a repeated Keccak assumption"
    );
    let keccak = batches.0.borrow();
    // One program lifts a lone 2^20 or 2^21 segment and resolves a lone Keccak batch. Otherwise a lift
    // per segment and a join per further segment, then one program resolving a lone batch, or a
    // Keccak lift per batch, a union per further batch and one resolve. Other assumptions are not
    // counted. The wrap at its own height comes last.
    let recursions = match (&segments[..], &keccak[..]) {
        ([po2], [_]) if LIFT_KECCAK_SEGMENT_PO2S.contains(po2) => 1,
        (_, [_]) => 2 * segments.len(),
        _ => 2 * (segments.len() + keccak.len()) - 1,
    };
    let rv32im: u64 = segments.iter().map(|po2| 1u64 << po2).sum();
    let keccak_rows: u64 = keccak.iter().map(|po2| 1u64 << po2).sum();
    let recursion = ((recursions as u64) << RECURSION_PO2) + (1 << RECURSION_WRAP_PO2);
    println!("segment_po2={segments:?} keccak_po2={keccak:?} recursion_proofs={recursions} wrap=1");
    println!(
        "padded_rows rv32im={rv32im} keccak={keccak_rows} recursion={recursion} total={}",
        rv32im + keccak_rows + recursion
    );
    Ok(())
}
