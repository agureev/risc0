// Exercise the consuming node's real rule against an honest fork and upstream receipt.
use std::{cell::RefCell, env, fs, path::Path, rc::Rc, time::Instant};

use anyhow::{Context, Result, ensure};
use proof_verdict::{Verdict, judge};
use risc0_circuit_keccak::{KECCAK_CONTROL_ROOT, prove::keccak_prover};
use risc0_circuit_recursion::{
    CircuitImpl, LIFT_KECCAK_SEGMENT_PO2S, RECURSION_WRAP_PO2, control_id::WRAP_CONTROL_ID,
};
use risc0_zkp::adapter::CircuitInfo as _;
use risc0_zkvm::{
    Assumption, CoprocessorCallback, ExecutorEnv, ExecutorImpl, InnerReceipt, MaybePruned, Output,
    ProveKeccakRequest, ProverOpts, Receipt, ReceiptClaim, VerifierContext, compute_image_id,
    default_executor, default_prover, get_prover_server,
    recursion::Prover,
    sha::{Digestible, Impl, Sha256},
};

#[derive(Default, Clone)]
struct KeccakBatches(Rc<RefCell<Vec<ProveKeccakRequest>>>);

impl CoprocessorCallback for KeccakBatches {
    fn prove_keccak(&mut self, request: ProveKeccakRequest) -> Result<()> {
        ensure!(
            request.control_root == KECCAK_CONTROL_ROOT,
            "guest requests Keccak control root {}, expected {KECCAK_CONTROL_ROOT}",
            request.control_root
        );
        self.0.borrow_mut().push(request);
        Ok(())
    }
}

// A valid Keccak proof of other inputs must not resolve the guest's assumption.
fn other_keccak_proof_is_refused(
    env: ExecutorEnv<'_>,
    elf: &[u8],
    request: &ProveKeccakRequest,
) -> Result<()> {
    let session = ExecutorImpl::from_elf(env, elf)?.run()?;
    let opts = ProverOpts::succinct().with_dev_mode(false);
    let mut segment = get_prover_server(&opts)?
        .prove_segment(&VerifierContext::default(), &session.segments[0].resolve()?)?;
    let output = MaybePruned::Value(Some(Output {
        journal: session
            .journal
            .as_ref()
            .context("no journal")?
            .bytes
            .clone()
            .into(),
        assumptions: vec![Assumption {
            claim: request.claim_digest,
            control_root: request.control_root,
        }]
        .into(),
    }));
    ensure!(
        output.digest() == segment.claim.output.digest(),
        "segment output is not the journal and the Keccak assumption"
    );
    segment.claim.output = output;
    let mut input = request.input.clone();
    input[0][0] ^= 1;
    let keccak = keccak_prover()?;
    let seal = keccak.prove(&input, request.po2)?;
    keccak.verify(&seal)?;
    let error = Prover::new_lift_keccak(&segment, &request.claim_digest, &seal, request.po2, opts)?
        .run()
        .err()
        .context("a Keccak proof of other inputs resolved the assumption")?;
    ensure!(
        format!("{error:#}").contains("Equality check failed"),
        "unexpected refusal: {error:#}"
    );
    Ok(())
}

fn succinct(receipt: &Receipt) -> Result<&risc0_zkvm::SuccinctReceipt<ReceiptClaim>> {
    match &receipt.inner {
        InnerReceipt::Succinct(inner) => Ok(inner),
        _ => anyhow::bail!("expected a real succinct receipt"),
    }
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    ensure!(
        (6..=7).contains(&args.len()),
        "expected fork ELF, input, upstream receipt, segment po2, fork receipt, upstream ELF and optional comparison receipt"
    );
    let elf = fs::read(&args[0])?;
    let image = compute_image_id(&elf)?;
    let upstream_image = compute_image_id(&fs::read(&args[5])?)?;
    let upstream: Receipt = bincode::deserialize(&fs::read(&args[2])?)?;
    let legacy = succinct(&upstream)?;
    let po2: u32 = args[3]
        .to_str()
        .context("invalid segment height")?
        .parse()?;
    let saved = Path::new(&args[4]);

    let input = fs::read(&args[1])?;
    let execution_env = || {
        let mut builder = ExecutorEnv::builder();
        builder.segment_limit_po2(po2).write_slice(&input);
        builder
    };
    let batches = KeccakBatches::default();
    let session = default_executor().execute(
        execution_env()
            .coprocessor_callback(batches.clone())
            .build()?,
        &elf,
    )?;
    ensure!(
        session.journal.bytes == upstream.journal.bytes,
        "guest journals differ"
    );
    let requests = batches.0.take();
    let batches: Vec<_> = requests
        .iter()
        .map(|request| (request.po2, request.input.len()))
        .collect();
    if input.as_slice() == include_bytes!("transfer.input") {
        ensure!(batches == [(14, 62)], "unexpected Keccak proof requests");
        // LEZ's transfer test independently checked the public output and private credit.
        ensure!(
            Impl::hash_bytes(&session.journal.bytes).to_string()
                == "98eb42d9f5c31dd30c013b1c9875c23077ac68652691c3935b91e760e1a3bfd1",
            "public journal differs from LEZ's transfer fixture"
        );
    }
    println!(
        "segment_po2={:?} user_cycles={} keccak_batches={batches:?}",
        session
            .segments
            .iter()
            .map(|seg| seg.po2)
            .collect::<Vec<_>>(),
        session.cycles(),
    );
    let receipt: Receipt = if saved.exists() {
        bincode::deserialize(&fs::read(saved)?)?
    } else {
        if let ([request], [segment]) = (&requests[..], &session.segments[..])
            && LIFT_KECCAK_SEGMENT_PO2S.contains(&(segment.po2 as usize))
        {
            other_keccak_proof_is_refused(execution_env().build()?, &elf, request)?;
        }
        let start = Instant::now();
        let info = default_prover().prove_with_opts(
            execution_env().build()?,
            &elf,
            &ProverOpts::succinct().with_dev_mode(false).with_wrap(true),
        )?;
        println!(
            "prove_seconds={:.3} segments={} total_cycles={} user_cycles={}",
            start.elapsed().as_secs_f64(),
            info.stats.segments,
            info.stats.total_cycles,
            info.stats.user_cycles
        );
        ensure!(info.stats.segments == session.segments.len());
        fs::write(saved, bincode::serialize(&info.receipt)?)?;
        info.receipt
    };

    let journal = &receipt.journal.bytes;
    ensure!(journal == &upstream.journal.bytes, "guest journals differ");
    let mut fork = succinct(&receipt)?.clone();
    ensure!(
        fork.control_id == WRAP_CONTROL_ID,
        "expected the wrap as the final predicate"
    );
    fork.claim = MaybePruned::Pruned(fork.claim.digest());
    let encode = |r| borsh::to_vec(&InnerReceipt::Succinct(r));
    let bytes = encode(fork.clone())?;
    let start = Instant::now();
    for _ in 0..5 {
        ensure!(
            judge(&bytes, image, journal) == Verdict::Accepted,
            "fork receipt rejected"
        );
    }
    println!(
        "image={image} borsh_bytes={} mean_judge_ms={:.3}",
        bytes.len(),
        start.elapsed().as_secs_f64() * 200.0
    );
    if let Some(path) = args.get(6) {
        let prior: Receipt = bincode::deserialize(&fs::read(path)?)?;
        ensure!(prior.journal.bytes == *journal, "repeat journals differ");
        let mut prior = succinct(&prior)?.clone();
        prior.claim = MaybePruned::Pruned(prior.claim.digest());
        ensure!(judge(&encode(prior.clone())?, image, journal) == Verdict::Accepted);
        ensure!(
            prior.seal != fork.seal,
            "repeated proofs have identical seals"
        );
        let mut public = fork.clone();
        public.seal.clear();
        prior.seal.clear();
        ensure!(
            encode(public)? == encode(prior)?,
            "repeat public metadata differs"
        );
        println!("Both receipts verified with identical public data and distinct seals.");
    }

    let mut changed_journal = journal.clone();
    changed_journal.push(0);
    ensure!(judge(&bytes, image, &changed_journal) == Verdict::Invalid);
    ensure!(judge(&bytes, [0; 8], journal) == Verdict::Invalid);
    let mut old = legacy.clone();
    old.claim = MaybePruned::Pruned(old.claim.digest());
    ensure!(judge(&encode(old.clone())?, upstream_image, journal) == Verdict::Invalid);
    let mut mixed = fork.clone();
    mixed.seal = old.seal;
    ensure!(judge(&encode(mixed)?, image, journal) == Verdict::Invalid);
    let mut stale_root = fork.clone();
    stale_root.control_inclusion_proof = old.control_inclusion_proof;
    ensure!(judge(&encode(stale_root)?, image, journal) == Verdict::Invalid);
    for suite in ["sha-256", "blake2b"] {
        let mut other_suite = fork.clone();
        other_suite.hashfn = suite.into();
        ensure!(judge(&encode(other_suite)?, image, journal) == Verdict::Invalid);
    }
    let mut short_path = fork.clone();
    short_path.control_inclusion_proof.digests.pop();
    ensure!(judge(&encode(short_path)?, image, journal) == Verdict::Invalid);
    let mut wrong_index = fork.clone();
    wrong_index.control_inclusion_proof.index ^= 1;
    ensure!(judge(&encode(wrong_index)?, image, journal) == Verdict::Invalid);
    let mut wrong_height = fork.clone();
    ensure!(wrong_height.seal[CircuitImpl::OUTPUT_SIZE] == RECURSION_WRAP_PO2 as u32);
    wrong_height.seal[CircuitImpl::OUTPUT_SIZE] -= 1;
    ensure!(judge(&encode(wrong_height)?, image, journal) == Verdict::Invalid);
    fork.claim = MaybePruned::Value(ReceiptClaim::ok(image, journal.clone()));
    ensure!(judge(&encode(fork)?, image, journal) == Verdict::Inadmissible);
    println!("LEZ accepted the fork receipt and rejected all eleven negative cases.");
    Ok(())
}
