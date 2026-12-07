// SPDX-License-Identifier: UNLICENSED
use std::{array, time::Instant};

use binius_circuits::keccak::fixed_length::keccak256;
use binius_core::{verify::verify_constraints, word::Word};
use binius_field::arch::OptimalPackedB128;
use binius_frontend::{CircuitBuilder, Wire};
use binius_hash::StdHashSuite;
use binius_prover::zk_config::ZKProver;
use binius_transcript::{ProverTranscript, VerifierTranscript};
use binius_verifier::{config::StdChallenger, zk_config::ZKVerifier};

fn leaf(b: &CircuitBuilder, value: Wire) -> [Wire; 4] {
    // The Solidity packed uint64 is big endian; Keccak lanes are little endian.
    let mut swapped = b.add_constant_64(0);
    for i in 0..8u32 {
        let byte = b.band(b.shr(value, i * 8), b.add_constant_64(0xff));
        swapped = b.bxor(swapped, b.shl(byte, (7 - i) * 8));
    }
    let tag_then_first_seven = b.shl(swapped, 8);
    let last_byte = b.shr(swapped, 56);
    keccak256(b, &[tag_then_first_seven, last_byte], 9)
}

fn node(b: &CircuitBuilder, left: [Wire; 4], right: [Wire; 4]) -> [Wire; 4] {
    let body = [left, right].concat();
    let mut words = vec![b.bxor(b.add_constant_64(1), b.shl(body[0], 8))];
    for i in 1..8 {
        words.push(b.bxor(b.shr(body[i - 1], 56), b.shl(body[i], 8)));
    }
    words.push(b.shr(body[7], 56));
    keccak256(b, &words, 65)
}

#[test]
fn prove_private_counter_transition() {
    let b = CircuitBuilder::new();
    let old_root: [Wire; 4] = array::from_fn(|_| b.add_inout());
    let new_root: [Wire; 4] = array::from_fn(|_| b.add_inout());
    let index = b.add_inout();
    let value = b.add_witness();
    let siblings: [[Wire; 4]; 8] = array::from_fn(|_| array::from_fn(|_| b.add_witness()));
    let zero = b.add_constant_64(0);
    b.assert_eq("index is uint8", b.shr(index, 8), zero);
    let (next_value, carry) = b.iadd(value, b.add_constant_64(1));
    b.assert_eq("uint64 increment does not overflow", b.shr(carry, 63), zero);

    let root = |value| {
        let mut digest = leaf(&b, value);
        for (level, sibling) in siblings.iter().enumerate() {
            let direction = b.shl(index, 63 - level as u32);
            let left = array::from_fn(|i| b.select(direction, sibling[i], digest[i]));
            let right = array::from_fn(|i| b.select(direction, digest[i], sibling[i]));
            digest = node(&b, left, right);
        }
        digest
    };
    b.assert_eq_v("old root", root(value), old_root);
    b.assert_eq_v("new root", root(next_value), new_root);

    let circuit = b.build();
    let mut w = circuit.new_witness_filler();
    // Public roots independently reproduced by fixture.mjs with ethers/EVM Keccak.
    let old = [0x52541cc3f3e004a8, 0x2f512190b57a474d, 0xd2681109514afea1, 0x820d15f2dcf74f60];
    let new = [0x1c8e69e58b0c3006, 0x8a9f9aab07144a03, 0xcac7928441899f04, 0xc72587b4c0281f46];
    for i in 0..4 {
        w[old_root[i]] = Word(old[i]);
        w[new_root[i]] = Word(new[i]);
    }
    w[index] = Word(173);
    w[value] = Word(0x123456789abcdeff);
    for (level, row) in siblings.iter().enumerate() {
        for wire in row {
            w[*wire] = Word(u64::from_le_bytes([level as u8 + 1; 8]));
        }
    }
    circuit.populate_wire_witness(&mut w).unwrap();
    let w = w.into_value_vec();
    verify_constraints(circuit.constraint_system(), &w).unwrap();
    let claim = old.into_iter().chain(new).chain([173]).map(Word).collect::<Vec<_>>();
    let cs = circuit.constraint_system();
    let layout = &cs.value_vec_layout;
    let offset = layout.offset_inout;
    assert_eq!(layout.n_inout, claim.len());
    let mut public = vec![Word(0); layout.n_public_words()];
    public[..cs.constants.len()].copy_from_slice(&cs.constants);
    public[offset..offset + claim.len()].copy_from_slice(&claim);
    assert_eq!(w.public(), public.as_slice());

    let log_inv_rate = std::env::var("PQ_BINIUS_LOG_INV_RATE")
        .map(|s| s.parse::<usize>().expect("expected integer FRI log inverse rate"))
        .unwrap_or(2);
    assert!((1..=6).contains(&log_inv_rate), "supported FRI log inverse rates: 1–6");
    let start = Instant::now();
    let vk = ZKVerifier::<StdHashSuite>::setup(circuit.constraint_system().clone(), log_inv_rate).unwrap();
    let prover = ZKProver::<OptimalPackedB128, StdHashSuite>::setup(vk.clone()).unwrap();
    let setup_ms = start.elapsed().as_millis();
    let start = Instant::now();
    let mut transcript = ProverTranscript::new(StdChallenger::default());
    prover.prove(w, &mut rand::rng(), &mut transcript).unwrap();
    let proof = transcript.finalize();
    let prover_ms = start.elapsed().as_millis();
    let check = |public: &[Word], proof: Vec<u8>| {
        let mut t = VerifierTranscript::new(StdChallenger::default(), proof);
        vk.verify(public, &mut t).is_ok() && t.finalize().is_ok()
    };
    let start = Instant::now();
    assert!(check(&public, proof.clone()));
    let verify_ms = start.elapsed().as_millis();
    for field in [0, 4, 8] {
        let mut bad = public.clone();
        bad[offset + field].0 ^= 1;
        assert!(!check(&bad, proof.clone()));
    }
    let mut bad_proof = proof.clone();
    let mid = bad_proof.len() / 2;
    bad_proof[mid] ^= 1;
    assert!(!check(&public, bad_proof));
    println!("private-counter: log_inv_rate={log_inv_rate} proof_bytes={} nonzero_bytes={} setup_ms={setup_ms} prover_ms={prover_ms} native_verify_ms={verify_ms}", proof.len(), proof.iter().filter(|&&b| b != 0).count());
}

#[test]
fn prove_ordered_private_batch() {
    let Ok(size) = std::env::var("PQ_BINIUS_BATCH_SIZE") else { return };
    let n: usize = size.parse().expect("expected an integer batch size");
    assert!([1, 2, 4, 8, 16].contains(&n));
    let log_inv_rate = std::env::var("PQ_BINIUS_LOG_INV_RATE")
        .map(|s| s.parse::<usize>().expect("expected integer FRI log inverse rate"))
        .unwrap_or(2);
    assert!((1..=6).contains(&log_inv_rate));
    let mut fixture = include_str!("pq_counter_batch.fixture").lines();
    let hex = |s| u64::from_str_radix(s, 16).unwrap();
    let initial: Vec<_> = fixture.next().unwrap().split_ascii_whitespace().map(hex).collect();
    assert_eq!(initial.len(), 4);
    let trace: Vec<_> = fixture.take(n).map(|line| {
        let mut fields = line.split_ascii_whitespace();
        let idx: u8 = fields.next().unwrap().parse().unwrap();
        let data: Vec<_> = fields.map(hex).collect();
        assert_eq!(data.len(), 37);
        (idx, data)
    }).collect();
    assert_eq!(trace.len(), n);

    let b = CircuitBuilder::new();
    let start: [Wire; 4] = array::from_fn(|_| b.add_inout());
    let end: [Wire; 4] = array::from_fn(|_| b.add_inout());
    let indices: Vec<_> = (0..n).map(|_| b.add_inout()).collect();
    let values: Vec<_> = (0..n).map(|_| b.add_witness()).collect();
    let paths: Vec<[[Wire; 4]; 8]> = (0..n)
        .map(|_| array::from_fn(|_| array::from_fn(|_| b.add_witness()))).collect();
    let zero = b.add_constant_64(0);
    let mut current = start;
    for s in 0..n {
        let index = indices[s];
        b.assert_eq("index is uint8", b.shr(index, 8), zero);
        let (next_value, carry) = b.iadd(values[s], b.add_constant_64(1));
        b.assert_eq("uint64 increment does not overflow", b.shr(carry, 63), zero);
        let root = |value| {
            let mut digest = leaf(&b, value);
            for (level, sibling) in paths[s].iter().enumerate() {
                let direction = b.shl(index, 63 - level as u32);
                let left = array::from_fn(|i| b.select(direction, sibling[i], digest[i]));
                let right = array::from_fn(|i| b.select(direction, digest[i], sibling[i]));
                digest = node(&b, left, right);
            }
            digest
        };
        // The prior root for a step is exactly the preceding step's computed next root.
        b.assert_eq_v("bind step to running root", root(values[s]), current);
        current = root(next_value);
    }
    b.assert_eq_v("batch ends at committed root", current, end);
    let circuit = b.build();
    let final_root = &trace[n - 1].1[33..37];
    let fill = |stale: bool| {
        let mut w = circuit.new_witness_filler();
        for i in 0..4 {
            w[start[i]] = Word(initial[i]);
            w[end[i]] = Word(final_root[i]);
        }
        for s in 0..n {
            w[indices[s]] = Word(trace[s].0.into());
            let data = if stale && s == 2 { &trace[0].1 } else { &trace[s].1 };
            w[values[s]] = Word(data[0]);
            for (i, wire) in paths[s].iter().flatten().enumerate() {
                w[*wire] = Word(data[1 + i]);
            }
        }
        circuit.populate_wire_witness(&mut w).map(|_| w.into_value_vec())
    };
    let cs = circuit.constraint_system();
    let w = fill(false).unwrap();
    verify_constraints(cs, &w).unwrap();
    if n >= 4 {
        assert_eq!(trace[0].0, trace[2].0);
        // Its original value and path cannot be replayed at the third step.
        assert!(fill(true).map_or(true, |bad| verify_constraints(cs, &bad).is_err()));
    }
    let claim: Vec<_> = initial.iter().chain(final_root).copied()
        .chain(trace.iter().map(|(idx, _)| u64::from(*idx))).map(Word).collect();
    let offset = cs.value_vec_layout.offset_inout;
    let mut public = vec![Word(0); cs.value_vec_layout.n_public_words()];
    public[..cs.constants.len()].copy_from_slice(&cs.constants);
    public[offset..offset + claim.len()].copy_from_slice(&claim);
    assert_eq!(w.public(), public.as_slice());

    let timer = Instant::now();
    let vk = ZKVerifier::<StdHashSuite>::setup(cs.clone(), log_inv_rate).unwrap();
    let prover = ZKProver::<OptimalPackedB128, StdHashSuite>::setup(vk.clone()).unwrap();
    let setup_ms = timer.elapsed().as_millis();
    let timer = Instant::now();
    let mut transcript = ProverTranscript::new(StdChallenger::default());
    prover.prove(w, &mut rand::rng(), &mut transcript).unwrap();
    let proof = transcript.finalize();
    let prover_ms = timer.elapsed().as_millis();
    let check = |public: &[Word], proof: Vec<u8>| {
        let mut t = VerifierTranscript::new(StdChallenger::default(), proof);
        vk.verify(public, &mut t).is_ok() && t.finalize().is_ok()
    };
    let timer = Instant::now();
    assert!(check(&public, proof.clone()));
    let verify_ms = timer.elapsed().as_millis();
    let mut wrong = public.clone();
    wrong[offset + 4].0 ^= 1;
    assert!(!check(&wrong, proof.clone()));
    if n >= 2 {
        let mut reordered = public.clone();
        reordered.swap(offset + 8, offset + 9);
        assert!(!check(&reordered, proof.clone()));
    }
    let mut bad = proof.clone();
    let mid = bad.len() / 2;
    bad[mid] ^= 1;
    assert!(!check(&public, bad));
    let nonzero = proof.iter().filter(|&&byte| byte != 0).count();
    let floor = 21_000 + 10 * (proof.len() + 3 * nonzero);
    println!("batch={n} rate={log_inv_rate} bytes={} floor={floor} setup_ms={setup_ms} prove_ms={prover_ms} verify_ms={verify_ms}", proof.len());
}
