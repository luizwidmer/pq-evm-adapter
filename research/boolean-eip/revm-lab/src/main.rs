// SPDX-License-Identifier: UNLICENSED
use revm::{
    bytecode::{
        opcode::{AND, NOT, OR, XOR},
        Bytecode,
    },
    context::{Context, TxEnv},
    database::{BenchmarkDB, InMemoryDB},
    interpreter::{instructions::bitwise, Instruction},
    primitives::{hardfork::SpecId, Address, U256},
    state::AccountInfo,
    ExecuteEvm, MainBuilder, MainContext,
};
use serde::Deserialize;
use std::{fs, hint::black_box, time::Instant};

#[derive(Deserialize)]
struct Fixture {
    name: String,
    code: String,
    expected: String,
    target: u64,
}

fn hex(s: &str) -> Vec<u8> {
    let b = s.strip_prefix("0x").unwrap_or(s).as_bytes();
    assert_eq!(b.len() % 2, 0);
    b.chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

macro_rules! candidate_prices {
    ($evm:ident) => {{
        for op in [AND, OR, XOR, NOT] {
            assert_eq!(
                $evm.instruction.instruction_table[op as usize].static_gas(),
                3
            );
        }
        $evm.instruction
            .insert_instruction(AND, Instruction::new(bitwise::bitand, 2));
        $evm.instruction
            .insert_instruction(OR, Instruction::new(bitwise::bitor, 2));
        $evm.instruction
            .insert_instruction(XOR, Instruction::new(bitwise::bitxor, 2));
        $evm.instruction
            .insert_instruction(NOT, Instruction::new(bitwise::not, 2));
    }};
}

fn main() {
    if let Some(dir) = std::env::args().nth(2) {
        replay(&dir);
    }
    let p = std::env::args().nth(1).expect("pass fixtures.json");
    let cases: Vec<Fixture> = serde_json::from_slice(&fs::read(p).unwrap()).unwrap();
    assert_eq!(cases.len(), 14);
    let mut order: Vec<_> = (0..cases.len()).collect();
    let passes = 5;
    for i in 0..passes {
        order.rotate_left(i);
        for &i in &order {
            let c = &cases[i];
            let code = || Bytecode::new_legacy(hex(&c.code).into());
            let ctx = || {
                Context::mainnet()
                    .modify_cfg_chained(|cfg| cfg.set_spec_and_mainnet_gas_params(SpecId::OSAKA))
                    .with_db(BenchmarkDB::new_bytecode(code()))
            };
            let mut stock = ctx().build_mainnet();
            let mut candidate = ctx().build_mainnet();
            candidate_prices!(candidate);
            let mut tx = TxEnv::new_bench();
            tx.gas_limit = 2_000_000;
            let old = stock.transact(tx.clone()).unwrap().result;
            let new = candidate.transact(tx.clone()).unwrap().result;
            assert_eq!(old.output().unwrap().as_ref(), &hex(&c.expected));
            assert_eq!(old.output(), new.output());
            assert_eq!(old.gas_used() - new.gas_used(), c.target);
            if c.target > 0 {
                let mut short = tx.clone();
                short.gas_limit = new.gas_used();
                assert!(!stock.transact(short.clone()).unwrap().result.is_success());
                assert!(candidate
                    .transact(short.clone())
                    .unwrap()
                    .result
                    .is_success());
                short.gas_limit -= 1;
                assert!(!candidate.transact(short).unwrap().result.is_success());
            }
            let repeats = 300;
            let start = Instant::now();
            for _ in 0..repeats {
                black_box(stock.transact(black_box(tx.clone())).unwrap());
            }
            let ns = start.elapsed().as_nanos() / repeats;
            println!(
                "{},{},{},{},{}",
                c.name,
                old.gas_used(),
                new.gas_used(),
                c.target,
                ns
            );
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Replay {
    alloc: std::collections::HashMap<String, Account>,
    from: String,
    to: String,
    data: String,
    timestamp: u64,
    gas_limit: u64,
    anvil_gas: u64,
}
#[derive(Deserialize)]
struct Account {
    code: String,
    balance: String,
    nonce: String,
    storage: std::collections::HashMap<String, String>,
}
fn integer(s: &str) -> U256 {
    U256::from_str_radix(s.trim_start_matches("0x"), 16).unwrap()
}
fn replay(dir: &str) {
    use revm::primitives::TxKind;
    for name in [
        "ml-dsa-44",
        "raw-ml-dsa-87",
        "registered-ml-dsa-87",
        "slh-dsa-sha2-128s",
    ] {
        let p = std::path::Path::new(dir).join(format!("{name}.json"));
        let f: Replay = serde_json::from_slice(&fs::read(p).unwrap()).unwrap();
        let mut db = InMemoryDB::default();
        for (addr, a) in &f.alloc {
            let addr: Address = addr.parse().unwrap();
            let code = Bytecode::new_legacy(hex(&a.code).into());
            let info = AccountInfo {
                nonce: integer(&a.nonce).try_into().unwrap(),
                balance: integer(&a.balance),
                code_hash: code.hash_slow(),
                code: Some(code),
                ..Default::default()
            };
            db.insert_account_info(addr, info);
            for (slot, value) in &a.storage {
                db.insert_account_storage(addr, integer(slot), integer(value))
                    .unwrap();
            }
        }
        let ctx = || {
            Context::mainnet()
                .modify_cfg_chained(|cfg| {
                    cfg.set_spec_and_mainnet_gas_params(SpecId::OSAKA);
                    cfg.chain_id = 31337;
                })
                .modify_block_chained(|block| block.timestamp = U256::from(f.timestamp))
                .with_db(db.clone())
        };
        let from: Address = f.from.parse().unwrap();
        let to: Address = f.to.parse().unwrap();
        let nonce: u64 = integer(&f.alloc[&f.from.to_lowercase()].nonce)
            .try_into()
            .unwrap();
        let tx = TxEnv::builder()
            .caller(from)
            .kind(TxKind::Call(to))
            .nonce(nonce)
            .chain_id(Some(31337))
            .gas_limit(f.gas_limit)
            .data(hex(&f.data).into())
            .build()
            .unwrap();
        let mut stock = ctx().build_mainnet();
        let mut candidate = ctx().build_mainnet();
        candidate_prices!(candidate);
        let a = stock.transact(tx.clone()).unwrap();
        let b = candidate.transact(tx).unwrap();
        for r in [&a, &b] {
            assert!(r.result.is_success(), "{name}: {:?}", r.result);
            let slots = &r.state[&to].storage;
            assert_eq!(slots[&U256::ZERO].present_value(), U256::from(1));
            assert_eq!(slots[&U256::from(1)].present_value(), U256::from(7));
        }
        assert_eq!(a.result.logs(), b.result.logs());
        assert_eq!(a.result.gas_used(), f.anvil_gas);
        assert!(a.result.gas_used() > b.result.gas_used());
        println!(
            "replay,{name},{},{},{}",
            f.anvil_gas,
            b.result.gas_used(),
            a.result.gas_used() - b.result.gas_used()
        );
    }
}
