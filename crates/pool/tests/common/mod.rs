//! The vectors of `tools/vectors/pool.py`, read into the crate's types.
#![allow(dead_code)]
use pqkit_interfaces::{Bytes32, membership::Path};
use pqkit_pool::statement::{Created, Spent, TransferPublic, TransferWitness};
use serde_json::Value;

pub fn json() -> Value {
    serde_json::from_str(include_str!("../vectors.json")).unwrap()
}

pub fn b32(v: &Value) -> Bytes32 {
    hex::decode(v.as_str().unwrap()).unwrap().try_into().unwrap()
}

pub fn amount(v: &Value) -> u128 {
    v.as_str().unwrap().parse().unwrap()
}

pub fn siblings(v: &Value) -> Vec<Vec<Bytes32>> {
    v.as_array().unwrap().iter().map(|l| l.as_array().unwrap().iter().map(b32).collect()).collect()
}

/// One transfer: its name, its witness, what the contract would know, the bound, and the raw vector.
pub struct Vector {
    pub name: String,
    pub witness: TransferWitness,
    pub public: TransferPublic,
    pub bound: Bytes32,
    pub raw: Value,
}

pub fn transfers() -> Vec<Vector> {
    json()["transfers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            let spent = t["spent"].as_array().unwrap();
            let created = t["created"].as_array().unwrap();
            let witness = TransferWitness {
                authority: b32(&t["authority"]),
                nk: b32(&t["nk"]),
                salt: b32(&t["salt"]),
                token: b32(&t["token"]),
                inputs: spent
                    .iter()
                    .map(|s| Spent {
                        random: b32(&s["random"]),
                        amount: amount(&s["amount"]),
                        path: Path { index: s["index"].as_u64().unwrap(), siblings: siblings(&s["siblings"]) },
                    })
                    .collect(),
                outputs: created
                    .iter()
                    .map(|c| Created { npk: b32(&c["npk"]), amount: amount(&c["amount"]) })
                    .collect(),
            };
            let public = TransferPublic {
                auth: b32(&t["auth"]),
                roots: spent.iter().map(|s| b32(&s["root"])).collect(),
                nullifiers: spent.iter().map(|s| b32(&s["nullifier"])).collect(),
                outputs: created.iter().map(|c| b32(&c["note"])).collect(),
            };
            Vector {
                name: t["name"].as_str().unwrap().to_owned(),
                witness,
                public,
                bound: b32(&t["bound"]),
                raw: t.clone(),
            }
        })
        .collect()
}

/// One approval: `msk`, salt, `auth`, bound.
pub fn approvals() -> Vec<(Bytes32, Bytes32, Bytes32, Bytes32)> {
    json()["approvals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| (b32(&a["msk"]), b32(&a["salt"]), b32(&a["auth"]), b32(&a["bound"])))
        .collect()
}
