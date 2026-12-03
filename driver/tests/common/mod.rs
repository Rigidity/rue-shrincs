#![allow(dead_code)]

use serde_json::Value;

pub struct Vector {
    pub name: String,
    pub public_key: Vec<u8>,
    pub message: Vec<u8>,
    pub signature: Vec<u8>,
}

fn parse(list: &Value) -> Vec<Vector> {
    list.as_array()
        .unwrap()
        .iter()
        .map(|v| Vector {
            name: v["name"].as_str().unwrap().to_string(),
            public_key: hex::decode(v["public_key"].as_str().unwrap()).unwrap(),
            message: hex::decode(v["message_hash"].as_str().unwrap()).unwrap(),
            signature: hex::decode(v["signature"].as_str().unwrap()).unwrap(),
        })
        .collect()
}

fn data() -> Value {
    serde_json::from_str(include_str!("../../../vectors/vectors.json")).unwrap()
}

/// The 18 valid vectors, in file order.
pub fn vectors() -> Vec<Vector> {
    parse(&data()["vectors"])
}

/// The two vectors signed with ctx = b"Chia".
pub fn rejected_vectors() -> Vec<Vector> {
    parse(&data()["rejected_vectors"])
}

pub fn vector(name: &str) -> Vector {
    vectors().into_iter().find(|v| v.name == name).unwrap()
}

/// `generate_vectors.py`'s seed: bytes(range(48)).
pub fn seed() -> [u8; 48] {
    std::array::from_fn(|i| i as u8)
}
