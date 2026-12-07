//! Compiler-only batch probe for the finite two-dimensional rewrite experiment.
use cosmian_cover_crypt::{AccessPolicy, AccessStructure, EncryptionHint, QualifiedAttribute};
use serde_json::{json, Value};
use std::io::{self, Read};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input)?;
    let input: Value = serde_json::from_str(&input)?;
    let mut structure = AccessStructure::new();
    structure.add_hierarchy("SEC".into())?;
    structure.add_anarchy("DPT".into())?;
    for (d, v, after) in [("SEC", "LOW", None), ("SEC", "MED", Some("LOW")),
                         ("DPT", "DEV", None), ("DPT", "MKG", None)] {
        structure.add_attribute(QualifiedAttribute::new(d, v), EncryptionHint::Classic, after)?;
    }
    let probes: Vec<_> = input["probes"].as_array().ok_or("missing probes")?.iter()
        .map(|p| AccessPolicy::parse(p.as_str().unwrap())).collect::<Result<_, _>>()?;
    let x: Vec<_> = probes.iter().map(|p| structure.ap_to_enc_rights(p)).collect::<Result<_, _>>()?;
    let y: Vec<_> = probes.iter().map(|p| structure.ap_to_usk_rights(p)).collect::<Result<_, _>>()?;
    let rows: Vec<_> = input["policies"].as_array().ok_or("missing policies")?.iter().map(|p| {
        let parsed = AccessPolicy::parse(p.as_str().unwrap());
        let key = parsed.as_ref().ok().and_then(|e| structure.ap_to_usk_rights(e).ok());
        let ct = parsed.as_ref().ok().and_then(|e| structure.ap_to_enc_rights(e).ok());
        json!({"key_valid":key.is_some(), "ciphertext_valid":ct.is_some(),
            "key":key.as_ref().map(|k| x.iter().map(|p| !k.is_disjoint(p)).collect::<Vec<_>>()),
            "ciphertext":ct.as_ref().map(|p| y.iter().map(|k| !k.is_disjoint(p)).collect::<Vec<_>>())})
    }).collect();
    println!("{}", serde_json::to_string(&rows)?);
    Ok(())
}
