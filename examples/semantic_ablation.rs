//! Targeted semantic mutants, not alternative production implementations.
//! Expected decisions below are authored independently of compiler output.
use cosmian_cover_crypt::{api::Covercrypt, traits::PkeAc, AccessPolicy,
    AccessStructure, EncryptionHint, QualifiedAttribute};
use cosmian_crypto_core::Aes256Gcm;
use serde_json::{json, Value};
use std::env;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const DIMENSIONS: [(&str, bool, &[&str]); 3] = [
    ("SEC", true, &["LOW", "MED", "HIG"]),
    ("DPT", false, &["DEV", "MKG"]),
    ("CTR", false, &["FR", "EN"]),
];

fn resolved(p: &AccessPolicy) -> Value {
    match p {
        AccessPolicy::Broadcast => json!({"op":"broadcast"}),
        AccessPolicy::Term(a) => {
            let d = DIMENSIONS.iter().position(|v| v.0 == a.dimension).unwrap();
            let v = if a.name == "$" { DIMENSIONS[d].2.len()+1 } else {
                DIMENSIONS[d].2.iter().position(|v| *v == a.name).unwrap()+1
            };
            json!({"op":"atom","dimension":d,"value":v})
        }
        AccessPolicy::Conjunction(a,b) => json!({"op":"and","left":resolved(a),"right":resolved(b)}),
        AccessPolicy::Disjunction(a,b) => json!({"op":"or","left":resolved(a),"right":resolved(b)}),
    }
}

fn mutate(p: &AccessPolicy, variant: &str) -> AccessPolicy {
    match p {
        AccessPolicy::Disjunction(a,b) => {
            let a = mutate(a,variant);
            let b = mutate(b,variant);
            if variant == "legacy-broadcast-fold" &&
                (a == AccessPolicy::Broadcast || b == AccessPolicy::Broadcast) {
                return AccessPolicy::Broadcast;
            }
            if variant == "key-absorption" {
                if let AccessPolicy::Conjunction(x,y) = &b {
                    if **x == a || **y == a { return a; }
                }
                if let AccessPolicy::Conjunction(x,y) = &a {
                    if **x == b || **y == b { return b; }
                }
            }
            if variant == "pooled-disjunction" {
                AccessPolicy::Conjunction(Box::new(a),Box::new(b))
            } else { AccessPolicy::Disjunction(Box::new(a),Box::new(b)) }
        }
        AccessPolicy::Conjunction(a,b) => AccessPolicy::Conjunction(
            Box::new(mutate(a,variant)),Box::new(mutate(b,variant))),
        _ => p.clone(),
    }
}

fn run() -> Result<Value> {
    let mode = env::args().nth(1).ok_or("usage: semantic_ablation classic|hybridized")?;
    let hint = match mode.as_str() {
        "classic" => EncryptionHint::Classic,
        "hybridized" => EncryptionHint::Hybridized,
        _ => return Err("unknown encryption mode".into()),
    };
    let mut structure = AccessStructure::new();
    for (name,hierarchy,values) in DIMENSIONS {
        if hierarchy { structure.add_hierarchy(name.into())?; }
        else { structure.add_anarchy(name.into())?; }
        for (i,value) in values.iter().enumerate() {
            structure.add_attribute(QualifiedAttribute::new(name,value),hint,
                if hierarchy && i>0 {Some(values[i-1])} else {None})?;
        }
    }
    let cc = Covercrypt::default();
    let (mut msk,_) = cc.setup()?;
    msk.access_structure = structure;
    let mpk = cc.update_msk(&mut msk)?;
    let cases = [
        ("broadcast-dev","DPT::DEV || *","DPT::DEV",true),
        ("broadcast-hierarchy","SEC::MED || *","SEC::LOW",true),
        ("absorption-region","DPT::DEV || (DPT::DEV && CTR::FR)","CTR::FR",true),
        ("absorption-hierarchy","CTR::FR || (CTR::FR && SEC::MED)","SEC::LOW",true),
        ("pooling-region","DPT::DEV || CTR::FR","DPT::DEV && CTR::FR",false),
        ("pooling-hierarchy","SEC::MED || DPT::DEV","SEC::LOW && DPT::DEV",false),
        ("control-hierarchy","SEC::MED","SEC::LOW",true),
        ("control-omission","SEC::MED","DPT::DEV",false),
        ("control-broadcast-key","*","DPT::DEV",false),
        ("control-broadcast-ciphertext","DPT::DEV","*",true),
    ];
    let variants = ["lp","legacy-broadcast-fold","key-absorption","pooled-disjunction"];
    let mut rows = vec![];
    for (id,key_source,ct_source,expected) in cases {
        let key_policy = AccessPolicy::parse(key_source)?;
        let ct_policy = AccessPolicy::parse(ct_source)?;
        let payload = format!("Targeted semantic witness: {id}");
        let ct = PkeAc::<{Aes256Gcm::KEY_LENGTH},Aes256Gcm>::encrypt(
            &cc,&mpk,&ct_policy,payload.as_bytes())?;
        for variant in variants {
            let changed = mutate(&key_policy,variant);
            let key = cc.generate_user_secret_key(&mut msk,&changed)?;
            let decrypted = PkeAc::<{Aes256Gcm::KEY_LENGTH},Aes256Gcm>::decrypt(&cc,&key,&ct)?;
            if let Some(ref bytes) = decrypted { assert_eq!(bytes.as_slice(),payload.as_bytes()); }
            let actual = decrypted.is_some();
            if variant == "lp" { assert_eq!(actual,expected); }
            rows.push(json!({"case":id,"variant":variant,"key_source":key_source,
                "ciphertext_source":ct_source,"expected":expected,"actual":actual,
                "mismatch":actual!=expected,"mutated_ast":format!("{changed:?}"),
                "checker_input":{"schema":"lp-lean-authorization-input-1",
                    "binding_sha3_256":"a".repeat(64),"stage_sha3_256":"b".repeat(64),
                    "dimensions":DIMENSIONS.iter().map(|d| json!({"hierarchy":d.1,"attributes":d.2.len()})).collect::<Vec<_>>(),
                    "users":[{"id":"user","issued":true,"policy":resolved(&key_policy)}],
                    "objects":[{"id":"object","policy":resolved(&ct_policy)}],
                    "target":[[expected]],"observed":[[actual]],"old":[[true]],"relation":"reduce"}}));
        }
    }
    Ok(json!({"schema":"lp-semantic-ablation-1","mode":mode,"synthetic":true,"rows":rows}))
}

fn main() {
    match run() {
        Ok(report) => println!("{}",serde_json::to_string_pretty(&report).unwrap()),
        Err(error) => { eprintln!("semantic ablation failed: {error}"); std::process::exit(2); }
    }
}
