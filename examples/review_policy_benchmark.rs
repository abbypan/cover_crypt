//! Actual encrypt/decrypt checks for authored application-inspired workloads.
//! Identical driver for native v15, CC+T (T is identity), and LP.
use cosmian_cover_crypt::{
    api::Covercrypt, traits::PkeAc, AccessPolicy, AccessStructure, EncryptionHint,
    QualifiedAttribute, UserSecretKey, XEnc,
};
use cosmian_crypto_core::{
    bytes_ser_de::{Deserializer, Serializable, Serializer},
    Aes256Gcm,
};
use serde::Deserialize;
use serde_json::json;
use std::{env, fs};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
#[derive(Deserialize)]
struct Dimension {
    name: String,
    kind: String,
    attributes: Vec<String>,
}
#[derive(Deserialize)]
struct Policy {
    id: String,
    source: String,
}
#[derive(Deserialize)]
struct Expected {
    ciphertext: String,
    key: String,
    specification: bool,
}
#[derive(Deserialize)]
struct Workload {
    schema: String,
    profile: String,
    synthetic: bool,
    dimensions: Vec<Dimension>,
    users: Vec<Policy>,
    documents: Vec<Policy>,
    expected: Vec<Expected>,
    payload_bytes: usize,
}

fn run() -> Result<serde_json::Value> {
    let args: Vec<_> = env::args().skip(1).collect();
    if args.len() != 3 {
        return Err("usage: review_policy_benchmark WORKLOAD VARIANT MODE".into());
    }
    let variant = args[1].as_str();
    if !["stock", "cc-t", "lp"].contains(&variant) {
        return Err("unknown variant".into());
    }
    let hint = match args[2].as_str() {
        "classic" => EncryptionHint::Classic,
        "hybridized" => EncryptionHint::Hybridized,
        _ => return Err("unknown mode".into()),
    };
    let w: Workload = serde_json::from_slice(&fs::read(&args[0])?)?;
    assert_eq!(w.schema, "lp-review-policy-workload-1");
    assert!(w.synthetic && w.payload_bytes <= 1024 * 1024);
    assert_eq!(w.expected.len(), w.users.len() * w.documents.len());
    let mut structure = AccessStructure::new();
    let mut universe = 1;
    for d in &w.dimensions {
        match d.kind.as_str() {
            "hierarchy" => structure.add_hierarchy(d.name.clone())?,
            "anarchy" => structure.add_anarchy(d.name.clone())?,
            _ => return Err("unknown dimension kind".into()),
        }
        let max = structure
            .attributes()
            .any(|a| a.dimension == d.name && a.name == "$");
        assert_eq!(max, variant == "lp", "wrong library binary");
        if variant == "cc-t" {
            structure.add_attribute(QualifiedAttribute::new(&d.name, "$"), hint, None)?;
        }
        for (i, value) in d.attributes.iter().enumerate() {
            let after = if d.kind == "hierarchy" && i > 0 {
                Some(d.attributes[i - 1].as_str())
            } else {
                None
            };
            structure.add_attribute(QualifiedAttribute::new(&d.name, value), hint, after)?;
        }
        universe *= d.attributes.len() + if variant == "stock" { 1 } else { 2 };
    }
    let cc = Covercrypt::default();
    let (mut msk, _) = cc.setup()?;
    msk.access_structure = structure;
    let mpk = cc.update_msk(&mut msk)?;
    let mut keys = vec![];
    let mut key_sizes = vec![];
    for user in &w.users {
        assert!(
            !user.source.contains('$'),
            "this workload must be native syntax"
        );
        let p = AccessPolicy::parse(&user.source)?;
        let rights = msk.access_structure.ap_to_usk_rights(&p)?.len();
        let encoded = cc.generate_user_secret_key(&mut msk, &p)?.serialize()?;
        keys.push(UserSecretKey::deserialize(&encoded)?);
        key_sizes.push(json!({"key": user.id, "bytes": encoded.len(), "rights": rights}));
    }
    let mut pairs = vec![];
    let mut ciphertext_sizes = vec![];
    for (di, document) in w.documents.iter().enumerate() {
        let mut payload = vec![0_u8; w.payload_bytes];
        for (i, byte) in payload.iter_mut().enumerate() {
            *byte = ((i + 31 * di) % 251) as u8;
        }
        let p = AccessPolicy::parse(&document.source)?;
        let ct = PkeAc::<{ Aes256Gcm::KEY_LENGTH }, Aes256Gcm>::encrypt(&cc, &mpk, &p, &payload)?;
        let mut encoder = Serializer::new();
        encoder.write(&ct.0)?;
        encoder.write_vec(&ct.1)?;
        let bytes = encoder.finalize();
        let mut decoder = Deserializer::new(&bytes);
        let ct = (decoder.read::<XEnc>()?, decoder.read_vec()?);
        ciphertext_sizes.push(json!({"ciphertext": document.id, "bytes": bytes.len(),
            "rights": msk.access_structure.ap_to_enc_rights(&p)?.len()}));
        for (ui, key) in keys.iter().enumerate() {
            let expected = &w.expected[di * keys.len() + ui];
            assert_eq!(expected.ciphertext, document.id);
            assert_eq!(expected.key, w.users[ui].id);
            let plaintext = PkeAc::<{ Aes256Gcm::KEY_LENGTH }, Aes256Gcm>::decrypt(&cc, key, &ct)?;
            if let Some(ref plaintext) = plaintext {
                assert_eq!(plaintext.as_slice(), payload.as_slice());
            }
            if variant == "lp" {
                assert_eq!(
                    plaintext.is_some(),
                    expected.specification,
                    "LP oracle mismatch"
                );
            }
            pairs.push(json!({"ciphertext": document.id, "key": w.users[ui].id,
                "accepted": plaintext.is_some(), "specification": expected.specification}));
        }
    }
    Ok(
        json!({"schema":"lp-review-policy-result-1", "profile":w.profile,
        "variant":variant, "mode":args[2], "universe":universe,
        "payload_bytes":w.payload_bytes, "pairs":pairs, "keys":key_sizes,
        "ciphertexts":ciphertext_sizes, "msk_after_issuance_bytes":msk.serialize()?.len(),
        "mpk_bytes":mpk.serialize()?.len(), "all_accepted_plaintexts_verified":true}),
    )
}
fn main() {
    match run() {
        Ok(report) => println!("{}", serde_json::to_string_pretty(&report).unwrap()),
        Err(error) => {
            eprintln!("application workload failed: {error}");
            std::process::exit(2);
        }
    }
}
