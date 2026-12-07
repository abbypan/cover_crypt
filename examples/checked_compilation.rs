//! Optional whole-output validation before key generation/encapsulation.
//! No keys, encapsulations or secret values are written to the experiment report.
use cosmian_cover_crypt::{
    api::Covercrypt, traits::KemAc, AccessPolicy, AccessStructure, EncryptionHint, Error,
    MasterPublicKey, MasterSecretKey, QualifiedAttribute,
};
use cosmian_crypto_core::bytes_ser_de::Serializable;
use serde_json::{json, Value};
use std::{
    env,
    io::{self, Read, Write},
    process::{Command, Stdio},
    time::Instant,
};
use tiny_keccak::{Hasher, Sha3};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn fixture(input: &Value) -> Result<(Covercrypt, MasterSecretKey, MasterPublicKey)> {
    let cc = Covercrypt::default();
    let (mut msk, _) = cc.setup()?;
    let mut structure = AccessStructure::new();
    let hint = match input["mode"].as_str().unwrap_or("classic") {
        "classic" => EncryptionHint::Classic,
        "hybridized" => EncryptionHint::Hybridized,
        _ => return Err("unknown encryption mode".into()),
    };
    for d in input["dimensions"].as_array().ok_or("missing dimensions")? {
        let name = d["name"].as_str().ok_or("missing dimension name")?;
        let hierarchy = d["hierarchy"].as_bool().ok_or("missing dimension kind")?;
        if hierarchy {
            structure.add_hierarchy(name.into())?;
        } else {
            structure.add_anarchy(name.into())?;
        }
        let mut previous = None;
        for value in d["values"].as_array().ok_or("missing values")? {
            let v = value.as_str().ok_or("invalid value name")?;
            structure.add_attribute(
                QualifiedAttribute::new(name, v),
                hint,
                if hierarchy { previous } else { None },
            )?;
            previous = Some(v);
        }
    }
    msk.access_structure = structure;
    let mpk = cc.update_msk(&mut msk)?;
    Ok((cc, msk, mpk))
}

fn refusal(message: impl ToString) -> Error {
    Error::OperationNotPermitted(message.to_string())
}

fn invoke(checker: &str, evidence: &Value) -> std::result::Result<Value, Error> {
    let encoded = serde_json::to_vec(evidence).map_err(refusal)?;
    let mut state = Sha3::v256();
    state.update(&encoded);
    let mut hash = [0; 32];
    state.finalize(&mut hash);
    let request_id = hash.iter().map(|v| format!("{v:02x}")).collect::<String>();
    let mut request = evidence.clone();
    request["request_id"] = json!(request_id);
    let mut child = Command::new(checker)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(refusal)?;
    child
        .stdin
        .take()
        .ok_or_else(|| refusal("missing checker input"))?
        .write_all(&serde_json::to_vec(&json!([request])).map_err(refusal)?)
        .map_err(refusal)?;
    let output = child.wait_with_output().map_err(refusal)?;
    if !output.status.success() {
        return Err(refusal("output checker failed"));
    }
    let report: Value = serde_json::from_slice(&output.stdout).map_err(refusal)?;
    let rows = report
        .as_array()
        .ok_or_else(|| refusal("invalid checker result"))?;
    if rows.len() != 1 {
        return Err(refusal("wrong checker result count"));
    }
    let row = &rows[0];
    if row["schema"] != "lp-compiled-output-result-1"
        || row["accepted"] != true
        || row["request_id"] != request_id
        || row["role"] != evidence["role"]
        || row["checked_rights"].as_u64()
            != evidence["encoded_rights"]
                .as_array()
                .map(|v| v.len() as u64)
    {
        return Err(refusal(
            "output checker rejected or returned a stale result",
        ));
    }
    Ok(row.clone())
}

fn run() -> Result<Value> {
    let args = env::args().collect::<Vec<_>>();
    let mode = args
        .get(1)
        .ok_or("usage: checked_compilation probe|run|measure CHECKER")?;
    let mut text = String::new();
    io::stdin().read_to_string(&mut text)?;
    let input: Value = serde_json::from_str(&text)?;
    let (cc, mut msk, mpk) = fixture(&input)?;
    if mode == "probe" {
        let mut rows = vec![];
        for source in input["policies"].as_array().ok_or("missing policy batch")? {
            let source = source.as_str().ok_or("invalid policy")?;
            let mut row = json!({"source":source, "key":null, "ciphertext":null});
            if let Ok(ap) = AccessPolicy::parse(source) {
                let _ = cc.generate_user_secret_key_checked(&mut msk, &ap, |evidence| {
                    row["key"] = evidence.clone();
                    Err(refusal("probe only"))
                });
                let _ = cc.encaps_checked(&mpk, &ap, |evidence| {
                    row["ciphertext"] = evidence.clone();
                    Err(refusal("probe only"))
                });
            }
            rows.push(row);
        }
        return Ok(json!(rows));
    }
    let checker = args.get(2).ok_or("missing checker executable")?;
    let mut results = vec![];
    for pair in input["pairs"].as_array().ok_or("missing policy pairs")? {
        let key_policy = AccessPolicy::parse(pair["key"].as_str().ok_or("missing key policy")?)?;
        let ct_policy = AccessPolicy::parse(
            pair["ciphertext"]
                .as_str()
                .ok_or("missing ciphertext policy")?,
        )?;
        if mode == "measure" {
            let samples = input["samples"].as_u64().unwrap_or(8);
            let checked_first = input["checked_first"].as_bool().unwrap_or(false);
            let mut timings = vec![];
            for iteration in 0..samples + 2 {
                for checked in if checked_first {
                    [true, false]
                } else {
                    [false, true]
                } {
                    let begin = Instant::now();
                    let usk = if checked {
                        cc.generate_user_secret_key_checked(&mut msk, &key_policy, |e| {
                            invoke(checker, e).map(|_| ())
                        })?
                    } else {
                        cc.generate_user_secret_key(&mut msk, &key_policy)?
                    };
                    let issue = begin.elapsed().as_secs_f64();
                    let begin = Instant::now();
                    let (secret, enc) = if checked {
                        cc.encaps_checked(&mpk, &ct_policy, |e| invoke(checker, e).map(|_| ()))?
                    } else {
                        cc.encaps(&mpk, &ct_policy)?
                    };
                    let encaps = begin.elapsed().as_secs_f64();
                    let recovered = cc.decaps(&usk, &enc)?;
                    if recovered.as_ref().is_some_and(|s| **s != *secret)
                        || recovered.is_some()
                            != pair["expected"]
                                .as_bool()
                                .ok_or("missing expected decision")?
                    {
                        return Err("unexpected decryption".into());
                    }
                    if iteration >= 2 {
                        timings.push(json!({"checked":checked,"issue_s":issue,"encaps_s":encaps}));
                    }
                }
            }
            results.push(json!({"pair":pair,"samples":timings}));
        } else if mode == "run" || mode == "run-unchecked" {
            let before = msk.serialize()?.to_vec();
            let mut attestations = vec![];
            let key = cc.generate_user_secret_key_checked(&mut msk, &key_policy, |e| {
                if mode == "run" {
                    attestations.push(invoke(checker, e)?);
                }
                Ok(())
            });
            match key {
                Err(error) => {
                    if msk.serialize()?.to_vec() != before {
                        return Err("rejected issue mutated MSK".into());
                    }
                    results.push(json!({"pair":pair,"issued":false,"msk_unchanged":true,"error":error.to_string()}));
                }
                Ok(usk) => {
                    match cc.encaps_checked(&mpk,&ct_policy,|e| {
                        if mode == "run" { attestations.push(invoke(checker,e)?); } Ok(())
                    }) {
                        Err(error) => results.push(json!({"pair":pair,"issued":true,"encapsulated":false,"error":error.to_string()})),
                        Ok((secret,enc)) => {
                            let recovered = cc.decaps(&usk,&enc)?;
                            if recovered.as_ref().is_some_and(|s| **s != *secret) { return Err("wrong recovered secret".into()); }
                            results.push(json!({"pair":pair,"issued":true,"encapsulated":true,
                                "decrypts":recovered.is_some(),"attestations":attestations}));
                        }
                    }
                }
            }
        } else {
            return Err("unknown command".into());
        }
    }
    Ok(json!(results))
}

fn main() {
    match run() {
        Ok(report) => println!("{}", report),
        Err(error) => {
            eprintln!("checked compilation failed: {error}");
            std::process::exit(2);
        }
    }
}
