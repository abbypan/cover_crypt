//! Equal-authority compiler cost only: no setup, crypto, file I/O, or parsing in timings.
use cosmian_cover_crypt::{AccessPolicy, AccessStructure, EncryptionHint, QualifiedAttribute};
use serde_json::{json, Value};
use std::{env, hint::black_box, time::Instant};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn fixture(shape: &str) -> Result<(AccessStructure, AccessPolicy)> {
    let hierarchy = shape != "antichain";
    let count = if hierarchy { 8 } else { 4 };
    let mut structure = AccessStructure::new();
    for d in 0..4 {
        let name = format!("D{d}");
        if hierarchy { structure.add_hierarchy(name.clone())?; }
        else { structure.add_anarchy(name.clone())?; }
        for v in 0..count {
            let previous = format!("V{}", v-1);
            structure.add_attribute(QualifiedAttribute::new(&name, &format!("V{v}")),
                EncryptionHint::Classic, if hierarchy && v > 0 { Some(&previous) } else { None })?;
        }
    }
    let single = (0..4).map(|d| format!("D{d}::V7")).collect::<Vec<_>>().join(" && ");
    let source = match shape {
        "single" => single,
        "duplicates" => vec![format!("({single})"); 16].join(" || "),
        "overlap" => (0..4).map(|d| format!("(D{d}::V3 || D{d}::V5 || D{d}::V7)"))
            .collect::<Vec<_>>().join(" && "),
        "antichain" => (0..4).map(|d| format!("(D{d}::V0 || D{d}::V1 || D{d}::V2 || D{d}::V3)"))
            .collect::<Vec<_>>().join(" && "),
        _ => return Err("unknown fixture".into()),
    };
    Ok((structure, AccessPolicy::parse(&source)?))
}

fn run() -> Result<Value> {
    let args: Vec<_> = env::args().collect();
    let shape = args.get(1).ok_or("usage: key_pruning_cost SHAPE rights|measure [samples]")?;
    let mode = args.get(2).ok_or("missing mode")?;
    let (structure, policy) = fixture(shape)?;
    if mode == "rights" {
        let mut rights = structure.ap_to_usk_rights(&policy)?.into_iter()
            .map(|r| r.to_vec()).collect::<Vec<_>>();
        rights.sort();
        let mut ct = structure.ap_to_enc_rights(&policy)?.into_iter()
            .map(|r| r.to_vec()).collect::<Vec<_>>();
        ct.sort();
        return Ok(json!({"shape":shape,"source_ast":format!("{policy:?}"),"key":rights,"ciphertext":ct}));
    }
    if mode != "measure" { return Err("unknown mode".into()); }
    let samples: usize = args.get(3).ok_or("missing sample count")?.parse()?;
    if samples == 0 { return Err("zero samples".into()); }
    for _ in 0..3 { black_box(structure.ap_to_usk_rights(black_box(&policy))?); }
    let mut micros = Vec::new();
    let mut rights = 0;
    for _ in 0..samples {
        let begin = Instant::now();
        let output = structure.ap_to_usk_rights(black_box(&policy))?;
        micros.push(begin.elapsed().as_secs_f64()*1e6);
        rights = black_box(output.len());
        // Destruction of the returned set is outside each API-call timing.
        drop(output);
    }
    let status = std::fs::read_to_string("/proc/self/status")?;
    let peak_kib: usize = status.lines().find(|s| s.starts_with("VmHWM:"))
        .ok_or("missing process high-water RSS")?.split_whitespace().nth(1).unwrap().parse()?;
    Ok(json!({"shape":shape,"samples_us":micros,"rights":rights,"peak_rss_kib":peak_kib}))
}

fn main() {
    match run() {
        Ok(report) => println!("{}", serde_json::to_string(&report).unwrap()),
        Err(error) => { eprintln!("pruning benchmark failed: {error}"); std::process::exit(2); }
    }
}
