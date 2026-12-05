//! Additional stock / CC+T / LP experiments. This driver compiles unchanged
//! against stock v15 (089a548) and LP; it does not modify either library.
use cosmian_cover_crypt::{
    api::Covercrypt,
    traits::{KemAc, PkeAc},
    AccessPolicy, AccessStructure, EncryptionHint, Error, MasterPublicKey, MasterSecretKey,
    QualifiedAttribute, UserSecretKey, XEnc,
};
use cosmian_crypto_core::{
    bytes_ser_de::{Deserializer, Serializable, Serializer},
    Aes256Gcm,
};
use serde_json::{json, Value};
use std::{env, fs, hint::black_box, time::Instant};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
type Ciphertext = (XEnc, Vec<u8>);
const PAYLOAD: &[u8] = b"LP-Covercrypt evaluation benchmark";

struct Config {
    variant: String,
    mode: String,
    shape: String,
    output: String,
    batch: usize,
    iterations: usize,
    setup_iterations: usize,
    warmup: usize,
    semantics: bool,
}

impl Config {
    fn parse() -> Result<Self> {
        let mut args = env::args().skip(1);
        let mut values = std::collections::HashMap::new();
        while let Some(key) = args.next() {
            let value = args.next().ok_or("missing argument value")?;
            if values.insert(key, value).is_some() {
                return Err("duplicate argument".into());
            }
        }
        let mut get = |key: &str| values.remove(key).ok_or_else(|| format!("missing {key}"));
        let c = Self {
            variant: get("--variant")?,
            mode: get("--mode")?,
            shape: get("--shape")?,
            output: get("--output")?,
            batch: get("--batch")?.parse()?,
            iterations: get("--iterations")?.parse()?,
            setup_iterations: get("--setup-iterations")?.parse()?,
            warmup: get("--warmup")?.parse()?,
            semantics: get("--semantics")? == "1",
        };
        if !values.is_empty()
            || !["stock", "cc-t", "lp"].contains(&c.variant.as_str())
            || !["classic", "hybridized"].contains(&c.mode.as_str())
            || c.iterations == 0
            || c.setup_iterations == 0
            || c.batch == 0
        {
            return Err("invalid benchmark arguments".into());
        }
        Ok(c)
    }
    fn hint(&self) -> EncryptionHint {
        if self.mode == "classic" {
            EncryptionHint::Classic
        } else {
            EncryptionHint::Hybridized
        }
    }
}

struct Shape {
    names: Vec<String>,
    attributes: Vec<Vec<String>>,
    hierarchical: Vec<bool>,
}
impl Shape {
    fn parse(name: &str) -> Result<Self> {
        if name == "reference" {
            return Ok(Self {
                names: ["SEC", "DPT", "CTR"].map(str::to_owned).to_vec(),
                attributes: vec![
                    vec!["LOW", "MED", "HIG"],
                    vec!["DEV", "MKG"],
                    vec!["EN", "FR"],
                ]
                .into_iter()
                .map(|v| v.into_iter().map(str::to_owned).collect())
                .collect(),
                hierarchical: vec![true, false, false],
            });
        }
        let d: usize = name
            .strip_prefix("anarchy-")
            .ok_or("invalid shape")?
            .parse()?;
        if !(2..=5).contains(&d) {
            return Err("synthetic dimension count must be 2..5".into());
        }
        Ok(Self {
            names: (0..d).map(|i| format!("D{i}")).collect(),
            attributes: (0..d)
                .map(|_| ["V0", "V1", "V2"].map(str::to_owned).to_vec())
                .collect(),
            hierarchical: vec![false; d],
        })
    }
    fn structure(&self, c: &Config) -> Result<AccessStructure> {
        let mut s = AccessStructure::new();
        for (i, name) in self.names.iter().enumerate() {
            if self.hierarchical[i] {
                s.add_hierarchy(name.clone())?;
            } else {
                s.add_anarchy(name.clone())?;
            }
            let has_max = s
                .attributes()
                .any(|a| a.dimension == *name && a.name == "$");
            match c.variant.as_str() {
                "stock" => assert!(!has_max, "stock must use the unmodified baseline binary"),
                "cc-t" => {
                    assert!(!has_max);
                    s.add_attribute(QualifiedAttribute::new(name, "$"), c.hint(), None)?;
                }
                "lp" => assert!(has_max, "LP must use the LP binary"),
                _ => unreachable!(),
            }
            for (j, value) in self.attributes[i].iter().enumerate() {
                let after = if self.hierarchical[i] && j > 0 {
                    Some(self.attributes[i][j - 1].as_str())
                } else {
                    None
                };
                s.add_attribute(QualifiedAttribute::new(name, value), c.hint(), after)?;
            }
        }
        Ok(s)
    }
    fn source(&self, coords: &[usize]) -> String {
        self.names
            .iter()
            .enumerate()
            .filter(|(i, _)| coords[*i] != 0)
            .map(|(i, n)| format!("{n}::{}", self.attributes[i][coords[i] - 1]))
            .collect::<Vec<_>>()
            .join(" && ")
    }
    fn cases(&self, reference: bool) -> Vec<Vec<usize>> {
        if !reference {
            let mut sparse = vec![0; self.names.len()];
            sparse[0] = 1;
            return vec![sparse, vec![1; self.names.len()]];
        }
        let mut cases = vec![vec![]];
        for attrs in &self.attributes {
            cases = cases
                .into_iter()
                .flat_map(|v| {
                    (0..=attrs.len()).map(move |x| {
                        let mut r = v.clone();
                        r.push(x);
                        r
                    })
                })
                .collect();
        }
        cases
            .into_iter()
            .filter(|c| c.iter().any(|x| *x != 0))
            .collect()
    }
    // Independent coordinate specification; no compiler or encoding is used.
    fn allows(&self, p: &[usize], e: &[usize], minimal: bool) -> bool {
        p.iter().enumerate().all(|(i, x)| {
            *x == 0
                || if e[i] == 0 {
                    !minimal
                } else if self.hierarchical[i] {
                    e[i] >= *x
                } else {
                    e[i] == *x
                }
        })
    }
    fn key_count(&self, e: &[usize], variant: &str) -> usize {
        e.iter()
            .enumerate()
            .map(|(i, x)| {
                if *x == 0 {
                    if variant == "lp" {
                        1
                    } else {
                        self.attributes[i].len() + if variant == "stock" { 1 } else { 2 }
                    }
                } else if self.hierarchical[i] {
                    x + 1
                } else {
                    2
                }
            })
            .product()
    }
    fn universe(&self, variant: &str) -> usize {
        self.attributes
            .iter()
            .map(|a| a.len() + if variant == "stock" { 1 } else { 2 })
            .product()
    }
    fn adapt(&self, source: &str, variant: &str) -> String {
        if variant != "cc-t" {
            return source.to_owned();
        }
        let mut s = source.to_owned();
        for (i, name) in self.names.iter().enumerate() {
            if !self.hierarchical[i] {
                let expansion = std::iter::once(format!("{name}::$"))
                    .chain(self.attributes[i].iter().map(|v| format!("{name}::{v}")))
                    .collect::<Vec<_>>()
                    .join(" || ");
                s = s.replace(&format!("{name}::$"), &format!("({expansion})"));
            }
        }
        s
    }
}

fn setup(cc: &Covercrypt, shape: &Shape, c: &Config) -> Result<(MasterSecretKey, MasterPublicKey)> {
    let structure = shape.structure(c)?;
    let (mut msk, _) = cc.setup()?;
    msk.access_structure = structure;
    let mpk = cc.update_msk(&mut msk)?;
    Ok((msk, mpk))
}
fn serialize_ct(ct: &Ciphertext) -> Result<Vec<u8>> {
    let mut s = Serializer::new();
    s.write(&ct.0)?;
    s.write_vec(&ct.1)?;
    Ok(s.finalize().to_vec())
}
fn deserialize_ct(bytes: &[u8]) -> Result<Ciphertext> {
    let mut d = Deserializer::new(bytes);
    Ok((d.read::<XEnc>()?, d.read_vec()?))
}
fn encrypt(cc: &Covercrypt, mpk: &MasterPublicKey, p: &AccessPolicy) -> Result<Ciphertext> {
    Ok(PkeAc::<{ Aes256Gcm::KEY_LENGTH }, Aes256Gcm>::encrypt(
        cc, mpk, p, PAYLOAD,
    )?)
}
fn accepted(cc: &Covercrypt, key: &UserSecretKey, ct: &Ciphertext) -> Result<bool> {
    let result = PkeAc::<{ Aes256Gcm::KEY_LENGTH }, Aes256Gcm>::decrypt(cc, key, ct)?;
    if let Some(pt) = &result {
        assert_eq!(pt.as_slice(), PAYLOAD);
    }
    Ok(result.is_some())
}
fn timed<T>(f: impl FnOnce() -> Result<T>) -> Result<(T, u64)> {
    let start = Instant::now();
    let result = f();
    let ns = start.elapsed().as_nanos() as u64;
    Ok((black_box(result?), ns))
}
fn measure(
    rows: &mut Vec<Value>,
    metric: &str,
    case: &str,
    n: usize,
    warmup: usize,
    mut trial: impl FnMut() -> Result<u64>,
) -> Result<()> {
    for _ in 0..warmup {
        black_box(trial()?);
    }
    let samples = (0..n).map(|_| trial()).collect::<Result<Vec<_>>>()?;
    rows.push(json!({"metric":metric,"case":case,"samples_ns":samples}));
    Ok(())
}

fn policy_costs(
    c: &Config,
    shape: &Shape,
    cc: &Covercrypt,
    msk: &MasterSecretKey,
    mpk: &MasterPublicKey,
    source: &str,
    label: &str,
    rows: &mut Vec<Value>,
) -> Result<Value> {
    let impl_source = shape.adapt(source, &c.variant);
    let ap = AccessPolicy::parse(&impl_source)?;
    // Maximum-only workload tests key-side T. Its ciphertext uses a native
    // concrete policy, not a translated or maximum-bearing requirement.
    let ct_source = if source.contains('$') {
        shape.source(&vec![1; shape.names.len()])
    } else {
        source.to_owned()
    };
    let cap = AccessPolicy::parse(&ct_source)?;
    let encoded_msk = msk.serialize()?;
    let mut working = MasterSecretKey::deserialize(&encoded_msk)?;
    let usk = cc.generate_user_secret_key(&mut working, &ap)?;
    let usk_bytes = usk.serialize()?;
    let ct = encrypt(cc, mpk, &cap)?;
    let ct_bytes = serialize_ct(&ct)?;
    assert!(accepted(cc, &usk, &ct)?);
    let rights = msk.access_structure.ap_to_usk_rights(&ap)?.len();
    let ct_rights = msk.access_structure.ap_to_enc_rights(&cap)?.len();
    let fast = c.iterations.max(10) * 5;
    measure(rows, "parse_key", label, fast, c.warmup, || {
        Ok(timed(|| Ok(AccessPolicy::parse(black_box(&impl_source))?))?.1)
    })?;
    measure(rows, "key_compile_ast", label, fast, c.warmup, || {
        let (r, ns) = timed(|| Ok(msk.access_structure.ap_to_usk_rights(black_box(&ap))?))?;
        assert_eq!(r.len(), rights);
        Ok(ns)
    })?;
    measure(rows, "key_compile_source", label, fast, c.warmup, || {
        let (r, ns) = timed(|| {
            let p = AccessPolicy::parse(&shape.adapt(black_box(source), &c.variant))?;
            Ok(msk.access_structure.ap_to_usk_rights(&p)?)
        })?;
        assert_eq!(r.len(), rights);
        Ok(ns)
    })?;
    measure(
        rows,
        "ciphertext_compile_source",
        label,
        fast,
        c.warmup,
        || {
            Ok(timed(|| {
                let p = AccessPolicy::parse(black_box(&ct_source))?;
                Ok(msk.access_structure.ap_to_enc_rights(&p)?)
            })?
            .1)
        },
    )?;
    measure(rows, "keygen_api", label, c.iterations, c.warmup, || {
        let mut local = MasterSecretKey::deserialize(&encoded_msk)?;
        let (k, ns) = timed(|| Ok(cc.generate_user_secret_key(&mut local, &ap)?))?;
        assert!(accepted(cc, &k, &ct)?);
        Ok(ns)
    })?;
    measure(
        rows,
        "issue_source_to_bytes",
        label,
        c.iterations,
        c.warmup,
        || {
            let mut local = MasterSecretKey::deserialize(&encoded_msk)?;
            let (bytes, ns) = timed(|| {
                let p = AccessPolicy::parse(&shape.adapt(black_box(source), &c.variant))?;
                Ok(cc.generate_user_secret_key(&mut local, &p)?.serialize()?)
            })?;
            assert!(accepted(cc, &UserSecretKey::deserialize(&bytes)?, &ct)?);
            Ok(ns)
        },
    )?;
    measure(rows, "encaps_api", label, c.iterations, c.warmup, || {
        let ((secret, encapsulation), ns) = timed(|| Ok(cc.encaps(mpk, &cap)?))?;
        assert_eq!(Some(secret), cc.decaps(&usk, &encapsulation)?);
        Ok(ns)
    })?;
    measure(
        rows,
        "encrypt_source_to_bytes",
        label,
        c.iterations,
        c.warmup,
        || {
            let (bytes, ns) = timed(|| {
                let p = AccessPolicy::parse(black_box(&ct_source))?;
                serialize_ct(&encrypt(cc, mpk, &p)?)
            })?;
            assert!(accepted(cc, &usk, &deserialize_ct(&bytes)?)?);
            Ok(ns)
        },
    )?;
    measure(
        rows,
        "decrypt_prebuilt",
        label,
        c.iterations,
        c.warmup,
        || {
            let (pt, ns) = timed(|| {
                Ok(PkeAc::<{ Aes256Gcm::KEY_LENGTH }, Aes256Gcm>::decrypt(
                    cc, &usk, &ct,
                )?)
            })?;
            assert_eq!(pt.as_ref().map(|p| p.as_slice()), Some(PAYLOAD));
            Ok(ns)
        },
    )?;
    measure(
        rows,
        "decrypt_from_bytes",
        label,
        c.iterations,
        c.warmup,
        || {
            let (pt, ns) = timed(|| {
                let key = UserSecretKey::deserialize(black_box(&usk_bytes))?;
                let ciphertext = deserialize_ct(black_box(&ct_bytes))?;
                Ok(PkeAc::<{ Aes256Gcm::KEY_LENGTH }, Aes256Gcm>::decrypt(
                    cc,
                    &key,
                    &ciphertext,
                )?)
            })?;
            assert_eq!(pt.as_ref().map(|p| p.as_slice()), Some(PAYLOAD));
            Ok(ns)
        },
    )?;
    measure(
        rows,
        "source_roundtrip",
        label,
        c.iterations,
        c.warmup,
        || {
            let mut local = MasterSecretKey::deserialize(&encoded_msk)?;
            let (pt, ns) = timed(|| {
                let e = AccessPolicy::parse(&shape.adapt(black_box(source), &c.variant))?;
                let p = AccessPolicy::parse(black_box(&ct_source))?;
                let bytes = cc.generate_user_secret_key(&mut local, &e)?.serialize()?;
                let ciphertext = serialize_ct(&encrypt(cc, mpk, &p)?)?;
                let key = UserSecretKey::deserialize(&bytes)?;
                let ciphertext = deserialize_ct(&ciphertext)?;
                Ok(PkeAc::<{ Aes256Gcm::KEY_LENGTH }, Aes256Gcm>::decrypt(
                    cc,
                    &key,
                    &ciphertext,
                )?)
            })?;
            assert_eq!(pt.as_ref().map(|p| p.as_slice()), Some(PAYLOAD));
            Ok(ns)
        },
    )?;
    Ok(
        json!({"case":label,"source":source,"implementation_key_source":impl_source,
        "ciphertext_source":ct_source,"user_rights":rights,"ciphertext_rights":ct_rights,
        "usk_bytes":usk_bytes.len(),"ciphertext_bytes":ct_bytes.len(),"expected_outcome":"success"}),
    )
}

fn semantic_matrix(
    c: &Config,
    shape: &Shape,
    cc: &Covercrypt,
    msk: &MasterSecretKey,
    mpk: &MasterPublicKey,
) -> Result<Value> {
    let cases = shape.cases(true);
    let mut local = MasterSecretKey::deserialize(&msk.serialize()?)?;
    let keys = cases
        .iter()
        .map(|e| {
            let ap = AccessPolicy::parse(&shape.source(e))?;
            assert_eq!(
                local.access_structure.ap_to_usk_rights(&ap)?.len(),
                shape.key_count(e, &c.variant)
            );
            Ok(cc.generate_user_secret_key(&mut local, &ap)?)
        })
        .collect::<Result<Vec<_>>>()?;
    let mut pairs = vec![];
    for p in &cases {
        let ct = encrypt(cc, mpk, &AccessPolicy::parse(&shape.source(p))?)?;
        for (e, key) in cases.iter().zip(&keys) {
            let actual = accepted(cc, key, &ct)?;
            let specification = shape.allows(p, e, true);
            let unrestricted = shape.allows(p, e, false);
            assert_eq!(
                actual,
                if c.variant == "lp" {
                    specification
                } else {
                    unrestricted
                }
            );
            pairs.push(json!({"ciphertext":shape.source(p),"key":shape.source(e),
                "accepted":actual,"specification":specification,"unrestricted":unrestricted}));
        }
    }
    Ok(json!({"policies":cases.len(),"pairs":pairs}))
}

fn issuance_growth(
    c: &Config,
    shape: &Shape,
    cc: &Covercrypt,
    msk: &MasterSecretKey,
    rows: &mut Vec<Value>,
) -> Result<Value> {
    let sources = shape
        .cases(true)
        .iter()
        .map(|p| shape.source(p))
        .collect::<Vec<_>>();
    let initial = msk.serialize()?;
    let mut local = MasterSecretKey::deserialize(&initial)?;
    let mut checkpoints = vec![];
    let mut total_usk_bytes = 0;
    for user in 1..=128 {
        let source = &sources[(user - 1) % sources.len()];
        let policy = AccessPolicy::parse(&shape.adapt(source, &c.variant))?;
        let key = cc.generate_user_secret_key(&mut local, &policy)?;
        assert_eq!(key.tracing_level(), 1);
        total_usk_bytes += key.serialize()?.len();
        if [1, 35, 128].contains(&user) {
            let bytes = local.serialize()?.len();
            // Two 32-byte markers plus their one-byte count per user; the
            // registry's own LEB128 count gains a byte at 128 users.
            assert_eq!(bytes - initial.len(), 65 * user + usize::from(user >= 128));
            checkpoints.push(json!({"users":user,"msk_bytes":bytes,
                "registry_growth_bytes":bytes-initial.len(),"total_usk_bytes":total_usk_bytes}));
        }
    }
    measure(
        rows,
        "issue_35_and_serialize_msk",
        "structure",
        c.setup_iterations,
        c.warmup.min(1),
        || {
            let mut local = MasterSecretKey::deserialize(&initial)?;
            let (sizes, ns) = timed(|| {
                let mut total = 0;
                for source in &sources {
                    let policy = AccessPolicy::parse(&shape.adapt(source, &c.variant))?;
                    total += cc
                        .generate_user_secret_key(&mut local, &policy)?
                        .serialize()?
                        .len();
                }
                Ok((total, local.serialize()?.len()))
            })?;
            assert_eq!(
                sizes.0,
                checkpoints[1]["total_usk_bytes"].as_u64().unwrap() as usize
            );
            assert_eq!(
                sizes.1,
                checkpoints[1]["msk_bytes"].as_u64().unwrap() as usize
            );
            Ok(ns)
        },
    )?;
    measure(
        rows,
        "setup_35_source_roundtrips_and_state_bytes",
        "structure",
        c.setup_iterations,
        c.warmup.min(1),
        || {
            let ((plaintexts, secret_bytes, public_bytes), ns) = timed(|| {
                let (mut local, public) = setup(cc, shape, c)?;
                let mut plaintexts = Vec::with_capacity(sources.len());
                for source in &sources {
                    let e = AccessPolicy::parse(&shape.adapt(source, &c.variant))?;
                    let p = AccessPolicy::parse(source)?;
                    let key_bytes = cc.generate_user_secret_key(&mut local, &e)?.serialize()?;
                    let ciphertext_bytes = serialize_ct(&encrypt(cc, &public, &p)?)?;
                    let key = UserSecretKey::deserialize(&key_bytes)?;
                    let ct = deserialize_ct(&ciphertext_bytes)?;
                    plaintexts.push(PkeAc::<{ Aes256Gcm::KEY_LENGTH }, Aes256Gcm>::decrypt(
                        cc, &key, &ct,
                    )?);
                }
                Ok((plaintexts, local.serialize()?, public.serialize()?))
            })?;
            assert!(plaintexts
                .iter()
                .all(|p| p.as_ref().map(|v| v.as_slice()) == Some(PAYLOAD)));
            assert_eq!(
                secret_bytes.len(),
                checkpoints[1]["msk_bytes"].as_u64().unwrap() as usize
            );
            assert!(!public_bytes.is_empty());
            Ok(ns)
        },
    )?;
    Ok(
        json!({"tracing_level":1,"policy_order":"cycle once through each of the 35 native policies",
        "checkpoints":checkpoints}),
    )
}

fn lifecycle(
    c: &Config,
    cc: &Covercrypt,
    msk: &MasterSecretKey,
    mpk: &MasterPublicKey,
    rows: &mut Vec<Value>,
) -> Result<Value> {
    let initial = msk.serialize()?;
    let complete = AccessPolicy::parse("SEC::MED && DPT::DEV && CTR::FR")?;
    let omitted = AccessPolicy::parse("SEC::MED")?;
    let mut local = MasterSecretKey::deserialize(&initial)?;
    let key = cc.generate_user_secret_key(&mut local, &complete)?;
    let omitted_key = cc.generate_user_secret_key(&mut local, &omitted)?;
    // Issuance registers tracing identities in the MSK. Lifecycle trials must
    // restore the post-issuance state, not the pre-issuance setup snapshot.
    let base = local.serialize()?;
    let ct = encrypt(cc, mpk, &complete)?;
    let mut checks = vec![];
    let n = c.setup_iterations;
    let warm = c.warmup.min(1);
    for action in ["add", "delete", "disable"] {
        measure(
            rows,
            &format!("{action}_attribute_and_update"),
            "lifecycle",
            n,
            warm,
            || {
                let mut local = MasterSecretKey::deserialize(&base)?;
                let (public, ns) = timed(|| {
                    match action {
                        "add" => local.access_structure.add_attribute(
                            QualifiedAttribute::new("DPT", "OPS"),
                            c.hint(),
                            None,
                        )?,
                        "delete" => local
                            .access_structure
                            .del_attribute(&QualifiedAttribute::new("DPT", "DEV"))?,
                        "disable" => local
                            .access_structure
                            .disable_attribute(&QualifiedAttribute::new("DPT", "DEV"))?,
                        _ => unreachable!(),
                    }
                    Ok(cc.update_msk(&mut local)?)
                })?;
                assert!(
                    accepted(cc, &key, &ct)?,
                    "old copies are not revoked by authority-side updates"
                );
                if action != "add" {
                    assert!(cc.encaps(&public, &complete).is_err());
                }
                Ok(ns)
            },
        )?;
    }
    // Addition: a stored/refreshed key does not acquire fresh right IDs, whereas
    // source reissuance can broaden an unrestricted omitted dimension.
    let mut added = MasterSecretKey::deserialize(&base)?;
    added
        .access_structure
        .add_attribute(QualifiedAttribute::new("DPT", "OPS"), c.hint(), None)?;
    let added_public = cc.update_msk(&mut added)?;
    let added_ct = encrypt(cc, &added_public, &AccessPolicy::parse("DPT::OPS")?)?;
    assert!(!accepted(cc, &omitted_key, &added_ct)?);
    for keep in [true, false] {
        let mut old = omitted_key.clone();
        cc.refresh_usk(&mut added, &mut old, keep)?;
        assert!(!accepted(cc, &old, &added_ct)?);
    }
    let added_bytes = added.serialize()?;
    measure(
        rows,
        "reissue_omitted_policy_after_add",
        "lifecycle",
        n,
        warm,
        || {
            let mut local = MasterSecretKey::deserialize(&added_bytes)?;
            let (new_key, ns) = timed(|| {
                Ok(cc.generate_user_secret_key(&mut local, &AccessPolicy::parse("SEC::MED")?)?)
            })?;
            assert_eq!(accepted(cc, &new_key, &added_ct)?, c.variant != "lp");
            Ok(ns)
        },
    )?;
    checks.push(json!({"event":"add","stored_accepts_new_attribute":false,
        "refreshed_accepts_new_attribute":false,"reissued_accepts_new_attribute":c.variant != "lp",
        "msk_bytes":added.serialize()?.len(),"mpk_bytes":added_public.serialize()?.len()}));

    let mut deleted = MasterSecretKey::deserialize(&base)?;
    deleted
        .access_structure
        .del_attribute(&QualifiedAttribute::new("DPT", "DEV"))?;
    let deleted_public = cc.update_msk(&mut deleted)?;
    let deleted_bytes = deleted.serialize()?;
    for keep in [true, false] {
        let metric = if keep {
            "refresh_after_delete_keep_history"
        } else {
            "refresh_after_delete_drop_history_error"
        };
        measure(rows, metric, "lifecycle", n, warm, || {
            let mut local = MasterSecretKey::deserialize(&deleted_bytes)?;
            let mut k = key.clone();
            let (result, ns) = timed(|| Ok(cc.refresh_usk(&mut local, &mut k, keep)))?;
            if keep {
                result?;
                assert!(!accepted(cc, &k, &ct)?);
            } else {
                assert!(matches!(result, Err(Error::KeyError(_))));
                assert_ne!(k, key);
            }
            Ok(ns)
        })?;
    }
    checks.push(json!({"event":"delete","retained_old_pair_accepts":true,
        "refresh_true":"success; old ciphertext rejected","refresh_false":"KeyError; USK changed",
        "msk_bytes":deleted_bytes.len(),"mpk_bytes":deleted_public.serialize()?.len()}));

    let mut disabled = MasterSecretKey::deserialize(&base)?;
    disabled
        .access_structure
        .disable_attribute(&QualifiedAttribute::new("DPT", "DEV"))?;
    let disabled_public = cc.update_msk(&mut disabled)?;
    assert!(cc.encaps(&disabled_public, &complete).is_err());
    for keep in [true, false] {
        let mut old = key.clone();
        cc.refresh_usk(&mut disabled, &mut old, keep)?;
        assert!(accepted(cc, &old, &ct)?);
    }
    checks.push(json!({"event":"disable","new_encapsulation_rejected":true,
        "old_ciphertext_after_either_refresh":true,"msk_bytes":disabled.serialize()?.len(),
        "mpk_bytes":disabled_public.serialize()?.len()}));

    measure(rows, "rotate_complete_policy", "lifecycle", n, warm, || {
        let mut local = MasterSecretKey::deserialize(&base)?;
        let (public, ns) = timed(|| Ok(cc.rekey(&mut local, &complete)?))?;
        assert!(!accepted(cc, &key, &encrypt(cc, &public, &complete)?)?);
        Ok(ns)
    })?;
    let mut rotated = MasterSecretKey::deserialize(&base)?;
    let rotated_public = cc.rekey(&mut rotated, &complete)?;
    let rotated_ct = encrypt(cc, &rotated_public, &complete)?;
    let rotated_bytes = rotated.serialize()?;
    for keep in [true, false] {
        measure(
            rows,
            if keep {
                "refresh_after_rotate_keep_history"
            } else {
                "refresh_after_rotate_drop_history"
            },
            "lifecycle",
            n,
            warm,
            || {
                let mut local = MasterSecretKey::deserialize(&rotated_bytes)?;
                let mut k = key.clone();
                let (_, ns) = timed(|| Ok(cc.refresh_usk(&mut local, &mut k, keep)?))?;
                assert!(accepted(cc, &k, &rotated_ct)?);
                assert_eq!(accepted(cc, &k, &ct)?, keep);
                Ok(ns)
            },
        )?;
    }
    measure(
        rows,
        "prune_complete_policy_after_rotate",
        "lifecycle",
        n,
        warm,
        || {
            let mut local = MasterSecretKey::deserialize(&rotated_bytes)?;
            Ok(timed(|| Ok(cc.prune_master_secret_key(&mut local, &complete)?))?.1)
        },
    )?;
    let before_prune = rotated.serialize()?.len();
    cc.prune_master_secret_key(&mut rotated, &complete)?;
    checks.push(json!({"event":"rotate_then_prune","rotated_rights":msk.access_structure.ap_to_usk_rights(&complete)?.len(),
        "old_key_accepts_new_ciphertext":false,"refresh_true_accepts_old_and_new":true,
        "refresh_false_accepts_old":false,"refresh_false_accepts_new":true,
        "msk_bytes_after_rotate":before_prune,"msk_bytes_after_prune":rotated.serialize()?.len(),
        "mpk_bytes_after_rotate":rotated_public.serialize()?.len()}));
    Ok(Value::Array(checks))
}

fn run(c: Config) -> Result<()> {
    let shape = Shape::parse(&c.shape)?;
    let cc = Covercrypt::default();
    let mut rows = vec![];
    measure(
        &mut rows,
        "setup_full",
        "structure",
        c.setup_iterations,
        c.warmup.min(1),
        || Ok(timed(|| setup(&cc, &shape, &c))?.1),
    )?;
    let (msk, mpk) = setup(&cc, &shape, &c)?;
    let state_sizes = json!({"access_structure_bytes":msk.access_structure.serialize()?.len(),
        "msk_bytes":msk.serialize()?.len(),"mpk_bytes":mpk.serialize()?.len(),
        "universe_rights":shape.universe(&c.variant)});
    measure(
        &mut rows,
        "serialize_msk",
        "structure",
        c.iterations,
        c.warmup,
        || Ok(timed(|| Ok(msk.serialize()?))?.1),
    )?;
    measure(
        &mut rows,
        "serialize_mpk",
        "structure",
        c.iterations,
        c.warmup,
        || Ok(timed(|| Ok(mpk.serialize()?))?.1),
    )?;
    let encoded = msk.serialize()?;
    measure(
        &mut rows,
        "update_unchanged_structure",
        "structure",
        c.setup_iterations,
        c.warmup.min(1),
        || {
            let mut local = MasterSecretKey::deserialize(&encoded)?;
            Ok(timed(|| Ok(cc.update_msk(&mut local)?))?.1)
        },
    )?;
    let mut cases = vec![];
    for coords in shape.cases(c.shape == "reference") {
        let source = shape.source(&coords);
        let label = if c.shape == "reference" {
            source.clone()
        } else if coords.iter().all(|v| *v != 0) {
            "complete".to_owned()
        } else {
            "sparse".to_owned()
        };
        let info = policy_costs(&c, &shape, &cc, &msk, &mpk, &source, &label, &mut rows)?;
        assert_eq!(
            info["user_rights"].as_u64().unwrap() as usize,
            shape.key_count(&coords, &c.variant)
        );
        cases.push(info);
    }
    if c.shape == "reference" && c.variant != "stock" {
        cases.push(policy_costs(
            &c,
            &shape,
            &cc,
            &msk,
            &mpk,
            "SEC::$ && DPT::$ && CTR::$",
            "explicit_maxima",
            &mut rows,
        )?);
    }
    let growth = if c.shape == "reference" {
        issuance_growth(&c, &shape, &cc, &msk, &mut rows)?
    } else {
        Value::Null
    };
    let life = if c.shape == "reference" {
        lifecycle(&c, &cc, &msk, &mpk, &mut rows)?
    } else {
        Value::Null
    };
    let peak = fs::read_to_string("/proc/self/status").ok().and_then(|s| {
        s.lines()
            .find(|l| l.starts_with("VmHWM:"))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse::<u64>().ok())
    });
    // The batch-1-only exhaustive validation must not inflate the comparable
    // process high-water mark of the measured cost workload.
    let semantics = if c.semantics && c.shape == "reference" {
        semantic_matrix(&c, &shape, &cc, &msk, &mpk)?
    } else {
        Value::Null
    };
    let result = json!({"schema":"lp-full-cost-raw-v1","variant":c.variant,"mode":c.mode,
        "shape":c.shape,"batch":c.batch,"iterations":c.iterations,"setup_iterations":c.setup_iterations,
        "warmup":c.warmup,"fast_iterations":c.iterations.max(10)*5,"payload_bytes":PAYLOAD.len(),
        "state_sizes":state_sizes,"cases":cases,"metrics":rows,"semantics":semantics,"lifecycle":life,
        "issuance_growth":growth,
        "process_peak_rss_kib":peak,
        "maximum_workload_supported":c.variant != "stock"});
    fs::write(&c.output, serde_json::to_vec_pretty(&result)?)?;
    Ok(())
}

fn main() -> Result<()> {
    run(Config::parse()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn independent_native_specification_counts() {
        let s = Shape::parse("reference").unwrap();
        let cases = s.cases(true);
        assert_eq!(cases.len(), 35);
        let mut minimal = 0;
        let mut unrestricted = 0;
        for p in &cases {
            for e in &cases {
                minimal += usize::from(s.allows(p, e, true));
                unrestricted += usize::from(s.allows(p, e, false));
            }
        }
        assert_eq!((minimal, unrestricted), (214, 566));
        assert_eq!(s.universe("stock"), 36);
        assert_eq!(s.universe("cc-t"), 80);
        assert_eq!(
            cases.iter().map(|e| s.key_count(e, "stock")).sum::<usize>(),
            601
        );
        assert_eq!(
            cases.iter().map(|e| s.key_count(e, "lp")).sum::<usize>(),
            249
        );
    }
    #[test]
    fn adapter_is_identity_on_native_domain() {
        let s = Shape::parse("reference").unwrap();
        for c in s.cases(true) {
            let p = s.source(&c);
            assert_eq!(s.adapt(&p, "cc-t"), p);
        }
        assert_eq!(
            s.adapt("SEC::$ && DPT::$", "cc-t"),
            "SEC::$ && (DPT::$ || DPT::DEV || DPT::MKG)"
        );
    }
}
