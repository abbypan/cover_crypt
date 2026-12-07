//! Offline, fresh-domain migration for the serialized PkeAc pair used by this
//! artifact. Not an in-place V1 upgrade or a production KMS/storage adapter.
//! Compile the same source against stock only to create synthetic fixtures.
use cosmian_cover_crypt::{
    api::Covercrypt, traits::PkeAc, AccessPolicy, AccessStructure, EncryptionHint, MasterPublicKey,
    MasterSecretKey, QualifiedAttribute, UserSecretKey, XEnc,
};
use cosmian_crypto_core::{
    bytes_ser_de::{Deserializer, Serializable, Serializer},
    Aes256Gcm,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};
use tiny_keccak::{Hasher, Sha3};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
type Ciphertext = (XEnc, Vec<u8>);
const MAX_FILE: u64 = 16 * 1024 * 1024;
const MAX_INPUT: usize = 64 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Dimension {
    name: String,
    kind: String,
    // Hierarchies are listed from least to greatest concrete value.
    attributes: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct User {
    id: String,
    old_key: String,
    source_policy: String,
    target_policy: Option<String>,
    review_note: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    id: String,
    old_ciphertext: String,
    decryptor: String,
    source_policy: String,
    target_policy: String,
    allowed_users: Vec<String>,
    review_note: String,
}
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum TargetRelation {
    Preserve,
    Reduce,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema: String,
    source_snapshot: String,
    review_note: String,
    mode: String,
    target_relation: TargetRelation,
    dimensions: Vec<Dimension>,
    users: Vec<User>,
    documents: Vec<Document>,
}
struct Prepared {
    plan: Plan,
    plan_bytes: Vec<u8>,
    structure: AccessStructure,
    binding: String,
    inputs: BTreeMap<String, Zeroizing<Vec<u8>>>,
    old_keys: BTreeMap<String, UserSecretKey>,
    decisions: Vec<Value>,
    relation: Value,
}

fn require(ok: bool, message: &str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(message.to_owned().into())
    }
}
fn digest(bytes: &[u8]) -> String {
    let mut state = Sha3::v256();
    state.update(bytes);
    let mut output = [0; 32];
    state.finalize(&mut output);
    output.iter().map(|b| format!("{b:02x}")).collect()
}
fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}
fn filename(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && !value.starts_with('.')
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
}
fn read_file(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let metadata = fs::symlink_metadata(path)?;
    require(
        metadata.is_file() && !metadata.file_type().is_symlink(),
        "input must be a regular non-symlink file",
    )?;
    require(
        metadata.len() <= MAX_FILE,
        "input file exceeds the 16 MiB prototype limit",
    )?;
    let mut bytes = Zeroizing::new(Vec::new());
    fs::File::open(path)?
        .take(MAX_FILE + 1)
        .read_to_end(&mut bytes)?;
    require(
        bytes.len() as u64 <= MAX_FILE,
        "input grew past the size limit",
    )?;
    Ok(bytes)
}
fn private_directory(path: &Path) -> Result<()> {
    let m = fs::symlink_metadata(path)?;
    require(
        m.is_dir() && !m.file_type().is_symlink(),
        "workspace must be a real directory",
    )?;
    require(
        m.permissions().mode() & 0o077 == 0,
        "migration workspace must be private (mode 0700)",
    )?;
    Ok(())
}
fn create_private(path: &Path) -> Result<()> {
    fs::DirBuilder::new().mode(0o700).create(path)?;
    private_directory(path)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}
fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}
fn encode_ct(ct: &Ciphertext) -> Result<Vec<u8>> {
    let mut s = Serializer::new();
    s.write(&ct.0)?;
    s.write_vec(&ct.1)?;
    Ok(s.finalize().to_vec())
}
fn decode_ct(bytes: &[u8]) -> Result<Ciphertext> {
    let mut d = Deserializer::new(bytes);
    let ct = (d.read::<XEnc>()?, d.read_vec()?);
    // Reject trailing data, without depending on a private deserializer cursor.
    require(
        encode_ct(&ct)? == bytes,
        "noncanonical ciphertext or trailing bytes",
    )?;
    Ok(ct)
}
fn encrypt(
    cc: &Covercrypt,
    mpk: &MasterPublicKey,
    source: &str,
    plaintext: &[u8],
) -> Result<Ciphertext> {
    Ok(PkeAc::<{ Aes256Gcm::KEY_LENGTH }, Aes256Gcm>::encrypt(
        cc,
        mpk,
        &AccessPolicy::parse(source)?,
        plaintext,
    )?)
}
fn decrypt(
    cc: &Covercrypt,
    key: &UserSecretKey,
    ct: &Ciphertext,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    Ok(PkeAc::<{ Aes256Gcm::KEY_LENGTH }, Aes256Gcm>::decrypt(
        cc, key, ct,
    )?)
}
fn policy(source: &str) -> Result<AccessPolicy> {
    require(
        !source.trim().is_empty() && source.len() <= 1024,
        "policy must contain 1..1024 bytes",
    )?;
    fn clauses(p: &AccessPolicy, nodes: &mut usize) -> Result<usize> {
        *nodes += 1;
        require(*nodes <= 127, "policy exceeds prototype AST budget")?;
        let count = match p {
            AccessPolicy::Term(_) | AccessPolicy::Broadcast => 1,
            AccessPolicy::Disjunction(a, b) => clauses(a, nodes)? + clauses(b, nodes)?,
            AccessPolicy::Conjunction(a, b) => clauses(a, nodes)? * clauses(b, nodes)?,
        };
        require(count <= 64, "policy exceeds prototype DNF budget")?;
        Ok(count)
    }
    let p = AccessPolicy::parse(source)?;
    clauses(&p, &mut 0)?;
    Ok(p)
}
fn check_relation(contract: TargetRelation, decisions: &[Value]) -> Result<Value> {
    let mut old_count = 0;
    let mut new_count = 0;
    let mut removed = 0;
    let mut added = 0;
    for row in decisions {
        let old = row["old_accepts"].as_bool().ok_or("missing old decision")?;
        let new = row["target_expected"]
            .as_bool()
            .ok_or("missing target decision")?;
        old_count += usize::from(old);
        new_count += usize::from(new);
        removed += usize::from(old && !new);
        added += usize::from(!old && new);
    }
    let name = match contract {
        TargetRelation::Preserve => {
            require(
                removed == 0 && added == 0,
                "preserve contract changes observed authority",
            )?;
            "preserve"
        }
        TargetRelation::Reduce => {
            require(added == 0, "reduce contract adds observed authority")?;
            "reduce"
        }
    };
    Ok(json!({"contract":name,"checked_pairs":decisions.len(),
        "old_accepts":old_count,"target_accepts":new_count,
        "removed":removed,"added":added,"satisfied":true}))
}
fn load_plan(path: &Path, lp: bool) -> Result<(Plan, Vec<u8>, AccessStructure)> {
    let bytes = read_file(path)?.to_vec();
    require(bytes.len() <= 1024 * 1024, "plan too large")?;
    let p: Plan = serde_json::from_slice(&bytes)?;
    require(
        p.schema == "lp-domain-migration-1",
        "unsupported plan schema",
    )?;
    require(
        !p.source_snapshot.trim().is_empty() && !p.review_note.trim().is_empty(),
        "snapshot and review note are required",
    )?;
    require(
        (1..=5).contains(&p.dimensions.len()),
        "prototype supports 1..5 dimensions",
    )?;
    require(
        (1..=64).contains(&p.users.len()) && (1..=64).contains(&p.documents.len()),
        "prototype supports 1..64 users and documents",
    )?;
    let hint = match p.mode.as_str() {
        "classic" => EncryptionHint::Classic,
        "hybridized" => EncryptionHint::Hybridized,
        _ => return Err("only uniform classic/hybridized mode is supported".into()),
    };
    let mut structure = AccessStructure::new();
    let mut universe = 1;
    for d in &p.dimensions {
        require(
            (1..=8).contains(&d.attributes.len()),
            "prototype supports 1..8 concrete values per dimension",
        )?;
        match d.kind.as_str() {
            "hierarchy" => structure.add_hierarchy(d.name.clone())?,
            "anarchy" => structure.add_anarchy(d.name.clone())?,
            _ => return Err("unknown dimension kind".into()),
        }
        let has_max = structure
            .attributes()
            .any(|a| a.dimension == d.name && a.name == "$");
        require(
            has_max == lp,
            "wrong binary: migrate with LP; create legacy fixtures with stock v15",
        )?;
        for (i, a) in d.attributes.iter().enumerate() {
            require(
                a != "$" && a != "*",
                "list only ordinary concrete attributes",
            )?;
            structure.add_attribute(
                QualifiedAttribute::new(&d.name, a),
                hint,
                if d.kind == "hierarchy" && i > 0 {
                    Some(d.attributes[i - 1].as_str())
                } else {
                    None
                },
            )?;
        }
        universe *= d.attributes.len() + if lp { 2 } else { 1 };
        require(
            universe <= 4096,
            "prototype setup universe exceeds 4096 rights",
        )?;
    }
    let mut ids = BTreeSet::new();
    for u in &p.users {
        require(
            identifier(&u.id) && ids.insert(u.id.clone()),
            "invalid or duplicate user ID",
        )?;
        require(
            filename(&u.old_key) && !u.review_note.trim().is_empty(),
            "user input filename or review note missing",
        )?;
        policy(&u.source_policy)?;
        if let Some(target) = &u.target_policy {
            policy(target)?;
        }
    }
    let mut docs = BTreeSet::new();
    for d in &p.documents {
        require(
            identifier(&d.id) && docs.insert(&d.id),
            "invalid or duplicate document ID",
        )?;
        require(
            filename(&d.old_ciphertext) && !d.review_note.trim().is_empty(),
            "document input filename or review note missing",
        )?;
        require(ids.contains(&d.decryptor), "unknown legacy decryptor")?;
        let allowed: BTreeSet<_> = d.allowed_users.iter().collect();
        require(
            allowed.len() == d.allowed_users.len() && allowed.iter().all(|u| ids.contains(*u)),
            "invalid authorized-user list",
        )?;
        policy(&d.source_policy)?;
        policy(&d.target_policy)?;
    }
    Ok((p, bytes, structure))
}
fn prepare(plan_path: &Path, source: &Path) -> Result<Prepared> {
    private_directory(source)?;
    let (plan, plan_bytes, structure) = load_plan(plan_path, true)?;
    let names: BTreeSet<_> = plan
        .users
        .iter()
        .map(|u| &u.old_key)
        .chain(plan.documents.iter().map(|d| &d.old_ciphertext))
        .collect();
    let mut inputs = BTreeMap::new();
    let mut total = 0;
    for name in names {
        let bytes = read_file(&source.join(name))?;
        total += bytes.len();
        require(
            total <= MAX_INPUT,
            "prototype input inventory exceeds 64 MiB",
        )?;
        inputs.insert(name.clone(), bytes);
    }
    // The approved digest binds exact plan bytes and every consumed input.
    let inventory: Vec<_> = inputs
        .iter()
        .map(|(name, bytes)| json!({"name":name,"bytes":bytes.len(),"sha3_256":digest(bytes)}))
        .collect();
    let binding = digest(&serde_json::to_vec(&json!({
        "plan_sha3_256":digest(&plan_bytes), "inputs":inventory,
    }))?);
    let mut old_keys = BTreeMap::new();
    let mut target_rights = BTreeMap::new();
    let mut total_rights = 0;
    for u in &plan.users {
        old_keys.insert(
            u.id.clone(),
            UserSecretKey::deserialize(&inputs[&u.old_key])?,
        );
        if let Some(target) = &u.target_policy {
            let rights = structure.ap_to_usk_rights(&policy(target)?)?;
            total_rights += rights.len();
            require(
                total_rights <= 16384,
                "prototype total user-right budget exceeded",
            )?;
            target_rights.insert(u.id.clone(), rights);
        }
    }
    let cc = Covercrypt::default();
    let mut decisions = vec![];
    for d in &plan.documents {
        let ct = decode_ct(&inputs[&d.old_ciphertext])?;
        require(
            decrypt(&cc, &old_keys[&d.decryptor], &ct)?.is_some(),
            "designated decryptor cannot authenticate a legacy document",
        )?;
        let x = structure.ap_to_enc_rights(&policy(&d.target_policy)?)?;
        for u in &plan.users {
            let expected = d.allowed_users.contains(&u.id);
            let planned = target_rights.get(&u.id).is_some_and(|y| !y.is_disjoint(&x));
            require(
                expected == planned,
                &format!(
                    "reviewed authorization disagrees with target compiler: {}/{}",
                    d.id, u.id
                ),
            )?;
            decisions.push(json!({"document":d.id,"user":u.id,
                "old_accepts":decrypt(&cc, &old_keys[&u.id], &ct)?.is_some(),
                "target_expected":expected, "target_compiler":planned}));
        }
    }
    let relation = check_relation(plan.target_relation, &decisions)?;
    Ok(Prepared {
        plan,
        plan_bytes,
        structure,
        binding,
        inputs,
        old_keys,
        decisions,
        relation,
    })
}
fn inspection(p: &Prepared) -> Value {
    json!({"schema":"lp-migration-inspection-1", "binding_sha3_256":p.binding,
        "source_snapshot":p.plan.source_snapshot, "decisions":p.decisions,
        "target_relation":p.relation,
        "users_to_issue":p.plan.users.iter().filter(|u|u.target_policy.is_some()).count(),
        "users_without_new_keys":p.plan.users.iter().filter(|u|u.target_policy.is_none()).map(|u|&u.id).collect::<Vec<_>>(),
        "documents_to_reencrypt":p.plan.documents.len(),
        "warning":"Approval is an operator decision, not provided by a hash. Old copies retain old authority."})
}
fn artifact_names(p: &Prepared) -> Vec<String> {
    let mut names = vec!["plan.json".into(), "msk.bin".into(), "mpk.bin".into()];
    names.extend(
        p.plan
            .users
            .iter()
            .filter(|u| u.target_policy.is_some())
            .map(|u| format!("usk-{}.bin", u.id)),
    );
    names.extend(p.plan.documents.iter().map(|d| format!("ct-{}.bin", d.id)));
    names.sort();
    names
}
fn check_target(p: &Prepared, target: &Path) -> Result<Value> {
    private_directory(target)?;
    require(
        read_file(&target.join("plan.json"))?.as_slice() == p.plan_bytes,
        "staged plan differs",
    )?;
    let msk = MasterSecretKey::deserialize(&read_file(&target.join("msk.bin"))?)?;
    let public_bytes = read_file(&target.join("mpk.bin"))?;
    let mpk = MasterPublicKey::deserialize(&public_bytes)?;
    require(
        msk.access_structure == p.structure && msk.mpk()? == mpk,
        "staged structure or public key mismatch",
    )?;
    let cc = Covercrypt::default();
    let mut keys = BTreeMap::new();
    for u in &p.plan.users {
        if u.target_policy.is_some() {
            let key =
                UserSecretKey::deserialize(&read_file(&target.join(format!("usk-{}.bin", u.id)))?)?;
            // This also checks that the persisted MSK contains issued identities.
            let mut copy = MasterSecretKey::deserialize(&msk.serialize()?)?;
            cc.refresh_usk(&mut copy, &mut key.clone(), true)?;
            keys.insert(u.id.clone(), key);
        } else {
            require(
                !target.join(format!("usk-{}.bin", u.id)).exists(),
                "revoked user has a staged key",
            )?;
        }
    }
    // A temporary audit key is issued on an in-memory MSK copy. It is never
    // exported, and its identity is not added to the persisted authority state.
    let mut audit_msk = MasterSecretKey::deserialize(&msk.serialize()?)?;
    let universal = p
        .plan
        .dimensions
        .iter()
        .map(|d| format!("{}::$", d.name))
        .collect::<Vec<_>>()
        .join(" && ");
    let auditor = cc.generate_user_secret_key(&mut audit_msk, &policy(&universal)?)?;
    let mut decisions = vec![];
    for d in &p.plan.documents {
        let old_ct = decode_ct(&p.inputs[&d.old_ciphertext])?;
        let old_pt = decrypt(&cc, &p.old_keys[&d.decryptor], &old_ct)?
            .ok_or("legacy decryptor lost access")?;
        let ct = decode_ct(&read_file(&target.join(format!("ct-{}.bin", d.id)))?)?;
        let new_pt = decrypt(&cc, &auditor, &ct)?.ok_or("new ciphertext cannot be audited")?;
        require(old_pt == new_pt, "migrated plaintext does not match source")?;
        for u in &p.plan.users {
            let actual = match keys.get(&u.id) {
                Some(key) => {
                    let pt = decrypt(&cc, key, &ct)?;
                    if let Some(bytes) = &pt {
                        require(bytes == &old_pt, "authorized plaintext mismatch")?;
                    }
                    require(
                        decrypt(&cc, key, &old_ct)?.is_none(),
                        "new key unexpectedly opens old-domain ciphertext",
                    )?;
                    pt.is_some()
                }
                None => false,
            };
            require(
                actual == d.allowed_users.contains(&u.id),
                "new authorization does not match approved matrix",
            )?;
            require(
                decrypt(&cc, &p.old_keys[&u.id], &ct)?.is_none(),
                "old key unexpectedly opens new-domain ciphertext",
            )?;
            decisions.push(json!({"document":d.id,"user":u.id,"accepted":actual,
                "expected":d.allowed_users.contains(&u.id),"old_key_opens_new":false,
                "new_key_opens_old":keys.get(&u.id).map(|_| false)}));
        }
    }
    Ok(
        json!({"domain_id":digest(&public_bytes), "plaintexts_verified":p.plan.documents.len(),
        "authorization_decisions":decisions,"cross_domain_old_keys_rejected":true,
        "cross_domain_old_to_new_checks":p.plan.users.len()*p.plan.documents.len(),
        "cross_domain_new_to_old_checks":keys.len()*p.plan.documents.len(),
        "target_relation":p.relation,
        "retained_old_pairs_still_usable":true}),
    )
}
fn stage(p: &Prepared, target: &Path, approved: &str, fail_after: Option<usize>) -> Result<Value> {
    require(
        approved == p.binding,
        "approval digest does not match plan and input snapshot",
    )?;
    require(
        fail_after.is_none_or(|n| n < p.plan.documents.len()),
        "invalid interruption checkpoint",
    )?;
    create_private(target)?;
    write_new(&target.join("plan.json"), &p.plan_bytes)?;
    let cc = Covercrypt::default();
    let (mut msk, _) = cc.setup()?;
    msk.access_structure = p.structure.clone();
    let mpk = cc.update_msk(&mut msk)?;
    for u in &p.plan.users {
        if let Some(source) = &u.target_policy {
            let key = cc.generate_user_secret_key(&mut msk, &policy(source)?)?;
            write_new(&target.join(format!("usk-{}.bin", u.id)), &key.serialize()?)?;
        }
    }
    write_new(&target.join("msk.bin"), &msk.serialize()?)?;
    write_new(&target.join("mpk.bin"), &mpk.serialize()?)?;
    for (i, d) in p.plan.documents.iter().enumerate() {
        if fail_after == Some(i) {
            return Err("injected interruption; incomplete staging is not publishable".into());
        }
        let old = decode_ct(&p.inputs[&d.old_ciphertext])?;
        let plaintext =
            decrypt(&cc, &p.old_keys[&d.decryptor], &old)?.ok_or("legacy decryption denied")?;
        let ct = encrypt(&cc, &mpk, &d.target_policy, &plaintext)?;
        write_new(&target.join(format!("ct-{}.bin", d.id)), &encode_ct(&ct)?)?;
    }
    let checks = check_target(p, target)?;
    let files = artifact_names(p)
        .iter()
        .map(|name| {
            let bytes = read_file(&target.join(name))?;
            Ok(json!({"name":name,"bytes":bytes.len(),"sha3_256":digest(&bytes)}))
        })
        .collect::<Result<Vec<_>>>()?;
    let seal = json!({"schema":"lp-migration-stage-1","binding_sha3_256":p.binding,
        "files":files,"checks":checks,"complete":true});
    // This marker is written only after complete cryptographic verification.
    write_new(
        &target.join("stage.json"),
        &serde_json::to_vec_pretty(&seal)?,
    )?;
    fs::File::open(target)?.sync_all()?;
    Ok(seal)
}
fn verify(p: &Prepared, target: &Path, approved: &str) -> Result<Value> {
    require(
        approved == p.binding,
        "approval digest does not match current source snapshot",
    )?;
    private_directory(target)?;
    let seal_bytes = read_file(&target.join("stage.json"))?;
    let seal: Value = serde_json::from_slice(&seal_bytes)?;
    require(
        seal["schema"] == "lp-migration-stage-1"
            && seal["complete"] == true
            && seal["binding_sha3_256"] == approved,
        "staging is incomplete or belongs to another approval",
    )?;
    let mut names = artifact_names(p);
    let expected: Vec<_> = names
        .iter()
        .map(|name| {
            let bytes = read_file(&target.join(name))?;
            Ok(json!({"name":name,"bytes":bytes.len(),"sha3_256":digest(&bytes)}))
        })
        .collect::<Result<_>>()?;
    require(
        seal["files"] == json!(expected),
        "staged artifact checksum mismatch",
    )?;
    names.push("stage.json".into());
    let actual = fs::read_dir(target)?
        .map(|e| {
            Ok(e?
                .file_name()
                .into_string()
                .map_err(|_| "non-UTF8 staged filename")?)
        })
        .collect::<Result<BTreeSet<_>>>()?;
    require(
        actual == names.into_iter().collect(),
        "unexpected files in staging directory",
    )?;
    let checks = check_target(p, target)?;
    require(
        checks == seal["checks"],
        "staged verification results changed",
    )?;
    Ok(
        json!({"schema":"lp-migration-verification-1","verified":true,
        "stage_directory":fs::canonicalize(target)?,"stage_sha3_256":digest(&seal_bytes),
        "binding_sha3_256":p.binding,"checks":checks}),
    )
}

// Preserve the parsed tree rather than exporting normalized compiler clauses.
// This adapter resolves names for an independent, executable Lean specification.
fn resolved_policy(plan: &Plan, source: &str) -> Result<Value> {
    fn resolve(plan: &Plan, p: &AccessPolicy) -> Result<Value> {
        Ok(match p {
            AccessPolicy::Broadcast => json!({"op":"broadcast"}),
            AccessPolicy::Term(a) => {
                let d = plan.dimensions.iter().position(|d| d.name == a.dimension)
                    .ok_or("unresolved model dimension")?;
                let dimension = &plan.dimensions[d];
                let value = if a.name == "$" { dimension.attributes.len() + 1 } else {
                    dimension.attributes.iter().position(|v| v == &a.name)
                        .ok_or("unresolved model attribute")? + 1
                };
                json!({"op":"atom","dimension":d,"value":value})
            }
            AccessPolicy::Conjunction(a,b) => json!({"op":"and",
                "left":resolve(plan,a)?,"right":resolve(plan,b)?}),
            AccessPolicy::Disjunction(a,b) => json!({"op":"or",
                "left":resolve(plan,a)?,"right":resolve(plan,b)?}),
        })
    }
    resolve(plan, &policy(source)?)
}

fn verify_model(p: &Prepared, target: &Path, approved: &str) -> Result<Value> {
    let mut verified = verify(p, target, approved)?;
    let users = p.plan.users.iter().map(|u| Ok(json!({"id":u.id,
        "issued":u.target_policy.is_some(),
        "policy":resolved_policy(&p.plan,u.target_policy.as_deref().unwrap_or("*"))?})))
        .collect::<Result<Vec<_>>>()?;
    let objects = p.plan.documents.iter().map(|d| Ok(json!({"id":d.id,
        "policy":resolved_policy(&p.plan,&d.target_policy)?})))
        .collect::<Result<Vec<_>>>()?;
    let observed_rows = verified["checks"]["authorization_decisions"].as_array()
        .ok_or("missing observed matrix")?;
    let mut target_rows = vec![];
    let mut old_rows = vec![];
    let mut observed = vec![];
    for u in &p.plan.users {
        let mut targets = vec![];
        let mut old = vec![];
        let mut actual = vec![];
        for d in &p.plan.documents {
            targets.push(d.allowed_users.contains(&u.id));
            let prior = p.decisions.iter().find(|r| r["user"] == u.id && r["document"] == d.id)
                .ok_or("incomplete old matrix")?;
            old.push(prior["old_accepts"].as_bool().ok_or("invalid old decision")?);
            let checked = observed_rows.iter().find(|r| r["user"] == u.id && r["document"] == d.id)
                .ok_or("incomplete observed matrix")?;
            actual.push(checked["accepted"].as_bool().ok_or("invalid observed decision")?);
        }
        target_rows.push(targets);
        old_rows.push(old);
        observed.push(actual);
    }
    verified["lean_input"] = json!({"schema":"lp-lean-authorization-input-1",
        "binding_sha3_256":p.binding,"stage_sha3_256":verified["stage_sha3_256"],
        "dimensions":p.plan.dimensions.iter().map(|d| json!({
            "hierarchy":d.kind=="hierarchy","attributes":d.attributes.len()})).collect::<Vec<_>>(),
        "users":users,"objects":objects,"target":target_rows,"old":old_rows,
        "observed":observed,"relation":p.relation["contract"]});
    Ok(verified)
}
fn fixture_plaintext(id: &str, size: Option<usize>) -> Result<Zeroizing<Vec<u8>>> {
    if let Some(size) = size {
        require(
            (1..=1024 * 1024).contains(&size),
            "fixture payload must be 1 byte..1 MiB",
        )?;
        let seed = format!("Synthetic migration fixture: {id}").into_bytes();
        Ok(Zeroizing::new(
            (0..size).map(|i| seed[i % seed.len()]).collect(),
        ))
    } else {
        Ok(Zeroizing::new(
            format!("Synthetic migration fixture: {id}").into_bytes(),
        ))
    }
}
fn fixture(plan_path: &Path, output: &Path, payload_bytes: Option<usize>) -> Result<Value> {
    let (p, _, structure) = load_plan(plan_path, false)?;
    // Validate before creating files. This option changes synthetic fixtures only.
    fixture_plaintext("validation", payload_bytes)?;
    create_private(output)?;
    let cc = Covercrypt::default();
    let (mut msk, _) = cc.setup()?;
    msk.access_structure = structure;
    let mpk = cc.update_msk(&mut msk)?;
    for u in &p.users {
        let key = cc.generate_user_secret_key(&mut msk, &policy(&u.source_policy)?)?;
        write_new(&output.join(&u.old_key), &key.serialize()?)?;
    }
    for d in &p.documents {
        let plaintext = fixture_plaintext(&d.id, payload_bytes)?;
        let ct = encrypt(&cc, &mpk, &d.source_policy, &plaintext)?;
        write_new(&output.join(&d.old_ciphertext), &encode_ct(&ct)?)?;
    }
    write_new(&output.join("legacy-msk.bin"), &msk.serialize()?)?;
    let public_bytes = mpk.serialize()?;
    write_new(&output.join("legacy-mpk.bin"), &public_bytes)?;
    let public_files = std::iter::once("legacy-mpk.bin")
        .chain(p.documents.iter().map(|d| d.old_ciphertext.as_str()))
        .map(|name| {
            let bytes = read_file(&output.join(name))?;
            Ok(json!({"name":name,"bytes":bytes.len(),"sha3_256":digest(&bytes)}))
        })
        .collect::<Result<Vec<_>>>()?;
    write_new(
        &output.join("public-manifest.json"),
        &serde_json::to_vec_pretty(&json!({
            "schema":"lp-public-bundle-1","domain_id":digest(&public_bytes),"files":public_files,
        }))?,
    )?;
    Ok(
        json!({"synthetic":true,"mode":p.mode,"documents":p.documents.len(),
        "fixed_payload_bytes":payload_bytes}),
    )
}
fn probe(key_path: &Path, ciphertext_path: &Path) -> Result<Value> {
    let key = UserSecretKey::deserialize(&read_file(key_path)?)?;
    let ct = decode_ct(&read_file(ciphertext_path)?)?;
    let plaintext = decrypt(&Covercrypt::default(), &key, &ct)?;
    Ok(
        json!({"schema":"lp-domain-read-probe-1","accepted":plaintext.is_some(),
        "plaintext_sha3_256":plaintext.as_ref().map(|bytes| digest(bytes))}),
    )
}
fn main() {
    let result = (|| -> Result<Value> {
        let args: Vec<_> = env::args().skip(1).collect();
        match args.first().map(String::as_str) {
            Some("probe") if args.len()==3 => probe(Path::new(&args[1]),Path::new(&args[2])),
            Some("fixture") if args.len()==3 || args.len()==5 => {
                let size = if args.len()==5 {
                    require(args[3]=="--payload-bytes", "unknown fixture option")?;
                    Some(args[4].parse()?)
                } else { None };
                fixture(Path::new(&args[1]),Path::new(&args[2]),size)
            }
            Some("inspect") if args.len()==3 => Ok(inspection(&prepare(Path::new(&args[1]),Path::new(&args[2]))?)),
            Some("stage") if args.len()==5 || args.len()==7 => {
                let fail = if args.len()==7 {
                    require(args[5]=="--fail-after","unknown stage option")?;
                    Some(args[6].parse()?)
                } else { None };
                let p = prepare(Path::new(&args[1]),Path::new(&args[2]))?;
                stage(&p,Path::new(&args[3]),&args[4],fail)
            }
            Some("verify") if args.len()==5 => {
                let p = prepare(Path::new(&args[1]),Path::new(&args[2]))?;
                verify(&p,Path::new(&args[3]),&args[4])
            }
            Some("verify-model") if args.len()==5 => {
                let p = prepare(Path::new(&args[1]),Path::new(&args[2]))?;
                verify_model(&p,Path::new(&args[3]),&args[4])
            }
            _ => Err("usage: migrate_domain inspect PLAN SOURCE | stage PLAN SOURCE NEW_STAGE APPROVAL [--fail-after N] | verify[-model] PLAN SOURCE STAGE APPROVAL | probe KEY CIPHERTEXT | fixture PLAN NEW_SOURCE [--payload-bytes N] (stock binary only)".into()),
        }
    })();
    match result {
        Ok(value) => println!("{}", serde_json::to_string_pretty(&value).unwrap()),
        Err(error) => {
            eprintln!("migration refused: {error}");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_synthetic_payloads() {
        assert!(fixture_plaintext("test", Some(0)).is_err());
        assert!(fixture_plaintext("test", Some(1024 * 1024 + 1)).is_err());
        assert_eq!(fixture_plaintext("a", Some(4096)).unwrap().len(), 4096);
        assert_ne!(
            fixture_plaintext("a", Some(4096)).unwrap(),
            fixture_plaintext("b", Some(4096)).unwrap()
        );
        assert_eq!(
            fixture_plaintext("test", None).unwrap().as_slice(),
            b"Synthetic migration fixture: test"
        );
    }
    #[test]
    fn preserve_relation_requires_exact_observed_authority() {
        let same = [
            json!({"old_accepts":true,"target_expected":true}),
            json!({"old_accepts":false,"target_expected":false}),
        ];
        assert!(check_relation(TargetRelation::Preserve, &same).is_ok());
        for (old, new) in [(true, false), (false, true)] {
            assert!(check_relation(
                TargetRelation::Preserve,
                &[json!({"old_accepts":old,"target_expected":new})]
            )
            .is_err());
        }
    }
    #[test]
    fn reduce_relation_forbids_new_access() {
        let rows = [
            json!({"old_accepts":true,"target_expected":false}),
            json!({"old_accepts":true,"target_expected":true}),
        ];
        let report = check_relation(TargetRelation::Reduce, &rows).unwrap();
        assert_eq!(report["removed"], 1);
        assert_eq!(report["added"], 0);
        assert!(check_relation(
            TargetRelation::Reduce,
            &[json!({"old_accepts":false,"target_expected":true})]
        )
        .is_err());
    }
    #[test]
    fn relation_check_rejects_incomplete_evidence() {
        assert!(check_relation(TargetRelation::Preserve, &[json!({})]).is_err());
    }
    #[test]
    fn paths_and_policy_budgets() {
        assert!(filename("legacy-usk-alice.bin"));
        for name in ["../secret", "/etc/passwd", ".hidden", "a/b", "a\\b"] {
            assert!(!filename(name));
        }
        assert!(!identifier("alice.json"));
        assert!(policy("D::A || D::B").is_ok());
        assert!(policy(
            &std::iter::repeat_n("(D::A || D::B)", 7)
                .collect::<Vec<_>>()
                .join(" && ")
        )
        .is_err());
    }
    #[test]
    fn sha3_known_vector() {
        assert_eq!(
            digest(b""),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
    }
}
