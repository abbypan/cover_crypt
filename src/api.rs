use std::sync::{Mutex, MutexGuard};

use cosmian_crypto_core::{reexport::rand_core::SeedableRng, CsRng, Secret, SymmetricKey};
use zeroize::Zeroizing;

use super::{
    core::primitives::{prune, update_msk, usk_keygen},
    core::MIN_TRACING_LEVEL,
    traits::AE,
};
use crate::{
    core::{
        primitives::{self, full_decaps, refresh, rekey, setup},
        MasterPublicKey, MasterSecretKey, UserSecretKey, XEnc, SHARED_SECRET_LENGTH,
    },
    traits::{KemAc, PkeAc},
    AccessPolicy, Error,
};
#[derive(Debug)]
pub struct Covercrypt {
    rng: Mutex<CsRng>,
}

impl Default for Covercrypt {
    fn default() -> Self {
        Self {
            rng: Mutex::new(CsRng::from_entropy()),
        }
    }
}

impl Covercrypt {
    pub fn rng(&self) -> MutexGuard<CsRng> {
        self.rng.lock().expect("poisoned mutex")
    }

    /// Sets up the Covercrypt scheme.
    ///
    /// Generates a MSK and a MPK only holing broadcasting keys, and with a
    /// tracing level of [`MIN_TRACING_LEVEL`](core::MIN_TRACING_LEVEL).
    pub fn setup(&self) -> Result<(MasterSecretKey, MasterPublicKey), Error> {
        let mut rng = self.rng.lock().expect("Mutex lock failed!");
        let mut msk = setup(MIN_TRACING_LEVEL, &mut *rng)?;
        let rights = msk.access_structure.omega()?;
        update_msk(&mut *rng, &mut msk, rights)?;
        let mpk = msk.mpk()?;
        Ok((msk, mpk))
    }

    /// Updates the MSK according to its access structure. Returns the new
    /// version of the MPK.
    ///
    /// Sets the MSK rights to the one defined by the access structure:
    ///
    /// - removes rights from the MSK that don't belong to the access structure
    ///   along with their associated secrets;
    ///
    /// - adds the rights that don't belong yet to the MSK, generating new
    ///   secrets.
    ///
    /// The new MPK holds the latest encryption key of each right of the access
    /// structure.
    // TODO: this function should be internalized and replaced by specialized
    // functions.
    pub fn update_msk(&self, msk: &mut MasterSecretKey) -> Result<MasterPublicKey, Error> {
        update_msk(
            &mut *self.rng.lock().expect("Mutex lock failed!"),
            msk,
            msk.access_structure.omega()?,
        )?;
        msk.mpk()
    }

    /// Generates new secrets for each right a USK associated to the given
    /// access policy would hold, updates the MSK and returns the new MPK.
    ///
    /// User keys need to be refreshed.
    // TODO document error cases.
    pub fn rekey(
        &self,
        msk: &mut MasterSecretKey,
        ap: &AccessPolicy,
    ) -> Result<MasterPublicKey, Error> {
        rekey(
            &mut *self.rng.lock().expect("Mutex lock failed!"),
            msk,
            msk.access_structure.ap_to_usk_rights(ap)?,
        )?;
        msk.mpk()
    }

    /// Removes from the master secret key all but the latest secret of each
    /// right a USK associated to the given access policy would hold. Returns
    /// the new MPK.
    ///
    /// This action is *irreversible*, and all user keys need to be refreshed.
    // TODO document error cases.
    pub fn prune_master_secret_key(
        &self,
        msk: &mut MasterSecretKey,
        ap: &AccessPolicy,
    ) -> Result<MasterPublicKey, Error> {
        prune(msk, &msk.access_structure.ap_to_usk_rights(ap)?);
        msk.mpk()
    }

    /// Generates a USK associated to the given access policy.
    ///
    /// The new key is given the latest secret of each right in the
    /// complementary space of its access policy.
    // TODO document error cases.
    pub fn generate_user_secret_key(
        &self,
        msk: &mut MasterSecretKey,
        ap: &AccessPolicy,
    ) -> Result<UserSecretKey, Error> {
        usk_keygen(
            &mut *self.rng.lock().expect("Mutex lock failed!"),
            msk,
            msk.access_structure.ap_to_usk_rights(ap)?,
        )
    }

    /// Opt-in translation-validation hook. The callback must independently
    /// validate the public source/structure and the complete encoded output.
    /// Refusal occurs before key generation or MSK mutation. The accepted set is
    /// moved directly into the core: there is no second compilation.
    /// A callback that always accepts provides no validation guarantee.
    pub fn generate_user_secret_key_checked<F>(
        &self,
        msk: &mut MasterSecretKey,
        ap: &AccessPolicy,
        check: F,
    ) -> Result<UserSecretKey, Error>
    where
        F: FnOnce(&serde_json::Value) -> Result<(), Error>,
    {
        let rights = msk.access_structure.ap_to_usk_rights(ap)?;
        check(&msk.access_structure.compilation_evidence(ap, &rights, true)?)?;
        usk_keygen(&mut *self.rng.lock().expect("Mutex lock failed!"), msk, rights)
    }

    /// Validate the exact ciphertext compiler output before encapsulation.
    /// The same immutable set is checked and passed to the core. The callback,
    /// JSON/metadata bridge and byte decoder are trusted integration components.
    pub fn encaps_checked<F>(
        &self,
        mpk: &MasterPublicKey,
        ap: &AccessPolicy,
        check: F,
    ) -> Result<(Secret<SHARED_SECRET_LENGTH>, XEnc), Error>
    where
        F: FnOnce(&serde_json::Value) -> Result<(), Error>,
    {
        let rights = mpk.access_structure.ap_to_enc_rights(ap)?;
        check(&mpk.access_structure.compilation_evidence(ap, &rights, false)?)?;
        primitives::encaps(&mut *self.rng.lock().expect("Mutex lock failed!"), mpk, &rights)
    }

    /// Refreshes the USK with respect to the given MSK.
    ///
    /// The USK is given all missing secrets since the first secret hold by the
    /// USK, for each right in the complementary space of its access
    /// policy. Secrets hold by the USK but have been removed from the MSK are
    /// removed.
    ///
    /// If `keep_old_secrets` is set to false, only the latest secret of each
    /// right is kept instead.
    ///
    /// Updates the tracing level to match the one of the MSK if needed.
    // TODO document error cases.
    pub fn refresh_usk(
        &self,
        msk: &mut MasterSecretKey,
        usk: &mut UserSecretKey,
        keep_old_secrets: bool,
    ) -> Result<(), Error> {
        refresh(
            &mut *self.rng.lock().expect("Mutex lock failed!"),
            msk,
            usk,
            keep_old_secrets,
        )
    }

    /// Returns a new encapsulation with the same rights as the one given, along
    /// with a freshly generated shared secret.
    pub fn recaps(
        &self,
        msk: &MasterSecretKey,
        mpk: &MasterPublicKey,
        encapsulation: &XEnc,
    ) -> Result<(Secret<32>, XEnc), Error> {
        let (_ss, rights) = full_decaps(msk, encapsulation)?;
        primitives::encaps(
            &mut *self.rng.lock().expect("Mutex lock failed!"),
            mpk,
            &rights,
        )
    }
}

impl KemAc<SHARED_SECRET_LENGTH> for Covercrypt {
    type EncapsulationKey = MasterPublicKey;
    type DecapsulationKey = UserSecretKey;
    type Encapsulation = XEnc;
    type Error = Error;

    fn encaps(
        &self,
        ek: &Self::EncapsulationKey,
        ap: &AccessPolicy,
    ) -> Result<(Secret<SHARED_SECRET_LENGTH>, Self::Encapsulation), Self::Error> {
        primitives::encaps(
            &mut *self.rng.lock().expect("Mutex lock failed!"),
            ek,
            &ek.access_structure.ap_to_enc_rights(ap)?,
        )
    }

    fn decaps(
        &self,
        dk: &Self::DecapsulationKey,
        enc: &Self::Encapsulation,
    ) -> Result<Option<Secret<SHARED_SECRET_LENGTH>>, Error> {
        primitives::decaps(&mut *self.rng.lock().expect("Mutex lock failed!"), dk, enc)
    }
}

impl<const KEY_LENGTH: usize, E: AE<KEY_LENGTH, Error = Error>> PkeAc<KEY_LENGTH, E>
    for Covercrypt
{
    type EncryptionKey = MasterPublicKey;
    type DecryptionKey = UserSecretKey;
    type Ciphertext = (XEnc, Vec<u8>);
    type Error = Error;

    fn encrypt(
        &self,
        mpk: &Self::EncryptionKey,
        ap: &AccessPolicy,
        ptx: &[u8],
    ) -> Result<Self::Ciphertext, Self::Error> {
        let (seed, enc) = self.encaps(mpk, ap)?;
        // Locking Covercrypt RNG must be performed after encapsulation since
        // this encapsulation also requires locking the RNG.
        let mut rng = self.rng.lock().expect("poisoned lock");
        let key = SymmetricKey::derive(&seed, b"Covercrypt AE key")?;
        E::encrypt(&mut *rng, &key, ptx).map(|ctx| (enc, ctx))
    }

    fn decrypt(
        &self,
        usk: &Self::DecryptionKey,
        ctx: &Self::Ciphertext,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, Self::Error> {
        self.decaps(usk, &ctx.0)?
            .map(|seed| {
                let key = SymmetricKey::derive(&seed, b"Covercrypt AE key")?;
                E::decrypt(&key, &ctx.1)
            })
            .transpose()
    }
}

#[cfg(test)]
mod checked_tests {
    use super::*;
    use crate::{EncryptionHint, QualifiedAttribute};
    use cosmian_crypto_core::bytes_ser_de::Serializable;

    fn fixture(hint: EncryptionHint) -> (Covercrypt, MasterSecretKey, MasterPublicKey) {
        let cc = Covercrypt::default();
        let (mut msk, _) = cc.setup().unwrap();
        msk.access_structure.add_anarchy("DPT".into()).unwrap();
        for v in ["DEV", "MKG"] {
            msk.access_structure.add_attribute(QualifiedAttribute::new("DPT", v), hint, None).unwrap();
        }
        let mpk = cc.update_msk(&mut msk).unwrap();
        (cc, msk, mpk)
    }

    #[test]
    fn checked_issuance_refusal_is_before_msk_mutation() {
        let (cc, mut msk, _) = fixture(EncryptionHint::Classic);
        let before = msk.serialize().unwrap();
        let mut calls = 0;
        assert!(cc.generate_user_secret_key_checked(&mut msk, &AccessPolicy::parse("DPT::DEV").unwrap(), |e| {
            calls += 1;
            assert_eq!(e["role"], "key");
            Err(Error::OperationNotPermitted("test refusal".into()))
        }).is_err());
        assert_eq!(calls, 1);
        assert_eq!(*before, *msk.serialize().unwrap());
    }

    #[test]
    fn checked_compilation_validates_before_callback() {
        let (cc, mut msk, mpk) = fixture(EncryptionHint::Classic);
        let ap = AccessPolicy::parse("DPT::DEV || (DPT::DEV && DPT::MKG)").unwrap();
        assert!(cc.generate_user_secret_key_checked(&mut msk, &ap, |_| panic!("invalid source reached callback")).is_err());
        assert!(cc.encaps_checked(&mpk, &ap, |_| panic!("invalid source reached callback")).is_err());
    }

    #[test]
    fn checked_compilation_passes_actual_sets_to_core() {
        for hint in [EncryptionHint::Classic, EncryptionHint::Hybridized] {
            let (cc, mut msk, mpk) = fixture(hint);
            for source in ["DPT::DEV", "DPT::$", "DPT::DEV || *", "*"] {
                let ap = AccessPolicy::parse(source).unwrap();
                let mut y = msk.access_structure.ap_to_usk_rights(&ap).unwrap().iter()
                    .map(|r| r.to_vec()).collect::<Vec<_>>();
                y.sort();
                let mut x = mpk.access_structure.ap_to_enc_rights(&ap).unwrap().iter()
                    .map(|r| r.to_vec()).collect::<Vec<_>>();
                x.sort();
                let mut calls = 0;
                let usk = cc.generate_user_secret_key_checked(&mut msk, &ap, |e| {
                    calls += 1;
                    assert_eq!(e["encoded_rights"], serde_json::json!(y));
                    Ok(())
                }).unwrap();
                let (s, enc) = cc.encaps_checked(&mpk, &ap, |e| {
                    calls += 1;
                    assert_eq!(e["role"], "ciphertext");
                    assert_eq!(e["encoded_rights"], serde_json::json!(x));
                    Ok(())
                }).unwrap();
                assert_eq!(calls, 2);
                #[cfg(feature = "test-utils")]
                assert_eq!(usk.count(), y.len());
                assert_eq!(enc.count(), x.len());
                assert_eq!(*cc.decaps(&usk, &enc).unwrap().unwrap(), *s);
            }
        }
    }
}
