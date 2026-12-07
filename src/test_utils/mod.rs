use crate::{abe_policy::gen_structure, api::Covercrypt, Error, MasterPublicKey, MasterSecretKey};

//pub mod non_regression;

/// Exercise the production right encoder on public boundary identifiers.
/// Available only with the existing test-utils feature (or library tests).
pub fn encode_test_right(ids: Vec<usize>) -> Result<Vec<u8>, Error> {
    crate::abe_policy::Right::from_point(ids).map(|right| right.to_vec())
}

/// Creates the test access structure.
pub fn cc_keygen(
    cc: &Covercrypt,
    complete: bool,
) -> Result<(MasterSecretKey, MasterPublicKey), Error> {
    let (mut msk, _) = cc.setup()?;
    gen_structure(&mut msk.access_structure, complete)?;
    let mpk = cc.update_msk(&mut msk)?;
    Ok((msk, mpk))
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::{
        abe_policy::{AccessPolicy, EncryptionHint, QualifiedAttribute},
        api::Covercrypt,
        traits::KemAc,
        EncryptedHeader,
    };

    #[test]
    fn test_add_attribute() -> Result<(), Error> {
        let cc = Covercrypt::default();
        let (mut msk, _mpk) = cc_keygen(&cc, false)?;

        let decryption_policy = AccessPolicy::parse("SEC::LOW")?;
        let mut low_secret_usk = cc.generate_user_secret_key(&mut msk, &decryption_policy)?;

        let _ = &mut msk.access_structure.add_attribute(
            QualifiedAttribute::new("DPT", "Sales"),
            EncryptionHint::Classic,
            None,
        )?;
        let mpk = cc.update_msk(&mut msk)?;

        let secret_sales_ap = AccessPolicy::parse("SEC::LOW && DPT::Sales")?;
        let (_, encrypted_header) =
            EncryptedHeader::generate(&cc, &mpk, &secret_sales_ap, None, None)?;

        // User cannot decrypt new message without refreshing its key
        assert!(encrypted_header
            .decrypt(&cc, &low_secret_usk, None)
            .unwrap()
            .is_none());

        cc.refresh_usk(&mut msk, &mut low_secret_usk, false)?;

        assert!(encrypted_header
            .decrypt(&cc, &low_secret_usk, None)
            .unwrap()
            .is_none());

        Ok(())
    }

    #[test]
    fn test_delete_attribute() -> Result<(), Error> {
        let cc = Covercrypt::default();
        let (mut msk, mpk) = cc_keygen(&cc, false)?;

        // New user secret key
        let decryption_policy = AccessPolicy::parse("SEC::TOP && (DPT::FIN || DPT::HR)")?;
        let mut top_secret_fin_usk = cc.generate_user_secret_key(&mut msk, &decryption_policy)?;

        // Encrypt
        let top_secret_ap = AccessPolicy::parse("SEC::TOP && DPT::FIN")?;
        let (_, encrypted_header) =
            EncryptedHeader::generate(&cc, &mpk, &top_secret_ap, None, None)?;

        // remove the FIN department
        msk.access_structure
            .del_attribute(&QualifiedAttribute::new("DPT", "FIN"))?;

        // update the master keys
        let _ = cc.update_msk(&mut msk)?;

        assert!(encrypted_header
            .decrypt(&cc, &top_secret_fin_usk, None)
            .unwrap()
            .is_some());

        let _new_decryption_policy = AccessPolicy::parse("SEC::TOP && DPT::HR")?;

        // Refreshing the USK removes the keys associated to rights that do not exist anymore in
        // the MSK, even if it is asked to preserve the old secrets.
        cc.refresh_usk(&mut msk, &mut top_secret_fin_usk, true)?;
        assert!(encrypted_header
            .decrypt(&cc, &top_secret_fin_usk, None)
            .unwrap()
            .is_none());

        Ok(())
    }

    #[test]
    fn test_deactivate_attribute() -> Result<(), Error> {
        let cc = Covercrypt::default();
        let (mut msk, mpk) = cc_keygen(&cc, false)?;

        //
        // New user secret key
        let decryption_policy = AccessPolicy::parse("SEC::TOP && (DPT::FIN || DPT::HR)")?;
        let mut top_secret_fin_usk = cc.generate_user_secret_key(&mut msk, &decryption_policy)?;

        //
        // Encrypt
        let top_secret_ap = AccessPolicy::parse("SEC::TOP && DPT::FIN")?;
        let (_, encrypted_header) =
            EncryptedHeader::generate(&cc, &mpk, &top_secret_ap, None, None)?;

        // remove the FIN department
        msk.access_structure
            .disable_attribute(&QualifiedAttribute::new("DPT", "FIN"))?;

        // update the master keys
        let mpk = cc.update_msk(&mut msk)?;

        assert!(encrypted_header
            .decrypt(&cc, &top_secret_fin_usk, None)
            .unwrap()
            .is_some());

        // Can not encrypt using deactivated attribute
        let top_secret_ap = AccessPolicy::parse("SEC::TOP && DPT::FIN")?;

        assert!(EncryptedHeader::generate(&cc, &mpk, &top_secret_ap, None, None).is_err());

        // refresh the user key and preserve old secrets
        cc.refresh_usk(&mut msk, &mut top_secret_fin_usk, true)?;
        assert!(encrypted_header
            .decrypt(&cc, &top_secret_fin_usk, None)
            .unwrap()
            .is_some());

        // refresh the user key and remove old secrets
        cc.refresh_usk(&mut msk, &mut top_secret_fin_usk, false)?;
        assert!(encrypted_header
            .decrypt(&cc, &top_secret_fin_usk, None)
            .unwrap()
            .is_some());

        Ok(())
    }

    #[test]
    fn test_rename_attribute() -> Result<(), Error> {
        let cc = Covercrypt::default();
        let (mut msk, mpk) = cc_keygen(&cc, false)?;

        // New user secret key
        let decryption_policy = AccessPolicy::parse("SEC::TOP && DPT::FIN")?;
        let mut top_secret_fin_usk = cc.generate_user_secret_key(&mut msk, &decryption_policy)?;

        // Encrypt
        let top_secret_ap = AccessPolicy::parse("SEC::TOP && DPT::FIN")?;
        let (_, encrypted_header) =
            EncryptedHeader::generate(&cc, &mpk, &top_secret_ap, None, None)?;

        // remove the FIN department
        msk.access_structure.rename_attribute(
            &QualifiedAttribute::new("DPT", "FIN"),
            "Finance".to_string(),
        )?;

        // update the master keys
        let _ = cc.update_msk(&mut msk)?;

        assert!(encrypted_header
            .decrypt(&cc, &top_secret_fin_usk, None)
            .unwrap()
            .is_some());

        // refresh the user key and preserve old secrets
        let _new_decryption_policy = AccessPolicy::parse("SEC::TOP && DPT::Finance")?;
        cc.refresh_usk(&mut msk, &mut top_secret_fin_usk, false)?;
        assert!(encrypted_header
            .decrypt(&cc, &top_secret_fin_usk, None)
            .unwrap()
            .is_some());

        Ok(())
    }

    #[test]
    fn encrypt_decrypt_sym_key() -> Result<(), Error> {
        let access_policy = AccessPolicy::parse("(DPT::MKG || DPT::FIN) && SEC::TOP").unwrap();
        let cc = Covercrypt::default();
        let (mut msk, mpk) = cc_keygen(&cc, false)?;
        let ap = AccessPolicy::parse("DPT::MKG && SEC::TOP")?;
        let (sym_key, encrypted_key) = cc.encaps(&mpk, &ap)?;
        let usk = cc.generate_user_secret_key(&mut msk, &access_policy)?;
        let recovered_key = cc.decaps(&usk, &encrypted_key)?;
        assert_eq!(Some(sym_key), recovered_key, "Wrong decryption of the key!");
        Ok(())
    }

    #[test]
    fn test_single_attribute_in_access_policy() -> Result<(), Error> {
        let cc = Covercrypt::default();
        let (mut msk, _mpk) = cc_keygen(&cc, false)?;

        //
        // New user secret key
        let _user_key = cc.generate_user_secret_key(&mut msk, &AccessPolicy::parse("SEC::TOP")?)?;

        Ok(())
    }

    #[test]
    fn test_rotate_then_encrypt() -> Result<(), Error> {
        let top_secret_ap = &AccessPolicy::parse("SEC::TOP")?;

        let cc = Covercrypt::default();
        let (mut msk, mpk) = cc_keygen(&cc, false)?;

        //
        // New user secret key
        let mut top_secret_fin_usk =
            cc.generate_user_secret_key(&mut msk, &AccessPolicy::parse("SEC::TOP && DPT::FIN")?)?;

        //
        // Encrypt
        let (_, encrypted_header) =
            EncryptedHeader::generate(&cc, &mpk, &top_secret_ap.clone(), None, None)?;

        let _plaintext_header = encrypted_header.decrypt(&cc, &top_secret_fin_usk, None)?;

        assert!(_plaintext_header.is_some());

        //
        // Rotate argument (must update master keys)
        let rekey_ap = AccessPolicy::Term(QualifiedAttribute::from(("SEC", "TOP")));
        let mpk = cc.rekey(&mut msk, &rekey_ap)?;

        //
        // Encrypt with new attribute
        let (_, encrypted_header) =
            EncryptedHeader::generate(&cc, &mpk, &top_secret_ap.clone(), None, None)?;

        // Decryption fails without refreshing the user key
        assert!(encrypted_header
            .decrypt(&cc, &top_secret_fin_usk, None)
            .unwrap()
            .is_none());

        cc.refresh_usk(&mut msk, &mut top_secret_fin_usk, false)?;

        // The refreshed key can decrypt the header
        assert!(encrypted_header
            .decrypt(&cc, &top_secret_fin_usk, None)
            .unwrap()
            .is_some());

        Ok(())
    }

    #[test]
    fn test_least_privilege_requires_explicit_dimension_maximum() -> Result<(), Error> {
        let cc = Covercrypt::default();
        let (mut msk, mpk) = cc_keygen(&cc, false)?;

        let department_ciphertext = AccessPolicy::parse("DPT::FIN")?;
        let (secret, encapsulation) = cc.encaps(&mpk, &department_ciphertext)?;

        // Omitting DPT grants only its empty value, so this key cannot decrypt
        // a ciphertext requiring a concrete department.
        let restricted =
            cc.generate_user_secret_key(&mut msk, &AccessPolicy::parse("SEC::TOP")?)?;
        assert!(cc.decaps(&restricted, &encapsulation)?.is_none());

        // Explicit DPT::$ grants the full downward closure of the dimension.
        let unrestricted =
            cc.generate_user_secret_key(&mut msk, &AccessPolicy::parse("SEC::TOP && DPT::$")?)?;
        assert_eq!(Some(secret), cc.decaps(&unrestricted, &encapsulation)?);

        Ok(())
    }

    #[test]
    fn test_maximum_key_requires_regeneration_after_structure_extension() -> Result<(), Error> {
        let cc = Covercrypt::default();
        let (mut msk, _) = cc_keygen(&cc, false)?;
        let maximum_policy = AccessPolicy::parse("SEC::TOP && DPT::$")?;
        let mut issued_key = cc.generate_user_secret_key(&mut msk, &maximum_policy)?;

        msk.access_structure.add_attribute(
            QualifiedAttribute::new("DPT", "Sales"),
            EncryptionHint::Classic,
            None,
        )?;
        let mpk = cc.update_msk(&mut msk)?;
        let new_policy = AccessPolicy::parse("SEC::TOP && DPT::Sales")?;
        let (secret, encapsulation) = cc.encaps(&mpk, &new_policy)?;

        assert!(cc.decaps(&issued_key, &encapsulation)?.is_none());
        cc.refresh_usk(&mut msk, &mut issued_key, false)?;
        assert!(cc.decaps(&issued_key, &encapsulation)?.is_none());

        let regenerated_key = cc.generate_user_secret_key(&mut msk, &maximum_policy)?;
        assert_eq!(Some(secret), cc.decaps(&regenerated_key, &encapsulation)?);
        Ok(())
    }

    #[test]
    fn test_broadcast() {
        let cc = Covercrypt::default();
        let ap = AccessPolicy::parse("*").unwrap();
        let (mut msk, mpk) = cc.setup().unwrap();
        let usk = cc.generate_user_secret_key(&mut msk, &ap).unwrap();
        let (secret, bc) = cc.encaps(&mpk, &ap).unwrap();
        let res = cc.decaps(&usk, &bc).unwrap();
        assert_eq!(Some(secret), res);
    }

    fn check_retired_ids_do_not_authorize_replacements(
        remove_dimension: bool,
    ) -> Result<(), Error> {
        use cosmian_crypto_core::bytes_ser_de::Serializable;

        for hint in [EncryptionHint::Classic, EncryptionHint::Hybridized] {
            for update_after_removal in [false, true] {
                for reload in [false, true] {
                    for keep_old_secrets in [false, true] {
                        let cc = Covercrypt::default();
                        let (mut msk, _) = cc.setup()?;
                        msk.access_structure.add_anarchy("OLD_DIM".to_string())?;
                        let old_attribute = QualifiedAttribute::new("OLD_DIM", "OLD");
                        msk.access_structure
                            .add_attribute(old_attribute.clone(), hint, None)?;
                        cc.update_msk(&mut msk)?;
                        let old_policy = AccessPolicy::parse("OLD_DIM::OLD")?;
                        let old_rights = msk.access_structure.ap_to_enc_rights(&old_policy)?;
                        let mut old_key = cc.generate_user_secret_key(&mut msk, &old_policy)?;

                        if remove_dimension {
                            msk.access_structure.del_dimension("OLD_DIM")?;
                        } else {
                            msk.access_structure.del_attribute(&old_attribute)?;
                        }
                        if update_after_removal {
                            cc.update_msk(&mut msk)?;
                        }
                        if reload {
                            msk = MasterSecretKey::deserialize(&msk.serialize()?)?;
                        }
                        let new_dimension = if remove_dimension {
                            msk.access_structure.add_anarchy("NEW_DIM".to_string())?;
                            "NEW_DIM"
                        } else {
                            "OLD_DIM"
                        };
                        msk.access_structure.add_attribute(
                            QualifiedAttribute::new(new_dimension, "NEW"),
                            hint,
                            None,
                        )?;
                        let mpk = cc.update_msk(&mut msk)?;
                        let new_policy = AccessPolicy::parse(&format!("{new_dimension}::NEW"))?;
                        let new_rights = msk.access_structure.ap_to_enc_rights(&new_policy)?;
                        assert!(old_rights.is_disjoint(&new_rights));
                        let (secret, encapsulation) = cc.encaps(&mpk, &new_policy)?;
                        assert!(cc.decaps(&old_key, &encapsulation)?.is_none());
                        let refresh = cc.refresh_usk(&mut msk, &mut old_key, keep_old_secrets);
                        if keep_old_secrets {
                            // The history-preserving path drops retired rights.
                            refresh?;
                            assert!(cc.decaps(&old_key, &encapsulation)?.is_none());
                        } else {
                            // The latest-only core rejects a retired right;
                            // it must not find a replacement under a reused ID.
                            assert!(matches!(refresh, Err(Error::KeyError(_))));
                        }

                        let new_key = cc.generate_user_secret_key(&mut msk, &new_policy)?;
                        assert_eq!(cc.decaps(&new_key, &encapsulation)?, Some(secret));
                    }
                }
            }
        }
        Ok(())
    }

    #[test]
    fn test_retired_attribute_id_cannot_authorize_replacement() -> Result<(), Error> {
        check_retired_ids_do_not_authorize_replacements(false)
    }

    #[test]
    fn test_retired_dimension_ids_cannot_authorize_replacement() -> Result<(), Error> {
        check_retired_ids_do_not_authorize_replacements(true)
    }
}
