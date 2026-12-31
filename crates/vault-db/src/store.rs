use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use vault_core::crypto::{
    KEY_LEN, NONCE_LEN, SALT_LEN, decrypt_bytes, derive_kek, encrypt_bytes, random_bytes,
};
use vault_core::{ItemKind, KdfParams, LockMode, temp_sibling_path};
use zeroize::Zeroizing;

use crate::error::{DbError, DbResult};
use crate::models::{
    AppSettings, DbPayload, ItemState, PasswordProfile, VaultRecord, new_id, unix_now,
};

pub const DB_MAGIC: [u8; 8] = *b"VFDB\0\0\0\x01";
pub const DB_VERSION: u16 = 1;
const FLAG_PLAIN: u8 = 0;
const FLAG_ENCRYPTED: u8 = 1;
const MAX_DB_BYTES: usize = 32 * 1024 * 1024;

pub struct NewProfile<'a> {
    pub name: String,
    pub password: &'a str,
    pub default_mode: LockMode,
    pub auto_lock_secs: Option<u64>,
    pub hint: Option<String>,
    pub cache_secret: bool,
    pub kdf: KdfParams,
}

pub struct NewRecord {
    pub display_name: String,
    pub item_kind: ItemKind,
    pub lock_mode: LockMode,
    pub original_path: PathBuf,
    pub vault_path: PathBuf,
    pub profile_id: Option<String>,
    pub auto_lock_secs: Option<u64>,
    pub hide_mode: crate::models::HideMode,
    pub obfuscate_name: bool,
    pub create_recovery: bool,
    pub delete_protected: bool,
    pub reuse_recovery_key: bool,
    pub resume_path: Option<PathBuf>,
    pub password_hint: Option<String>,
}

struct MasterAuth {
    salt: [u8; SALT_LEN],
    kdf: KdfParams,
    key: Zeroizing<[u8; KEY_LEN]>,
}

pub struct VaultStore {
    path: PathBuf,
    master: Option<MasterAuth>,
    payload: DbPayload,
}

impl VaultStore {
    pub fn is_encrypted(path: &Path) -> DbResult<bool> {
        if !path.exists() {
            return Ok(false);
        }
        let mut reader = BufReader::new(File::open(path)?);
        let flag = read_preamble(&mut reader)?;
        Ok(flag == FLAG_ENCRYPTED)
    }

    pub fn open_or_create(path: &Path, master_password: Option<&str>) -> DbResult<Self> {
        if !path.exists() {
            return Ok(Self {
                path: path.to_path_buf(),
                master: None,
                payload: DbPayload::default(),
            });
        }

        let mut reader = BufReader::new(File::open(path)?);
        match read_preamble(&mut reader)? {
            FLAG_PLAIN => {
                let len = read_u32(&mut reader)? as usize;
                if len == 0 || len > MAX_DB_BYTES {
                    return Err(DbError::InvalidFormat);
                }
                let mut json = vec![0u8; len];
                reader
                    .read_exact(&mut json)
                    .map_err(|_| DbError::InvalidFormat)?;
                let payload: DbPayload =
                    serde_json::from_slice(&json).map_err(|_| DbError::InvalidFormat)?;
                Ok(Self {
                    path: path.to_path_buf(),
                    master: None,
                    payload,
                })
            }
            FLAG_ENCRYPTED => {
                let password = master_password.ok_or(DbError::MasterPasswordRequired)?;
                let mut salt = [0u8; SALT_LEN];
                let mut nonce = [0u8; NONCE_LEN];
                reader
                    .read_exact(&mut salt)
                    .map_err(|_| DbError::InvalidFormat)?;
                reader
                    .read_exact(&mut nonce)
                    .map_err(|_| DbError::InvalidFormat)?;
                let kdf = KdfParams {
                    m_cost_kib: read_u32(&mut reader)?,
                    t_cost: read_u32(&mut reader)?,
                    p_cost: read_u32(&mut reader)?,
                };
                kdf.validate()?;
                let len = read_u32(&mut reader)? as usize;
                if len == 0 || len > MAX_DB_BYTES {
                    return Err(DbError::InvalidFormat);
                }
                let mut ct = vec![0u8; len];
                reader
                    .read_exact(&mut ct)
                    .map_err(|_| DbError::InvalidFormat)?;

                let key = derive_kek(password.as_bytes(), &salt, &kdf)?;
                let aad = db_aad(&salt, &kdf);
                let plain = decrypt_bytes(&key, &nonce, &ct, &aad)
                    .map_err(|_| DbError::AuthenticationFailed)?;
                let payload: DbPayload =
                    serde_json::from_slice(&plain).map_err(|_| DbError::InvalidFormat)?;

                Ok(Self {
                    path: path.to_path_buf(),
                    master: Some(MasterAuth { salt, kdf, key }),
                    payload,
                })
            }
            _ => Err(DbError::InvalidFormat),
        }
    }

    pub fn save(&self) -> DbResult<()> {
        self.save_with_master(self.master.as_ref())
    }

    fn save_with_master(&self, master: Option<&MasterAuth>) -> DbResult<()> {
        if master.is_none() && self.has_cached_secrets() {
            return Err(DbError::MasterPasswordRequiredForSecrets);
        }

        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        let json = Zeroizing::new(serde_json::to_vec(&self.payload)?);
        let temp_path = temp_sibling_path(&self.path);
        let res = (|| -> DbResult<()> {
            let mut out = BufWriter::new(File::create(&temp_path)?);
            out.write_all(&DB_MAGIC)?;
            out.write_all(&DB_VERSION.to_le_bytes())?;

            match master {
                None => {
                    let len = u32::try_from(json.len()).map_err(|_| DbError::InvalidFormat)?;
                    out.write_all(&[FLAG_PLAIN])?;
                    out.write_all(&len.to_le_bytes())?;
                    out.write_all(&json)?;
                }
                Some(auth) => {
                    // Generate a fresh nonce on every save so AES-GCM never reuses (key, nonce).
                    let nonce = random_bytes::<NONCE_LEN>()?;
                    let aad = db_aad(&auth.salt, &auth.kdf);
                    let ct = encrypt_bytes(&auth.key, &nonce, &json, &aad)?;
                    let len = u32::try_from(ct.len()).map_err(|_| DbError::InvalidFormat)?;

                    out.write_all(&[FLAG_ENCRYPTED])?;
                    out.write_all(&auth.salt)?;
                    out.write_all(&nonce)?;
                    out.write_all(&auth.kdf.m_cost_kib.to_le_bytes())?;
                    out.write_all(&auth.kdf.t_cost.to_le_bytes())?;
                    out.write_all(&auth.kdf.p_cost.to_le_bytes())?;
                    out.write_all(&len.to_le_bytes())?;
                    out.write_all(&ct)?;
                }
            }

            out.flush()?;
            out.get_ref().sync_all()?;
            Ok(())
        })();

        if let Err(err) = res {
            let _ = fs::remove_file(&temp_path);
            return Err(err);
        }
        fs::rename(&temp_path, &self.path)?;
        Ok(())
    }

    pub fn has_master_password(&self) -> bool {
        self.master.is_some()
    }

    pub fn has_cached_secrets(&self) -> bool {
        self.payload
            .profiles
            .iter()
            .any(|p| p.cached_secret.is_some())
    }

    pub fn set_master_password(&mut self, password: &str, kdf: KdfParams) -> DbResult<()> {
        let salt = random_bytes::<SALT_LEN>()?;
        let key = derive_kek(password.as_bytes(), &salt, &kdf)?;
        let next = MasterAuth { salt, kdf, key };
        self.save_with_master(Some(&next))?;
        self.master = Some(next);
        Ok(())
    }

    pub fn disable_master_password(&mut self, clear_cached_secrets: bool) -> DbResult<()> {
        if self.has_cached_secrets() {
            if !clear_cached_secrets {
                return Err(DbError::MasterPasswordRequiredForSecrets);
            }
            for profile in &mut self.payload.profiles {
                profile.cached_secret = None;
            }
        }
        self.save_with_master(None)?;
        self.master = None;
        Ok(())
    }

    pub fn settings(&self) -> &AppSettings {
        &self.payload.settings
    }

    pub fn settings_mut(&mut self) -> &mut AppSettings {
        &mut self.payload.settings
    }

    pub fn payload(&self) -> &DbPayload {
        &self.payload
    }

    pub fn replace_payload(&mut self, payload: DbPayload) -> DbResult<()> {
        if self.master.is_none() && payload.profiles.iter().any(|p| p.cached_secret.is_some()) {
            return Err(DbError::MasterPasswordRequiredForSecrets);
        }
        self.payload = payload;
        self.save()
    }

    pub fn profiles(&self) -> &[PasswordProfile] {
        &self.payload.profiles
    }

    pub fn add_profile(&mut self, req: NewProfile<'_>) -> DbResult<String> {
        let normalized = req.name.trim();
        if self
            .payload
            .profiles
            .iter()
            .any(|p| p.name.eq_ignore_ascii_case(normalized))
        {
            return Err(DbError::DuplicateProfileName(normalized.to_owned()));
        }
        if req.cache_secret && self.master.is_none() {
            return Err(DbError::MasterPasswordRequiredForSecrets);
        }

        let id = new_id()?;
        let salt = random_bytes::<SALT_LEN>()?;
        let verifier = derive_kek(req.password.as_bytes(), &salt, &req.kdf)?;
        let cached_secret = req
            .cache_secret
            .then(|| Zeroizing::new(req.password.to_owned()));

        self.payload.profiles.push(PasswordProfile {
            id: id.clone(),
            name: normalized.to_owned(),
            default_mode: req.default_mode,
            auto_lock_secs: req.auto_lock_secs,
            hint: req.hint,
            verifier_salt: salt,
            verifier_kdf: req.kdf,
            verifier_hash: *verifier,
            cached_secret,
            created_at_unix: unix_now(),
        });
        Ok(id)
    }

    pub fn get_profile(&self, id: &str) -> DbResult<&PasswordProfile> {
        self.payload
            .profiles
            .iter()
            .find(|p| p.id == id)
            .ok_or_else(|| DbError::ProfileNotFound(id.to_owned()))
    }

    pub fn verify_profile_password(&self, id: &str, candidate: &str) -> DbResult<bool> {
        let profile = self.get_profile(id)?;
        let derived = derive_kek(
            candidate.as_bytes(),
            &profile.verifier_salt,
            &profile.verifier_kdf,
        )?;
        Ok(ct_eq(&derived, &profile.verifier_hash))
    }

    pub fn remove_profile(&mut self, id: &str) -> DbResult<()> {
        let pos = self
            .payload
            .profiles
            .iter()
            .position(|p| p.id == id)
            .ok_or_else(|| DbError::ProfileNotFound(id.to_owned()))?;
        self.payload.profiles.remove(pos);
        if self.payload.settings.default_profile_id.as_deref() == Some(id) {
            self.payload.settings.default_profile_id = None;
        }
        for rec in &mut self.payload.records {
            if rec.profile_id.as_deref() == Some(id) {
                rec.profile_id = None;
            }
        }
        Ok(())
    }

    pub fn update_profile(
        &mut self,
        id: &str,
        name: &str,
        default_mode: LockMode,
        auto_lock_secs: Option<u64>,
        hint: Option<String>,
        new_password: Option<&str>,
    ) -> DbResult<()> {
        let normalized = name.trim();
        if self
            .payload
            .profiles
            .iter()
            .any(|p| p.id != id && p.name.eq_ignore_ascii_case(normalized))
        {
            return Err(DbError::DuplicateProfileName(normalized.to_owned()));
        }
        let profile = self
            .payload
            .profiles
            .iter_mut()
            .find(|p| p.id == id)
            .ok_or_else(|| DbError::ProfileNotFound(id.to_owned()))?;
        profile.name = normalized.to_owned();
        profile.default_mode = default_mode;
        profile.auto_lock_secs = auto_lock_secs;
        profile.hint = hint.filter(|h| !h.trim().is_empty());
        if let Some(pw) = new_password
            && !pw.is_empty()
        {
            let salt = random_bytes::<SALT_LEN>()?;
            let verifier = derive_kek(pw.as_bytes(), &salt, &profile.verifier_kdf)?;
            profile.verifier_salt = salt;
            profile.verifier_hash = *verifier;
            if profile.cached_secret.is_some() {
                profile.cached_secret = Some(Zeroizing::new(pw.to_owned()));
            }
        }
        Ok(())
    }

    pub fn records(&self) -> &[VaultRecord] {
        &self.payload.records
    }

    pub fn add_record(&mut self, req: NewRecord) -> DbResult<String> {
        let id = new_id()?;
        self.payload.records.push(VaultRecord {
            id: id.clone(),
            display_name: req.display_name,
            item_kind: req.item_kind,
            lock_mode: req.lock_mode,
            original_path: req.original_path,
            vault_path: req.vault_path,
            profile_id: req.profile_id,
            state: ItemState::Locked,
            auto_lock_secs: req.auto_lock_secs,
            unlocked_at_unix: None,
            updated_at_unix: unix_now(),
            hide_mode: req.hide_mode,
            obfuscate_name: req.obfuscate_name,
            create_recovery: req.create_recovery,
            delete_protected: req.delete_protected,
            reuse_recovery_key: req.reuse_recovery_key,
            resume_path: req.resume_path,
            password_hint: req.password_hint,
        });
        Ok(id)
    }

    pub fn upsert_record(&mut self, req: NewRecord) -> DbResult<String> {
        if let Some(existing) = self
            .payload
            .records
            .iter_mut()
            .find(|r| r.original_path == req.original_path)
        {
            existing.display_name = req.display_name;
            existing.item_kind = req.item_kind;
            existing.lock_mode = req.lock_mode;
            existing.vault_path = req.vault_path;
            existing.profile_id = req.profile_id;
            existing.state = ItemState::Locked;
            existing.auto_lock_secs = req.auto_lock_secs;
            existing.unlocked_at_unix = None;
            existing.updated_at_unix = unix_now();
            existing.hide_mode = req.hide_mode;
            existing.obfuscate_name = req.obfuscate_name;
            existing.create_recovery = req.create_recovery;
            existing.delete_protected = req.delete_protected;
            existing.reuse_recovery_key = req.reuse_recovery_key;
            existing.resume_path = req.resume_path;
            existing.password_hint = req.password_hint;
            return Ok(existing.id.clone());
        }
        self.add_record(req)
    }

    pub fn set_record_state(&mut self, id: &str, state: ItemState) -> DbResult<()> {
        let rec = self.find_record_mut(id)?;
        rec.state = state;
        if state != ItemState::Paused {
            rec.resume_path = None;
        }
        rec.unlocked_at_unix = (state == ItemState::Unlocked).then(unix_now);
        rec.updated_at_unix = unix_now();
        Ok(())
    }

    pub fn set_record_paused(&mut self, id: &str, resume_path: PathBuf) -> DbResult<()> {
        let rec = self.find_record_mut(id)?;
        rec.state = ItemState::Paused;
        rec.resume_path = Some(resume_path);
        rec.unlocked_at_unix = None;
        rec.updated_at_unix = unix_now();
        Ok(())
    }

    pub fn set_record_auto_lock(&mut self, id: &str, auto_lock_secs: Option<u64>) -> DbResult<()> {
        let rec = self.find_record_mut(id)?;
        rec.auto_lock_secs = auto_lock_secs;
        rec.updated_at_unix = unix_now();
        Ok(())
    }

    pub fn set_record_reuse_recovery(&mut self, id: &str, reuse: bool) -> DbResult<()> {
        let rec = self.find_record_mut(id)?;
        rec.reuse_recovery_key = reuse;
        if reuse {
            rec.create_recovery = true;
        }
        rec.updated_at_unix = unix_now();
        Ok(())
    }

    pub fn relocate_record(&mut self, id: &str, new_vault_path: PathBuf) -> DbResult<()> {
        let rec = self.find_record_mut(id)?;
        rec.vault_path = new_vault_path;
        rec.updated_at_unix = unix_now();
        Ok(())
    }

    pub fn update_record_mut<F: FnOnce(&mut VaultRecord)>(
        &mut self,
        id: &str,
        f: F,
    ) -> DbResult<()> {
        let rec = self.find_record_mut(id)?;
        f(rec);
        rec.updated_at_unix = unix_now();
        Ok(())
    }

    pub fn remove_record(&mut self, id: &str) -> DbResult<()> {
        let pos = self
            .payload
            .records
            .iter()
            .position(|r| r.id == id)
            .ok_or_else(|| DbError::RecordNotFound(id.to_owned()))?;
        self.payload.records.remove(pos);
        Ok(())
    }

    pub fn pending_auto_lock_items(&self) -> Vec<(&VaultRecord, u64)> {
        self.payload
            .records
            .iter()
            .filter(|r| r.state == ItemState::Unlocked)
            .filter_map(|r| {
                self.payload
                    .settings
                    .effective_auto_lock_secs(r)
                    .map(|secs| (r, secs))
            })
            .collect()
    }

    pub fn needs_background_agent(&self) -> bool {
        !self.pending_auto_lock_items().is_empty()
    }

    fn find_record_mut(&mut self, id: &str) -> DbResult<&mut VaultRecord> {
        self.payload
            .records
            .iter_mut()
            .find(|r| r.id == id)
            .ok_or_else(|| DbError::RecordNotFound(id.to_owned()))
    }
}

fn read_preamble<R: Read>(reader: &mut R) -> DbResult<u8> {
    let mut magic = [0u8; 8];
    reader
        .read_exact(&mut magic)
        .map_err(|_| DbError::InvalidFormat)?;
    if magic != DB_MAGIC {
        return Err(DbError::InvalidFormat);
    }

    let mut ver = [0u8; 2];
    reader
        .read_exact(&mut ver)
        .map_err(|_| DbError::InvalidFormat)?;
    let version = u16::from_le_bytes(ver);
    if version != DB_VERSION {
        return Err(DbError::UnsupportedVersion(version));
    }

    let mut flag = [0u8; 1];
    reader
        .read_exact(&mut flag)
        .map_err(|_| DbError::InvalidFormat)?;
    Ok(flag[0])
}

fn read_u32<R: Read>(reader: &mut R) -> DbResult<u32> {
    let mut b = [0u8; 4];
    reader
        .read_exact(&mut b)
        .map_err(|_| DbError::InvalidFormat)?;
    Ok(u32::from_le_bytes(b))
}

fn db_aad(salt: &[u8; SALT_LEN], kdf: &KdfParams) -> Vec<u8> {
    let mut aad = Vec::with_capacity(8 + 2 + 1 + SALT_LEN + 12);
    aad.extend_from_slice(&DB_MAGIC);
    aad.extend_from_slice(&DB_VERSION.to_le_bytes());
    aad.push(FLAG_ENCRYPTED);
    aad.extend_from_slice(salt);
    aad.extend_from_slice(&kdf.m_cost_kib.to_le_bytes());
    aad.extend_from_slice(&kdf.t_cost.to_le_bytes());
    aad.extend_from_slice(&kdf.p_cost.to_le_bytes());
    aad
}

fn ct_eq(a: &[u8; KEY_LEN], b: &[u8; KEY_LEN]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast_kdf() -> KdfParams {
        KdfParams {
            m_cost_kib: 1024,
            t_cost: 1,
            p_cost: 1,
        }
    }

    fn temp_db_path(label: &str) -> DbResult<PathBuf> {
        let id = random_bytes::<4>()?;
        Ok(std::env::temp_dir().join(format!(
            "vfdb-test-{label}-{:02x}{:02x}{:02x}{:02x}.vdb",
            id[0], id[1], id[2], id[3]
        )))
    }

    #[test]
    fn plain_db_blocks_cached_secrets_and_tracks_agent_need() -> DbResult<()> {
        let path = temp_db_path("plain")?;
        let mut store = VaultStore::open_or_create(&path, None)?;

        let err = store.add_profile(NewProfile {
            name: "Personal".to_owned(),
            password: "pw",
            default_mode: LockMode::FullStream,
            auto_lock_secs: None,
            hint: None,
            cache_secret: true,
            kdf: fast_kdf(),
        });
        assert!(matches!(
            err,
            Err(DbError::MasterPasswordRequiredForSecrets)
        ));

        let rec_id = store.add_record(NewRecord {
            display_name: "secret.txt".to_owned(),
            item_kind: ItemKind::File,
            lock_mode: LockMode::FullStream,
            original_path: path.with_file_name("secret.txt"),
            vault_path: path.with_file_name("secret.vfg"),
            profile_id: None,
            auto_lock_secs: Some(60),
            hide_mode: crate::models::HideMode::None,
            obfuscate_name: false,
            create_recovery: true,
            delete_protected: false,
            reuse_recovery_key: false,
            resume_path: None,
            password_hint: None,
        })?;
        assert!(!store.needs_background_agent());

        store.settings_mut().auto_lock_enabled = true;
        store.set_record_state(&rec_id, ItemState::Unlocked)?;
        assert!(store.needs_background_agent());
        assert_eq!(store.pending_auto_lock_items().len(), 1);

        store.save()?;
        assert!(!VaultStore::is_encrypted(&path)?);
        let _ = fs::remove_file(&path);
        Ok(())
    }

    #[test]
    fn encrypted_db_round_trip_and_master_password_gate() -> DbResult<()> {
        let path = temp_db_path("enc")?;
        let mut store = VaultStore::open_or_create(&path, None)?;
        store.set_master_password("master-pw", fast_kdf())?;

        let pid = store.add_profile(NewProfile {
            name: "Work".to_owned(),
            password: "profile-secret",
            default_mode: LockMode::FullStream,
            auto_lock_secs: Some(120),
            hint: Some("office".to_owned()),
            cache_secret: true,
            kdf: fast_kdf(),
        })?;
        store.save()?;

        assert!(VaultStore::is_encrypted(&path)?);
        assert!(matches!(
            VaultStore::open_or_create(&path, None),
            Err(DbError::MasterPasswordRequired)
        ));
        assert!(matches!(
            VaultStore::open_or_create(&path, Some("wrong")),
            Err(DbError::AuthenticationFailed)
        ));

        let reopened = VaultStore::open_or_create(&path, Some("master-pw"))?;
        assert!(reopened.verify_profile_password(&pid, "profile-secret")?);
        assert!(!reopened.verify_profile_password(&pid, "wrong")?);
        assert_eq!(
            reopened
                .get_profile(&pid)?
                .cached_secret
                .as_deref()
                .map(String::as_str),
            Some("profile-secret")
        );

        let _ = fs::remove_file(&path);
        Ok(())
    }
}
