use hbb_common::{
    anyhow::Context,
    bail,
    config::{compute_permanent_password_h1, decode_permanent_password_h1_from_storage, Config},
    sodiumoxide::{
        self,
        crypto::{hash::sha256, sign},
    },
    ResultType,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{io::ErrorKind, str, sync::Mutex, time::Duration};
use windows::Win32::{
    Foundation::{LocalFree, HLOCAL},
    Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    },
};
use winreg::{enums::*, RegKey, RegValue};

const ENROLLMENT_KEY: &str = r"SOFTWARE\remote.msk.sh\Enrollment";
const PASSWORD_VALUE: &str = "BootstrapPassword";
const STATE_VALUE: &str = "ManagedPassword";
const UPDATE_VALUE: &str = "ManagedPasswordUpdate";
const URL: &str = "https://remote.msk.sh/api/heartbeat";
const SIGNING_DOMAIN: &[u8] = b"remote.msk.sh/managed-password/v1\0";
static PASSWORD_WRITE: Mutex<()> = Mutex::new(());
lazy_static::lazy_static! {
    static ref HTTP: reqwest::Result<reqwest::Client> = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build();
}

#[derive(Default, Deserialize, Serialize)]
struct State {
    password: Option<String>,
    rotation_id: String,
}

impl Drop for State {
    fn drop(&mut self) {
        if let Some(password) = &mut self.password {
            unsafe { sodiumoxide::utils::memzero(password.as_bytes_mut()) };
        }
    }
}

pub(crate) fn enabled() -> bool {
    crate::get_app_name() == "remote.msk.sh" && super::is_root()
}

pub(super) fn initialize() -> ResultType<()> {
    if !super::is_root() {
        bail!("Managed password initialization requires the LocalSystem service");
    }
    if Config::has_permanent_password() {
        return Ok(());
    }

    let mut random = sodiumoxide::randombytes::randombytes(24);
    let mut password =
        sodiumoxide::base64::encode(&random, sodiumoxide::base64::Variant::UrlSafeNoPadding)
            .into_bytes();
    sodiumoxide::utils::memzero(&mut random);
    let result = (|| -> ResultType<bool> {
        let encrypted = protect_password(&mut password)?;
        let (registry, _) = RegKey::predef(HKEY_LOCAL_MACHINE).create_subkey(ENROLLMENT_KEY)?;
        registry.set_raw_value(
            PASSWORD_VALUE,
            &RegValue {
                bytes: encrypted,
                vtype: REG_BINARY,
            },
        )?;
        Ok(Config::set_permanent_password(str::from_utf8(&password)?))
    })();
    sodiumoxide::utils::memzero(&mut password);
    let accepted = result?;
    if !accepted || !Config::has_permanent_password() {
        bail!("Could not set the managed permanent password");
    }

    verify_persisted()
}

fn verify_persisted() -> ResultType<()> {
    // The configuration API logs disk errors without returning them.
    let contents = std::fs::read_to_string(Config::file()).context("Read installed configuration")?;
    let persisted: hbb_common::toml::Value = contents
        .parse()
        .map_err(|_| hbb_common::anyhow::anyhow!("Invalid managed configuration"))?;
    let (storage, salt) = Config::get_local_permanent_password_storage_and_salt();
    let persisted_value = |key| persisted.get(key).and_then(hbb_common::toml::Value::as_str);
    if persisted_value("password").unwrap_or_default() != storage
        || persisted_value("salt").unwrap_or_default() != salt
    {
        bail!("The managed permanent password was not persisted");
    }
    Ok(())
}

fn enrollment() -> ResultType<RegKey> {
    Ok(RegKey::predef(HKEY_LOCAL_MACHINE).create_subkey(ENROLLMENT_KEY)?.0)
}

fn load_state(registry: &RegKey, name: &str) -> ResultType<Option<State>> {
    let value = match registry.get_raw_value(name) {
        Ok(value) => value,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if value.vtype != REG_BINARY {
        bail!("Invalid managed password registry value");
    }
    let mut plain = unprotect_password(value.bytes)?;
    let result = if name == PASSWORD_VALUE {
        str::from_utf8(&plain)
            .map(|password| State {
                password: Some(password.to_owned()),
                rotation_id: String::new(),
            })
            .map_err(Into::into)
    } else {
        serde_json::from_slice(&plain)
            .map_err(|_| hbb_common::anyhow::anyhow!("Invalid managed password data"))
    };
    sodiumoxide::utils::memzero(&mut plain);
    result.map(Some)
}

fn save_state(registry: &RegKey, name: &str, state: &State) -> ResultType<()> {
    let mut plain = serde_json::to_vec(state)?;
    let encrypted = protect_password(&mut plain);
    sodiumoxide::utils::memzero(&mut plain);
    registry.set_raw_value(
        name,
        &RegValue {
            bytes: encrypted?,
            vtype: REG_BINARY,
        },
    )?;
    Ok(())
}

fn remove_state(registry: &RegKey, name: &str) -> ResultType<()> {
    match registry.delete_value(name) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn commit_update(registry: &RegKey, state: &State) -> ResultType<()> {
    save_state(registry, STATE_VALUE, state)?;
    remove_state(registry, UPDATE_VALUE)?;
    remove_state(registry, PASSWORD_VALUE)
}

fn current_state(registry: &RegKey) -> ResultType<State> {
    if let Some(update) = load_state(registry, UPDATE_VALUE)? {
        let matches = match update.password.as_deref() {
            Some(password) => matches_current(password),
            None => !Config::has_local_permanent_password(),
        };
        if matches {
            verify_persisted()?;
            commit_update(registry, &update)?;
            return Ok(update);
        }
    }
    if let Some(bootstrap) = load_state(registry, PASSWORD_VALUE)? {
        if bootstrap.password.as_deref().is_some_and(matches_current) {
            return Ok(bootstrap);
        }
    }
    Ok(load_state(registry, STATE_VALUE)?.unwrap_or_default())
}

fn matches_current(password: &str) -> bool {
    let (storage, salt) = Config::get_local_permanent_password_storage_and_salt();
    decode_permanent_password_h1_from_storage(&storage).is_some_and(|expected| {
        sodiumoxide::utils::memcmp(&expected, &compute_permanent_password_h1(password, &salt))
    })
}

pub(crate) fn set_local_password(password: &str) -> ResultType<bool> {
    let _guard = PASSWORD_WRITE.lock().unwrap();
    let state = State {
        password: (!password.is_empty()).then(|| password.to_owned()),
        rotation_id: String::new(),
    };
    // Keep the previous DPAPI copy until the configuration write has been verified.
    let registry = enrollment()?;
    save_state(&registry, UPDATE_VALUE, &state)?;
    let accepted = crate::trusted_devices::config::set_password(password)?;
    if accepted {
        verify_persisted()?;
        commit_update(&registry, &state)?;
    } else {
        remove_state(&registry, UPDATE_VALUE)?;
    }
    Ok(accepted)
}

#[derive(Deserialize)]
struct Challenge {
    challenge: String,
}

#[derive(Deserialize)]
struct HeartbeatReply {
    accepted: bool,
    rotation: Option<Rotation>,
    #[serde(default)]
    supports_unchanged: bool,
    #[serde(default)]
    password_required: bool,
}

#[derive(Deserialize)]
struct Rotation {
    id: String,
    password: String,
}

#[derive(Default)]
pub(crate) struct Heartbeat {
    reported: Option<(String, sha256::Digest)>,
}

impl Heartbeat {
    pub(crate) async fn send(&mut self, id: &str) -> ResultType<()> {
        let http = HTTP
            .as_ref()
            .map_err(|_| hbb_common::anyhow::anyhow!("Managed HTTPS setup failed"))?;
        let post = || http.post(URL).header("X-Remote-MSK-Managed", "1");
        let uuid = crate::encode64(hbb_common::get_uuid());
        let challenge: Challenge = post()
            .json(&json!({"id": id, "uuid": uuid}))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let (payload, signature, fingerprint) = hbb_common::tokio::task::spawn_blocking({
            let id = id.to_owned();
            let reported = self.reported.as_ref().and_then(|(previous_id, hash)| {
            (previous_id == &id).then_some(*hash)
            });
            move || -> ResultType<_> {
                let _guard = PASSWORD_WRITE.lock().unwrap();
                let state = current_state(&enrollment()?)?;
                let password = state
                    .password
                    .as_deref()
                    .filter(|password| matches_current(password));
                if password.is_some() {
                    verify_persisted()?;
                }
                let fingerprint = password.map(|p| {
                    let mut hash = sha256::State::new();
                    hash.update(p.as_bytes());
                    hash.update(b"\0");
                    hash.update(state.rotation_id.as_bytes());
                    hash.finalize()
                });
                let unchanged = fingerprint.is_some() && fingerprint == reported;
                let to_report = password.filter(|_| !unchanged);
                let mut payload = serde_json::to_vec(&json!({
                    "id": id,
                    "uuid": uuid,
                    "challenge": challenge.challenge,
                    "password": to_report,
                    "rotation_id": to_report.map(|_| &state.rotation_id),
                    "unchanged": unchanged,
                }))?;
                let key_pair = Config::get_key_pair();
                let key =
                    sign::SecretKey::from_slice(&key_pair.0).context("Device signing key is missing")?;
                let mut message = SIGNING_DOMAIN.to_vec();
                message.extend_from_slice(&payload);
                let signature = sign::sign_detached(&message, &key);
                let encoded = crate::encode64(&payload);
                sodiumoxide::utils::memzero(&mut payload);
                sodiumoxide::utils::memzero(&mut message);
                Ok((encoded, crate::encode64(signature.to_bytes()), fingerprint))
            }
        })
        .await??;
        let reply: HeartbeatReply = post()
            .json(&json!({"payload": payload, "signature": signature}))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        if !reply.accepted {
            bail!("Managed password check-in was not accepted");
        }
        self.reported = if reply.password_required || !reply.supports_unchanged {
            None
        } else {
            fingerprint.map(|hash| (id.to_owned(), hash))
        };
        if let Some(rotation) = reply.rotation {
            hbb_common::tokio::task::spawn_blocking(move || apply_rotation(rotation)).await??;
        }
        Ok(())
    }
}

fn apply_rotation(rotation: Rotation) -> ResultType<()> {
    let _guard = PASSWORD_WRITE.lock().unwrap();
    if rotation.id.is_empty() || rotation.password.is_empty() {
        bail!("Invalid managed password rotation");
    }
    let state = State {
        password: Some(rotation.password),
        rotation_id: rotation.id,
    };
    let password = state
        .password
        .as_deref()
        .context("Missing rotation password")?;
    let registry = enrollment()?;
    save_state(&registry, UPDATE_VALUE, &state)?;
    if !matches_current(password) && !crate::trusted_devices::config::set_password(password)? {
        bail!("Could not apply the managed password rotation");
    }
    verify_persisted()?;
    commit_update(&registry, &state)?;
    hbb_common::log::info!("Managed password rotation applied");
    Ok(())
}

fn unprotect_password(mut input: Vec<u8>) -> ResultType<Vec<u8>> {
    let source = CRYPT_INTEGER_BLOB {
        cbData: input.len().try_into()?,
        pbData: input.as_mut_ptr(),
    };
    let mut result = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptUnprotectData(
            &source,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut result,
        )?;
        let bytes = std::slice::from_raw_parts_mut(result.pbData, result.cbData as usize);
        let output = bytes.to_vec();
        sodiumoxide::utils::memzero(bytes);
        let _ = LocalFree(Some(HLOCAL(result.pbData.cast())));
        Ok(output)
    }
}

fn protect_password(input: &mut [u8]) -> ResultType<Vec<u8>> {
    let source = CRYPT_INTEGER_BLOB {
        cbData: input.len().try_into()?,
        pbData: input.as_mut_ptr(),
    };
    let mut result = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptProtectData(
            &source,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut result,
        )?;
        let bytes = std::slice::from_raw_parts_mut(result.pbData, result.cbData as usize);
        let output = bytes.to_vec();
        sodiumoxide::utils::memzero(bytes);
        let _ = LocalFree(Some(HLOCAL(result.pbData.cast())));
        Ok(output)
    }
}
