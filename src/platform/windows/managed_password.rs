use hbb_common::{anyhow::Context, bail, config::Config, sodiumoxide, ResultType};
use std::str;
use windows::Win32::{
    Foundation::{LocalFree, HLOCAL},
    Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    },
};
use winreg::{enums::*, RegKey, RegValue};

const ENROLLMENT_KEY: &str = r"SOFTWARE\remote.msk.sh\Enrollment";
const PASSWORD_VALUE: &str = "BootstrapPassword";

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
    if !accepted {
        bail!("Could not set the managed permanent password");
    }

    // The configuration API logs disk errors without returning them. Confirm the write before
    // signalling SERVICE_RUNNING to Windows Installer.
    let contents = std::fs::read_to_string(Config::file()).context("Read installed configuration")?;
    let persisted: hbb_common::toml::Value = contents
        .parse()
        .map_err(|_| hbb_common::anyhow::anyhow!("Invalid managed configuration"))?;
    let (storage, salt) = Config::get_local_permanent_password_storage_and_salt();
    let persisted_value = |key| persisted.get(key).and_then(hbb_common::toml::Value::as_str);
    if !Config::has_permanent_password()
        || persisted_value("password") != Some(storage.as_str())
        || persisted_value("salt") != Some(salt.as_str())
    {
        bail!("The managed permanent password was not persisted");
    }
    Ok(())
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
