use crate::error::{TraceVaultError, VaultResult};

/// Optional Windows DPAPI key wrapping (`CryptProtectData` / `CryptUnprotectData`).
/// SECURITY NOTE: DPAPI is NEVER a replacement for the master password or recovery key.
/// It is strictly optional OS-user-scoped wrapping for user-approved convenience or scheduled local unlock.
#[cfg(target_os = "windows")]
pub fn dpapi_protect(plaintext: &[u8], entropy: &[u8]) -> VaultResult<Vec<u8>> {
    use std::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: plaintext.len() as u32,
        pbData: plaintext.as_ptr() as *mut u8,
    };
    let entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: entropy.len() as u32,
        pbData: entropy.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };

    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            ptr::null(),
            &entropy_blob,
            ptr::null_mut(),
            ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };

    if ok == 0 || out_blob.pbData.is_null() {
        return Err(TraceVaultError::Crypto(
            "Windows DPAPI CryptProtectData failed".into(),
        ));
    }

    let result = unsafe {
        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let vec = slice.to_vec();
        LocalFree(out_blob.pbData as *mut _);
        vec
    };

    Ok(result)
}

#[cfg(target_os = "windows")]
pub fn dpapi_unprotect(ciphertext: &[u8], entropy: &[u8]) -> VaultResult<Vec<u8>> {
    use std::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: ciphertext.len() as u32,
        pbData: ciphertext.as_ptr() as *mut u8,
    };
    let entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: entropy.len() as u32,
        pbData: entropy.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };

    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            ptr::null_mut(),
            &entropy_blob,
            ptr::null_mut(),
            ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };

    if ok == 0 || out_blob.pbData.is_null() {
        return Err(TraceVaultError::Crypto(
            "Windows DPAPI CryptUnprotectData failed".into(),
        ));
    }

    let result = unsafe {
        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let vec = slice.to_vec();
        LocalFree(out_blob.pbData as *mut _);
        vec
    };

    Ok(result)
}

#[cfg(not(target_os = "windows"))]
pub fn dpapi_protect(_plaintext: &[u8], _entropy: &[u8]) -> VaultResult<Vec<u8>> {
    Err(TraceVaultError::Crypto(
        "Windows DPAPI is only supported on Windows".into(),
    ))
}

#[cfg(not(target_os = "windows"))]
pub fn dpapi_unprotect(_ciphertext: &[u8], _entropy: &[u8]) -> VaultResult<Vec<u8>> {
    Err(TraceVaultError::Crypto(
        "Windows DPAPI is only supported on Windows".into(),
    ))
}
