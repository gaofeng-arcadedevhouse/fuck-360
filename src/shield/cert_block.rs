use crate::detector::wintrust::extract_authenticode_signature;
use crate::state::ShieldState;
use anyhow::Result;
use std::path::Path;

/// 从指定 PE 文件提取 Authenticode 叶子签名证书，并将其写入本机 Disallowed 证书库
pub fn block_cert_from_pe(pe_path: &Path, state: &mut ShieldState) -> Result<Option<String>> {
    let Some(sig) = extract_authenticode_signature(pe_path)? else {
        return Ok(None);
    };
    if sig.cert_der.is_empty() || sig.sha1_thumbprint.is_empty() {
        return Ok(None);
    }
    block_cert_der(&sig.cert_der, &sig.sha1_thumbprint, state)?;
    Ok(Some(sig.sha1_thumbprint))
}

#[cfg(windows)]
pub fn block_cert_der(cert_der: &[u8], sha1: &str, state: &mut ShieldState) -> Result<()> {
    use anyhow::anyhow;
    use std::ffi::c_void;
    use windows::Win32::Security::Cryptography::{
        CertAddEncodedCertificateToStore, CertCloseStore, CertOpenStore, CERT_OPEN_STORE_FLAGS,
        CERT_STORE_ADD_REPLACE_EXISTING, CERT_STORE_OPEN_EXISTING_FLAG, CERT_STORE_PROV_SYSTEM_W,
        CERT_SYSTEM_STORE_LOCAL_MACHINE, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };

    if cert_der.is_empty() {
        return Ok(());
    }

    let store_name: Vec<u16> = "Disallowed"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let store = unsafe {
        CertOpenStore(
            CERT_STORE_PROV_SYSTEM_W,
            windows::Win32::Security::Cryptography::CERT_QUERY_ENCODING_TYPE(0),
            None,
            CERT_OPEN_STORE_FLAGS(
                CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_OPEN_EXISTING_FLAG.0,
            ),
            Some(store_name.as_ptr() as *const c_void),
        )
    }
    .map_err(|e| anyhow!("打开本机 Disallowed 证书存储区失败: {e}"))?;

    let add_res = unsafe {
        CertAddEncodedCertificateToStore(
            store,
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            cert_der,
            CERT_STORE_ADD_REPLACE_EXISTING,
            None,
        )
    };

    unsafe {
        let _ = CertCloseStore(store, 0);
    }

    add_res.map_err(|e| anyhow!("向 Disallowed 证书存储区写入证书失败: {e}"))?;
    state.blocked_cert_sha1.insert(sha1.to_ascii_uppercase());
    Ok(())
}

#[cfg(not(windows))]
pub fn block_cert_der(_cert_der: &[u8], sha1: &str, state: &mut ShieldState) -> Result<()> {
    state.blocked_cert_sha1.insert(sha1.to_ascii_uppercase());
    Ok(())
}

/// 仅移出由本工具记录在 state 中的 Disallowed 证书，绝不动用户/系统已有项
#[cfg(windows)]
pub fn unblock_all_managed_certs(state: &mut ShieldState) -> Result<usize> {
    use anyhow::anyhow;
    use std::ffi::c_void;
    use windows::Win32::Security::Cryptography::{
        CertCloseStore, CertDeleteCertificateFromStore, CertFindCertificateInStore, CertOpenStore,
        CERT_FIND_SHA1_HASH, CERT_OPEN_STORE_FLAGS, CERT_STORE_OPEN_EXISTING_FLAG,
        CERT_STORE_PROV_SYSTEM_W, CERT_SYSTEM_STORE_LOCAL_MACHINE, CRYPT_INTEGER_BLOB,
        PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };

    if state.blocked_cert_sha1.is_empty() {
        return Ok(0);
    }

    let store_name: Vec<u16> = "Disallowed"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let store = unsafe {
        CertOpenStore(
            CERT_STORE_PROV_SYSTEM_W,
            windows::Win32::Security::Cryptography::CERT_QUERY_ENCODING_TYPE(0),
            None,
            CERT_OPEN_STORE_FLAGS(
                CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_OPEN_EXISTING_FLAG.0,
            ),
            Some(store_name.as_ptr() as *const c_void),
        )
    }
    .map_err(|e| anyhow!("打开本机 Disallowed 证书存储区失败: {e}"))?;

    let mut removed = 0usize;
    let fingerprints: Vec<String> = state.blocked_cert_sha1.iter().cloned().collect();
    for fp in fingerprints {
        let Ok(mut raw) = hex::decode(&fp) else {
            continue;
        };
        let blob = CRYPT_INTEGER_BLOB {
            cbData: raw.len() as u32,
            pbData: raw.as_mut_ptr(),
        };
        unsafe {
            let ctx = CertFindCertificateInStore(
                store,
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                0,
                CERT_FIND_SHA1_HASH,
                Some(&blob as *const CRYPT_INTEGER_BLOB as *const c_void),
                None,
            );
            if !ctx.is_null() {
                // CertDeleteCertificateFromStore 会自动释放 ctx
                if CertDeleteCertificateFromStore(ctx).is_ok() {
                    removed += 1;
                }
            }
        }
        state.blocked_cert_sha1.remove(&fp);
    }

    unsafe {
        let _ = CertCloseStore(store, 0);
    }
    Ok(removed)
}

#[cfg(not(windows))]
pub fn unblock_all_managed_certs(state: &mut ShieldState) -> Result<usize> {
    let n = state.blocked_cert_sha1.len();
    state.blocked_cert_sha1.clear();
    Ok(n)
}

#[cfg(windows)]
pub fn count_active_blocked_certs(state: &ShieldState) -> usize {
    use std::ffi::c_void;
    use windows::Win32::Security::Cryptography::{
        CertCloseStore, CertFindCertificateInStore, CertFreeCertificateContext, CertOpenStore,
        CERT_FIND_SHA1_HASH, CERT_OPEN_STORE_FLAGS, CERT_STORE_OPEN_EXISTING_FLAG,
        CERT_STORE_PROV_SYSTEM_W, CERT_SYSTEM_STORE_LOCAL_MACHINE, CRYPT_INTEGER_BLOB,
        PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };

    if state.blocked_cert_sha1.is_empty() {
        return 0;
    }

    let store_name: Vec<u16> = "Disallowed"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let Ok(store) = (unsafe {
        CertOpenStore(
            CERT_STORE_PROV_SYSTEM_W,
            windows::Win32::Security::Cryptography::CERT_QUERY_ENCODING_TYPE(0),
            None,
            CERT_OPEN_STORE_FLAGS(
                CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_OPEN_EXISTING_FLAG.0,
            ),
            Some(store_name.as_ptr() as *const c_void),
        )
    }) else {
        return 0;
    };

    let mut active = 0usize;
    for fp in &state.blocked_cert_sha1 {
        let Ok(mut raw) = hex::decode(fp) else {
            continue;
        };
        let blob = CRYPT_INTEGER_BLOB {
            cbData: raw.len() as u32,
            pbData: raw.as_mut_ptr(),
        };
        unsafe {
            let ctx = CertFindCertificateInStore(
                store,
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                0,
                CERT_FIND_SHA1_HASH,
                Some(&blob as *const CRYPT_INTEGER_BLOB as *const c_void),
                None,
            );
            if !ctx.is_null() {
                active += 1;
                let _ = CertFreeCertificateContext(Some(ctx));
            }
        }
    }

    unsafe {
        let _ = CertCloseStore(store, 0);
    }
    active
}

#[cfg(not(windows))]
pub fn count_active_blocked_certs(state: &ShieldState) -> usize {
    state.blocked_cert_sha1.len()
}
