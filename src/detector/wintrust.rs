use anyhow::Result;
use std::path::Path;

/// 从 PE Authenticode 内嵌签名提取的叶子签名证书信息
#[derive(Debug, Clone)]
pub struct SignatureInfo {
    pub subject: String,
    pub organization: Option<String>,
    pub sha1_thumbprint: String,
    pub cert_der: Vec<u8>,
}

impl SignatureInfo {
    pub fn searchable_identity(&self) -> String {
        match &self.organization {
            Some(org) if !org.is_empty() => format!("{} ({})", self.subject, org),
            _ => self.subject.clone(),
        }
    }
}

#[cfg(windows)]
pub fn extract_authenticode_signature(path: &Path) -> Result<Option<SignatureInfo>> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Security::Cryptography::{
        CertCloseStore, CryptMsgClose, CryptQueryObject,
        CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, CERT_QUERY_FORMAT_FLAG_BINARY,
        CERT_QUERY_OBJECT_FILE, HCERTSTORE,
    };

    let wide_path: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut cert_store = HCERTSTORE::default();
    let mut crypt_msg: *mut c_void = std::ptr::null_mut();

    let query_ok = unsafe {
        CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            wide_path.as_ptr() as *const c_void,
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            None,
            None,
            None,
            Some(&mut cert_store),
            Some(&mut crypt_msg),
            None,
        )
    };

    if query_ok.is_err() || cert_store.is_invalid() || crypt_msg.is_null() {
        return Ok(None);
    }

    let result = unsafe { extract_signer_from_msg(cert_store, crypt_msg) };

    unsafe {
        let _ = CryptMsgClose(Some(crypt_msg as *const c_void));
        let _ = CertCloseStore(cert_store, 0);
    }

    result
}

#[cfg(windows)]
unsafe fn extract_signer_from_msg(
    cert_store: windows::Win32::Security::Cryptography::HCERTSTORE,
    crypt_msg: *mut std::ffi::c_void,
) -> Result<Option<SignatureInfo>> {
    use std::ffi::c_void;
    use windows::Win32::Security::Cryptography::{
        szOID_ORGANIZATION_NAME, CertFindCertificateInStore, CertFreeCertificateContext,
        CertGetCertificateContextProperty, CryptMsgGetParam, CERT_CONTEXT, CERT_FIND_SUBJECT_CERT,
        CERT_INFO, CERT_NAME_ATTR_TYPE, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_SHA1_HASH_PROP_ID,
        CMSG_SIGNER_INFO, CMSG_SIGNER_INFO_PARAM, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };

    let mut signer_size = 0u32;
    if CryptMsgGetParam(
        crypt_msg as *const c_void,
        CMSG_SIGNER_INFO_PARAM,
        0,
        None,
        &mut signer_size,
    )
    .is_err()
        || signer_size == 0
    {
        return Ok(None);
    }

    let mut signer_buf = vec![0u8; signer_size as usize];
    if CryptMsgGetParam(
        crypt_msg as *const c_void,
        CMSG_SIGNER_INFO_PARAM,
        0,
        Some(signer_buf.as_mut_ptr() as *mut c_void),
        &mut signer_size,
    )
    .is_err()
    {
        return Ok(None);
    }

    let signer_info = &*(signer_buf.as_ptr() as *const CMSG_SIGNER_INFO);
    let mut cert_info: CERT_INFO = std::mem::zeroed();
    cert_info.Issuer = signer_info.Issuer;
    cert_info.SerialNumber = signer_info.SerialNumber;

    let cert_ctx: *const CERT_CONTEXT = CertFindCertificateInStore(
        cert_store,
        X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
        0,
        CERT_FIND_SUBJECT_CERT,
        Some(&cert_info as *const CERT_INFO as *const c_void),
        None,
    );

    if cert_ctx.is_null() {
        return Ok(None);
    }

    let subject = read_cert_name(cert_ctx, CERT_NAME_SIMPLE_DISPLAY_TYPE, None).unwrap_or_default();
    let organization = read_cert_name(
        cert_ctx,
        CERT_NAME_ATTR_TYPE,
        Some(szOID_ORGANIZATION_NAME.as_ptr() as *const c_void),
    );

    let mut sha1_buf = [0u8; 20];
    let mut sha1_len = sha1_buf.len() as u32;
    let sha1_thumbprint = if CertGetCertificateContextProperty(
        cert_ctx,
        CERT_SHA1_HASH_PROP_ID,
        Some(sha1_buf.as_mut_ptr() as *mut c_void),
        &mut sha1_len,
    )
    .is_ok()
    {
        hex::encode_upper(&sha1_buf[..sha1_len as usize])
    } else {
        String::new()
    };

    let cert_der = if !(*cert_ctx).pbCertEncoded.is_null() && (*cert_ctx).cbCertEncoded > 0 {
        std::slice::from_raw_parts(
            (*cert_ctx).pbCertEncoded,
            (*cert_ctx).cbCertEncoded as usize,
        )
        .to_vec()
    } else {
        Vec::new()
    };

    let _ = CertFreeCertificateContext(Some(cert_ctx));

    Ok(Some(SignatureInfo {
        subject,
        organization,
        sha1_thumbprint,
        cert_der,
    }))
}

#[cfg(windows)]
unsafe fn read_cert_name(
    cert_ctx: *const windows::Win32::Security::Cryptography::CERT_CONTEXT,
    name_type: u32,
    type_para: Option<*const std::ffi::c_void>,
) -> Option<String> {
    use windows::Win32::Security::Cryptography::CertGetNameStringW;

    let len = CertGetNameStringW(cert_ctx, name_type, 0, type_para, None);
    if len <= 1 {
        return None;
    }
    let mut buf = vec![0u16; len as usize];
    let written = CertGetNameStringW(cert_ctx, name_type, 0, type_para, Some(&mut buf));
    if written <= 1 {
        return None;
    }
    let s = String::from_utf16_lossy(&buf[..(written as usize - 1)]);
    if s.trim().is_empty() {
        None
    } else {
        Some(s)
    }
}

#[cfg(not(windows))]
pub fn extract_authenticode_signature(_path: &Path) -> Result<Option<SignatureInfo>> {
    Ok(None)
}
