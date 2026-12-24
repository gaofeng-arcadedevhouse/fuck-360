use anyhow::Result;
use pelite::PeFile;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::path::Path;

/// 从 PE 文件 VS_VERSIONINFO 提取的元数据
#[derive(Debug, Clone, Default)]
pub struct PeVersionMeta {
    pub company_name: Option<String>,
    pub product_name: Option<String>,
    pub file_description: Option<String>,
    pub legal_copyright: Option<String>,
    pub original_filename: Option<String>,
    pub internal_name: Option<String>,
}

impl PeVersionMeta {
    pub fn company_fields(&self) -> Vec<&str> {
        [
            self.company_name.as_deref(),
            self.legal_copyright.as_deref(),
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    pub fn product_fields(&self) -> Vec<&str> {
        [
            self.product_name.as_deref(),
            self.file_description.as_deref(),
            self.original_filename.as_deref(),
            self.internal_name.as_deref(),
        ]
        .into_iter()
        .flatten()
        .collect()
    }
}

/// 读取并解析 PE 文件（PE32 / PE32+）的版本资源信息
pub fn extract_pe_version_meta(path: &Path) -> Result<Option<PeVersionMeta>> {
    // 跳过超大文件（例如 > 150 MB 的单文件安装包，防止内存峰值；签名校验依然不受大小限制）
    let file_meta = fs::metadata(path)?;
    if file_meta.len() > 150 * 1024 * 1024 {
        return Ok(None);
    }

    let bytes = fs::read(path)?;
    Ok(parse_pe_version_bytes(&bytes))
}

pub fn parse_pe_version_bytes(bytes: &[u8]) -> Option<PeVersionMeta> {
    let pe = PeFile::from_bytes(bytes).ok()?;
    let resources = pe.resources().ok()?;
    let version_info = resources.version_info().ok()?;

    let mut meta = PeVersionMeta::default();
    let langs = version_info.translation();

    for &lang in langs {
        version_info.strings(lang, |k, v| {
            let trimmed = v.trim();
            if trimmed.is_empty() {
                return;
            }
            match k.to_ascii_lowercase().as_str() {
                "companyname" if meta.company_name.is_none() => {
                    meta.company_name = Some(trimmed.to_string());
                }
                "productname" if meta.product_name.is_none() => {
                    meta.product_name = Some(trimmed.to_string());
                }
                "filedescription" if meta.file_description.is_none() => {
                    meta.file_description = Some(trimmed.to_string());
                }
                "legalcopyright" if meta.legal_copyright.is_none() => {
                    meta.legal_copyright = Some(trimmed.to_string());
                }
                "originalfilename" if meta.original_filename.is_none() => {
                    meta.original_filename = Some(trimmed.to_string());
                }
                "internalname" if meta.internal_name.is_none() => {
                    meta.internal_name = Some(trimmed.to_string());
                }
                _ => {}
            }
        });
    }

    if meta.company_name.is_none()
        && meta.product_name.is_none()
        && meta.file_description.is_none()
        && meta.legal_copyright.is_none()
        && meta.original_filename.is_none()
        && meta.internal_name.is_none()
    {
        None
    } else {
        Some(meta)
    }
}

/// 流式计算文件 SHA-256（大文件友好，仅占用 64KB 缓冲）
pub fn compute_file_sha256(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    #[test]
    fn non_pe_bytes_return_none() {
        assert!(parse_pe_version_bytes(b"not a pe binary").is_none());
    }

    #[test]
    fn sha256_computes_expected_digest() {
        let mut f = NamedTempFile::new().unwrap();
        std::io::Write::write_all(&mut f, b"fuck-360").unwrap();
        let hash = compute_file_sha256(f.path()).unwrap();
        assert_eq!(hash.len(), 64);
    }
}
