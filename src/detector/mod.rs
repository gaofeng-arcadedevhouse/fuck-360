pub mod pe_meta;
pub mod rules;
pub mod wintrust;

use crate::detector::pe_meta::{extract_pe_version_meta, PeVersionMeta};
use crate::detector::rules::RulesConfig;
use crate::detector::wintrust::{extract_authenticode_signature, SignatureInfo};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct DetectionResult {
    pub is_target: bool,
    pub reasons: Vec<String>,
    pub signature: Option<SignatureInfo>,
    pub pe_meta: Option<PeVersionMeta>,
}

/// 对任意二进制文件执行 L1 签名 + L2 PE 元数据 + L3 精确文件名与白名单检查
pub fn inspect_binary(path: &Path, rules: &RulesConfig) -> DetectionResult {
    let path_str = path.to_string_lossy();
    if rules.is_whitelisted_text(&path_str) {
        return DetectionResult {
            is_target: false,
            reasons: vec!["whitelisted_path".to_string()],
            signature: None,
            pe_meta: None,
        };
    }

    let signature = extract_authenticode_signature(path).ok().flatten();
    let pe_meta = extract_pe_version_meta(path).ok().flatten();

    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();

    evaluate_signals(file_name, signature, pe_meta, rules)
}

/// 纯函数信号评估（便于跨平台单元测试）
pub fn evaluate_signals(
    file_name: &str,
    signature: Option<SignatureInfo>,
    pe_meta: Option<PeVersionMeta>,
    rules: &RulesConfig,
) -> DetectionResult {
    if rules.is_whitelisted_text(file_name) {
        return DetectionResult {
            is_target: false,
            reasons: vec!["whitelisted_filename".to_string()],
            signature,
            pe_meta,
        };
    }

    let mut reasons = Vec::new();

    // L1: Authenticode 数字签名主体与证书指纹
    if let Some(sig) = &signature {
        let identity = sig.searchable_identity();
        if rules.is_whitelisted_text(&identity) {
            return DetectionResult {
                is_target: false,
                reasons: vec!["whitelisted_signer".to_string()],
                signature,
                pe_meta,
            };
        }
        if !sig.sha1_thumbprint.is_empty() && rules.matches_cert_sha1(&sig.sha1_thumbprint) {
            reasons.push(format!("cert_sha1:{}", sig.sha1_thumbprint));
        }
        if let Some(kw) = rules.matches_signature_subject(&identity) {
            reasons.push(format!("signature_subject:{kw}"));
        }
    }

    // L2: PE VersionInfo 元数据
    if let Some(meta) = &pe_meta {
        for field in meta.company_fields() {
            if let Some(kw) = rules.matches_pe_company(field) {
                reasons.push(format!("pe_company:{kw}"));
                break;
            }
        }
        for field in meta.product_fields() {
            if let Some(kw) = rules.matches_pe_product(field) {
                reasons.push(format!("pe_product:{kw}"));
                break;
            }
        }
    }

    // L3: 已知 360 精确可执行文件名（仅精确名，不含模糊 "360" 匹配）
    if !file_name.is_empty() && rules.matches_known_executable(file_name) {
        reasons.push(format!("known_executable:{file_name}"));
    }

    DetectionResult {
        is_target: !reasons.is_empty(),
        reasons,
        signature,
        pe_meta,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renamed_installer_with_qihu_signature_is_caught() {
        let rules = RulesConfig::load_default().unwrap();
        let sig = SignatureInfo {
            subject: "Beijing Qihu Technology Co., Ltd.".to_string(),
            organization: Some("Beijing Qihu Technology Co., Ltd.".to_string()),
            sha1_thumbprint: "11223344556677889900AABBCCDDEEFF00112233".to_string(),
            cert_der: vec![1, 2, 3],
        };
        let res = evaluate_signals("completely_random_name.exe", Some(sig), None, &rules);
        assert!(res.is_target);
        assert!(res.reasons[0].starts_with("signature_subject:"));
    }

    #[test]
    fn unsigned_binary_with_pe_meta_is_caught() {
        let rules = RulesConfig::load_default().unwrap();
        let meta = PeVersionMeta {
            company_name: Some("360.cn".to_string()),
            product_name: Some("360安全卫士安装程序".to_string()),
            ..Default::default()
        };
        let res = evaluate_signals("setup_tmp_9281.exe", None, Some(meta), &rules);
        assert!(res.is_target);
        assert!(res.reasons.len() >= 2);
    }

    #[test]
    fn insta360_and_normal_apps_are_not_blocked() {
        let rules = RulesConfig::load_default().unwrap();
        let res1 = evaluate_signals("Insta360Studio.exe", None, None, &rules);
        assert!(!res1.is_target);

        let res2 = evaluate_signals("chrome.exe", None, None, &rules);
        assert!(!res2.is_target);
    }
}
