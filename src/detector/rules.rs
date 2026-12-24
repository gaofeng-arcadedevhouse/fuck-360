use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

pub const DEFAULT_RULES_TOML: &str = include_str!("../../rules/default_360.toml");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RulesConfig {
    pub version: u32,
    #[serde(default)]
    pub signature_subjects: Vec<String>,
    #[serde(default)]
    pub cert_sha1_thumbprints: Vec<String>,
    #[serde(default)]
    pub pe_company_keywords: Vec<String>,
    #[serde(default)]
    pub pe_product_keywords: Vec<String>,
    #[serde(default)]
    pub ifeo_executables: Vec<String>,
    #[serde(default)]
    pub lock_directories: Vec<String>,
    #[serde(default)]
    pub service_names: Vec<String>,
    #[serde(default)]
    pub self_protection_drivers: Vec<String>,
    #[serde(default)]
    pub driver_files: Vec<String>,
    #[serde(default)]
    pub scheduled_task_keywords: Vec<String>,
    #[serde(default)]
    pub registry_keywords: Vec<String>,
    #[serde(default)]
    pub whitelist_keywords: Vec<String>,
}

impl RulesConfig {
    /// 解析内置默认规则
    pub fn load_default() -> Result<Self> {
        toml::from_str(DEFAULT_RULES_TOML).context("解析内置 default_360.toml 规则失败")
    }

    /// 优先加载磁盘上的自定义 rules.toml，不存在则回退到内置规则
    pub fn load_from_path_or_default(path: &Path) -> Result<Self> {
        if path.exists() {
            let content = fs::read_to_string(path)
                .with_context(|| format!("读取规则文件失败: {}", path.display()))?;
            toml::from_str(&content)
                .with_context(|| format!("解析规则文件失败: {}", path.display()))
        } else {
            Self::load_default()
        }
    }

    /// 如果目标路径不存在，则将内置默认规则释放到磁盘便于用户自定义
    pub fn materialize_if_missing(path: &Path) -> Result<()> {
        if !path.exists() {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(path, DEFAULT_RULES_TOML)?;
        }
        Ok(())
    }

    pub fn is_whitelisted_text(&self, text: &str) -> bool {
        let lower = text.to_ascii_lowercase();
        self.whitelist_keywords
            .iter()
            .any(|kw| !kw.is_empty() && lower.contains(&kw.to_ascii_lowercase()))
    }

    pub fn matches_signature_subject(&self, subject: &str) -> Option<String> {
        let lower = subject.to_ascii_lowercase();
        self.signature_subjects
            .iter()
            .find(|kw| !kw.is_empty() && lower.contains(&kw.to_ascii_lowercase()))
            .cloned()
    }

    pub fn matches_cert_sha1(&self, sha1: &str) -> bool {
        let norm = sha1.trim().to_ascii_uppercase();
        self.cert_sha1_thumbprints
            .iter()
            .any(|fp| fp.trim().to_ascii_uppercase() == norm)
    }

    pub fn matches_pe_company(&self, text: &str) -> Option<String> {
        let lower = text.to_ascii_lowercase();
        self.pe_company_keywords
            .iter()
            .find(|kw| !kw.is_empty() && lower.contains(&kw.to_ascii_lowercase()))
            .cloned()
    }

    pub fn matches_pe_product(&self, text: &str) -> Option<String> {
        let lower = text.to_ascii_lowercase();
        self.pe_product_keywords
            .iter()
            .find(|kw| !kw.is_empty() && lower.contains(&kw.to_ascii_lowercase()))
            .cloned()
    }

    pub fn matches_known_executable(&self, file_name: &str) -> bool {
        let lower = file_name.to_ascii_lowercase();
        self.ifeo_executables
            .iter()
            .any(|exe| exe.to_ascii_lowercase() == lower)
    }

    pub fn matches_service_name(&self, service_name: &str) -> bool {
        let lower = service_name.to_ascii_lowercase();
        if self.is_whitelisted_text(&lower) {
            return false;
        }
        self.service_names
            .iter()
            .any(|s| s.to_ascii_lowercase() == lower)
    }

    pub fn is_self_protection_driver(&self, service_name: &str) -> bool {
        let lower = service_name.to_ascii_lowercase();
        self.self_protection_drivers
            .iter()
            .any(|s| s.to_ascii_lowercase() == lower)
    }

    pub fn matches_registry_text(&self, text: &str) -> Option<String> {
        if self.is_whitelisted_text(text) {
            return None;
        }
        let lower = text.to_ascii_lowercase();
        self.registry_keywords
            .iter()
            .find(|kw| !kw.is_empty() && lower.contains(&kw.to_ascii_lowercase()))
            .cloned()
    }

    pub fn matches_task_name(&self, text: &str) -> Option<String> {
        if self.is_whitelisted_text(text) {
            return None;
        }
        let lower = text.to_ascii_lowercase();
        self.scheduled_task_keywords
            .iter()
            .find(|kw| !kw.is_empty() && lower.contains(&kw.to_ascii_lowercase()))
            .cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_rules_parse_and_match_correctly() {
        let rules = RulesConfig::load_default().unwrap();
        assert_eq!(rules.version, 1);
        assert!(rules
            .matches_signature_subject("Beijing Qihu Technology Co., Ltd.")
            .is_some());
        assert!(rules.matches_pe_product("360安全浏览器").is_some());
        assert!(rules.matches_known_executable("360safe.exe"));
        assert!(rules.is_self_protection_driver("360SelfProtection"));
    }

    #[test]
    fn whitelist_prevents_false_positives() {
        let rules = RulesConfig::load_default().unwrap();
        assert!(rules.is_whitelisted_text(r"C:\Program Files\Insta360 Studio\Insta360.exe"));
        assert!(rules.is_whitelisted_text("Xbox360Controller"));
        assert!(rules
            .matches_registry_text("Insta360 Studio 2026")
            .is_none());
    }
}
