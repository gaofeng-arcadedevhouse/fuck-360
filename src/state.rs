use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

fn default_auto_update() -> bool {
    true
}

/// 持久化记录本工具写入的系统项与运行偏好，保证 uninstall 精确回滚
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShieldState {
    /// 是否默认开启自动检查并静默更新（默认开启，可在设置页或 CLI 关闭）
    #[serde(default = "default_auto_update")]
    pub auto_update_enabled: bool,
    /// 由本工具添加到本机 Disallowed 证书库的 SHA-1 指纹（大写十六进制）
    #[serde(default)]
    pub blocked_cert_sha1: BTreeSet<String>,
    /// 由本工具写入 IFEO Debugger 的可执行文件名
    #[serde(default)]
    pub ifeo_targets: BTreeSet<String>,
    /// 由本工具创建占位并加 ACL 锁的路径
    #[serde(default)]
    pub locked_paths: BTreeSet<String>,
    /// 是否正处于安全模式一键清理接力流程中
    #[serde(default)]
    pub pending_safeboot_purge: bool,
    /// 安全模式清理前是否暂停了 BitLocker 保护
    #[serde(default)]
    pub bitlocker_suspended: bool,
    /// 清理完成后是否自动重新部署永久防线
    #[serde(default)]
    pub shield_after_purge: bool,
}

impl Default for ShieldState {
    fn default() -> Self {
        Self {
            auto_update_enabled: true,
            blocked_cert_sha1: BTreeSet::new(),
            ifeo_targets: BTreeSet::new(),
            locked_paths: BTreeSet::new(),
            pending_safeboot_purge: false,
            bitlocker_suspended: false,
            shield_after_purge: false,
        }
    }
}

impl ShieldState {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)
            .with_context(|| format!("读取状态文件失败: {}", path.display()))?;
        let state = serde_json::from_str(&raw)
            .with_context(|| format!("解析状态文件失败: {}", path.display()))?;
        Ok(state)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let body = serde_json::to_string_pretty(self)?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, body)?;
        fs::rename(&tmp, path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn state_roundtrip_works() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("state.json");

        let mut st = ShieldState::default();
        st.blocked_cert_sha1.insert("AABBCC".to_string());
        st.ifeo_targets.insert("360Safe.exe".to_string());
        st.pending_safeboot_purge = true;
        st.save(&path).unwrap();

        let loaded = ShieldState::load(&path).unwrap();
        assert!(loaded.auto_update_enabled);
        assert!(loaded.blocked_cert_sha1.contains("AABBCC"));
        assert!(loaded.ifeo_targets.contains("360Safe.exe"));
        assert!(loaded.pending_safeboot_purge);
    }

    #[test]
    fn legacy_state_defaults_auto_update_to_true() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("legacy.json");
        fs::write(&path, r#"{"blocked_cert_sha1":[],"ifeo_targets":[]}"#).unwrap();
        let loaded = ShieldState::load(&path).unwrap();
        assert!(loaded.auto_update_enabled);
    }
}
