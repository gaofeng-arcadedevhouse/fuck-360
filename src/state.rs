use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

/// 持久化记录本工具写入的系统项，保证 uninstall 精确回滚
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ShieldState {
    /// 由本工具添加到本机 Disallowed 证书库的 SHA-1 指纹（大写十六进制）
    pub blocked_cert_sha1: BTreeSet<String>,
    /// 由本工具写入 IFEO Debugger 的可执行文件名
    pub ifeo_targets: BTreeSet<String>,
    /// 由本工具创建占位并加 ACL 锁的路径
    pub locked_paths: BTreeSet<String>,
    /// 是否正处于安全模式一键清理接力流程中
    pub pending_safeboot_purge: bool,
    /// 安全模式清理前是否暂停了 BitLocker 保护
    pub bitlocker_suspended: bool,
    /// 清理完成后是否自动重新部署永久防线
    pub shield_after_purge: bool,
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
        assert!(loaded.blocked_cert_sha1.contains("AABBCC"));
        assert!(loaded.ifeo_targets.contains("360Safe.exe"));
        assert!(loaded.pending_safeboot_purge);
    }
}
