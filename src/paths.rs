use std::env;
use std::path::{Path, PathBuf};

/// 应用运行期关键路径集合
#[derive(Debug, Clone)]
pub struct AppPaths {
    pub install_dir: PathBuf,
    pub install_exe: PathBuf,
    pub data_dir: PathBuf,
    pub logs_dir: PathBuf,
    pub quarantine_dir: PathBuf,
    pub rules_file: PathBuf,
    pub state_file: PathBuf,
    pub jsonl_log: PathBuf,
    pub text_log: PathBuf,
}

impl AppPaths {
    pub fn default_paths() -> Self {
        let program_files = env::var("ProgramFiles")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from(r"C:\Program Files"));
        let program_data = env::var("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|_| env::temp_dir().join("fuck-360-data"));

        Self::from_roots(
            program_files.join("fuck-360"),
            program_data.join("fuck-360"),
        )
    }

    pub fn from_roots(install_dir: PathBuf, data_dir: PathBuf) -> Self {
        let logs_dir = data_dir.join("logs");
        let quarantine_dir = data_dir.join("quarantine");
        let install_exe = install_dir.join("fuck-360.exe");
        let rules_file = data_dir.join("rules.toml");
        let state_file = data_dir.join("state.json");
        let jsonl_log = logs_dir.join("events.jsonl");
        let text_log = logs_dir.join("intercept.log");

        Self {
            install_dir,
            install_exe,
            data_dir,
            logs_dir,
            quarantine_dir,
            rules_file,
            state_file,
            jsonl_log,
            text_log,
        }
    }

    pub fn ensure_data_dirs(&self) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.data_dir)?;
        std::fs::create_dir_all(&self.logs_dir)?;
        std::fs::create_dir_all(&self.quarantine_dir)?;
        Ok(())
    }
}

/// 展开 Windows 风格的 %VAR% 环境变量（大小写不敏感匹配常见变量）
pub fn expand_env_path(template: &str) -> Option<PathBuf> {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;

    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('%') else {
            out.push('%');
            out.push_str(after);
            rest = "";
            break;
        };
        let var_name = &after[..end];
        let val = lookup_env_ci(var_name)?;
        out.push_str(&val);
        rest = &after[end + 1..];
    }
    out.push_str(rest);

    if out.is_empty() {
        None
    } else {
        Some(PathBuf::from(out))
    }
}

fn lookup_env_ci(name: &str) -> Option<String> {
    if let Ok(v) = env::var(name) {
        return Some(v);
    }
    let needle = name.to_ascii_lowercase();
    for (k, v) in env::vars() {
        if k.to_ascii_lowercase() == needle {
            return Some(v);
        }
    }
    None
}

/// 判断路径是否位于受保护的 Windows 核心系统目录内（仅用于加速白名单判断，不代表无条件放行驱动目录）
pub fn is_windows_core_binary(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    let sys_root = env::var("SystemRoot")
        .unwrap_or_else(|_| r"c:\windows".to_string())
        .to_ascii_lowercase();
    let system32 = format!(r"{}\system32\", sys_root);
    let syswow64 = format!(r"{}\syswow64\", sys_root);

    // 仅放行常见已知微软基础系统宿主，驱动子目录与异常目录仍需校验
    if !(lower.starts_with(&system32) || lower.starts_with(&syswow64)) {
        return false;
    }
    let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    matches!(
        file_name.to_ascii_lowercase().as_str(),
        "svchost.exe"
            | "conhost.exe"
            | "csrss.exe"
            | "smss.exe"
            | "lsass.exe"
            | "wininit.exe"
            | "winlogon.exe"
            | "services.exe"
            | "dwm.exe"
            | "searchindexer.exe"
            | "taskhostw.exe"
            | "runtimebroker.exe"
            | "dllhost.exe"
            | "werfault.exe"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expand_env_path_replaces_existing_variable() {
        env::set_var("F360_TEST_ROOT", "/tmp/demo");
        let expanded = expand_env_path("%f360_test_root%/360Safe").unwrap();
        assert_eq!(expanded, PathBuf::from("/tmp/demo/360Safe"));
    }

    #[test]
    fn expand_env_path_returns_none_for_missing_var() {
        assert!(expand_env_path("%F360_NON_EXISTENT_VAR_999%/abc").is_none());
    }
}
