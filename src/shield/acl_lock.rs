use crate::paths::expand_env_path;
use crate::state::ShieldState;
use anyhow::Result;
use std::fs;
use std::path::Path;

/// 针对经典 360 默认安装目录创建空占位目录并附加 NTFS 拒绝写入 ACL。
/// 安全守则：若目录已存在且非空，则跳过（避免覆盖已有数据，需先运行 purge）。
pub fn lock_directories(templates: &[String], state: &mut ShieldState) -> Result<(usize, usize)> {
    let mut locked = 0usize;
    let mut skipped_non_empty = 0usize;

    for tmpl in templates {
        let Some(path) = expand_env_path(tmpl) else {
            continue;
        };
        let path_str = path.to_string_lossy().to_string();

        if path.exists() {
            if !is_dir_empty(&path) && !state.locked_paths.contains(&path_str) {
                skipped_non_empty += 1;
                continue;
            }
        } else if fs::create_dir_all(&path).is_err() {
            continue;
        }

        if apply_deny_write_acl(&path).is_ok() {
            state.locked_paths.insert(path_str);
            locked += 1;
        }
    }

    Ok((locked, skipped_non_empty))
}

/// 卸载时解除本工具锁定的目录 ACL 并删除空占位目录
pub fn unlock_all_directories(state: &mut ShieldState) -> Result<usize> {
    let paths: Vec<String> = state.locked_paths.iter().cloned().collect();
    let mut unlocked = 0usize;

    for p in paths {
        let path = Path::new(&p);
        if path.exists() {
            let _ = restore_inherited_acl(path);
            if is_dir_empty(path) {
                let _ = fs::remove_dir(path);
            }
            unlocked += 1;
        }
        state.locked_paths.remove(&p);
    }

    Ok(unlocked)
}

fn is_dir_empty(path: &Path) -> bool {
    let Ok(mut rd) = fs::read_dir(path) else {
        return false;
    };
    rd.next().is_none()
}

#[cfg(windows)]
fn apply_deny_write_acl(path: &Path) -> Result<()> {
    use anyhow::anyhow;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Authorization::{
        SetEntriesInAclW, SetNamedSecurityInfoW, DENY_ACCESS, EXPLICIT_ACCESS_W, SE_FILE_OBJECT,
        TRUSTEE_IS_SID, TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W,
    };
    use windows::Win32::Security::{
        AllocateAndInitializeSid, FreeSid, ACL, DACL_SECURITY_INFORMATION, PSID,
        SID_IDENTIFIER_AUTHORITY, SUB_CONTAINERS_AND_OBJECTS_INHERIT,
    };
    use windows::Win32::Storage::FileSystem::{
        DELETE, FILE_APPEND_DATA, FILE_DELETE_CHILD, FILE_GENERIC_WRITE, FILE_WRITE_ATTRIBUTES,
        FILE_WRITE_DATA, FILE_WRITE_EA,
    };

    let mut path_wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    // Everyone SID: S-1-1-0 (SECURITY_WORLD_SID_AUTHORITY = {0,0,0,0,0,1})
    let world_auth = SID_IDENTIFIER_AUTHORITY {
        Value: [0, 0, 0, 0, 0, 1],
    };
    let mut everyone_sid = PSID::default();
    unsafe {
        AllocateAndInitializeSid(&world_auth, 1, 0, 0, 0, 0, 0, 0, 0, 0, &mut everyone_sid)
            .map_err(|e| anyhow!("初始化 Everyone SID 失败: {e}"))?;
    }

    let deny_mask = FILE_GENERIC_WRITE.0
        | FILE_WRITE_DATA.0
        | FILE_APPEND_DATA.0
        | FILE_WRITE_ATTRIBUTES.0
        | FILE_WRITE_EA.0
        | FILE_DELETE_CHILD.0
        | DELETE.0;

    let ea = EXPLICIT_ACCESS_W {
        grfAccessPermissions: deny_mask,
        grfAccessMode: DENY_ACCESS,
        grfInheritance: SUB_CONTAINERS_AND_OBJECTS_INHERIT,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: std::ptr::null_mut(),
            MultipleTrusteeOperation: Default::default(),
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
            ptstrName: PWSTR(everyone_sid.0 as *mut u16),
        },
    };

    let mut new_dacl: *mut ACL = std::ptr::null_mut();
    let acl_status = unsafe { SetEntriesInAclW(Some(&[ea]), None, &mut new_dacl) };
    if acl_status.is_err() {
        unsafe {
            FreeSid(everyone_sid);
        }
        return Err(anyhow!("构建拒绝写入 ACL 失败: {:?}", acl_status));
    }

    let set_status = unsafe {
        SetNamedSecurityInfoW(
            PWSTR(path_wide.as_mut_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(new_dacl),
            None,
        )
    };

    unsafe {
        if !new_dacl.is_null() {
            let _ = LocalFree(HLOCAL(new_dacl as *mut _));
        }
        FreeSid(everyone_sid);
    }

    if set_status.is_err() {
        return Err(anyhow!("应用目录 ACL 锁失败: {:?}", set_status));
    }
    Ok(())
}

#[cfg(windows)]
fn restore_inherited_acl(path: &Path) -> Result<()> {
    use anyhow::anyhow;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PWSTR;
    use windows::Win32::Security::Authorization::{SetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, UNPROTECTED_DACL_SECURITY_INFORMATION,
    };

    let mut path_wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    // 传入空 DACL + UNPROTECTED_DACL_SECURITY_INFORMATION，恢复父目录默认继承权限
    let empty_acl = ACL::default();
    let status = unsafe {
        SetNamedSecurityInfoW(
            PWSTR(path_wide.as_mut_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(&empty_acl),
            None,
        )
    };

    if status.is_err() {
        return Err(anyhow!("恢复目录继承 ACL 失败: {:?}", status));
    }
    Ok(())
}

#[cfg(not(windows))]
fn apply_deny_write_acl(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(not(windows))]
fn restore_inherited_acl(_path: &Path) -> Result<()> {
    Ok(())
}
