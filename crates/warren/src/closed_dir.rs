//! On Windows: a directory for administrators only.
//!
//! Anyone may create directories in C:\ProgramData, and who made one has a say in
//! it and in what is put there. What a new one gets from its parent isn't always
//! marked as such either, so its rights are set as a whole rather than edited.

use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
    SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, IsWellKnownSid,
    WinBuiltinAdministratorsSid, WinLocalSystemSid, DACL_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    SECURITY_ATTRIBUTES,
};
use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;

/// Owned by Administrators; they and SYSTEM may do everything, also with what is
/// inside; nothing comes from the parent.
const RIGHTS: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// Create the directory, or close the one that is there. One that isn't an
/// administrator's is replaced by an empty one.
pub fn make(dir: &Path) -> io::Result<()> {
    let path = wide(dir.as_os_str().encode_wide());
    let rights = rights()?;
    match std::fs::symlink_metadata(dir) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
        // Leads to a place of someone's choosing. (Junctions count too.)
        Ok(found) if found.file_type().is_symlink() => std::fs::remove_dir(dir)?,
        Ok(_) if owned_by_admins(&path)? => return close(&path, &rights),
        Ok(_) => {
            tracing::warn!(dir = %dir.display(), "someone else made this directory; starting afresh");
            std::fs::remove_dir_all(dir)?;
        }
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: rights.0,
        bInheritHandle: 0,
    };
    // SAFETY: a terminated string, and attributes that outlive the call. It fails
    // if someone was quicker, and then it isn't ours.
    check(unsafe { CreateDirectoryW(path.as_ptr(), &attributes) })
}

/// Frees what Windows allocated for us.
struct Descriptor(PSECURITY_DESCRIPTOR);

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: from a function that says to free it like this, and only here.
        unsafe { LocalFree(self.0) };
    }
}

fn rights() -> io::Result<Descriptor> {
    let text = wide(RIGHTS.encode_utf16());
    let mut rights = null_mut();
    // SAFETY: a terminated string and a place for a pointer; the size is optional.
    check(unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text.as_ptr(),
            SDDL_REVISION_1,
            &mut rights,
            null_mut(),
        )
    })?;
    Ok(Descriptor(rights))
}

fn close(path: &[u16], rights: &Descriptor) -> io::Result<()> {
    let (mut owner, mut list) = (null_mut(), null_mut());
    let (mut present, mut default) = (0, 0);
    // SAFETY: a valid descriptor and places for what is read from it. Owner and
    // list point into it, and it outlives them.
    let error = unsafe {
        check(GetSecurityDescriptorOwner(
            rights.0,
            &mut owner,
            &mut default,
        ))?;
        check(GetSecurityDescriptorDacl(
            rights.0,
            &mut present,
            &mut list,
            &mut default,
        ))?;
        SetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION
                | PROTECTED_DACL_SECURITY_INFORMATION,
            owner,
            null_mut(),
            list,
            null(),
        )
    };
    code(error)
}

fn owned_by_admins(path: &[u16]) -> io::Result<bool> {
    let (mut owner, mut descriptor) = (null_mut(), null_mut());
    // SAFETY: a terminated string and two places for pointers; the rest is optional.
    code(unsafe {
        GetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        )
    })?;
    let _descriptor = Descriptor(descriptor);
    Ok([WinBuiltinAdministratorsSid, WinLocalSystemSid]
        .into_iter()
        // SAFETY: the owner points into the descriptor, which is still there.
        .any(|kind| unsafe { IsWellKnownSid(owner, kind) } != 0))
}

fn wide(text: impl Iterator<Item = u16>) -> Vec<u16> {
    text.chain([0]).collect()
}

fn check(succeeded: i32) -> io::Result<()> {
    if succeeded == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn code(error: u32) -> io::Result<()> {
    if error != 0 {
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    Ok(())
}
