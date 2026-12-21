//! Small operating-system boundary for randomness, console input, and private files.
//! The mail logic stays in Rust; only the operating system primitives vary by target.

#[cfg(unix)]
use std::fs::Permissions;
use std::{
    fs::{self, OpenOptions},
    io,
};

pub trait OpenOptionsMode {
    fn mode(&mut self, mode: u32) -> &mut Self;
}
#[cfg(unix)]
impl OpenOptionsMode for OpenOptions {
    fn mode(&mut self, mode: u32) -> &mut Self {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptionsExt::mode(self, mode);
        self
    }
}
#[cfg(not(unix))]
impl OpenOptionsMode for OpenOptions {
    fn mode(&mut self, _mode: u32) -> &mut Self {
        self
    }
}

#[cfg(all(unix, test))]
pub trait PermissionsMode {
    fn mode(&self) -> u32;
}
#[cfg(all(unix, test))]
impl PermissionsMode for Permissions {
    fn mode(&self) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        PermissionsExt::mode(self)
    }
}
pub fn set_private_dir(path: &std::path::Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    {
        let _ = fs::metadata(path)?;
    }
    Ok(())
}

pub fn check_private_file(path: &std::path::Path, label: &'static str) -> io::Result<()> {
    let metadata = fs::metadata(path)?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if PermissionsExt::mode(&metadata.permissions()) & 0o077 != 0 {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, label));
        }
    }
    // On Windows, files inherit the ACL of their parent directory. The default data folder is
    // placed below the current user's profile; ACL inspection is not duplicated here.
    #[cfg(not(unix))]
    let _ = label;
    Ok(())
}

pub fn fill_random(out: &mut [u8]) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Read;
        fs::File::open("/dev/urandom")?.read_exact(out)
    }
    #[cfg(windows)]
    {
        if out.is_empty() {
            return Ok(());
        }
        if out.len() > u32::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "random request too large",
            ));
        }
        #[link(name = "bcrypt")]
        unsafe extern "system" {
            fn BCryptGenRandom(
                algorithm: *mut core::ffi::c_void,
                buffer: *mut u8,
                length: u32,
                flags: u32,
            ) -> i32;
        }
        let status = unsafe {
            BCryptGenRandom(
                core::ptr::null_mut(),
                out.as_mut_ptr(),
                out.len() as u32,
                0x0000_0002,
            )
        };
        if status == 0 {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "BCryptGenRandom failed: {status}"
            )))
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = out;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "OS random source is unavailable on this target",
        ))
    }
}

pub fn set_terminal_echo(enabled: bool) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::{io::IsTerminal, process::Command};
        if !io::stdin().is_terminal() {
            return Ok(());
        }
        let arg = if enabled { "echo" } else { "-echo" };
        let status = Command::new("stty").arg(arg).status()?;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::other("could not change terminal echo"))
        }
    }
    #[cfg(windows)]
    {
        use std::io::IsTerminal;
        if !io::stdin().is_terminal() {
            return Ok(());
        }
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetStdHandle(which: u32) -> *mut core::ffi::c_void;
            fn GetConsoleMode(handle: *mut core::ffi::c_void, mode: *mut u32) -> i32;
            fn SetConsoleMode(handle: *mut core::ffi::c_void, mode: u32) -> i32;
        }
        const STD_INPUT_HANDLE: u32 = (-10i32) as u32;
        const ENABLE_ECHO_INPUT: u32 = 0x0004;
        let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
        let mut mode = 0;
        if handle.is_null() || unsafe { GetConsoleMode(handle, &mut mode) } == 0 {
            return Err(io::Error::other("could not read console mode"));
        }
        if enabled {
            mode |= ENABLE_ECHO_INPUT;
        } else {
            mode &= !ENABLE_ECHO_INPUT;
        }
        if unsafe { SetConsoleMode(handle, mode) } == 0 {
            Err(io::Error::other("could not change console echo"))
        } else {
            Ok(())
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = enabled;
        Ok(())
    }
}
