//! Fixed hosted-only test for startup recovery after the entire apply service dies.
#[cfg(target_os = "linux")]
#[path = "service_restart_lab/linux.rs"]
mod linux;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(target_os = "linux")]
    {
        linux::main().map_err(Into::into)
    }
    #[cfg(not(target_os = "linux"))]
    Err(std::io::Error::other("requires Linux").into())
}
