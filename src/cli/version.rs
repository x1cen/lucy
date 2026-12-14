use anyhow::Result;

pub fn version_cmd() -> Result<()> {
    println!("Version:      v{}", env!("CARGO_PKG_VERSION"));
    println!("Git Commit:   {}", env!("LUCY_GIT_COMMIT"));
    println!("Rust Version: {}", env!("LUCY_RUSTC_VERSION"));
    println!("Target:       {}", env!("LUCY_TARGET"));
    Ok(())
}
