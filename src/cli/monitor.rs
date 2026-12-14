use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};

/// Trusted system binary directories (immune to caller PATH hijacking under sudo/root).
const TRUSTED_BIN_DIRS: &[&str] = &["/usr/bin", "/usr/sbin", "/bin", "/sbin"];

/// Minimal terminal-rendering variables only; `HOME`, `SHELL`, `USER`, `PYTHONPATH`,
/// `PYTHONSTARTUP`, `LD_PRELOAD`, `LD_LIBRARY_PATH` are scrubbed so root-run `glances`
/// cannot load attacker-controlled config plugins.
const SAFE_ENV_KEYS: &[&str] = &["TERM", "COLORTERM", "COLUMNS", "LINES"];

pub fn monitor_cmd(connections: bool) -> Result<()> {
    let tool = if connections { "iftop" } else { "glances" };
    let Some(bin_path) = resolve_trusted_binary(tool) else {
        let hint = if connections {
            "apt install iftop"
        } else {
            "apt install glances"
        };
        bail!(
            "'{tool}' not found in trusted root-owned system paths ({TRUSTED_BIN_DIRS:?}). Install it with: {hint}"
        );
    };

    let mut cmd = Command::new(&bin_path);
    if !connections {
        cmd.args(["-C", "/dev/null", "--disable-plugin", "amps"]);
    }
    cmd.env_clear();
    for &key in SAFE_ENV_KEYS {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }
    cmd.env("HOME", "/nonexistent");
    cmd.env("SHELL", "/bin/sh");
    cmd.env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    cmd.env("LANG", "C.UTF-8");
    cmd.env("LC_ALL", "C.UTF-8");

    let status = cmd
        .status()
        .with_context(|| format!("failed to execute {}", bin_path.display()))?;
    if !status.success() {
        bail!("'{tool}' exited with status {status}");
    }
    Ok(())
}

fn resolve_trusted_binary(name: &str) -> Option<PathBuf> {
    for dir in TRUSTED_BIN_DIRS {
        let candidate = Path::new(dir).join(name);
        let Ok(meta) = std::fs::symlink_metadata(&candidate) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            // Require root ownership and not group/world writable.
            if meta.uid() != 0 || (meta.mode() & 0o022) != 0 {
                continue;
            }
        }
        return Some(candidate);
    }
    None
}
