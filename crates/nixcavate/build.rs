//! Records what the binary is built from, for `nixcavate --version`: the commit, its date and
//! the target. Without git (a source archive) the commit is `unknown`.

use std::path::Path;
use std::process::Command;

fn main() {
    let git = |args: &[&str]| {
        Command::new("git")
            .args(args)
            .output()
            .ok()
            .filter(|out| out.status.success())
            .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
    };
    let commit = git(&["rev-parse", "--short=12", "HEAD"]).filter(|c| !c.is_empty());
    // Changed tracked files: the binary is then not what the commit alone would build.
    let modified = git(&["status", "--porcelain", "--untracked-files=no"]).is_some_and(|s| !s.is_empty());
    let commit = match commit {
        Some(commit) if modified => format!("{commit}-modified"),
        Some(commit) => commit,
        None => "unknown".to_string(),
    };
    let date =
        git(&["show", "-s", "--format=%cs", "HEAD"]).filter(|d| !d.is_empty()).unwrap_or_else(|| "unknown".into());
    println!("cargo:rustc-env=NIXCAVATE_COMMIT={commit}");
    println!("cargo:rustc-env=NIXCAVATE_COMMIT_DATE={date}");
    println!("cargo:rustc-env=NIXCAVATE_TARGET={}", std::env::var("TARGET").unwrap_or_else(|_| "unknown".into()));
    println!("cargo:rerun-if-changed=build.rs");
    for file in ["../../.git/HEAD", "../../.git/index"] {
        if Path::new(file).exists() {
            println!("cargo:rerun-if-changed={file}");
        }
    }
}
