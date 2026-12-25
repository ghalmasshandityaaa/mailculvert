//! Embeds the built dashboard. Without one the crate still builds, and serves a page that says so.

use std::{
    env, fs, io,
    path::{Path, PathBuf},
};

/// Sonner puts its style sheet into the page with a script. The policy allows exactly that text.
const SONNER: &str = "`[data-sonner-toaster]";

fn main() -> io::Result<()> {
    println!("cargo::rustc-check-cfg=cfg(dashboard)");
    println!("cargo::rerun-if-changed=build.rs");
    let dist = Path::new("../../web/dist");
    println!("cargo::rerun-if-changed={}", dist.display());
    let out = PathBuf::from(env::var_os("OUT_DIR").ok_or(io::ErrorKind::NotFound)?);
    let mut style = None;
    if dist.join("index.html").is_file() {
        println!("cargo::rustc-cfg=dashboard");
        embed(dist, &out)?;
        for file in fs::read_dir(dist.join("assets"))? {
            let path = file?.path();
            if style.is_none() && path.extension().is_some_and(|end| end == "js") {
                style = inserted_style(&fs::read_to_string(path)?);
            }
        }
    }
    fs::write(out.join("inserted.css"), style.unwrap_or_default())
}

/// Like `memory_serve::load_directory`, which prints a warning for every file.
fn embed(dist: &Path, out: &Path) -> io::Result<()> {
    let dist = dist.canonicalize()?;
    let is_release = env::var("PROFILE").is_ok_and(|profile| profile == "release");
    let assets =
        memory_serve::assets_to_code(&dist.to_string_lossy(), &dist, out, is_release, |_| {});
    let code = format!("&[(\"default\", {assets})]");
    fs::write(out.join("memory_serve_assets.rs"), code)
}

/// The template literal that starts with a Sonner selector.
fn inserted_style(script: &str) -> Option<String> {
    let (_, rest) = script.split_once(SONNER)?;
    let (rest, _) = rest.split_once('`')?;
    let is_plain = !rest.contains('\\') && !rest.contains("${");
    is_plain.then(|| format!("{}{rest}", &SONNER[1..]))
}
