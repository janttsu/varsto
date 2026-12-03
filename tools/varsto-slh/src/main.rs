// SPDX-License-Identifier: AGPL-3.0-only
//! `varsto-slh`: make and check the SLH-DSA-SHAKE-256s signature that goes
//! next to the minisign signature of every release and daily checksum list.
//! Used by scripts/sign-release.sh and scripts/sign-daily.sh; the format is
//! in `crates/varsto-slhdsa` (shared with the updater) and in the spec.
//!
//!   varsto-slh keygen --kind release|daily --secret-out FILE --public-out FILE
//!   varsto-slh public --secret FILE --kind release|daily
//!   varsto-slh sign   --kind K --secret FILE --pub PUBFILE --minisig SIGFILE --out OUT FILE
//!   varsto-slh verify --kind K --pub PUBFILE --minisig SIGFILE --sig SLHFILE FILE
//!
//! The secret key is read from the path given at run time. `keygen` refuses to
//! put it inside a git work tree and never overwrites a file.

use varsto_slhdsa as slh;

use anyhow::{anyhow, bail, Context, Result};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

fn flag(args: &mut Vec<String>, name: &str) -> Result<String> {
    let at = args
        .iter()
        .position(|a| a == name)
        .ok_or_else(|| anyhow!("missing {name}"))?;
    if at + 1 >= args.len() {
        bail!("{name} needs a value");
    }
    let v = args.remove(at + 1);
    args.remove(at);
    Ok(v)
}

/// The trusted comment (line 3) of a minisign signature file.
fn trusted_comment(minisig: &Path) -> Result<String> {
    let text =
        fs::read_to_string(minisig).with_context(|| format!("read {}", minisig.display()))?;
    text.lines()
        .nth(2)
        .and_then(|l| l.strip_prefix("trusted comment: "))
        .map(str::to_string)
        .ok_or_else(|| anyhow!("{} has no trusted comment", minisig.display()))
}

fn inside_git_work_tree(path: &Path) -> bool {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(path)
    };
    abs.ancestors().skip(1).any(|d| d.join(".git").exists())
}

fn write_new(path: &Path, text: &str, secret: bool) -> Result<()> {
    let mut o = fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = secret;
    let mut f = o
        .open(path)
        .with_context(|| format!("create {} (it must not exist yet)", path.display()))?;
    f.write_all(text.as_bytes())?;
    Ok(())
}

fn run() -> Result<()> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        bail!("usage: varsto-slh keygen|public|sign|verify ... (see the header of src/main.rs)");
    }
    let cmd = args.remove(0);
    match cmd.as_str() {
        "keygen" => {
            let kind = slh::Kind::parse(&flag(&mut args, "--kind")?)?;
            let secret_out = PathBuf::from(flag(&mut args, "--secret-out")?);
            let public_out = PathBuf::from(flag(&mut args, "--public-out")?);
            if inside_git_work_tree(&secret_out) {
                bail!("{} is inside a git work tree; a private key must never be committed. Choose a path outside any repository", secret_out.display());
            }
            let key = slh::SlhSecret::generate();
            write_new(&secret_out, &key.secret_text(), true)?;
            write_new(&public_out, &key.public_text(kind), false)?;
            println!(
                "secret key: {} (keep it offline; back it up)",
                secret_out.display()
            );
            println!(
                "public key: {} (commit it as {}-key-slh.pub)",
                public_out.display(),
                kind.label()
            );
        }
        "public" => {
            let kind = slh::Kind::parse(&flag(&mut args, "--kind")?)?;
            let secret = flag(&mut args, "--secret")?;
            let key = slh::SlhSecret::parse(
                &fs::read_to_string(&secret).context("read the secret key")?,
            )?;
            print!("{}", key.public_text(kind));
        }
        "sign" => {
            let kind = slh::Kind::parse(&flag(&mut args, "--kind")?)?;
            let secret = flag(&mut args, "--secret")?;
            let pubfile = flag(&mut args, "--pub")?;
            let minisig = PathBuf::from(flag(&mut args, "--minisig")?);
            let out = PathBuf::from(flag(&mut args, "--out")?);
            let file = PathBuf::from(args.pop().ok_or_else(|| anyhow!("no file to sign"))?);
            let key = slh::SlhSecret::parse(
                &fs::read_to_string(&secret).context("read the secret key")?,
            )?;
            // The key must be the pinned one, or the updater would refuse the result.
            let pinned = slh::parse_public_key(
                &fs::read_to_string(&pubfile).context("read the public key file")?,
                kind,
            )?;
            if key.public_text(kind).lines().nth(1) != pinned_line(&pubfile)?.as_deref() {
                bail!(
                    "the SLH-DSA key at {secret} does not match {pubfile} (key id {}); not signing",
                    pinned.id_hex()
                );
            }
            let trusted = trusted_comment(&minisig)?;
            let data = fs::read(&file).with_context(|| format!("read {}", file.display()))?;
            let text = key.sign(kind, &trusted, &data)?;
            // Never publish something the updater would refuse.
            slh::verify(&pinned, &trusted, &data, &text)
                .context("self-check of the new signature failed")?;
            let tmp = out.with_extension("new");
            fs::write(&tmp, &text)?;
            fs::rename(&tmp, &out)?;
            println!("SLH-DSA signature written: {}", out.display());
        }
        "verify" => {
            let kind = slh::Kind::parse(&flag(&mut args, "--kind")?)?;
            let pubfile = flag(&mut args, "--pub")?;
            let minisig = PathBuf::from(flag(&mut args, "--minisig")?);
            let sig = flag(&mut args, "--sig")?;
            let file = PathBuf::from(args.pop().ok_or_else(|| anyhow!("no file to check"))?);
            let pinned = slh::parse_public_key(
                &fs::read_to_string(&pubfile).context("read the public key file")?,
                kind,
            )?;
            let trusted = trusted_comment(&minisig)?;
            let data = fs::read(&file)?;
            slh::verify(
                &pinned,
                &trusted,
                &data,
                &fs::read_to_string(&sig).with_context(|| format!("read {sig}"))?,
            )?;
            println!(
                "good {} signature ({}): {}",
                slh::ALGORITHM,
                kind.label(),
                file.display()
            );
        }
        other => bail!("unknown command {other}"),
    }
    Ok(())
}

/// The key line of a public key file (second line), for comparing keys.
fn pinned_line(pubfile: &str) -> Result<Option<String>> {
    Ok(fs::read_to_string(pubfile)?
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with("untrusted comment:"))
        .map(str::to_string))
}

fn main() {
    if let Err(e) = run() {
        eprintln!("varsto-slh: {e:#}");
        std::process::exit(1);
    }
}
