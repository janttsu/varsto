// SPDX-License-Identifier: AGPL-3.0-only
//! A client for a GoPro camera's own Wi-Fi interface (HTTP on
//! `http://10.5.5.9:8080`), the little a GoPro import job needs: list the
//! media, read a file by byte ranges, keep the camera awake, delete a file.
//! The job itself is `engine::gopro`; [`fake`] is a camera for tests.
//!
//! The endpoints are the ones the cameras are known to serve, tried in
//! turn, each tolerant of the shape of the answer:
//!
//! 1. `GET /gopro/media/list` (Open GoPro, HERO9 and newer): JSON with
//!    `media[].d` (a directory) and `media[].fs[]` (`n` name, `s` size, `mod`
//!    modification time in seconds; sizes and times may be strings);
//! 2. `GET /gp/gpMediaList` (older cameras): the same JSON;
//! 3. the HTML directory index of `/videos/DCIM/` and of each directory in
//!    it (`wget -r -np -nH --cut-dirs=2 http://10.5.5.9:8080/videos/DCIM/100GOPRO/`
//!    works against it); sizes and times then come from a `HEAD` request
//!    per file.
//!
//! Files are served at `/videos/DCIM/<dir>/<name>` with `Range` requests.
//! Everything the camera says (directory and file names, sizes) is data
//! from a device on a network: names are checked with [`safe_component`]
//! before they are used for a path.

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::Read;
use std::time::Duration;

pub mod fake;

/// Where a GoPro camera is on its own Wi-Fi network.
pub const DEFAULT_BASE_URL: &str = "http://10.5.5.9:8080";
/// How much a single ranged request asks for: a stall costs one window,
/// and the camera is never asked for more than it can hold open.
pub const WINDOW: u64 = 16 << 20;
/// The part of a file the end-of-job check compares: its first and last bytes.
pub const CHECK_BYTES: u64 = 1 << 20;

/// A media file on the camera.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct CameraFile {
    /// The directory below `/videos/DCIM/` (`100GOPRO`).
    pub dir: String,
    pub name: String,
    pub size: u64,
    /// Modification time in seconds (the camera's own clock).
    pub mtime: i64,
}

impl CameraFile {
    /// `<dir>/<name>`: how the camera names it, and the default path in the
    /// spool and the folder.
    pub fn key(&self) -> String {
        format!("{}/{}", self.dir, self.name)
    }

    /// The content id the import book records: it names the file, its size
    /// and its time, so a file is never brought over twice and a name the
    /// camera reuses after a format is a different file.
    pub fn content_id(&self) -> String {
        content_id(&self.key(), self.size, self.mtime)
    }

    fn url_path(&self) -> String {
        format!("/videos/DCIM/{}/{}", self.dir, self.name)
    }
}

pub fn content_id(key: &str, size: u64, mtime: i64) -> String {
    format!("gopro:{key}:{size}:{mtime}")
}

/// Whether a directory or file name from a camera is safe to use as one
/// path component: no separators, no dots-only names, no control
/// characters, not too long.
pub fn safe_component(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 120
        && s != "."
        && s != ".."
        && !s.starts_with('.')
        && s.chars().all(|c| {
            !c.is_control() && !matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        })
}

/// Media worth importing: videos and photos, and the chapters of a long
/// video (plain files). Thumbnails (`.THM`) are skipped; low-resolution
/// videos (`.LRV`) only when asked for.
pub fn wanted(name: &str, include_lrv: bool) -> bool {
    let up = name.to_ascii_uppercase();
    let ext = up.rsplit('.').next().unwrap_or("");
    match ext {
        "THM" => false,
        "LRV" => include_lrv,
        _ => true,
    }
}

/// What a listing came from.
#[derive(Clone, Debug)]
pub struct Listing {
    pub files: Vec<CameraFile>,
    /// `open-gopro`, `gp-media-list` or `directory-index`.
    pub via: &'static str,
}

fn agent(connect: Duration, response: Duration, body: Option<Duration>) -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_connect(Some(connect))
        .timeout_recv_response(Some(response))
        .timeout_recv_body(body)
        // A camera on a hotspot is not behind a proxy.
        .proxy(None)
        // An older camera (HERO7) closes idle connections without saying so;
        // a pooled one then fails on its next request. Every request opens
        // its own connection (it costs a round trip on the camera's network).
        .max_idle_connections(0)
        .build()
        .into()
}

/// A camera at an address.
pub struct Camera {
    base: String,
    short: ureq::Agent,
    long: ureq::Agent,
    /// Which keep-alive the camera answers: 0 not known yet, 1 Open GoPro,
    /// 2 the older `/gp/gpControl/status`.
    keep: std::sync::atomic::AtomicU8,
}

impl Camera {
    pub fn new(base_url: &str) -> Camera {
        Camera {
            base: base_url.trim().trim_end_matches('/').to_string(),
            short: agent(
                Duration::from_secs(4),
                Duration::from_secs(20),
                Some(Duration::from_secs(60)),
            ),
            long: agent(
                Duration::from_secs(4),
                Duration::from_secs(20),
                Some(Duration::from_secs(300)),
            ),
            keep: std::sync::atomic::AtomicU8::new(0),
        }
    }

    pub fn base_url(&self) -> &str {
        &self.base
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    fn text(&self, path: &str) -> Result<(u16, String)> {
        let mut r = self
            .short
            .get(&self.url(path))
            .call()
            .with_context(|| format!("the camera does not answer at {}", self.base))?;
        let status = r.status().as_u16();
        let text = r
            .body_mut()
            .with_config()
            .limit(64 << 20)
            .read_to_string()
            .with_context(|| format!("read the camera's answer to {path}"))?;
        Ok((status, text))
    }

    /// Keep the camera awake (it sleeps after a while without requests);
    /// errors do not matter. Open GoPro cameras (HERO9 and newer) have
    /// `/gopro/camera/keep_alive`; an older one (HERO7 and before) answers
    /// 404 there and is kept awake by asking for its status, which is what
    /// the GoPro app does while it is connected.
    pub fn keep_alive(&self) {
        use std::sync::atomic::Ordering::Relaxed;
        let mode = self.keep.load(Relaxed);
        if mode != 2 {
            match self.short.get(&self.url("/gopro/camera/keep_alive")).call() {
                Ok(r) if r.status().as_u16() == 200 => {
                    self.keep.store(1, Relaxed);
                    return;
                }
                Ok(_) => self.keep.store(2, Relaxed),
                Err(_) => return,
            }
        }
        if let Ok(mut r) = self.short.get(&self.url("/gp/gpControl/status")).call() {
            // Read the answer so the camera's side is done with the request.
            let _ = r.body_mut().with_config().limit(1 << 20).read_to_vec();
        }
    }

    /// Everything on the camera, from whichever of the interfaces answers.
    pub fn list(&self) -> Result<Listing> {
        let mut why = Vec::new();
        for (path, via) in [
            ("/gopro/media/list", "open-gopro"),
            ("/gp/gpMediaList", "gp-media-list"),
        ] {
            match self.text(path) {
                Ok((200, body)) => match parse_media_list(&body) {
                    Ok(files) => return Ok(Listing { files, via }),
                    Err(e) => why.push(format!("{path}: {e:#}")),
                },
                Ok((status, _)) => why.push(format!("{path}: status {status}")),
                // Nothing to connect to: the other interfaces will not answer
                // either. An older camera that drops the connection or hangs
                // on an interface it does not have (HERO7: no Open GoPro) is
                // asked the next way.
                Err(e) if is_unreachable(&e) && no_connection(&e) => return Err(e),
                Err(e) => why.push(format!("{path}: {e:#}")),
            }
        }
        match self.list_index() {
            Ok(files) => Ok(Listing {
                files,
                via: "directory-index",
            }),
            Err(e) => {
                why.push(format!("/videos/DCIM/: {e:#}"));
                Err(anyhow!(
                    "the camera at {} gave no list of its files ({})",
                    self.base,
                    why.join("; ")
                ))
            }
        }
    }

    fn list_index(&self) -> Result<Vec<CameraFile>> {
        let (status, top) = self.text("/videos/DCIM/")?;
        if status != 200 {
            bail!("status {status}");
        }
        let mut out = Vec::new();
        let dirs = parse_dir_links(&top);
        if dirs.is_empty() {
            bail!("no directories in the index");
        }
        for d in dirs {
            let dir = d.trim_end_matches('/').to_string();
            if !d.ends_with('/') || !safe_component(&dir) {
                continue;
            }
            let (status, page) = self.text(&format!("/videos/DCIM/{dir}/"))?;
            if status != 200 {
                continue;
            }
            for link in parse_dir_links(&page) {
                if link.ends_with('/') || !safe_component(&link) {
                    continue;
                }
                let mut f = CameraFile {
                    dir: dir.clone(),
                    name: link,
                    size: 0,
                    mtime: 0,
                };
                let (size, mtime) = self.head(&f)?;
                f.size = size;
                f.mtime = mtime;
                out.push(f);
            }
        }
        Ok(out)
    }

    /// Size and modification time (seconds) of a file by `HEAD`.
    fn head(&self, f: &CameraFile) -> Result<(u64, i64)> {
        let r = self
            .short
            .head(&self.url(&f.url_path()))
            .call()
            .with_context(|| format!("ask the camera about {}", f.key()))?;
        if r.status().as_u16() != 200 {
            bail!("{}: status {}", f.key(), r.status());
        }
        let size = r
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok())
            .ok_or_else(|| anyhow!("{}: the camera gave no size", f.key()))?;
        let mtime = r
            .headers()
            .get("last-modified")
            .and_then(|v| v.to_str().ok())
            .and_then(parse_http_date)
            .unwrap_or(0);
        Ok((size, mtime))
    }

    /// The bytes `from..from+len` of a file, as the camera sends them: the
    /// status (206 for a range, 200 when it ignored the range and sends the
    /// whole file) and a reader positioned at `from` when the status is 206
    /// (at the file's start otherwise).
    pub fn open_range(
        &self,
        f: &CameraFile,
        from: u64,
        len: u64,
    ) -> Result<(u16, Box<dyn Read + Send>)> {
        let last = from.saturating_add(len).saturating_sub(1);
        let r = self
            .long
            .get(&self.url(&f.url_path()))
            .header("Range", format!("bytes={from}-{last}").as_str())
            .call()
            .with_context(|| format!("the camera does not answer at {}", self.base))?;
        let status = r.status().as_u16();
        if status != 200 && status != 206 {
            bail!("the camera answered {status} for {}", f.key());
        }
        Ok((status, Box::new(r.into_body().into_reader())))
    }

    /// `len` bytes at `from` (fewer at the end of the file).
    pub fn read_range(&self, f: &CameraFile, from: u64, len: u64) -> Result<Vec<u8>> {
        let (status, mut r) = self.open_range(f, from, len)?;
        if status != 206 && from > 0 {
            bail!("the camera does not serve ranges of {}", f.key());
        }
        let mut buf = Vec::new();
        r.by_ref().take(len).read_to_end(&mut buf)?;
        Ok(buf)
    }

    /// Delete a file on the camera (Open GoPro; older cameras by their
    /// command interface).
    pub fn delete(&self, f: &CameraFile) -> Result<()> {
        let key = f.key();
        let paths = [
            format!("/gopro/media/delete/file?path={key}"),
            format!("/gp/gpControl/command/storage/delete?p={key}"),
        ];
        let mut last = String::new();
        for p in paths {
            match self.text(&p) {
                Ok((200, _)) => return Ok(()),
                Ok((status, _)) => last = format!("status {status}"),
                Err(e) if is_unreachable(&e) => return Err(e),
                Err(e) => last = format!("{e:#}"),
            }
        }
        bail!("the camera did not delete {key} ({last})")
    }
}

/// The error is that no connection to the camera could be made (as opposed
/// to a camera that accepted one and then did not answer a request).
fn no_connection(e: &anyhow::Error) -> bool {
    e.chain().any(|c| match c.downcast_ref::<ureq::Error>() {
        Some(ureq::Error::ConnectionFailed | ureq::Error::HostNotFound) => true,
        Some(ureq::Error::Timeout(t)) => {
            matches!(t, ureq::Timeout::Connect | ureq::Timeout::Resolve)
        }
        Some(ureq::Error::Io(io)) => matches!(
            io.kind(),
            std::io::ErrorKind::ConnectionRefused
                | std::io::ErrorKind::HostUnreachable
                | std::io::ErrorKind::NetworkUnreachable
                | std::io::ErrorKind::TimedOut
        ),
        _ => false,
    })
}

fn is_unreachable(e: &anyhow::Error) -> bool {
    e.to_string().contains("does not answer")
}

fn json_u64(v: &Value) -> Option<u64> {
    v.as_u64().or_else(|| v.as_str()?.trim().parse().ok())
}

fn json_i64(v: &Value) -> Option<i64> {
    v.as_i64().or_else(|| v.as_str()?.trim().parse().ok())
}

/// Parse the JSON of `/gopro/media/list` and `/gp/gpMediaList`.
pub fn parse_media_list(text: &str) -> Result<Vec<CameraFile>> {
    let v: Value = serde_json::from_str(text).context("the list is not JSON")?;
    let media = v
        .get("media")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("the list has no media"))?;
    let mut out = Vec::new();
    for m in media {
        let Some(dir) = m.get("d").and_then(Value::as_str) else {
            continue;
        };
        if !safe_component(dir) {
            continue;
        }
        for f in m.get("fs").and_then(Value::as_array).into_iter().flatten() {
            let Some(name) = f.get("n").and_then(Value::as_str) else {
                continue;
            };
            let (Some(size), mtime) = (
                f.get("s").and_then(json_u64),
                f.get("mod").and_then(json_i64).unwrap_or(0),
            ) else {
                continue;
            };
            if !safe_component(name) {
                continue;
            }
            out.push(CameraFile {
                dir: dir.to_string(),
                name: name.to_string(),
                size,
                mtime,
            });
        }
    }
    out.sort();
    Ok(out)
}

/// The link targets of an HTML directory index, relative names only
/// (directories keep their trailing slash); queries, absolute and parent
/// links are left out.
pub fn parse_dir_links(html: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = html.to_ascii_lowercase();
    let mut at = 0;
    while let Some(i) = lower[at..].find("href=") {
        let start = at + i + 5;
        let rest = &html[start..];
        let (quote, body) = match rest.chars().next() {
            Some(q @ ('"' | '\'')) => (Some(q), &rest[1..]),
            _ => (None, rest),
        };
        let end = match quote {
            Some(q) => body.find(q),
            None => body.find(|c: char| c.is_whitespace() || c == '>'),
        }
        .unwrap_or(body.len());
        let link = body[..end].trim();
        at = start + end.max(1);
        if link.is_empty()
            || link.starts_with(['?', '#', '/'])
            || link.contains("://")
            || link.starts_with("..")
        {
            continue;
        }
        let link = percent_decode(link);
        if !out.contains(&link) {
            out.push(link);
        }
    }
    out
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Some(v) = s
                .get(i + 1..i + 3)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
            {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `Sun, 06 Nov 1994 08:49:37 GMT` as seconds since 1970.
pub fn parse_http_date(s: &str) -> Option<i64> {
    let s = s.trim();
    let s = s.split_once(',').map(|(_, r)| r).unwrap_or(s).trim();
    let mut it = s.split_whitespace();
    let day: i64 = it.next()?.parse().ok()?;
    let mon = match it.next()?.to_ascii_lowercase().get(..3)? {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    };
    let year: i64 = it.next()?.parse().ok()?;
    let mut t = it.next()?.split(':');
    let (h, m, sec): (i64, i64, i64) = (
        t.next()?.parse().ok()?,
        t.next()?.parse().ok()?,
        t.next().unwrap_or("0").parse().ok()?,
    );
    // Days from civil (Howard Hinnant's algorithm).
    let y = if mon <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if mon > 2 { mon - 3 } else { mon + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + h * 3600 + m * 60 + sec)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn media_list_accepts_numbers_and_strings() {
        let t = r#"{"id":"1","media":[{"d":"100GOPRO","fs":[
            {"n":"GX010001.MP4","cre":"1700000000","mod":"1700000100","s":"4096"},
            {"n":"GX010002.MP4","mod":1700000200,"s":8192},
            {"n":"../evil.MP4","mod":1,"s":1},
            {"n":"GX010003.THM","mod":1,"s":1}]},
            {"d":"../up","fs":[{"n":"A.MP4","mod":1,"s":1}]}]}"#;
        let l = parse_media_list(t).unwrap();
        assert_eq!(l.len(), 3, "{l:?}");
        assert_eq!(l[0].key(), "100GOPRO/GX010001.MP4");
        assert_eq!((l[0].size, l[0].mtime), (4096, 1_700_000_100));
        assert_eq!(l[1].size, 8192);
        assert_eq!(l[2].name, "GX010003.THM");
        assert!(!wanted("GX010003.THM", true));
        assert!(!wanted("GL010001.LRV", false) && wanted("GL010001.LRV", true));
        assert_eq!(
            l[0].content_id(),
            "gopro:100GOPRO/GX010001.MP4:4096:1700000100"
        );
    }

    #[test]
    fn index_links_are_relative_names() {
        let h = r#"<html><a href="?C=N">Name</a><a href="../">Parent</a>
            <a class="link" href="100GOPRO/">100GOPRO/</a><A HREF='GX01%2002.MP4'>x</A>
            <a href=plain.JPG>y</a><a href="http://x/y">z</a><a href="/abs">q</a>"#;
        assert_eq!(
            parse_dir_links(h),
            vec!["100GOPRO/", "GX01 02.MP4", "plain.JPG"]
        );
    }

    #[test]
    fn camera_names_are_checked() {
        for ok in ["100GOPRO", "GX010001.MP4", "GOPR 1.JPG"] {
            assert!(safe_component(ok), "{ok}");
        }
        for bad in ["", ".", "..", ".hidden", "a/b", "a\\b", "a\nb", "x:y"] {
            assert!(!safe_component(bad), "{bad:?}");
        }
    }

    #[test]
    fn http_dates() {
        assert_eq!(
            parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT"),
            Some(784_111_777)
        );
        assert_eq!(parse_http_date("nonsense"), None);
    }
}
