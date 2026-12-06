// SPDX-License-Identifier: AGPL-3.0-only
//! A GoPro camera for tests: an HTTP server on 127.0.0.1 that serves a list
//! of media in any of the three ways a camera does (Open GoPro JSON, the
//! older `gpMediaList` JSON, the HTML directory index), the files with
//! `Range` support, a keep-alive and delete. It can drop a download after
//! some bytes (a camera that goes to sleep or a phone that leaves the
//! network), serve a file shorter than it listed it, ignore ranges, and
//! change a file under the job's feet. Every request is logged.

use super::CameraFile;
use std::collections::BTreeMap;
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// How the camera lists its media.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListMode {
    /// `/gopro/media/list` answers (the others do not).
    OpenGopro,
    /// Only `/gp/gpMediaList` answers.
    GpMediaList,
    /// Only the HTML directory index answers.
    Index,
}

struct Media {
    content: Vec<u8>,
    mtime: i64,
    /// What the list says (default: the content's length).
    listed_size: Option<u64>,
}

struct State {
    mode: ListMode,
    media: BTreeMap<(String, String), Media>,
    /// The next download window of this name is cut to this many bytes.
    cut: BTreeMap<String, u64>,
    /// The next this many downloads of a name are answered 503.
    fail: BTreeMap<String, u32>,
    ignore_ranges: bool,
    log: Vec<String>,
    deleted: Vec<String>,
    /// Refuse deleting (a camera that says no).
    refuse_delete: bool,
}

pub struct FakeCamera {
    url: String,
    state: Arc<Mutex<State>>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl FakeCamera {
    pub fn start() -> FakeCamera {
        let server = tiny_http::Server::http("127.0.0.1:0").expect("bind the fake camera");
        let port = server.server_addr().to_ip().expect("ip address").port();
        let state = Arc::new(Mutex::new(State {
            mode: ListMode::OpenGopro,
            media: BTreeMap::new(),
            cut: BTreeMap::new(),
            fail: BTreeMap::new(),
            ignore_ranges: false,
            log: Vec::new(),
            deleted: Vec::new(),
            refuse_delete: false,
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let state = state.clone();
            let stop = stop.clone();
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let Ok(Some(rq)) = server.recv_timeout(std::time::Duration::from_millis(50))
                    else {
                        continue;
                    };
                    serve(&state, rq);
                }
            })
        };
        FakeCamera {
            url: format!("http://127.0.0.1:{port}"),
            state,
            stop,
            thread: Some(thread),
        }
    }

    pub fn url(&self) -> String {
        self.url.clone()
    }

    pub fn set_mode(&self, mode: ListMode) {
        self.state.lock().unwrap().mode = mode;
    }

    /// Add (or replace) a file.
    pub fn add(&self, dir: &str, name: &str, content: &[u8], mtime: i64) {
        self.state.lock().unwrap().media.insert(
            (dir.to_string(), name.to_string()),
            Media {
                content: content.to_vec(),
                mtime,
                listed_size: None,
            },
        );
    }

    /// The list says `size` bytes; the file is shorter.
    pub fn list_size_as(&self, dir: &str, name: &str, size: u64) {
        if let Some(m) = self
            .state
            .lock()
            .unwrap()
            .media
            .get_mut(&(dir.to_string(), name.to_string()))
        {
            m.listed_size = Some(size);
        }
    }

    pub fn remove(&self, dir: &str, name: &str) {
        self.state
            .lock()
            .unwrap()
            .media
            .remove(&(dir.to_string(), name.to_string()));
    }

    /// The next `times` downloads of `name` are refused (503).
    pub fn fail_next(&self, name: &str, times: u32) {
        self.state
            .lock()
            .unwrap()
            .fail
            .insert(name.to_string(), times);
    }

    /// The next download window of `name` ends after `bytes` body bytes.
    pub fn cut_once(&self, name: &str, bytes: u64) {
        self.state
            .lock()
            .unwrap()
            .cut
            .insert(name.to_string(), bytes);
    }

    pub fn ignore_ranges(&self, on: bool) {
        self.state.lock().unwrap().ignore_ranges = on;
    }

    pub fn refuse_delete(&self, on: bool) {
        self.state.lock().unwrap().refuse_delete = on;
    }

    /// Every request so far, `METHOD path` (and the Range header).
    pub fn requests(&self) -> Vec<String> {
        self.state.lock().unwrap().log.clone()
    }

    /// GETs of media files (not lists, not keep-alives).
    pub fn file_gets(&self) -> usize {
        self.requests()
            .iter()
            .filter(|r| r.starts_with("GET "))
            .filter_map(|r| r.split_whitespace().nth(1))
            .filter(|p| p.starts_with("/videos/DCIM/") && !p.ends_with('/'))
            .count()
    }

    pub fn deleted(&self) -> Vec<String> {
        self.state.lock().unwrap().deleted.clone()
    }

    pub fn files(&self) -> Vec<CameraFile> {
        let st = self.state.lock().unwrap();
        st.media
            .iter()
            .map(|((d, n), m)| CameraFile {
                dir: d.clone(),
                name: n.clone(),
                size: m.listed_size.unwrap_or(m.content.len() as u64),
                mtime: m.mtime,
            })
            .collect()
    }
}

impl Drop for FakeCamera {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn text(status: u16, body: &str, ctype: &str) -> tiny_http::Response<std::io::Cursor<Vec<u8>>> {
    let h = tiny_http::Header::from_bytes("Content-Type", ctype).unwrap();
    tiny_http::Response::from_string(body)
        .with_status_code(status)
        .with_header(h)
}

fn serve(state: &Arc<Mutex<State>>, rq: tiny_http::Request) {
    let url = rq.url().to_string();
    let method = rq.method().as_str().to_string();
    let range = rq
        .headers()
        .iter()
        .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case("range"))
        .map(|h| h.value.as_str().to_string());
    let mut st = state.lock().unwrap();
    st.log.push(match &range {
        Some(r) => format!("{method} {url} {r}"),
        None => format!("{method} {url}"),
    });
    let not_found = || text(404, "not found", "text/plain");
    let (path, query) = url.split_once('?').unwrap_or((&url, ""));
    // An older camera has no Open GoPro keep-alive; it answers its status.
    if path == "/gopro/camera/keep_alive" && st.mode == ListMode::OpenGopro {
        let _ = rq.respond(text(200, "{}", "application/json"));
        return;
    }
    if path == "/gp/gpControl/status" && st.mode != ListMode::OpenGopro {
        let _ = rq.respond(text(200, r#"{"status":{"1":1}}"#, "application/json"));
        return;
    }
    let list_json = |st: &State| {
        let mut dirs: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for ((d, n), m) in &st.media {
            dirs.entry(d).or_default().push(format!(
                r#"{{"n":"{n}","cre":"{t}","mod":"{t}","s":"{s}"}}"#,
                t = m.mtime,
                s = m.listed_size.unwrap_or(m.content.len() as u64)
            ));
        }
        let media: Vec<String> = dirs
            .iter()
            .map(|(d, fs)| format!(r#"{{"d":"{d}","fs":[{}]}}"#, fs.join(",")))
            .collect();
        format!(r#"{{"id":"fake","media":[{}]}}"#, media.join(","))
    };
    match path {
        "/gopro/media/list" => {
            let r = if st.mode == ListMode::OpenGopro {
                text(200, &list_json(&st), "application/json")
            } else {
                not_found()
            };
            let _ = rq.respond(r);
            return;
        }
        "/gp/gpMediaList" => {
            let r = if st.mode == ListMode::GpMediaList {
                text(200, &list_json(&st), "application/json")
            } else {
                not_found()
            };
            let _ = rq.respond(r);
            return;
        }
        "/gopro/media/delete/file" | "/gp/gpControl/command/storage/delete" => {
            let key = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("path=").or_else(|| kv.strip_prefix("p=")))
                .unwrap_or("")
                .to_string();
            let Some((d, n)) = key.split_once('/') else {
                let _ = rq.respond(text(400, "bad path", "text/plain"));
                return;
            };
            if st.refuse_delete {
                let _ = rq.respond(text(500, "no", "text/plain"));
                return;
            }
            let removed = st.media.remove(&(d.to_string(), n.to_string())).is_some();
            if removed {
                st.deleted.push(key);
            }
            let _ = rq.respond(if removed {
                text(200, "{}", "application/json")
            } else {
                not_found()
            });
            return;
        }
        _ => {}
    }
    let Some(rest) = path.strip_prefix("/videos/DCIM/") else {
        let _ = rq.respond(not_found());
        return;
    };
    if rest.is_empty() || rest.ends_with('/') {
        if st.mode != ListMode::Index {
            let _ = rq.respond(not_found());
            return;
        }
        let dir = rest.trim_end_matches('/');
        let mut html = String::from("<html><body><a href=\"../\">..</a>\n");
        if dir.is_empty() {
            let mut seen = Vec::new();
            for (d, _) in st.media.keys() {
                if !seen.contains(d) {
                    seen.push(d.clone());
                    html += &format!("<a class=\"link\" href=\"{d}/\">{d}/</a>\n");
                }
            }
        } else {
            for (d, n) in st.media.keys().filter(|(d, _)| d == dir) {
                let _ = d;
                html += &format!("<a class=\"link\" href=\"{n}\">{n}</a>\n");
            }
        }
        html += "</body></html>";
        let _ = rq.respond(text(200, &html, "text/html"));
        return;
    }
    let Some((d, n)) = rest.split_once('/') else {
        let _ = rq.respond(not_found());
        return;
    };
    let key = (d.to_string(), n.to_string());
    if !st.media.contains_key(&key) {
        let _ = rq.respond(not_found());
        return;
    }
    // (a cut window is served first; the refusals come after it)
    if method != "HEAD" && !st.cut.contains_key(n) {
        if let Some(left) = st.fail.get_mut(n) {
            if *left > 0 {
                *left -= 1;
                let _ = rq.respond(text(503, "the camera is busy", "text/plain"));
                return;
            }
        }
    }
    let Some(m) = st.media.get(&key) else {
        let _ = rq.respond(not_found());
        return;
    };
    let total = m.content.len() as u64;
    let mtime = m.mtime;
    let http_date = http_date(mtime);
    if method == "HEAD" {
        let size = m.listed_size.unwrap_or(total);
        let r = tiny_http::Response::new(
            tiny_http::StatusCode(200),
            vec![
                tiny_http::Header::from_bytes("Last-Modified", http_date.as_bytes()).unwrap(),
                tiny_http::Header::from_bytes("Content-Length", size.to_string().as_bytes())
                    .unwrap(),
            ],
            std::io::empty(),
            Some(0),
            None,
        );
        let _ = rq.respond(r);
        return;
    }
    let (from, to) = match (&range, st.ignore_ranges) {
        (Some(r), false) => {
            let spec = r.trim().strip_prefix("bytes=").unwrap_or("");
            let (a, b) = spec.split_once('-').unwrap_or(("0", ""));
            let a: u64 = a.parse().unwrap_or(0);
            let b: u64 = b.parse().unwrap_or(total.saturating_sub(1));
            (a, b.min(total.saturating_sub(1)))
        }
        _ => (0, total.saturating_sub(1)),
    };
    let ranged = range.is_some() && !st.ignore_ranges;
    let mut body = if from >= total {
        Vec::new()
    } else {
        m.content[from as usize..=to as usize].to_vec()
    };
    // A window that ends early (the camera sent less than it was asked
    // for), as a download that was cut short.
    let mut to = to;
    if let Some(limit) = st.cut.remove(n) {
        body.truncate(limit as usize);
        to = from + (body.len() as u64).saturating_sub(1);
    }
    drop(st);
    let len = body.len() as u64;
    let mut headers = vec![tiny_http::Header::from_bytes("Accept-Ranges", "bytes").unwrap()];
    let status = if ranged {
        headers.push(
            tiny_http::Header::from_bytes(
                "Content-Range",
                format!("bytes {from}-{to}/{total}").as_bytes(),
            )
            .unwrap(),
        );
        206
    } else {
        200
    };
    let reader: Box<dyn Read + Send> = Box::new(std::io::Cursor::new(body));
    let r = tiny_http::Response::new(
        tiny_http::StatusCode(status),
        headers,
        reader,
        Some(len as usize),
        None,
    );
    let _ = rq.respond(r);
}

fn http_date(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Civil from days (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    let wd = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][days.rem_euclid(7) as usize];
    let mon = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ][(m - 1) as usize];
    format!(
        "{wd}, {d:02} {mon} {y} {:02}:{:02}:{:02} GMT",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gopro::{parse_http_date, Camera};

    fn camera() -> FakeCamera {
        let c = FakeCamera::start();
        c.add("100GOPRO", "GX010001.MP4", &[7u8; 5000], 1_700_000_100);
        c.add("100GOPRO", "GOPR0002.JPG", b"jpeg bytes", 1_700_000_200);
        c
    }

    #[test]
    fn dates_round_trip() {
        for t in [0, 784_111_777, 1_700_000_100] {
            assert_eq!(parse_http_date(&http_date(t)), Some(t));
        }
    }

    #[test]
    fn every_way_of_listing_gives_the_same_files() {
        let c = camera();
        let cam = Camera::new(&c.url());
        let mut seen = Vec::new();
        for (mode, via) in [
            (ListMode::OpenGopro, "open-gopro"),
            (ListMode::GpMediaList, "gp-media-list"),
            (ListMode::Index, "directory-index"),
        ] {
            c.set_mode(mode);
            let l = cam.list().unwrap();
            assert_eq!(l.via, via);
            seen.push(l.files);
        }
        assert_eq!(seen[0], seen[1]);
        assert_eq!(seen[0], seen[2], "{:?}", seen[2]);
        assert_eq!(seen[0].len(), 2);
    }

    #[test]
    fn ranges_and_a_dropped_download() {
        let c = camera();
        let cam = Camera::new(&c.url());
        let f = cam.list().unwrap().files[1].clone();
        assert_eq!(f.name, "GX010001.MP4");
        assert_eq!(cam.read_range(&f, 4990, 100).unwrap(), vec![7u8; 10]);
        c.cut_once("GX010001.MP4", 100);
        let (status, mut r) = cam.open_range(&f, 0, 1000).unwrap();
        assert_eq!(status, 206);
        let mut buf = Vec::new();
        r.read_to_end(&mut buf).unwrap();
        assert_eq!(buf.len(), 100, "the window ended early");
        c.fail_next("GX010001.MP4", 1);
        assert!(cam.open_range(&f, 100, 1000).is_err());
        assert_eq!(cam.read_range(&f, 100, 10).unwrap().len(), 10);
        assert!(Camera::new("http://127.0.0.1:1").list().is_err());
    }

    #[test]
    fn delete_goes_by_directory_and_name() {
        let c = camera();
        let cam = Camera::new(&c.url());
        let f = cam.list().unwrap().files[0].clone();
        cam.delete(&f).unwrap();
        assert_eq!(c.deleted(), vec![f.key()]);
        assert_eq!(cam.list().unwrap().files.len(), 1);
    }
}
