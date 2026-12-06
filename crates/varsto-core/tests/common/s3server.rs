// SPDX-License-Identifier: AGPL-3.0-only
//! A local S3 server for tests (`rclone serve s3`), and S3 storage specs
//! that point at it. Tests that use it skip when rclone cannot serve S3.
#![allow(dead_code)]

use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use varsto_core::storage::StorageSpec;

pub const ACCESS_KEY: &str = "testkey";
pub const SECRET: &str = "testsecret";

/// `rclone serve s3` exists since rclone 1.65; older packages lack it.
pub fn available() -> bool {
    let ok = |args: &[&str]| {
        Command::new("rclone")
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    };
    ok(&["version"]) && ok(&["serve", "s3", "--help"])
}

pub struct S3Server {
    child: Child,
    pub endpoint: String,
}

impl S3Server {
    /// Serve `root`: every directory in it is a bucket.
    pub fn start(root: &Path) -> S3Server {
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let child = Command::new("rclone")
            .args([
                "serve",
                "s3",
                "--addr",
                &format!("127.0.0.1:{port}"),
                "--auth-key",
                &format!("{ACCESS_KEY},{SECRET}"),
                "--force-path-style",
                root.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn rclone serve s3");
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        S3Server {
            child,
            endpoint: format!("http://127.0.0.1:{port}"),
        }
    }

    /// A storage named `name` in the bucket `bucket` of this server.
    pub fn spec(&self, name: &str, bucket: &str) -> StorageSpec {
        StorageSpec::S3 {
            name: name.into(),
            endpoint: self.endpoint.clone(),
            region: "us-east-1".into(),
            bucket: bucket.into(),
            prefix: String::new(),
            access_key_id: ACCESS_KEY.into(),
            secret_ref: String::new(),
            path_style: true,
            storage_class: None,
            cold: false,
            place: String::new(),
            allow_insecure_http: false,
        }
    }
}

impl Drop for S3Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
