use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use goichi::{App, Context};
use http_body_util::Empty;
use hyper::Request;

static NEXT: AtomicUsize = AtomicUsize::new(0);

const NOT_FOUND: &str = r#"{"error":"not found"}"#;
const INDEX: &[u8] = b"<h1>embedded</h1>";

struct Tree {
    base: PathBuf,
    root: PathBuf,
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

fn tree() -> Tree {
    let base = std::env::temp_dir().join(format!(
        "goichi-files-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let root = base.join("root");
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::create_dir_all(base.join("outside")).unwrap();
    std::fs::write(root.join("hello.txt"), "hello, world").unwrap();
    std::fs::write(root.join("page.html"), "<p>hi</p>").unwrap();
    std::fs::write(root.join("data.bin"), [0u8, 1, 2, 3]).unwrap();
    std::fs::write(root.join("sub").join("deep.json"), "{}").unwrap();
    std::fs::write(base.join("outside").join("secret.txt"), "top secret").unwrap();
    std::fs::write(base.join("secret.txt"), "top secret").unwrap();
    Tree { base, root }
}

fn app(root: &Path) -> App {
    let mut app = App::new();
    let files = root.to_path_buf();
    app.get("/files/*path", move |c: Context| {
        let root = files.clone();
        async move {
            let path = c.param("path").unwrap_or_default();
            c.send_file(&root, &path).await
        }
    });
    let files = root.to_path_buf();
    app.get("/download/*path", move |c: Context| {
        let root = files.clone();
        async move {
            let path = c.param("path").unwrap_or_default();
            let name = c.query("as").unwrap_or_default();
            c.download(&root, &path, &name).await
        }
    });
    app.get("/embedded/*path", |c: Context| async move {
        let path = c.param("path").unwrap_or_default();
        c.send_embedded(&[("index.html", INDEX), ("/app.js", b"1+1")], &path)
            .await
    });
    app.get("/missing-root", |c: Context| async move {
        c.send_file("/definitely/not/a/dir/goichi", "a.txt").await
    });
    app
}

async fn get(app: &mut App, path: &str, headers: &[(&str, &str)]) -> hyper::Response<Bytes> {
    let mut req = Request::get(path);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    app.test(req.body(Empty::<Bytes>::new()).unwrap())
        .await
        .unwrap()
}

fn header<'a>(res: &'a hyper::Response<Bytes>, name: &str) -> Option<&'a str> {
    res.headers().get(name).map(|v| v.to_str().unwrap())
}

#[tokio::test]
async fn serves_files_with_type_length_and_dates() {
    let t = tree();
    let mut app = app(&t.root);

    let res = get(&mut app, "/files/hello.txt", &[]).await;
    assert_eq!(res.status(), 200);
    assert_eq!(res.body().as_ref(), b"hello, world");
    assert_eq!(
        header(&res, "content-type"),
        Some("text/plain; charset=utf-8")
    );
    assert_eq!(header(&res, "content-length"), Some("12"));
    assert_eq!(header(&res, "accept-ranges"), Some("bytes"));
    assert_eq!(header(&res, "x-content-type-options"), Some("nosniff"));
    assert!(header(&res, "content-disposition").is_none());
    let modified = header(&res, "last-modified").unwrap().to_owned();

    let res = get(&mut app, "/files/sub/deep.json", &[]).await;
    assert_eq!(
        (res.status(), header(&res, "content-type")),
        (hyper::StatusCode::OK, Some("application/json"))
    );
    let res = get(&mut app, "/files/data.bin", &[]).await;
    assert_eq!(
        header(&res, "content-type"),
        Some("application/octet-stream")
    );

    let res = get(
        &mut app,
        "/files/hello.txt",
        &[("if-modified-since", &modified)],
    )
    .await;
    assert_eq!(res.status(), 304);
    assert!(res.body().is_empty());
    let res = get(
        &mut app,
        "/files/hello.txt",
        &[("if-modified-since", "Thu, 01 Jan 1970 00:00:01 GMT")],
    )
    .await;
    assert_eq!(res.status(), 200);
    let res = get(
        &mut app,
        "/files/hello.txt",
        &[("if-modified-since", &modified), ("range", "bytes=0-1")],
    )
    .await;
    assert_eq!(res.status(), 206);
}

#[tokio::test]
async fn answers_ranges() {
    let t = tree();
    let mut app = app(&t.root);

    let res = get(&mut app, "/files/hello.txt", &[("range", "bytes=0-4")]).await;
    assert_eq!(res.status(), 206);
    assert_eq!(res.body().as_ref(), b"hello");
    assert_eq!(header(&res, "content-range"), Some("bytes 0-4/12"));
    assert_eq!(header(&res, "content-length"), Some("5"));

    let res = get(&mut app, "/files/hello.txt", &[("range", "bytes=-5")]).await;
    assert_eq!(res.body().as_ref(), b"world");
    let res = get(&mut app, "/files/hello.txt", &[("range", "bytes=7-")]).await;
    assert_eq!(res.body().as_ref(), b"world");

    let res = get(&mut app, "/files/hello.txt", &[("range", "bytes=50-")]).await;
    assert_eq!(res.status(), 416);
    assert_eq!(header(&res, "content-range"), Some("bytes */12"));
    assert!(res.body().is_empty());

    for ignored in ["bytes=0-1,3-4", "bytes=5-2", "lines=0-1", "bytes=x-y"] {
        let res = get(&mut app, "/files/hello.txt", &[("range", ignored)]).await;
        assert_eq!(res.status(), 200, "{ignored}");
        assert_eq!(res.body().as_ref(), b"hello, world");
    }

    let modified = header(
        &get(&mut app, "/files/hello.txt", &[]).await,
        "last-modified",
    )
    .unwrap()
    .to_owned();
    let res = get(
        &mut app,
        "/files/hello.txt",
        &[("range", "bytes=0-4"), ("if-range", &modified)],
    )
    .await;
    assert_eq!(res.status(), 206);
    for stale in ["Thu, 01 Jan 1970 00:00:01 GMT", "\"etag\"", "garbage"] {
        let res = get(
            &mut app,
            "/files/hello.txt",
            &[("range", "bytes=0-4"), ("if-range", stale)],
        )
        .await;
        assert_eq!(res.status(), 200, "{stale}");
        assert_eq!(res.body().len(), 12);
    }
}

#[tokio::test]
async fn streams_large_files_whole() {
    let t = tree();
    let big: Vec<u8> = (0..3 * 1024 * 1024 + 17).map(|i| (i % 251) as u8).collect();
    std::fs::write(t.root.join("big.bin"), &big).unwrap();
    let mut app = app(&t.root);
    let res = get(&mut app, "/files/big.bin", &[]).await;
    assert_eq!(res.status(), 200);
    assert_eq!(res.body().as_ref(), big.as_slice());
    let res = get(
        &mut app,
        "/files/big.bin",
        &[("range", "bytes=1000000-2000000")],
    )
    .await;
    assert_eq!(res.body().as_ref(), &big[1_000_000..=2_000_000]);
}

#[tokio::test]
async fn traversal_and_special_names_all_get_the_same_404() {
    let t = tree();
    let mut app = app(&t.root);
    for path in [
        "/files/",
        "/files/missing.txt",
        "/files/sub",
        "/files/sub/",
        "/files/../secret.txt",
        "/files/../outside/secret.txt",
        "/files/sub/../../secret.txt",
        "/files/..%2fsecret.txt",
        "/files/..%2Fsecret.txt",
        "/files/%2e%2e/secret.txt",
        "/files/%2e%2e%2fsecret.txt",
        "/files/%2E%2E%2Fsecret.txt",
        "/files/..%5csecret.txt",
        "/files/sub%5c..%5c..%5csecret.txt",
        "/files/%252e%252e%252fsecret.txt",
        "/files/.%2e/secret.txt",
        "/files/%2f..%2f..%2fsecret.txt",
        "/files//etc/passwd",
        "/files/%2fetc%2fpasswd",
        "/files/C:%5cWindows%5cwin.ini",
        "/files/C:/Windows/win.ini",
        "/files/hello.txt%00.png",
        "/files/hello.txt%0a",
        "/files/hello.txt::$DATA",
        "/files/hello.txt.",
        "/files/hello.txt%20",
        "/files/CON",
        "/files/nul.txt",
        "/files/sub/aux",
        "/files/COM1.log",
        "/embedded/missing.html",
        "/embedded/../index.html",
        "/embedded/%2e%2e%2findex.html",
        "/embedded/",
    ] {
        let res = get(&mut app, path, &[]).await;
        assert_eq!(res.status(), 404, "{path}");
        assert_eq!(res.body().as_ref(), NOT_FOUND.as_bytes(), "{path}");
        assert!(header(&res, "content-disposition").is_none(), "{path}");
        assert!(header(&res, "last-modified").is_none(), "{path}");
    }
    let res = get(&mut app, "/files/./hello.txt", &[]).await;
    assert_eq!(res.status(), 200, "a dot segment is removed before routing");
    let res = get(&mut app, "/download/../secret.txt", &[]).await;
    assert_eq!(res.status(), 404);
    assert!(header(&res, "content-disposition").is_none());
}

#[cfg(unix)]
#[tokio::test]
async fn symlinks_out_of_root_are_refused() {
    use std::os::unix::fs::symlink;
    let t = tree();
    symlink(t.base.join("outside"), t.root.join("link-dir")).unwrap();
    symlink(t.base.join("secret.txt"), t.root.join("link-file.txt")).unwrap();
    symlink("../secret.txt", t.root.join("relative.txt")).unwrap();
    symlink(t.root.join("hello.txt"), t.root.join("inside.txt")).unwrap();
    symlink("/etc/passwd", t.root.join("passwd")).unwrap();
    let mut app = app(&t.root);
    for path in [
        "/files/link-dir/secret.txt",
        "/files/link-file.txt",
        "/files/relative.txt",
        "/files/passwd",
    ] {
        let res = get(&mut app, path, &[]).await;
        assert_eq!(res.status(), 404, "{path}");
        assert_eq!(res.body().as_ref(), NOT_FOUND.as_bytes());
    }
    let res = get(&mut app, "/files/inside.txt", &[]).await;
    assert_eq!(res.body().as_ref(), b"hello, world");
}

#[cfg(windows)]
#[tokio::test]
async fn junctions_and_symlinks_out_of_root_are_refused() {
    let t = tree();
    let made = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(t.root.join("junction"))
        .arg(t.base.join("outside"))
        .output()
        .unwrap();
    assert!(made.status.success(), "mklink /J failed");
    let mut app = app(&t.root);
    let res = get(&mut app, "/files/junction/secret.txt", &[]).await;
    assert_eq!(res.status(), 404);
    assert_eq!(res.body().as_ref(), NOT_FOUND.as_bytes());

    if std::os::windows::fs::symlink_file(t.base.join("secret.txt"), t.root.join("link.txt"))
        .is_ok()
    {
        let res = get(&mut app, "/files/link.txt", &[]).await;
        assert_eq!(res.status(), 404);
    }
}

#[tokio::test]
async fn download_names_the_file_safely() {
    let t = tree();
    let mut app = app(&t.root);

    let res = get(&mut app, "/download/sub/deep.json", &[]).await;
    assert_eq!(res.status(), 200);
    assert_eq!(
        header(&res, "content-disposition"),
        Some("attachment; filename=\"deep.json\"; filename*=UTF-8''deep.json")
    );

    let res = get(
        &mut app,
        "/download/page.html?as=%E0%B8%A3%E0%B8%B2%E0%B8%A2%E0%B8%87%E0%B8%B2%E0%B8%99.html",
        &[],
    )
    .await;
    assert_eq!(
        header(&res, "content-disposition"),
        Some(
            "attachment; filename=\"______.html\"; filename*=UTF-8''%E0%B8%A3%E0%B8%B2%E0%B8%A2%E0%B8%87%E0%B8%B2%E0%B8%99.html"
        )
    );

    let res = get(
        &mut app,
        "/download/hello.txt?as=..%2F..%2Fevil%22%3B%20x%3Dy%0D%0ASet-Cookie%3A%20a%3Db",
        &[],
    )
    .await;
    assert_eq!(res.status(), 200);
    assert!(header(&res, "set-cookie").is_none());
    assert_eq!(
        header(&res, "content-disposition"),
        Some(
            "attachment; filename=\"evil_; x=ySet-Cookie: a=b\"; filename*=UTF-8''evil%22%3B%20x%3DySet-Cookie%3A%20a%3Db"
        )
    );

    for empty in ["..", ".", "%2F"] {
        let res = get(&mut app, &format!("/download/hello.txt?as=a/{empty}"), &[]).await;
        assert_eq!(
            header(&res, "content-disposition"),
            Some("attachment; filename=\"download\"; filename*=UTF-8''download"),
            "{empty}"
        );
    }
}

#[tokio::test]
async fn serves_embedded_files() {
    let t = tree();
    let mut app = app(&t.root);
    let res = get(&mut app, "/embedded/index.html", &[]).await;
    assert_eq!(res.status(), 200);
    assert_eq!(res.body().as_ref(), INDEX);
    assert_eq!(
        header(&res, "content-type"),
        Some("text/html; charset=utf-8")
    );
    assert!(header(&res, "last-modified").is_none());
    let res = get(&mut app, "/embedded/app.js", &[("range", "bytes=1-")]).await;
    assert_eq!(res.status(), 206);
    assert_eq!(res.body().as_ref(), b"+1");
}

#[tokio::test]
async fn a_missing_root_is_a_server_error() {
    let t = tree();
    let mut app = app(&t.root);
    let res = get(&mut app, "/missing-root", &[]).await;
    assert_eq!(res.status(), 500);
    assert_eq!(res.body().as_ref(), br#"{"error":"internal server error"}"#);
}

#[tokio::test]
async fn head_sends_headers_only() {
    let t = tree();
    let mut app = app(&t.root);
    let req = Request::head("/files/hello.txt")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let res = app.test(req).await.unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(header(&res, "content-length"), Some("12"));
    assert!(res.body().is_empty());
}
