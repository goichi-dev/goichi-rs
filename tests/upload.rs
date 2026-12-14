use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use goichi::upload::UploadRules;
use goichi::{App, Config, Context};
use http_body_util::Full;
use hyper::Request;

static NEXT: AtomicUsize = AtomicUsize::new(0);
const BOUNDARY: &str = "XyZb0uNdArY";
const PNG: &[u8] = b"\x89PNG\x0D\x0A\x1A\x0Afake png data";

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Dir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "goichi-upload-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }

    fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }
}

enum Part<'a> {
    Value(&'a str, &'a str),
    File(&'a str, &'a str, &'a [u8]),
}

fn multipart(parts: &[Part]) -> Vec<u8> {
    let mut body = Vec::new();
    for part in parts {
        body.extend_from_slice(format!("--{BOUNDARY}\r\n").as_bytes());
        match part {
            Part::Value(name, value) => {
                body.extend_from_slice(
                    format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}")
                        .as_bytes(),
                );
            }
            Part::File(name, file_name, data) => {
                body.extend_from_slice(
                    format!(
                        "Content-Disposition: form-data; name=\"{name}\"; filename=\"{file_name}\"\r\nContent-Type: text/plain\r\n\r\n"
                    )
                    .as_bytes(),
                );
                body.extend_from_slice(data);
            }
        }
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
    body
}

fn post(uri: &str, content_type: &str, body: Vec<u8>) -> Request<Full<Bytes>> {
    Request::post(uri)
        .header("content-type", content_type)
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

fn multipart_post(uri: &str, parts: &[Part]) -> Request<Full<Bytes>> {
    post(
        uri,
        &format!("multipart/form-data; boundary={BOUNDARY}"),
        multipart(parts),
    )
}

fn upload_app(dir: PathBuf, rules: UploadRules) -> App {
    upload_app_with(dir, rules, Config::default())
}

fn upload_app_with(dir: PathBuf, rules: UploadRules, config: Config) -> App {
    let mut app = App::with_config(config);
    app.post("/upload", move |mut c: Context| {
        let dir = dir.clone();
        let rules = rules.clone();
        async move {
            let file = c
                .form_file("file")
                .await?
                .ok_or_else(|| goichi::Error::bad_request("no file"))?;
            let name = c.save_upload(&file, &dir, &rules).await?;
            c.text(name)
        }
    });
    app
}

fn png_rules() -> UploadRules {
    UploadRules {
        types: vec!["image/png".into()],
        ..UploadRules::default()
    }
}

async fn text(app: &mut App, req: Request<Full<Bytes>>) -> (u16, String) {
    let res = app.test(req).await.unwrap();
    let status = res.status().as_u16();
    (status, String::from_utf8_lossy(res.body()).into_owned())
}

#[tokio::test]
async fn saves_under_a_random_name_with_the_detected_extension() {
    let dir = Dir::new();
    let mut app = upload_app(dir.0.clone(), png_rules());
    let (status, name) = text(
        &mut app,
        multipart_post("/upload", &[Part::File("file", "../../evil.exe", PNG)]),
    )
    .await;
    assert_eq!(status, 200, "{name}");
    assert_eq!(name.len(), 36);
    assert!(name.ends_with(".png"));
    assert!(name[..32].bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(dir.names(), std::slice::from_ref(&name));
    assert_eq!(std::fs::read(dir.0.join(&name)).unwrap(), PNG);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.0.join(&name))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    let (_, second) = text(
        &mut app,
        multipart_post("/upload", &[Part::File("file", "a.png", PNG)]),
    )
    .await;
    assert_ne!(second, name);
    assert_eq!(dir.names().len(), 2);
}

#[tokio::test]
async fn type_comes_from_the_content_not_the_name() {
    let dir = Dir::new();
    let mut app = upload_app(dir.0.clone(), png_rules());
    let (status, body) = text(
        &mut app,
        multipart_post(
            "/upload",
            &[Part::File("file", "photo.png", b"<html><script>x</script>")],
        ),
    )
    .await;
    assert_eq!(status, 415);
    assert_eq!(body, r#"{"error":"upload type not allowed"}"#);
    assert!(dir.names().is_empty());
}

#[tokio::test]
async fn nothing_is_accepted_without_types() {
    let dir = Dir::new();
    let mut app = upload_app(dir.0.clone(), UploadRules::default());
    let (status, _) = text(
        &mut app,
        multipart_post("/upload", &[Part::File("file", "a.png", PNG)]),
    )
    .await;
    assert_eq!(status, 415);
    assert!(dir.names().is_empty());
}

#[tokio::test]
async fn too_large_is_refused_and_leaves_nothing() {
    let dir = Dir::new();
    let rules = UploadRules {
        max_size: PNG.len() as u64 - 1,
        ..png_rules()
    };
    let mut app = upload_app(dir.0.clone(), rules);
    let (status, body) = text(
        &mut app,
        multipart_post("/upload", &[Part::File("file", "a.png", PNG)]),
    )
    .await;
    assert_eq!(status, 413);
    assert_eq!(body, r#"{"error":"upload too large"}"#);
    assert!(dir.names().is_empty());

    let rules = UploadRules {
        max_size: PNG.len() as u64,
        ..png_rules()
    };
    let mut app = upload_app(dir.0.clone(), rules);
    let (status, _) = text(
        &mut app,
        multipart_post("/upload", &[Part::File("file", "a.png", PNG)]),
    )
    .await;
    assert_eq!(status, 200);
}

#[tokio::test]
async fn default_limit_is_ten_mib() {
    let dir = Dir::new();
    let config = Config {
        body_limit: 12 << 20,
        ..Config::default()
    };
    let mut app = upload_app_with(dir.0.clone(), png_rules(), config);
    let mut big = PNG.to_vec();
    big.resize(10 << 20, 0);
    let (status, _) = text(
        &mut app,
        multipart_post("/upload", &[Part::File("file", "a.png", &big)]),
    )
    .await;
    assert_eq!(status, 200);
    big.push(0);
    let (status, _) = text(
        &mut app,
        multipart_post("/upload", &[Part::File("file", "a.png", &big)]),
    )
    .await;
    assert_eq!(status, 413);
    assert_eq!(dir.names().len(), 1);
}

#[tokio::test]
async fn missing_dir_fails_without_detail() {
    let dir = Dir::new();
    let mut app = upload_app(dir.0.join("missing"), png_rules());
    let (status, body) = text(
        &mut app,
        multipart_post("/upload", &[Part::File("file", "a.png", PNG)]),
    )
    .await;
    assert_eq!(status, 500);
    assert!(!body.contains("missing"), "{body}");
}

fn form_app() -> App {
    form_app_with(Config::default())
}

fn form_app_with(config: Config) -> App {
    let mut app = App::with_config(config);
    app.post("/form", |mut c: Context| async move {
        let form = c.form().await?;
        let names: Vec<&str> = form.values("name").collect();
        let file = form
            .file("doc")
            .map(|f| format!("{}:{}", f.file_name(), f.len()))
            .unwrap_or_default();
        let first = c.form_value("name").await?.unwrap_or_default();
        c.text(format!("{}|{first}|{file}", names.join(",")))
    });
    app
}

#[tokio::test]
async fn reads_multipart_fields_and_files() {
    let mut app = form_app();
    let (status, body) = text(
        &mut app,
        multipart_post(
            "/form?name=from-url",
            &[
                Part::Value("name", "ก้อง"),
                Part::File("doc", "notes.txt", b"hello"),
                Part::Value("name", "second"),
            ],
        ),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body, "ก้อง,second|ก้อง|notes.txt:5");
}

#[tokio::test]
async fn reads_urlencoded_fields_but_never_the_url() {
    let mut app = form_app();
    let (status, body) = text(
        &mut app,
        post(
            "/form?name=from-url",
            "application/x-www-form-urlencoded",
            b"name=a+b%21&other=1".to_vec(),
        ),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body, "a b!|a b!|");

    let (status, body) = text(
        &mut app,
        post("/form?name=from-url", "application/json", b"{}".to_vec()),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body, "||");
}

#[tokio::test]
async fn bad_multipart_is_a_bad_request() {
    let mut app = form_app();
    let (status, body) = text(
        &mut app,
        post("/form", "multipart/form-data", b"--x\r\n".to_vec()),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(body, r#"{"error":"invalid form body"}"#);

    let (status, _) = text(
        &mut app,
        post(
            "/form",
            &format!("multipart/form-data; boundary={BOUNDARY}"),
            format!("--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nno end")
                .into_bytes(),
        ),
    )
    .await;
    assert_eq!(status, 400);
}

#[tokio::test]
async fn value_holding_the_boundary_is_kept() {
    let mut app = form_app();
    let value = format!("x--{BOUNDARY}y");
    let (status, body) = text(
        &mut app,
        multipart_post("/form", &[Part::Value("name", &value)]),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body, format!("{value}|{value}|"));
}

#[tokio::test]
async fn body_limit_applies_to_forms() {
    let mut app = form_app_with(Config {
        body_limit: 64,
        ..Config::default()
    });
    let big = "a".repeat(100);
    let (status, _) = text(
        &mut app,
        multipart_post("/form", &[Part::Value("name", &big)]),
    )
    .await;
    assert_eq!(status, 413);
}

#[tokio::test]
async fn too_many_fields_are_refused() {
    let mut app = form_app();
    let fits = "a=1&".repeat(9_999) + "a=1";
    let (status, _) = text(
        &mut app,
        post(
            "/form",
            "application/x-www-form-urlencoded",
            fits.into_bytes(),
        ),
    )
    .await;
    assert_eq!(status, 200);
    let over = "&".repeat(10_000);
    let (status, body) = text(
        &mut app,
        post(
            "/form",
            "application/x-www-form-urlencoded",
            over.into_bytes(),
        ),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(body, r#"{"error":"too many form fields"}"#);

    let parts: Vec<Part> = (0..1_000).map(|_| Part::Value("v", "")).collect();
    assert_eq!(text(&mut app, multipart_post("/form", &parts)).await.0, 200);
    let parts: Vec<Part> = (0..1_001).map(|_| Part::Value("v", "")).collect();
    assert_eq!(text(&mut app, multipart_post("/form", &parts)).await.0, 400);
}

#[tokio::test]
async fn an_abandoned_upload_leaves_nothing() {
    let dir = Dir::new();
    let target = dir.0.clone();
    let config = Config {
        body_limit: 12 << 20,
        ..Config::default()
    };
    let mut app = App::with_config(config);
    app.post("/upload", move |mut c: Context| {
        let target = target.clone();
        async move {
            let file = c.form_file("file").await?.unwrap();
            let rules = png_rules();
            let finished = tokio::select! {
                biased;
                _ = c.save_upload(&file, &target, &rules) => true,
                _ = tokio::time::sleep(std::time::Duration::from_millis(1)) => false,
            };
            c.text(finished.to_string())
        }
    });
    let mut big = PNG.to_vec();
    big.resize(10 << 20, 0);
    let (status, body) = text(
        &mut app,
        multipart_post("/upload", &[Part::File("file", "a.png", &big)]),
    )
    .await;
    assert_eq!((status, body.as_str()), (200, "false"));
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    assert!(dir.names().is_empty(), "{:?}", dir.names());
}
