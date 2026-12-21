use bytes::Bytes;
use goichi::{App, Context, StatusCode};
use http_body_util::Empty;
use hyper::Request;

fn status_app() -> App {
    let mut app = App::new();
    app.get("/json/:code", |c: Context| async move {
        let code = StatusCode::from_u16(c.param("code").unwrap().parse().unwrap()).unwrap();
        c.status(code).json(&serde_json::json!({"ok": true}))
    });
    app.get("/text/:code", |c: Context| async move {
        let code = StatusCode::from_u16(c.param("code").unwrap().parse().unwrap()).unwrap();
        c.status(code).text("ok")
    });
    app.get("/body/:code", |c: Context| async move {
        let code = StatusCode::from_u16(c.param("code").unwrap().parse().unwrap()).unwrap();
        c.status(code).body("text/plain", "ok")
    });
    app
}

#[tokio::test]
async fn status_stays_a_final_answer() {
    let mut app = status_app();
    for kind in ["json", "text", "body"] {
        for code in [
            100u16, 101, 103, 199, 200, 201, 299, 304, 418, 599, 600, 700, 999,
        ] {
            let req = Request::get(format!("/{kind}/{code}"))
                .body(Empty::<Bytes>::new())
                .unwrap();
            let res = app.test(req).await.unwrap();
            let want = if (200..=599).contains(&code) {
                code
            } else {
                500
            };
            assert_eq!(res.status().as_u16(), want, "{kind} with status {code}");
            if want == 500 {
                assert!(
                    !String::from_utf8_lossy(res.body()).contains("ok\""),
                    "{kind} {code}: body {:?}",
                    res.body()
                );
            }
        }
    }
}
