use std::time::Duration;

use bytes::Bytes;
use goichi::{App, Context, Cookie, Error, Next, Response, SameSite, StatusCode};
use http_body_util::{Empty, Full};
use hyper::Request;

fn req(path: &str, headers: &[(&str, &str)]) -> Request<Empty<Bytes>> {
    let mut req = Request::get(path);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    req.body(Empty::new()).unwrap()
}

fn set_cookies(res: &hyper::Response<Bytes>) -> Vec<String> {
    res.headers()
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect()
}

fn header<'a>(res: &'a hyper::Response<Bytes>, name: &str) -> Option<&'a str> {
    res.headers().get(name).map(|v| v.to_str().unwrap())
}

fn cookie_app() -> App {
    let mut app = App::new();
    app.get("/read", |c: Context| async move {
        let sid = c.cookie("sid").unwrap_or("none").to_owned();
        c.text(sid)
    });
    app.get("/login", |c: Context| async move {
        let mut res = c.text("ok")?;
        c.set_cookie(&mut res, &Cookie::new("sid", "first"))?;
        c.set_cookie(&mut res, &Cookie::new("theme", "dark"))?;
        c.set_cookie(&mut res, &Cookie::new("sid", "second"))?;
        Ok(res)
    });
    app.get("/cross", |c: Context| async move {
        let mut res = c.text("ok")?;
        let cookie = Cookie {
            same_site: SameSite::None,
            ..Cookie::new("embed", "1")
        };
        c.set_cookie(&mut res, &cookie)?;
        Ok(res)
    });
    app.get("/logout", |c: Context| async move {
        let mut res = c.text("bye")?;
        c.clear_cookie(&mut res, &["sid", "theme", "bad name"]);
        Ok(res)
    });
    app.get("/echo", |c: Context| async move {
        let value = c.query("v").unwrap_or_default();
        let mut res = c.text("ok")?;
        c.set_cookie(&mut res, &Cookie::new("echo", value))?;
        Ok(res)
    });
    app
}

#[tokio::test]
async fn reads_request_cookies() {
    let mut app = cookie_app();
    for (header, want) in [
        ("sid=abc", "abc"),
        ("a=1; sid=abc; b=2", "abc"),
        ("a=1;sid=\"quoted\"", "quoted"),
        ("xsid=abc; sidx=def", "none"),
        ("SID=abc", "none"),
    ] {
        let res = app.test(req("/read", &[("cookie", header)])).await.unwrap();
        assert_eq!(res.body().as_ref(), want.as_bytes(), "{header}");
    }
    let res = app.test(req("/read", &[])).await.unwrap();
    assert_eq!(res.body().as_ref(), b"none");
}

#[tokio::test]
async fn sets_safe_cookies_once_per_name() {
    let mut app = cookie_app();
    let res = app.test(req("/login", &[])).await.unwrap();
    assert_eq!(
        set_cookies(&res),
        [
            "theme=dark; Path=/; HttpOnly; SameSite=Lax",
            "sid=second; Path=/; HttpOnly; SameSite=Lax",
        ]
    );

    let res = app
        .test(req("/login", &[("x-forwarded-proto", "https")]))
        .await
        .unwrap();
    assert!(set_cookies(&res).iter().all(|c| c.contains("; Secure")));
    let res = app
        .test(req("/login", &[("x-forwarded-proto", "HTTPS, http")]))
        .await
        .unwrap();
    assert!(set_cookies(&res).iter().all(|c| c.contains("; Secure")));
    let res = app
        .test(req("/login", &[("x-forwarded-proto", "http, https")]))
        .await
        .unwrap();
    assert!(set_cookies(&res).iter().all(|c| !c.contains("Secure")));

    let res = app.test(req("/cross", &[])).await.unwrap();
    assert_eq!(
        set_cookies(&res),
        ["embed=1; Path=/; HttpOnly; Secure; SameSite=None"]
    );
}

#[tokio::test]
async fn clears_cookies() {
    let mut app = cookie_app();
    let res = app.test(req("/logout", &[])).await.unwrap();
    assert_eq!(
        set_cookies(&res),
        [
            "sid=; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; SameSite=Lax",
            "theme=; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; SameSite=Lax",
        ]
    );
}

#[tokio::test]
async fn refuses_cookie_injection_from_request_data() {
    let mut app = cookie_app();
    for value in [
        "a%3B%20Domain%3Devil.com",
        "a%0D%0ASet-Cookie%3A%20admin%3D1",
        "a%00",
        "a%20b",
        "a%2Cb",
        "%22a%22",
        "a%5Cb",
        "%E0%B8%81",
    ] {
        let res = app
            .test(req(&format!("/echo?v={value}"), &[]))
            .await
            .unwrap();
        assert_eq!(res.status(), 500, "{value}");
        assert_eq!(res.body().as_ref(), br#"{"error":"internal server error"}"#);
        assert!(set_cookies(&res).is_empty(), "{value}");
    }
    let long = "v".repeat(5000);
    let res = app
        .test(req(&format!("/echo?v={long}"), &[]))
        .await
        .unwrap();
    assert_eq!(res.status(), 500);
    assert!(set_cookies(&res).is_empty());
    let res = app.test(req("/echo?v=ok-value_1", &[])).await.unwrap();
    assert_eq!(
        set_cookies(&res),
        ["echo=ok-value_1; Path=/; HttpOnly; SameSite=Lax"]
    );
}

fn redirect_app() -> App {
    let mut app = App::new();
    app.get("/go", |c: Context| async move {
        let next = c.query("next").unwrap_or_default();
        c.redirect(&next, StatusCode::FOUND)
    });
    app.get("/out", |c: Context| async move {
        let to = c.query("to").unwrap_or_default();
        c.redirect_external(
            &to,
            &["example.com", "pay.example.com:8443"],
            StatusCode::SEE_OTHER,
        )
    });
    app.get("/bad-status", |c: Context| async move {
        c.redirect("/ok", StatusCode::OK)
    });
    app
}

fn encode(raw: &str) -> String {
    raw.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

#[tokio::test]
async fn redirects_only_to_local_paths() {
    let mut app = redirect_app();
    for ok in ["/login", "/orders/7?tab=items", "/%E0%B8%81"] {
        let res = app
            .test(req(&format!("/go?next={}", encode(ok)), &[]))
            .await
            .unwrap();
        assert_eq!(res.status(), 302, "{ok}");
        assert_eq!(header(&res, "location"), Some(ok));
        assert!(res.body().is_empty());
    }
    for bad in [
        "",
        "//evil.com",
        "/\\evil.com",
        "\\\\evil.com",
        "https://evil.com",
        "https:evil.com",
        "javascript:alert(1)",
        "evil.com",
        "/%2f%2fevil.com",
        "/%2F%2Fevil.com",
        "/%5cevil.com",
        "/%252f%252fevil.com",
        "/%25252f%25252fevil.com",
        "/\t/evil.com",
        "/\r\nSet-Cookie: a=1",
        "/%0d%0aSet-Cookie:%20a=1",
        "/a\0",
    ] {
        let res = app
            .test(req(&format!("/go?next={}", encode(bad)), &[]))
            .await
            .unwrap();
        assert_eq!(res.status(), 400, "{bad:?}");
        assert_eq!(
            res.body().as_ref(),
            br#"{"error":"invalid redirect location"}"#
        );
        assert!(header(&res, "location").is_none(), "{bad:?}");
        assert!(header(&res, "set-cookie").is_none(), "{bad:?}");
    }
    let res = app.test(req("/bad-status", &[])).await.unwrap();
    assert_eq!(res.status(), 500);
    assert!(header(&res, "location").is_none());
}

#[tokio::test]
async fn redirects_externally_only_to_allowed_hosts() {
    let mut app = redirect_app();
    for ok in [
        "https://example.com/welcome",
        "http://EXAMPLE.com:8080/",
        "https://pay.example.com:8443/checkout?id=1",
    ] {
        let res = app
            .test(req(&format!("/out?to={}", encode(ok)), &[]))
            .await
            .unwrap();
        assert_eq!(res.status(), 303, "{ok}");
        assert_eq!(header(&res, "location"), Some(ok));
    }
    for bad in [
        "https://evil.com/",
        "//example.com/",
        "https://example.com@evil.com/",
        "https://example.com.evil.com/",
        "https://evil.com\\@example.com/",
        "https://evil.com%2f@example.com/",
        "https://exa%6dple.com/",
        "https://еxample.com/",
        "https://xn--xample-2of.com/",
        "https://pay.example.com/",
        "javascript:alert(1)//example.com",
        "https://example.com\r\nSet-Cookie: a=1",
        "ftp://example.com/",
    ] {
        let res = app
            .test(req(&format!("/out?to={}", encode(bad)), &[]))
            .await
            .unwrap();
        assert_eq!(res.status(), 400, "{bad:?}");
        assert!(header(&res, "location").is_none(), "{bad:?}");
    }
}

#[tokio::test]
async fn test_runs_the_whole_app_in_memory() {
    let mut app = App::new();
    app.wrap(|c: Context, next: Next| async move {
        let mut res = next.run(c).await;
        res.headers_mut().insert("x-mw", "yes".parse().unwrap());
        Ok(res)
    });
    app.get("/who", |c: Context| async move {
        let host = c.header("host").unwrap_or_default().to_owned();
        let peer = c.remote_addr().map(|a| a.to_string()).unwrap_or_default();
        c.text(format!("{host} {peer}"))
    });
    app.post("/echo", |mut c: Context| async move {
        let body = c.body().await?;
        c.status(StatusCode::CREATED)
            .body("application/octet-stream", body)
    });
    app.get("/boom", |_: Context| async move {
        if true {
            panic!("boom");
        }
        Err::<Response, _>(Error::internal("unreachable"))
    });
    app.get("/slow", |c: Context| async move {
        tokio::time::sleep(Duration::from_secs(5)).await;
        c.text("late")
    });

    let res = app.test(req("/who", &[])).await.unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(res.body().as_ref(), b"example.com 192.0.2.1:1234");
    assert_eq!(header(&res, "x-mw"), Some("yes"));
    assert_eq!(header(&res, "x-frame-options"), Some("DENY"));

    let res = app
        .test(req("/who", &[("host", "api.test")]))
        .await
        .unwrap();
    assert_eq!(res.body().as_ref(), b"api.test 192.0.2.1:1234");

    let post = Request::post("/echo")
        .body(Full::new(Bytes::from_static(b"payload")))
        .unwrap();
    let res = app.test(post).await.unwrap();
    assert_eq!(
        (res.status(), res.body().as_ref()),
        (StatusCode::CREATED, &b"payload"[..])
    );

    let res = app.test(req("/nope", &[])).await.unwrap();
    assert_eq!(res.status(), 404);
    assert_eq!(header(&res, "x-mw"), Some("yes"));

    let res = app.test(req("/boom", &[])).await.unwrap();
    assert_eq!(res.status(), 500);
    let res = app.test(req("/who", &[])).await.unwrap();
    assert_eq!(res.status(), 200);

    let err = app
        .test_timeout(req("/slow", &[]), Some(Duration::from_millis(100)))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);

    app.get("/late", |c: Context| async move { c.text("added late") });
    let res = app.test(req("/late", &[])).await.unwrap();
    assert_eq!(res.status(), 404);
}
