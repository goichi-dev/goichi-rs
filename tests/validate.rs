use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use goichi::http::Request;
use goichi::validate::Checker;
use goichi::{App, Context, Validate};
use serde::Deserialize;

fn failures(value: &impl Validate) -> Vec<String> {
    value
        .validate()
        .map_or_else(|f| f.fields().to_vec(), |()| Vec::new())
}

macro_rules! one {
    ($t:ty, [$($rule:tt)*], $value:expr) => {{
        #[derive(Validate)]
        struct One {
            #[validate($($rule)*)]
            v: $t,
        }
        failures(&One { v: $value }).join("; ")
    }};
}

#[test]
fn every_rule_says_what_goichi_says() {
    assert_eq!(one!(String, [required], "".into()), "v is required");
    assert_eq!(one!(String, [required], " ".into()), "");
    assert_eq!(one!(i64, [required], 0), "v is required");
    assert_eq!(one!(f64, [required], 0.0), "v is required");
    assert_eq!(one!(bool, [required], false), "v is required");
    assert_eq!(one!(Vec<u8>, [required], vec![]), "v is required");
    assert_eq!(one!(Option<String>, [required], None), "v is required");
    assert_eq!(one!(Option<i64>, [required], Some(0)), "");
    assert_eq!(
        one!(String, [required, min = 3, email], "".into()),
        "v is required"
    );
    assert_eq!(
        one!(String, [min = 3, email], "ab".into()),
        "v must be at least 3 characters; v must be a valid email"
    );
    assert_eq!(one!(String, [omitempty, min = 3], "".into()), "");
    assert_eq!(
        one!(String, [omitempty, min = 3], "a".into()),
        "v must be at least 3 characters"
    );
    assert_eq!(
        one!(String, [min = 3], "".into()),
        "v must be at least 3 characters"
    );
    assert_eq!(one!(String, [numeric], "1a".into()), "v must be numeric");
    assert_eq!(
        one!(String, [alpha], "a1".into()),
        "v must contain only letters"
    );
    assert_eq!(
        one!(String, [alphanum], "a-1".into()),
        "v must contain only letters and digits"
    );
    assert_eq!(
        one!(String, [alphanum], "é".into()),
        "v must contain only letters and digits"
    );
    assert_eq!(
        one!(String, [url], "ftp://a".into()),
        "v must be a valid http or https URL"
    );
    assert_eq!(one!(String, [uuid], "1".into()), "v must be a valid UUID");
    assert_eq!(one!(String, [max = 3], "กขค".into()), "");
    assert_eq!(
        one!(String, [max = 3], "กขคง".into()),
        "v must be at most 3 characters"
    );
    assert_eq!(
        one!(String, [len = 2], "a".into()),
        "v must be exactly 2 characters"
    );
    assert_eq!(
        one!(Vec<u8>, [min = 1], vec![]),
        "v must have at least 1 items"
    );
    assert_eq!(
        one!(Vec<u8>, [max = 1], vec![1, 2]),
        "v must have at most 1 items"
    );
    assert_eq!(
        one!(BTreeMap<u8, u8>, [len = 1], BTreeMap::new()),
        "v must be exactly 1 items"
    );
    assert_eq!(one!(i8, [min = 1], 0), "v must be >= 1");
    assert_eq!(one!(u64, [max = 5], u64::MAX), "v must be <= 5");
    assert_eq!(one!(i64, [len = 5], 4), "v must be 5");
    assert_eq!(one!(i64, [gt = 5], 5), "v must be > 5");
    assert_eq!(one!(i64, [gte = 5], 4), "v must be >= 5");
    assert_eq!(one!(i64, [lt = -5], -5), "v must be < -5");
    assert_eq!(one!(i64, [lte = -5], -4), "v must be <= -5");
    assert_eq!(one!(i64, [lt = -5], -6), "");
    assert_eq!(one!(f64, [gt = 0.5], 0.5), "v must be > 0.5");
    assert_eq!(one!(f64, [gt = -0.5], -0.4), "");
    assert_eq!(one!(i64, [gt = 0.5], 1), "");
    assert_eq!(one!(f64, [lte = 1_000], 1000.5), "v must be <= 1000");
    assert_eq!(
        one!(String, [one_of = ["web", "app"]], "x".into()),
        "v must be one of [web app]"
    );
    assert_eq!(one!(String, [one_of = ["web", "app"]], "app".into()), "");
    assert_eq!(
        one!(String, [one_of = ["web", "app"]], "".into()),
        "v must be one of [web app]"
    );
    assert_eq!(
        one!(String, [omitempty, one_of = ["web", "app"]], "".into()),
        ""
    );
    assert_eq!(one!(Option<String>, [one_of = ["web"]], None), "");
    assert_eq!(one!(i64, [one_of = [-1, 1]], -1), "");
    assert_eq!(one!(i64, [one_of = [-1, 1]], 0), "v must be one of [-1 1]");
    assert_eq!(one!(Option<i64>, [min = 1, one_of = [1]], None), "");
    assert_eq!(
        one!(Cow<'static, str>, [max = 1], "ab".into()),
        "v must be at most 1 characters"
    );
    assert_eq!(
        one!(Arc<str>, [max = 1], "ab".into()),
        "v must be at most 1 characters"
    );
    assert_eq!(
        one!(Box<Option<i64>>, [min = 1], Box::new(Some(0))),
        "v must be >= 1"
    );
}

#[test]
fn numbers_are_compared_exactly_and_nan_passes_nothing() {
    assert_eq!(
        one!(i64, [max = 9007199254740992], 9007199254740993),
        "v must be <= 9007199254740992"
    );
    assert_eq!(one!(u128, [max = 5], u128::MAX), "v must be <= 5");
    let nan = [
        one!(f64, [min = 1], f64::NAN),
        one!(f64, [max = 1], f64::NAN),
        one!(f64, [len = 1], f64::NAN),
        one!(f64, [gt = 1], f64::NAN),
        one!(f64, [gte = 1], f64::NAN),
        one!(f32, [lt = 1], f32::NAN),
        one!(f32, [lte = 0.5], f32::NAN),
        one!(f64, [one_of = [1]], f64::NAN),
    ];
    assert!(nan.iter().all(|f| !f.is_empty()), "{nan:?}");
    assert_eq!(one!(f64, [max = 1], f64::INFINITY), "v must be <= 1");
    assert_eq!(one!(f32, [lte = 0.1], 0.1), "");
    assert_eq!(one!(f32, [gte = 0.7], 0.7), "");
    assert_eq!(one!(f32, [gt = 0.1], 0.1), "v must be > 0.1");
    assert_eq!(one!(f32, [lt = 0.7], 0.7), "v must be < 0.7");
}

#[derive(Validate, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Tree {
    #[validate(required)]
    full_name: String,
    #[serde(rename = "kind")]
    #[validate(one_of = ["a"])]
    r#type: String,
    #[serde(default)]
    child: Option<Box<Tree>>,
    #[serde(default)]
    sub_items: Vec<Arc<Leaf>>,
    #[serde(default)]
    by_key: HashMap<String, Leaf>,
    #[serde(default)]
    plain: Vec<String>,
    #[serde(flatten)]
    leaf: Leaf,
}

#[derive(Validate, Deserialize, Default)]
#[serde(default)]
struct Leaf {
    #[serde(rename(deserialize = "n", serialize = "out"))]
    #[validate(min = 1)]
    number: i32,
}

#[test]
fn nested_values_are_checked_and_named_as_serde_reads_them() {
    let tree: Tree = serde_json::from_str(
        r#"{"fullName":"","kind":"b","n":0,"plain":["x"],
            "child":{"fullName":"x","kind":"a","n":1,"subItems":[{"n":1},{"n":0}]},
            "byKey":{"<script>":{"n":0}}}"#,
    )
    .unwrap();
    assert_eq!(tree.plain.len(), 1);
    assert_eq!(
        failures(&tree),
        [
            "fullName is required",
            "kind must be one of [a]",
            "child.subItems[1].n must be >= 1",
            "byKey[*].n must be >= 1",
            "n must be >= 1",
        ]
    );
}

#[test]
fn a_list_that_breaks_its_own_rule_is_not_looked_into() {
    #[derive(Validate)]
    struct Order {
        #[validate(max = 1)]
        items: Vec<Leaf>,
    }
    let order = Order {
        items: vec![Leaf::default(), Leaf::default()],
    };
    assert_eq!(failures(&order), ["items must have at most 1 items"]);
}

#[test]
fn the_list_of_failures_ends() {
    for (n, listed) in [(99, 99), (100, 100), (101, 101), (50_000, 101)] {
        let items: Vec<Leaf> = (0..n).map(|_| Leaf::default()).collect();
        let found = failures(&items);
        assert_eq!(found.len(), listed);
        assert_eq!(found.last().unwrap() == "and more", n > 100);
        assert_eq!(found[98], "[98].n must be >= 1");
    }
}

#[test]
fn an_app_can_write_its_own_rule() {
    struct Stay(u32, u32);
    impl Validate for Stay {
        fn check(&self, checker: &mut Checker) {
            checker.field("to", |checker| {
                if self.1 <= self.0 {
                    checker.fail("must be after from");
                }
            });
        }
    }
    #[derive(Validate)]
    struct Booking {
        stay: Stay,
    }
    assert_eq!(failures(&Booking { stay: Stay(1, 2) }), [""; 0]);
    assert_eq!(
        failures(&Booking { stay: Stay(2, 2) }),
        ["stay.to must be after from"]
    );
}

#[test]
fn formats() {
    let email = |s: &str| one!(String, [email], s.into()).is_empty();
    for good in ["a@b.co", "a.b+c@x-y.example", "a@1.2", ""] {
        assert!(email(good), "{good}");
    }
    let long = format!("{}@b.co", "a".repeat(250));
    for bad in [
        "a", "@b.co", "a@b", "a@b.", "a@.b", "a@-b.co", "a@b-.co", "a@b@c.co", "a b@c.co",
        "a@b.co\n", "ก@b.co", &long,
    ] {
        assert!(!email(bad), "{bad}");
    }
    let url = |s: &str| one!(String, [url], s.into()).is_empty();
    for good in [
        "http://a",
        "HTTPS://a.b:8080/c?d=%zz#e",
        "http://[::1]:80/",
        "http://u:p@h/",
        "http://ก.th/ข",
        "http://a:",
        "",
    ] {
        assert!(url(good), "{good}");
    }
    for bad in [
        "a.b",
        "//a",
        "http:/a",
        "http:a",
        "http://",
        "http:///x",
        "http://?q",
        "http://:80",
        "javascript:alert(1)",
        "javascript://a/%0aalert(1)",
        " http://a",
        "http://a b",
        "http://a\n",
        "http://a/%zz",
        "http://a/%",
        "http://a:b",
        "http://a:80:80",
        "http://[::1",
        "http://[x]/",
        "http://[::1]x",
        "http://a<b>",
        "http://a\\b",
        "http://u\\@h/",
        "http://a%20b",
    ] {
        assert!(!url(bad), "{bad}");
    }
    let uuid = |s: &str| one!(String, [uuid], s.into()).is_empty();
    assert!(uuid("0b9f2c1e-7A6d-4c1b-9d55-00a1b2c3d4e5"));
    assert!(!uuid("0b9f2c1e-7a6d-4c1b-9d55-00a1b2c3d4eg"));
    assert!(!uuid("0b9f2c1e07a6d-4c1b-9d55-00a1b2c3d4e5"));
    assert!(!uuid("0b9f2c1e-7a6d-4c1b-9d55-00a1b2c3d4é"));
}

#[tokio::test]
async fn bind_answers_400_and_422() {
    let mut app = App::new();
    app.post("/", |mut c: Context| async move {
        let leaf: Leaf = c.bind().await?;
        c.text(leaf.number.to_string())
    });
    for (body, status, answer) in [
        (r#"{"n":3}"#, 200, "3"),
        (
            r#"{"n":0}"#,
            422,
            r#"{"error":"validation failed: n must be >= 1"}"#,
        ),
        (
            "{}",
            422,
            r#"{"error":"validation failed: n must be >= 1"}"#,
        ),
        (r#"{"n":"x"}"#, 400, r#"{"error":"invalid JSON body"}"#),
        ("", 400, r#"{"error":"invalid JSON body"}"#),
    ] {
        let request = Request::post("/").body(body.to_owned()).unwrap();
        let got = app.test(request).await.unwrap();
        assert_eq!(got.status(), status, "{body}");
        assert_eq!(got.body(), answer, "{body}");
    }
}

#[test]
fn the_api_reference_reads_the_same_attributes() {
    use goichi::schemars::{self, JsonSchema};
    #[derive(Validate, JsonSchema)]
    #[allow(dead_code)]
    struct NewUser {
        #[validate(required, min = 1, max = 50, one_of = ["a", "b"])]
        name: String,
        #[validate(omitempty, email)]
        mail: Option<String>,
        #[validate(gt = 0, lte = 150)]
        age: Option<u8>,
    }
    let schema = serde_json::to_value(schemars::schema_for!(NewUser)).unwrap();
    assert_eq!(schema["required"], serde_json::json!(["name"]));
    assert_eq!(schema["properties"]["mail"]["format"], "email");
}

#[derive(Validate, Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct Search {
    #[validate(required, max = 5)]
    text: String,
    #[validate(gte = 1)]
    page_no: Option<u8>,
    #[serde(default)]
    #[validate(max = 2)]
    tag: Vec<i64>,
    #[serde(default)]
    exact: bool,
    #[validate(min = 1, max = 100)]
    price: Option<f64>,
    sort: Option<Sort>,
}

#[derive(Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
enum Sort {
    Up,
    Down,
}

const SEARCHES: [(&str, u16, &str); 19] = [
    (
        "text=a",
        200,
        r#"{"text":"a","pageNo":null,"tag":[],"exact":false,"price":null,"sort":null}"#,
    ),
    (
        "text=%E0%B8%81+b&pageNo=2&tag=1&tag=-2&exact=true&price=1.5&sort=down&other=x",
        200,
        r#"{"text":"ก b","pageNo":2,"tag":[1,-2],"exact":true,"price":1.5,"sort":"down"}"#,
    ),
    (
        "text=a&pageNo=&price=&sort=",
        200,
        r#"{"text":"a","pageNo":null,"tag":[],"exact":false,"price":null,"sort":null}"#,
    ),
    (
        "text=a&text=b",
        200,
        r#"{"text":"a","pageNo":null,"tag":[],"exact":false,"price":null,"sort":null}"#,
    ),
    (
        "text=",
        422,
        r#"{"error":"validation failed: text is required"}"#,
    ),
    ("", 400, r#"{"error":"missing field text"}"#),
    ("Text=a", 400, r#"{"error":"missing field text"}"#),
    (
        "text=a&pageNo=0",
        422,
        r#"{"error":"validation failed: pageNo must be >= 1"}"#,
    ),
    (
        "text=a&pageNo=256",
        400,
        r#"{"error":"invalid value for field pageNo"}"#,
    ),
    (
        "text=a&pageNo=-1",
        400,
        r#"{"error":"invalid value for field pageNo"}"#,
    ),
    (
        "text=a&pageNo=%3Cscript%3E",
        400,
        r#"{"error":"invalid value for field pageNo"}"#,
    ),
    (
        "text=a&tag=1&tag=x",
        400,
        r#"{"error":"invalid value for field tag"}"#,
    ),
    (
        "text=a&tag=1&tag=2&tag=3",
        422,
        r#"{"error":"validation failed: tag must have at most 2 items"}"#,
    ),
    (
        "text=a&exact=yes",
        400,
        r#"{"error":"invalid value for field exact"}"#,
    ),
    (
        "text=a&exact=",
        400,
        r#"{"error":"invalid value for field exact"}"#,
    ),
    (
        "text=a&price=NaN",
        400,
        r#"{"error":"invalid value for field price"}"#,
    ),
    (
        "text=a&price=inf",
        422,
        r#"{"error":"validation failed: price must be <= 100"}"#,
    ),
    (
        "text=a&sort=left",
        400,
        r#"{"error":"invalid value for field sort"}"#,
    ),
    (
        "text=a&&=&=x&%00=1",
        200,
        r#"{"text":"a","pageNo":null,"tag":[],"exact":false,"price":null,"sort":null}"#,
    ),
];

fn search_app() -> App {
    let mut app = App::new();
    app.get("/", |c: Context| async move {
        c.json(&c.bind_query::<Search>()?)
    });
    app.post("/", |mut c: Context| async move {
        let search: Search = c.bind().await?;
        c.json(&search)
    });
    app
}

#[tokio::test]
async fn a_query_and_a_form_are_read_the_same_way() {
    let mut app = search_app();
    for (text, status, answer) in SEARCHES {
        let query = Request::get(format!("/?{text}"))
            .body(String::new())
            .unwrap();
        let form = Request::post("/?text=from-the-url&pageNo=9")
            .header(
                "content-type",
                "application/x-www-form-urlencoded; charset=utf-8",
            )
            .body(text.to_owned())
            .unwrap();
        for (kind, request) in [("query", query), ("form", form)] {
            let got = app.test(request).await.unwrap();
            assert_eq!(got.body(), answer, "{kind} {text}");
            assert_eq!(got.status(), status, "{kind} {text}");
        }
    }
}

#[tokio::test]
async fn a_multipart_form_is_read_without_its_files() {
    let mut app = search_app();
    let part = |name: &str, more: &str, value: &str| {
        format!("--b\r\nContent-Disposition: form-data; name=\"{name}\"{more}\r\n\r\n{value}\r\n")
    };
    for (parts, status) in [
        (part("text", "", "a") + &part("tag", "", "7"), 200),
        (part("text", "; filename=\"x\"", "a"), 400),
    ] {
        let request = Request::post("/")
            .header("content-type", "multipart/form-data; boundary=b")
            .body(parts + "--b--\r\n")
            .unwrap();
        let got = app.test(request).await.unwrap();
        assert_eq!(
            got.status(),
            status,
            "{}",
            String::from_utf8_lossy(got.body())
        );
    }
}

#[tokio::test]
async fn a_query_of_countless_parameters_is_refused() {
    let mut app = search_app();
    let request = |n: usize| {
        Request::get(format!("/?text=a{}", "&a".repeat(n)))
            .body(String::new())
            .unwrap()
    };
    assert_eq!(app.test(request(9_999)).await.unwrap().status(), 200);
    assert_eq!(app.test(request(10_000)).await.unwrap().status(), 400);
}

#[tokio::test]
async fn a_name_from_the_client_is_shown_only_when_it_is_short_and_plain() {
    #[derive(Deserialize)]
    #[serde(transparent)]
    struct Counts(HashMap<String, u8>);
    impl Validate for Counts {
        fn check(&self, _: &mut Checker) {}
    }
    let mut app = App::new();
    app.get("/", |c: Context| async move {
        let counts: Counts = c.bind_query()?;
        c.text(counts.0.len().to_string())
    });
    let long = "n".repeat(65);
    for (query, answer) in [
        ("a=1&b=2", "2"),
        ("a=x", r#"{"error":"invalid value for field a"}"#),
        ("a%0Ab=x", r#"{"error":"invalid value"}"#),
        (&*format!("{long}=x"), r#"{"error":"invalid value"}"#),
    ] {
        let request = Request::get(format!("/?{query}"))
            .body(String::new())
            .unwrap();
        assert_eq!(app.test(request).await.unwrap().body(), answer);
    }
}

#[derive(Deserialize, serde::Serialize, Validate)]
struct Part {
    sku: String,
    #[serde(default)]
    tags: Vec<String>,
}

#[derive(Deserialize, serde::Serialize, Validate)]
struct Whole {
    #[serde(flatten)]
    part: Part,
    weight: Option<f64>,
}

#[tokio::test]
async fn a_form_drops_nothing_it_cannot_read() {
    let mut app = App::new();
    app.get("/", |c: Context| async move {
        c.json(&c.bind_query::<Whole>()?)
    });
    for (query, status, answer) in [
        (
            "sku=a&tags=x&tags=y&weight=1.5",
            200,
            r#"{"sku":"a","tags":["x","y"],"weight":1.5}"#,
        ),
        ("sku=a&sku=b", 400, r#"{"error":"invalid value"}"#),
        (
            "sku=a&weight=NaN",
            400,
            r#"{"error":"invalid value for field weight"}"#,
        ),
        (
            "sku=a&weight=-inf",
            400,
            r#"{"error":"invalid value for field weight"}"#,
        ),
        (
            "sku=a&weight=1e999",
            400,
            r#"{"error":"invalid value for field weight"}"#,
        ),
    ] {
        let request = Request::get(format!("/?{query}"))
            .body(String::new())
            .unwrap();
        let got = app.test(request).await.unwrap();
        assert_eq!(
            (got.status().as_u16(), &got.body()[..]),
            (status, answer.as_bytes()),
            "{query}"
        );
    }
}
