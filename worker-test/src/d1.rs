//! Runs `goichi::d1` against the D1 of `wrangler dev` and answers with what is wrong.

use goichi::d1::{Db, Error, ErrorKind, list};
use goichi::{Context, Response};
use serde::{Deserialize, Serialize};

const SCHEMA: [&str; 4] = [
    "DROP TABLE IF EXISTS lines",
    "DROP TABLE IF EXISTS orders",
    "CREATE TABLE orders (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        code TEXT NOT NULL UNIQUE,
        left INTEGER NOT NULL CHECK (left >= 0),
        price REAL,
        open INTEGER NOT NULL DEFAULT 1,
        file BLOB,
        note TEXT DEFAULT 'none'
    ) STRICT",
    "CREATE TABLE lines (
        id INTEGER PRIMARY KEY,
        order_id INTEGER NOT NULL REFERENCES orders (id)
    ) STRICT",
];

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Order {
    code: String,
    left: i64,
    price: Option<f64>,
    open: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<String>,
}

#[derive(Serialize)]
struct Patch {
    left: i64,
    note: Option<&'static str>,
}

fn order(code: &str, left: i64) -> Order {
    Order {
        code: code.into(),
        left,
        price: Some(0.1),
        open: false,
        note: None,
    }
}

pub async fn check(c: Context) -> goichi::Result<Response> {
    let db = Db::of(&c, "DB")?;
    let mut wrong: Vec<String> = Vec::new();
    macro_rules! same {
        ($got:expr, $want:expr) => {
            let (got, want) = (format!("{:?}", $got), format!("{:?}", $want));
            if got != want {
                wrong.push(format!("line {}: {got}, want {want}", line!()));
            }
        };
    }
    fn kind<T>(got: &Result<T, Error>) -> Option<ErrorKind> {
        got.as_ref().err().map(Error::kind)
    }

    for sql in SCHEMA {
        db.query(sql).run().await?;
    }

    let id: Option<i64> = db
        .insert("orders", &order("ก'\"; DROP TABLE orders", 5))
        .push(" RETURNING id")
        .one()
        .await?;
    same!(id, Some(1));
    let first: Option<Order> = db
        .query("SELECT code, left, price, open, note, id FROM orders WHERE id = ?")
        .bind(1)
        .one()
        .await?;
    let mut want = order("ก'\"; DROP TABLE orders", 5);
    want.note = Some("none".into());
    same!(first, Some(want));

    let none: Option<Order> = db
        .query("SELECT code, left, price, open, note FROM orders WHERE id = 99")
        .one()
        .await?;
    same!(none, None::<Order>);

    let again = db
        .insert("orders", &order("ก'\"; DROP TABLE orders", 5))
        .run()
        .await;
    same!(kind(&again), Some(ErrorKind::Duplicate));
    let below = db.insert("orders", &order("below", -1)).run().await;
    same!(kind(&below), Some(ErrorKind::Refused));
    let done = db
        .insert("orders", &order("ก'\"; DROP TABLE orders", 8))
        .push(" ON CONFLICT (code) DO UPDATE SET left = excluded.left")
        .run()
        .await?;
    same!(done.changes, 1);

    let many: Vec<Order> = (0..250)
        .map(|i| order(&format!("m{i}%_\\\n\"ก"), i))
        .collect();
    let done = db.insert_all("orders", &many).run().await?;
    same!(done.changes, 250);
    let back: Vec<Order> = db
        .query("SELECT code, left, price, open, NULL AS note FROM orders WHERE id > 1 AND id < 900 ORDER BY id")
        .all()
        .await?;
    same!(back == many, true);
    let done = db
        .insert_all("orders", &many)
        .push(" ON CONFLICT (code) DO NOTHING")
        .run()
        .await?;
    same!(done.changes, 0);
    let mut half = vec![order("new", 1)];
    half.push(order("m1%_\\\n\"ก", 1));
    same!(
        kind(&db.insert_all("orders", &half).run().await),
        Some(ErrorKind::Duplicate)
    );
    let count = "SELECT COUNT(*) FROM orders";
    same!(db.query(count).one::<i64>().await?, Some(251));

    let found: Vec<i64> = db
        .query("SELECT left FROM orders WHERE left IN (SELECT value FROM json_each(?))")
        .bind(list([3, 4, 1000]))
        .push_if(Some("%_\\"), " AND instr(lower(code), lower(?)) > 0")
        .push_if(None::<i64>, " AND id = ?")
        .push(" ORDER BY left")
        .all()
        .await?;
    same!(found, [3, 4]);
    let page: Vec<(i64, String)> = db
        .query("SELECT left, code FROM orders WHERE id > 1 AND left < 250 ORDER BY id")
        .page(3, 100)
        .all()
        .await?;
    same!(page.len(), 50);
    same!(page[0].0, 200);

    let done = db
        .update(
            "orders",
            &Patch {
                left: 1,
                note: None,
            },
            "id = ? AND left = ?",
        )
        .bind(1)
        .bind(8)
        .run()
        .await?;
    same!(done.changes, 1);
    let row: Option<(i64, Option<String>)> = db
        .query("SELECT left, note FROM orders WHERE id = 1")
        .one()
        .await?;
    same!(row, Some((1, None::<String>)));
    let missed = db
        .query("UPDATE orders SET left = 0 WHERE id = ?")
        .bind(-1)
        .must_change()
        .run()
        .await;
    same!(kind(&missed), Some(ErrorKind::Unchanged));

    let take = |n: i64| {
        db.query("UPDATE orders SET left = left - ?1 WHERE id = 1 AND left >= ?1")
            .bind(n)
            .must_change()
    };
    let line = |id: i64, order: i64| {
        db.query("INSERT INTO lines (id, order_id) VALUES (?, ?)")
            .bind(id)
            .bind(order)
    };
    let done = db.batch([line(1, 1), take(1), line(2, 1)]).await?;
    same!(
        done.iter().map(|d| d.changes).collect::<Vec<_>>(),
        [1, 1, 1]
    );
    let undone = db.batch([line(3, 1), take(1), line(4, 1)]).await;
    same!(
        undone.map_err(|e| e.to_string()),
        Err::<Vec<()>, _>("d1: statement 2 of the batch changed no row".to_owned())
    );
    let nowhere = db.batch([line(5, 1), line(6, 999)]).await;
    same!(kind(&nowhere), Some(ErrorKind::ForeignKey));
    let lines: Vec<i64> = db.query("SELECT id FROM lines ORDER BY id").all().await?;
    same!(lines, [1, 2]);
    same!(db.batch([]).await?.len(), 0);

    for text in ["", "a\0b", "\u{1F600}\u{2028}'\"\\", "NULL"] {
        let back: Option<String> = db.query("SELECT ?").bind(text).one().await?;
        same!(back.as_deref(), Some(text));
    }
    for number in [0_i64, -1, 9_007_199_254_740_991, -9_007_199_254_740_991] {
        let back: Option<i64> = db.query("SELECT ?").bind(number).one().await?;
        same!(back, Some(number));
        db.query("UPDATE orders SET left = ? WHERE id = 1")
            .bind(number.abs())
            .run()
            .await?;
        let kept: Option<(i64, String)> = db
            .query("SELECT left, typeof(left) FROM orders WHERE id = 1")
            .one()
            .await?;
        same!(kept, Some((number.abs(), "integer".to_owned())));
    }
    #[derive(serde::Serialize)]
    struct Code {
        code: i64,
    }
    db.query("DROP TABLE IF EXISTS codes").run().await?;
    db.query("CREATE TABLE codes (code TEXT)").run().await?;
    let codes = [Code { code: 1 }, Code { code: 2 }];
    db.insert_all("codes", &codes).run().await?;
    db.insert("codes", &Code { code: 3 }).run().await?;
    db.update("codes", &Code { code: 4 }, "code = ?")
        .bind("2")
        .must_change()
        .run()
        .await?;
    let kept: Vec<String> = db
        .query("SELECT code FROM codes ORDER BY code")
        .all()
        .await?;
    same!(kept, ["1", "3", "4"]);
    let seven: Option<(i64, i64)> = db
        .query("SELECT CAST(? AS INTEGER) / 2, count(*) FROM codes WHERE code = CAST(? AS INTEGER)")
        .bind(7)
        .bind(3)
        .one()
        .await?;
    same!(seven, Some((3, 1)));
    for number in [0.1, -1.5e300, 5e-324, 1e21] {
        let back: Option<f64> = db.query("SELECT ?").bind(number).one().await?;
        same!(back, Some(number));
    }
    let bytes: Vec<u8> = (0..=255).collect();
    db.query("UPDATE orders SET file = ? WHERE id = 1")
        .bind(bytes.as_slice())
        .run()
        .await?;
    let back: Option<(Vec<u8>, String, i64)> = db
        .query("SELECT file, typeof(file), length(file) FROM orders WHERE id = 1")
        .one()
        .await?;
    same!(back, Some((bytes, "blob".to_owned(), 256)));
    let back: Option<Option<i64>> = db.query("SELECT ?").bind(None::<i64>).one().await?;
    same!(back, Some(None::<i64>));

    let above = "SELECT 9007199254740993";
    same!(
        kind(&db.query(above).one::<i64>().await),
        Some(ErrorKind::Other)
    );
    let above = "SELECT CAST(9007199254740993 AS TEXT)";
    same!(
        db.query(above).one::<String>().await?.as_deref(),
        Some("9007199254740993")
    );
    let twice = db.query("SELECT 1 AS a, 2 AS a").one::<(i64, i64)>().await;
    same!(kind(&twice), Some(ErrorKind::Other));
    let twice = db
        .query("SELECT 1 AS a, 2 AS a WHERE 0")
        .one::<(i64, i64)>()
        .await;
    same!(kind(&twice), Some(ErrorKind::Other));
    let several = db.query("SELECT id FROM orders").one::<i64>().await;
    same!(kind(&several), Some(ErrorKind::Other));

    for bad in [
        db.query("SELECT ?, ?").bind(1),
        db.query("SELECT ?").bind(1).bind(2),
        db.query("SELECT ?"),
        db.query("SELECT ?1, ?2").bind(1),
        db.query("SELECT :a, :b").bind(1),
        db.query("SELEC 1"),
        db.query("SELECT ?").bind(f64::NAN),
    ] {
        let shown = format!("{bad:?}");
        if bad.all::<(Option<i64>, Option<i64>)>().await.is_ok() {
            wrong.push(format!("no error for {shown}"));
        }
    }
    if Db::of(&c, "NONE").is_ok() {
        wrong.push("a database that is not bound".into());
    }
    c.json(&wrong)
}

pub async fn fails(c: Context) -> goichi::Result<Response> {
    let row: Option<i64> = Db::of(&c, "DB")?
        .query("SELECT secret FROM \"kept-from-clients\"")
        .one()
        .await?;
    c.json(&row)
}
