use goichi::middleware::{Jwt, Logger};
use goichi::mqtt::Mqtt;
use goichi::{App, Context};

const SECRET: &str = "change-me-to-32-or-more-random-bytes!";

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let jwt = Jwt::new(SECRET);
    let broker = Mqtt::new(":1883").v5(":1884").jwt(jwt.clone()).subscribe(
        "sensors/+/temp",
        |topic, payload| async move {
            println!("{topic}: {}", String::from_utf8_lossy(&payload));
        },
    );
    let publisher = broker.publisher();

    let mut app = App::new();
    app.wrap(Logger::new()).wrap(jwt);
    app.mqtt(broker);
    app.post("/alerts/:room", move |c: Context| {
        let publisher = publisher.clone();
        async move {
            let room = c.param("room").unwrap_or_default();
            publisher.publish(format!("alerts/{room}"), "fire");
            c.no_content()
        }
    });

    app.listen(":3000").await
}
