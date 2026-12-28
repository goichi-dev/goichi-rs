use goichi::middleware::Jwt;
use goichi::schemars::JsonSchema;
use goichi::{App, Context, Docs, Error, Response, Result, StatusCode, Validate};
use serde::{Deserialize, Serialize};

const SECRET: &str = "change-me-to-32-or-more-random-bytes!";

/// A registered user.
#[derive(Serialize, JsonSchema)]
struct User {
    /// The user's ID.
    id: u64,
    /// The display name.
    name: String,
}

/// What a client sends to create a user.
#[derive(Deserialize, JsonSchema, Validate)]
struct NewUser {
    /// The display name, 1 to 50 characters.
    #[validate(required, max = 50)]
    name: String,
}

async fn get_user(c: Context) -> Result<Response> {
    let id: u64 = c
        .param("id")
        .and_then(|id| id.parse().ok())
        .ok_or_else(|| Error::bad_request("id must be a number"))?;
    c.json(&User {
        id,
        name: "ichi".into(),
    })
}

async fn create_user(mut c: Context) -> Result<Response> {
    let new: NewUser = c.bind().await?;
    c.status(StatusCode::CREATED).json(&User {
        id: 2,
        name: new.name,
    })
}

async fn health(c: Context) -> Result<Response> {
    c.text("ok")
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let mut app = App::new();
    app.wrap(Jwt::new(SECRET));
    app.docs(
        Docs::new("Users API")
            .description("An example of generated docs.")
            .bearer_auth(),
    );

    let mut users = app.group("/users");
    users
        .get("/:id", get_user)
        .summary("Get a user")
        .tags(["users"])
        .response::<User>();
    users
        .post("/", create_user)
        .summary("Create a user")
        .tags(["users"])
        .request::<NewUser>()
        .response_at::<User>(StatusCode::CREATED);

    app.get("/health", health).no_auth().summary("Health check");

    app.listen(":3000").await
}
