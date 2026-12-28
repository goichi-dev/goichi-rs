use goichi::middleware::Jwt;
use goichi::schemars::JsonSchema;
use goichi::{App, Context, Docs, Error, Input, Result, Validate};
use serde::Serialize;

const SECRET: &str = "change-me-to-32-or-more-random-bytes!";

/// A registered user.
#[derive(Serialize, JsonSchema)]
struct User {
    /// The user's ID.
    id: u64,
    /// The display name.
    name: String,
}

#[derive(Input, Validate)]
struct UserId {
    /// The user's ID.
    #[input(path)]
    id: u64,
}

/// What a client sends to create a user.
#[derive(Input, Validate)]
struct NewUser {
    /// The display name, 1 to 50 characters.
    #[validate(required, max = 50)]
    name: String,
}

async fn get_user(_: Context, input: UserId) -> Result<User> {
    if input.id == 0 {
        return Err(Error::not_found("user"));
    }
    Ok(User {
        id: input.id,
        name: "ichi".into(),
    })
}

async fn create_user(_: Context, new: NewUser) -> Result<User> {
    Ok(User {
        id: 2,
        name: new.name,
    })
}

async fn health(_: Context, (): ()) -> Result<&'static str> {
    Ok("ok")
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
        .get_typed("/:id", get_user)
        .summary("Get a user")
        .tags(["users"]);
    users
        .post_typed("/", create_user)
        .summary("Create a user")
        .tags(["users"]);

    app.get_typed("/health", health)
        .no_auth()
        .summary("Health check");

    app.listen(":3000").await
}
