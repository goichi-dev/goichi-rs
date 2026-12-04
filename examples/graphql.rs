use async_graphql::{Context, EmptyMutation, EmptySubscription, Object, Schema};
use goichi::App;
use goichi::middleware::{Claims, Jwt, Logger};

const SECRET: &str = "change-me-to-32-or-more-random-bytes!";

struct Query;

#[Object]
impl Query {
    async fn hello(&self, name: String) -> String {
        format!("Hello, {name}")
    }

    async fn me(&self, ctx: &Context<'_>) -> Option<String> {
        ctx.data_opt::<Claims>()
            .and_then(Claims::subject)
            .map(str::to_owned)
    }
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let schema = Schema::new(Query, EmptyMutation, EmptySubscription);
    let mut app = App::new();
    app.wrap(Logger::new()).wrap(Jwt::new(SECRET));
    app.graphql("/graphql", schema);
    app.listen(":3000").await
}
