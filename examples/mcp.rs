use goichi::App;
use goichi::middleware::{Claims, Jwt, Logger};
use goichi::rmcp::handler::server::tool::{Extension, ToolRouter};
use goichi::rmcp::{ServerHandler, tool, tool_handler, tool_router};

const SECRET: &str = "change-me-to-32-or-more-random-bytes!";

#[derive(Clone)]
struct Tools {
    #[allow(dead_code)]
    tool_router: ToolRouter<Self>,
}

#[tool_router]
impl Tools {
    fn new() -> Self {
        Self {
            tool_router: Self::tool_router(),
        }
    }

    #[tool(description = "Returns the caller's user name")]
    async fn whoami(&self, Extension(parts): Extension<goichi::http::request::Parts>) -> String {
        parts
            .extensions
            .get::<Claims>()
            .and_then(Claims::subject)
            .unwrap_or_default()
            .to_owned()
    }
}

#[tool_handler]
impl ServerHandler for Tools {}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let mut app = App::new();
    app.wrap(Logger::new()).wrap(Jwt::new(SECRET));
    app.mcp("/mcp", Tools::new);
    app.listen("127.0.0.1:3000").await
}
