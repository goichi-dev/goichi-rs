#[path = "../tests/grpc/echo.rs"]
mod echo;

use echo::echo_server::{Echo, EchoServer};
use echo::{SayReply, SayRequest};
use goichi::App;
use goichi::middleware::{Claims, Jwt, Logger};
use tonic::{Request, Response, Status};

const SECRET: &str = "change-me-to-32-or-more-random-bytes!";

struct EchoService;

#[tonic::async_trait]
impl Echo for EchoService {
    async fn say(&self, request: Request<SayRequest>) -> Result<Response<SayReply>, Status> {
        let user = request
            .extensions()
            .get::<Claims>()
            .and_then(Claims::subject)
            .unwrap_or_default()
            .to_owned();
        Ok(Response::new(SayReply {
            text: request.into_inner().text,
            user,
        }))
    }
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let mut app = App::new();
    app.wrap(Logger::new()).wrap(Jwt::new(SECRET));
    app.grpc(EchoServer::new(EchoService));
    app.listen(":3000").await
}
