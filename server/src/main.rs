#[tokio::main]
async fn main() {
    let code = lite_plus_server::cmd::execute().await;
    if code != 0 {
        std::process::exit(code);
    }
}
