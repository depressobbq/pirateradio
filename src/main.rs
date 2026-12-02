#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    pirate_radio::run_node(std::env::args().collect(), false).await
}
