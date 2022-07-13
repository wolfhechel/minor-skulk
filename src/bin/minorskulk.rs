use minor_skulk::build;

#[rocket::main]
async fn main() -> anyhow::Result<()> {
    dotenv::dotenv().ok();

    let _ = build().await?.launch().await?;
    Ok(())
}
