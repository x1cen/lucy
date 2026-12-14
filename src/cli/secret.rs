use anyhow::Result;
use rand::RngCore;

pub fn secret_cmd() -> Result<()> {
    let mut key = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key);
    println!("{}", hex::encode(key));
    Ok(())
}
