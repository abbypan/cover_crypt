//! Public, test-only comparison with the production canonical right encoder.
use cosmian_cover_crypt::test_utils::encode_test_right;
use std::io::{self, Read};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut text = String::new();
    io::stdin().read_to_string(&mut text)?;
    let points: Vec<Vec<usize>> = serde_json::from_str(&text)?;
    let encoded = points.into_iter().map(encode_test_right)
        .collect::<Result<Vec<_>, _>>()?;
    println!("{}", serde_json::to_string(&encoded)?);
    Ok(())
}
