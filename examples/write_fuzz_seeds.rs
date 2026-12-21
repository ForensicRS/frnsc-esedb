//! Write the synthetic fuzzer seeds: `cargo run --example write_fuzz_seeds`, from the repo root.

use frnsc_esedb::fixtures::{shapes, srum, ual};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let seeds = [
        ("ese_db", "seed-shapes", shapes::database()?),
        ("ese_db", "seed-srum", srum::srum_database()?),
        ("ese_srum", "seed-srum", srum::srum_database()?),
        (
            "ese_ual",
            "seed-system-identity",
            ual::system_identity_database()?,
        ),
        ("ese_ual", "seed-client", ual::client_database()?),
    ];
    for (target, name, bytes) in seeds {
        let dir = std::path::Path::new("fuzz/corpus").join(target);
        std::fs::create_dir_all(&dir)?;
        std::fs::write(dir.join(name), bytes)?;
    }
    Ok(())
}
