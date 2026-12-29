//! Write the synthetic fuzzer seeds: `cargo run --example write_fuzz_seeds`, from the repo root.

use frnsc_esedb::fixtures::{bits, ntds, search, shapes, srum, ual, update_history, webcache};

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
        ("ese_webcache", "seed", webcache::database()?),
        ("ese_search", "seed", search::database()?),
        ("ese_bits", "seed", bits::sample()?),
        ("ese_ntds", "seed", ntds::sample()?),
        ("ese_update_history", "seed", update_history::sample()?),
    ];
    // A page, then an insert and a delete on it, each after its length.
    let database = shapes::database()?;
    let size = 4096;
    let mut replay = database[(5 + 1) * size..(5 + 2) * size].to_vec();
    let mut insert = vec![0u8; 44];
    insert[0] = 29;
    insert.extend_from_slice(&[2, 0, 0, 0, 3, 0, 0x7F, 9, b'a', b'b', b'c']);
    let mut delete = vec![0u8; 44];
    delete[0] = 35;
    for record in [insert, delete] {
        replay.extend_from_slice(&(record.len() as u16).to_le_bytes());
        replay.extend(record);
    }
    let seeds = seeds
        .into_iter()
        .chain([("ese_log_replay", "seed-rows", replay)]);
    for (target, name, bytes) in seeds {
        let dir = std::path::Path::new("fuzz/corpus").join(target);
        std::fs::create_dir_all(&dir)?;
        std::fs::write(dir.join(name), bytes)?;
    }
    Ok(())
}
