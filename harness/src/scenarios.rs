//! What each scenario does to its databases. Data comes from fixed rules, so two runs do the
//! same operations.

use crate::jet::Engine;

pub const NAMES: &[&str] = &["probe"];

/// Runs `name` in `dir` and hands back the engine still running, or `None` for an unknown name.
pub fn run(name: &str, dir: &str) -> Option<Engine> {
    match name {
        "probe" => {
            let engine = Engine::start(dir, 4096);
            engine.create_database(&format!("{dir}db.edb"));
            Some(engine)
        }
        _ => None,
    }
}
