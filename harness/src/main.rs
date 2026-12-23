//! See README.md.

#[cfg(windows)]
mod jet;
#[cfg(windows)]
mod scenarios;

#[cfg(windows)]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [scenario, dir, flag, end] = args.as_slice() else {
        usage();
    };
    if flag != "--end" || !matches!(end.as_str(), "crash" | "hold") {
        usage();
    }
    let dir = format!("{}\\", dir.trim_end_matches('\\'));
    let Some(engine) = scenarios::run(scenario, &dir) else {
        usage();
    };
    if end == "hold" {
        println!("ready");
        let _ = std::io::stdin().read_line(&mut String::new());
    }
    // Leaving without closing the engine: what it has not written stays in the logs.
    std::mem::forget(engine);
    std::process::exit(0);
}

#[cfg(windows)]
fn usage() -> ! {
    eprintln!("usage: esegen <{}> <directory> --end crash|hold", scenarios::NAMES.join("|"));
    std::process::exit(2);
}

#[cfg(not(windows))]
fn main() {
    eprintln!("esegen drives esent.dll and runs on Windows only");
    std::process::exit(2);
}
