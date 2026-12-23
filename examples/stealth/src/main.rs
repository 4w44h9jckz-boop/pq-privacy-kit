//! Runs the stealth example and prints what happened.
fn main() {
    match pqkit_example_stealth::run() {
        Ok(report) => report.lines.iter().for_each(|l| println!("{l}")),
        Err(e) => {
            eprintln!("failed: {}", e.0);
            std::process::exit(1);
        }
    }
}
