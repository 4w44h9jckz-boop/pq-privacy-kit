//! Runs the pool example and prints what happened. Build with `RUSTFLAGS="-C target-cpu=native"`: a
//! transfer's proof takes about 7 s that way, and ten times longer without.
use std::{sync::Arc, time::Instant};

fn main() {
    let start = Instant::now();
    let systems = Arc::new(pqkit_example_pool::Systems::new());
    println!("circuits indexed in {:.1?}", start.elapsed());
    match pqkit_example_pool::run(systems) {
        Ok(report) => report.lines.iter().for_each(|l| println!("{l}")),
        Err(e) => {
            eprintln!("failed: {}", e.0);
            std::process::exit(1);
        }
    }
    println!("done in {:.1?}", start.elapsed());
}
