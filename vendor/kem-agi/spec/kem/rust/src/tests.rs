//! The printed functions against the Lean interpreter: `tests/data/interpreter.txt` holds the
//! inputs `lake exe emit-rust` gave each program and the outputs the interpreter computed.

use crate::gen;

struct Case {
    scheme: String,
    func: String,
    ins: Vec<(String, Vec<u64>)>,
    outs: Vec<(String, Vec<u64>)>,
    ret: Option<u64>,
}

fn hex_words(s: &str, width: usize) -> Vec<u64> {
    assert_eq!(s.len() % width, 0);
    (0..s.len() / width)
        .map(|i| u64::from_str_radix(&s[i * width..(i + 1) * width], 16).unwrap())
        .collect()
}

fn field(f: &str) -> (String, Vec<u64>) {
    let (name, hex) = f.split_once('=').unwrap();
    match name.strip_suffix(":w") {
        Some(n) => (n.to_string(), hex_words(hex, 4)),
        None => (name.to_string(), hex_words(hex, 2)),
    }
}

fn cases() -> Vec<Case> {
    let data = include_str!("../tests/data/interpreter.txt");
    let mut out = Vec::new();
    for line in data.lines().filter(|l| !l.starts_with('#') && !l.is_empty()) {
        let (lhs, rhs) = line.split_once(" -> ").unwrap();
        let mut it = lhs.split(' ');
        let scheme = it.next().unwrap().to_string();
        let func = it.next().unwrap().to_string();
        let ins = it.map(field).collect();
        let mut outs = Vec::new();
        let mut ret = None;
        for f in rhs.split(' ').filter(|f| !f.is_empty()) {
            if let Some(r) = f.strip_prefix("ret=") {
                ret = Some(r.parse().unwrap());
            } else {
                outs.push(field(f));
            }
        }
        out.push(Case { scheme, func, ins, outs, ret });
    }
    out
}

/// Runs one case: inputs in the order the line gives them, then the outputs, as the printed
/// function's parameters are ordered.
fn run(c: &Case) -> (Vec<Vec<u64>>, Option<u64>) {
    let mut a: Vec<Vec<u64>> = c.ins.iter().map(|(_, w)| w.clone()).collect();
    a.extend(c.outs.iter().map(|(_, w)| vec![0u64; w.len()]));
    let ni = c.ins.len();
    let mut ret = None;
    macro_rules! call {
        ($f:path, 1) => {{
            let [x0] = &mut a[..] else { panic!() };
            ret = Some($f(x0));
        }};
        ($f:path, 2) => {{
            let [x0, x1] = &mut a[..] else { panic!() };
            $f(x0, x1);
        }};
        ($f:path, 3) => {{
            let [x0, x1, x2] = &mut a[..] else { panic!() };
            $f(x0, x1, x2);
        }};
        ($f:path, 4) => {{
            let [x0, x1, x2, x3] = &mut a[..] else { panic!() };
            $f(x0, x1, x2, x3);
        }};
        ($f:path, 5) => {{
            let [x0, x1, x2, x3, x4] = &mut a[..] else { panic!() };
            $f(x0, x1, x2, x3, x4);
        }};
        ($f:path, 6) => {{
            let [x0, x1, x2, x3, x4, x5] = &mut a[..] else { panic!() };
            $f(x0, x1, x2, x3, x4, x5);
        }};
        ($f:path, 7) => {{
            let [x0, x1, x2, x3, x4, x5, x6] = &mut a[..] else { panic!() };
            $f(x0, x1, x2, x3, x4, x5, x6);
        }};
    }
    match (c.scheme.as_str(), c.func.as_str()) {
        ("ML-KEM-512", "keygen") => call!(gen::mlkem512::keygen, 4),
        ("ML-KEM-512", "encaps") => call!(gen::mlkem512::encaps, 4),
        ("ML-KEM-512", "decaps") => call!(gen::mlkem512::decaps, 4),
        ("ML-KEM-512", "ek_check") => call!(gen::mlkem512::ek_check, 1),
        ("ML-KEM-512", "dk_check") => call!(gen::mlkem512::dk_check, 1),
        ("ML-KEM-512", "prepare") => call!(gen::mlkem512::prepare, 2),
        ("ML-KEM-512", "decaps_prepared") => call!(gen::mlkem512::decaps_prepared, 5),
        ("ML-KEM-768", "keygen") => call!(gen::mlkem768::keygen, 4),
        ("ML-KEM-768", "encaps") => call!(gen::mlkem768::encaps, 4),
        ("ML-KEM-768", "decaps") => call!(gen::mlkem768::decaps, 4),
        ("ML-KEM-768", "ek_check") => call!(gen::mlkem768::ek_check, 1),
        ("ML-KEM-768", "dk_check") => call!(gen::mlkem768::dk_check, 1),
        ("ML-KEM-768", "prepare") => call!(gen::mlkem768::prepare, 2),
        ("ML-KEM-768", "decaps_prepared") => call!(gen::mlkem768::decaps_prepared, 5),
        ("ML-KEM-1024", "keygen") => call!(gen::mlkem1024::keygen, 4),
        ("ML-KEM-1024", "encaps") => call!(gen::mlkem1024::encaps, 4),
        ("ML-KEM-1024", "decaps") => call!(gen::mlkem1024::decaps, 4),
        ("ML-KEM-1024", "ek_check") => call!(gen::mlkem1024::ek_check, 1),
        ("ML-KEM-1024", "dk_check") => call!(gen::mlkem1024::dk_check, 1),
        ("ML-KEM-1024", "prepare") => call!(gen::mlkem1024::prepare, 2),
        ("ML-KEM-1024", "decaps_prepared") => call!(gen::mlkem1024::decaps_prepared, 5),
        ("X-Wing", "keygen") => call!(gen::xwing::keygen, 2),
        ("X-Wing", "encaps") => call!(gen::xwing::encaps, 4),
        ("X-Wing", "decaps") => call!(gen::xwing::decaps, 3),
        ("X-Wing", "prepare") => call!(gen::xwing::prepare, 6),
        ("X-Wing", "decaps_prepared") => call!(gen::xwing::decaps_prepared, 7),
        ("SampleNTT", "gen_matrix_5") => call!(gen::sample::gen_matrix_5, 2),
        ("SampleNTT", "gen_matrix_1") => call!(gen::sample::gen_matrix_1, 2),
        (s, f) => panic!("no function for {s} {f}"),
    }
    (a.split_off(ni), ret)
}

#[test]
fn interpreter_agreement() {
    let cs = cases();
    assert_eq!(cs.len(), 42);
    for c in &cs {
        let (outs, ret) = run(c);
        for ((name, want), got) in c.outs.iter().zip(&outs) {
            assert_eq!(got, want, "{} {}: output {name}", c.scheme, c.func);
        }
        assert_eq!(ret, c.ret, "{} {}: return value", c.scheme, c.func);
        println!("PASS {} {}", c.scheme, c.func);
    }
}

/// With one block first, SampleNTT takes its rare branch on every entry; the matrix must be
/// the same as with five.
#[test]
fn sample_rare_branch() {
    for seed in 0u64..8 {
        let rho: Vec<u64> = (0..32).map(|i| (i * 37 + seed * 101 + 7) % 256).collect();
        let (mut r5, mut r1) = (rho.clone(), rho);
        let (mut a5, mut a1) = (vec![0u64; 2304], vec![0u64; 2304]);
        gen::sample::gen_matrix_5(&mut r5, &mut a5);
        gen::sample::gen_matrix_1(&mut r1, &mut a1);
        assert_eq!(a5, a1, "seed {seed}");
        assert!(a5.iter().all(|&x| x < 3329));
    }
}
