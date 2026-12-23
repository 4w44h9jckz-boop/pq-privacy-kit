//! Accounts with code: EIP-7997's factory deploys them where `CREATE2` says, and their `VERIFY` frame
//! approves with `APPROVE`.
mod common;

use common::{ETH, Eoa, chain_with, sign, tx};
use pqkit_devchain::{
    Chain, Frame, Mode,
    contracts::FACTORY,
    tx::{APPROVE_PAYMENT, APPROVE_SCOPE_MASK, Address},
};
use sha3::{Digest, Keccak256};

/// Returns the code after its first 12 bytes: `CODESIZE PUSH1 12 SWAP1 SUB DUP1 PUSH1 12 PUSH0 CODECOPY
/// PUSH0 RETURN`.
const CONSTRUCTOR: &str = "38600c900380600c5f395ff3";
/// `APPROVE(scope = calldata[0])`: `PUSH0 CALLDATALOAD PUSH1 0xf8 SHR PUSH0 PUSH0 APPROVE`.
const APPROVER: &str = "5f3560f81c5f5faa";
/// Returns without approving.
const SILENT: &str = "00";
/// Writes storage, then approves both: `PUSH1 1 PUSH0 SSTORE PUSH1 3 PUSH0 PUSH0 APPROVE`.
const WRITER: &str = "60015f5560035f5faa";

fn initcode(runtime: &str) -> Vec<u8> {
    hex::decode([CONSTRUCTOR, runtime].concat()).unwrap()
}

fn create2(salt: &[u8; 32], initcode: &[u8]) -> Address {
    let h = Keccak256::digest([&[0xff][..], &FACTORY, salt, &Keccak256::digest(initcode)].concat());
    h[12..].try_into().unwrap()
}

fn deploy_frame(initcode: &[u8]) -> Frame {
    Frame::new(Mode::Default, Some(FACTORY), 200_000, [&[0; 32][..], initcode].concat())
}

/// A `VERIFY` frame for the sender with `flags`, its code given `data`.
fn verify(flags: u8, data: &[u8]) -> Frame {
    Frame { data: data.to_vec(), ..Frame::verify(flags) }
}

#[test]
fn the_factory_deploys_where_create2_says() {
    let alice = Eoa::new(1);
    let mut c = chain_with(&[&alice]);
    assert_eq!(c.nonce(FACTORY), 1, "at genesis with nonce 1, as EIP-7997 asks");
    let code = initcode(APPROVER);
    let at = create2(&[0; 32], &code);
    let call = c.view(FACTORY, &[&[0; 32][..], &code].concat());
    assert!(call.ok);
    assert_eq!(call.output, at, "it returns the address, 20 bytes");

    let deploy = |c: &mut Chain| {
        let n = c.nonce(alice.address());
        let t = tx(alice.address(), n, vec![alice.frame(), Frame::verify(APPROVE_SCOPE_MASK), deploy_frame(&code)]);
        c.submit(&sign(t, &[&alice], &[])).unwrap()
    };
    assert_eq!(deploy(&mut c).frames[2].status, 1);
    assert_eq!(c.code(at), hex::decode(APPROVER).unwrap());
    assert_eq!(deploy(&mut c).frames[2].status, 0, "the same salt and initcode again fail");
}

#[test]
fn an_account_born_in_its_first_transaction_approves_with_approve() {
    let mut c = Chain::new(7);
    let bob = [0xb0; 20];
    let code = initcode(APPROVER);
    let account = create2(&[0; 32], &code);
    c.fund(account, ETH);

    // The first transaction deploys the account, then lets it validate itself.
    let first = tx(
        account,
        0,
        vec![deploy_frame(&code), verify(APPROVE_SCOPE_MASK, &[3]), Frame::send(bob, 7, 30_000, vec![])],
    );
    let r = c.submit(&first).unwrap();
    assert_eq!((r.payer, r.frames[2].status), (account, 1));
    assert_eq!(c.balance(bob), 7);
    assert_eq!(c.nonce(account), 2, "1 from its creation, 1 from the approval");

    let again = tx(account, 2, vec![verify(APPROVE_SCOPE_MASK, &[3]), Frame::send(bob, 7, 30_000, vec![])]);
    c.submit(&again).unwrap();
    assert_eq!(c.balance(bob), 14);
}

#[test]
fn approvals_that_do_not_hold() {
    let alice = Eoa::new(1);
    let mut c = chain_with(&[&alice]);
    let bob = [0xb0; 20];
    let (approver, silent, writer) = ([0xa1; 20], [0xa2; 20], [0xa3; 20]);
    for (a, code) in [(approver, APPROVER), (silent, SILENT), (writer, WRITER)] {
        c.install(a, &hex::decode(code).unwrap());
        c.fund(a, ETH);
    }
    let pay = |sender: Address, flags: u8, data: &[u8]| {
        tx(sender, 0, vec![verify(flags, data), Frame::send(bob, 7, 30_000, vec![])])
    };
    let before = c.clone();
    let refused = |c: &mut Chain, t, why: &str| assert_eq!(c.submit(&t).unwrap_err().0, why);
    let failed = "a verify frame failed";
    refused(&mut c, pay(approver, APPROVE_PAYMENT, &[3]), failed); // a scope its flags do not allow
    refused(&mut c, pay(approver, APPROVE_SCOPE_MASK, &[]), failed); // scope 0
    refused(&mut c, pay(approver, APPROVE_SCOPE_MASK, &[1]), failed); // payment before execution
    refused(&mut c, pay(silent, APPROVE_SCOPE_MASK, &[]), "no frame approved payment");
    refused(&mut c, pay(writer, APPROVE_SCOPE_MASK, &[]), failed); // `SSTORE` halts in a static call
    c.submit(&pay(approver, APPROVE_SCOPE_MASK, &[3])).unwrap();
    assert_eq!(c.balance(bob), 7, "the approver does approve, given its scope");

    // `APPROVE` in a call that is not a `VERIFY` frame's reverts.
    let mut c = before;
    let n = c.nonce(alice.address());
    let t = tx(
        alice.address(),
        n,
        vec![alice.frame(), Frame::verify(APPROVE_SCOPE_MASK), Frame::send(approver, 0, 30_000, vec![3])],
    );
    let r = c.submit(&sign(t, &[&alice], &[])).unwrap();
    assert_eq!((r.payer, r.frames[2].status), (alice.address(), 0));
    assert_eq!(c.balance(approver), ETH);
}
