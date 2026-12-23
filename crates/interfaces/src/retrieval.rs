//! Reading a public table without telling the server which row.
//!
//! A sender who asks for a receiver's keys tells the server whom it is about to pay. A receiver who
//! asks whether its channel's next addresses were paid tells the server which addresses are its own.
//! Private information retrieval answers both without the server learning the key.
//!
//! The server still sees how many queries arrive and when, so a wallet sends a fixed number of them
//! per payment, padding with keys it does not need. And it can lie, so an answer is only used after it
//! is checked against a root that the wallet obtained elsewhere ([`Checked`]).
use crate::{Bytes32, Error};
use alloc::vec::Vec;

/// The client of one table.
pub trait PrivateLookup {
    /// The bytes to send for `key`. The client keeps what it needs to read the answer.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if a query for `key` is already open.
    fn query(&mut self, key: &[u8]) -> Result<Vec<u8>, Error>;

    /// The value under `key`, or [`None`] if the table has no such key.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if no query for `key` is open or the response does not decode.
    fn answer(&mut self, key: &[u8], response: &[u8]) -> Result<Option<Vec<u8>>, Error>;
}

/// The server of one table.
pub trait LookupServer {
    /// The response to a query. The server learns nothing about the key from it.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if the query does not decode.
    fn respond(&self, query: &[u8]) -> Result<Vec<u8>, Error>;
}

/// A table whose rows can be checked against a root.
pub trait Checked {
    /// The value under `key`, if `row` is the row the table holds for it under `root`.
    fn check(root: &Bytes32, key: &[u8], row: &[u8]) -> Option<Vec<u8>>;
}
