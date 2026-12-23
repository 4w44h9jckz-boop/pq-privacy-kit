//! Sending and scanning, written once over [`Viewing`] and [`Spending`].
use crate::{
    guard::{Component, Guard},
    keys::Published,
    spending::Spending,
    viewing::{Note, Notification, Viewing},
    Error, Random, Secret,
};
use alloc::vec::Vec;

/// How often [`send`] draws again before it gives up. A sound row rejects a secret with negligible
/// probability, so reaching this means a broken module.
pub const DRAWS: usize = 64;

/// A notification that may only be published once the sender's state is saved. If a sender crashes
/// after publishing and before saving, a channel would use one counter for two payments.
#[must_use = "save the sender's state, then release the notification"]
pub struct Unsent {
    notification: Notification,
}

impl Unsent {
    /// Runs `save`, then hands out the notification.
    ///
    /// # Errors
    ///
    /// Whatever `save` returns. The notification is then gone and the payment has to be made again.
    pub fn release<E>(self, save: impl FnOnce() -> Result<(), E>) -> Result<Notification, E> {
        save()?;
        Ok(self.notification)
    }

    /// What the payment has to pay to.
    #[must_use]
    pub fn target(&self) -> &[u8] {
        &self.notification.target
    }
}

/// Everything one payment is made from.
pub struct Payment<'a, V: Viewing, S: Spending> {
    /// How the secret travels.
    pub viewing: &'a V,
    /// What is paid.
    pub spending: &'a S,
    /// The receiver's viewing keys.
    pub to: &'a Published<V::Receiver>,
    /// The receiver's key for this spending row.
    pub key: &'a S::Key,
    /// What the target commits to besides the key.
    pub terms: &'a S::Terms,
}

/// Prepares a payment. `state` moves on and has to be saved before the result is released.
///
/// # Errors
///
/// [`Error::Refused`] from the guard, or what the modules return.
pub fn send<V: Viewing, S: Spending>(
    p: &Payment<'_, V, S>,
    state: &mut V::SendState,
    guard: &dyn Guard,
    random: &mut dyn Random,
) -> Result<Unsent, Error> {
    send_with(p, state, guard, random, |_, _| Ok(())).map(|(unsent, ())| unsent)
}

/// [`send`], with a look at the draft and the secret that are actually used. A payment that opens a
/// channel takes the sender's side of it there ([`crate::viewing::Opens::sender_side`]), and a payment
/// of a note takes what the sender's proof needs ([`crate::spending::Notes::created`]).
///
/// # Errors
///
/// As [`send`], or what `take` returns.
pub fn send_with<V: Viewing, S: Spending, T>(
    p: &Payment<'_, V, S>,
    state: &mut V::SendState,
    guard: &dyn Guard,
    random: &mut dyn Random,
    take: impl FnOnce(&mut V::Draft, &Secret) -> Result<T, Error>,
) -> Result<(Unsent, T), Error> {
    guard.check(p.to.component()).map_err(Error::Refused)?;
    guard.check(Component::Row(S::ROW)).map_err(Error::Refused)?;
    for _ in 0..DRAWS {
        let (mut draft, secret) = p.viewing.begin(&p.to.keys, state, guard, random)?;
        let target = match p.spending.target(p.key, &secret, p.terms) {
            Err(Error::Redraw) => continue,
            other => other?,
        };
        let bind = p.spending.bind(p.key, &secret, &target)?;
        let taken = take(&mut draft, &secret)?;
        let note = p.spending.write_terms(p.terms);
        let notification = p.viewing.finish(draft, &target, &bind, &note)?;
        return Ok((Unsent { notification }, taken));
    }
    Err(Error::Redraw)
}

/// A payment that belongs to the receiver.
pub struct Found<C, T> {
    /// The secret and where it was found.
    pub candidate: C,
    /// What was paid, as the chain shows it.
    pub target: Vec<u8>,
    /// What the target commits to.
    pub terms: T,
    /// The note, possibly invalid.
    pub note: Note,
}

/// Decides whether `n` is a payment to `key`. The target decides, not a successful decryption.
///
/// `state` moves only on a match.
pub fn scan<V: Viewing, S: Spending>(
    viewing: &V,
    spending: &S,
    scan_key: &V::ScanKey,
    key: &S::Key,
    state: &mut V::ScanState,
    n: &Notification,
) -> Option<Found<V::Candidate, S::Terms>> {
    for candidate in viewing.candidates(scan_key, state, n) {
        let secret = candidate.as_ref();
        let Ok(bind) = spending.bind(key, secret, &n.target) else { continue };
        let note = viewing.open(&candidate, n, &bind);
        let Some(terms) = spending.read_terms(&note) else { continue };
        if spending.target(key, secret, &terms).is_ok_and(|t| t == n.target) {
            viewing.confirm(state, &candidate);
            return Some(Found { candidate, target: n.target.clone(), terms, note });
        }
    }
    None
}
