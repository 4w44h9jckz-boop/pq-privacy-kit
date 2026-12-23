//! The pairwise channel (`schemeId` 5). Both sides walk one hash chain, so a payment carries a view
//! tag and nothing else. An ERC-8441 payment opens it ([`crate::hybrid`]).
use crate::{PQ_STEALTH, fields};
use pqkit_interfaces::{
    Bytes32, Error, Random, Secret,
    guard::Guard,
    viewing::{Note, Notification, Viewing},
};
use pqsa_channel::{
    pairwise::{Chain, Window},
    sap::{self, Memo, ScannerChannels, SenderChannel},
};
use zeroize::Zeroizing;

/// ERC-5564's `schemeId`.
pub const SCHEME_ID: u64 = sap::SCHEME_ID;

/// Where a sender's record holds the chain key of its next counter ([`SenderChannel::to_bytes`]).
const CHAIN_KEY: core::ops::Range<usize> = 33..65;

/// Where a scanner's record holds the chain key at the window's lowest counter, and where its window
/// starts ([`pqsa_channel::sap::ScannerChannel::to_bytes`]).
const SCANNER_KEY: core::ops::Range<usize> = 33..65;
const SCANNER_WINDOW: usize = 98;

/// A receiver's empty book of channels.
#[must_use]
pub fn book() -> ScannerChannels {
    ScannerChannels::default()
}

/// The addresses that the next payments on the receiver's channels can go to: one for each counter a
/// channel still tries. A receiver looks these up instead of reading every memo, and a private lookup
/// keeps them from the server.
#[must_use]
pub fn upcoming(channels: &ScannerChannels) -> Vec<[u8; 20]> {
    let mut out = vec![];
    for c in channels.iter() {
        let record = c.to_bytes();
        let (Ok(key), Ok(window)) =
            (<Bytes32>::try_from(&record[SCANNER_KEY]), Window::from_bytes(&record[SCANNER_WINDOW..]))
        else {
            continue;
        };
        let chain = Chain::resume(c.lowest_counter(), Zeroizing::new(key));
        for counter in window.candidates() {
            let address = chain.secret_at(sap::DS_PAYMENT, counter).and_then(|s| {
                let offset = sap::offset_of(&s).ok()?;
                let point = pqsa_ec::add_points(&c.spending(), &pqsa_ec::public_point(&offset).ok()?).ok()?;
                Some(pqsa_ec::address_of(&point))
            });
            out.extend(address);
        }
    }
    out
}

/// Delivers on a channel both sides hold.
#[derive(Debug, Clone, Copy, Default)]
pub struct Channel;

/// The sender's side: the vendored channel, and what the wallet last read from the chain about it.
///
/// Both numbers keep the sender inside the receiver's window, so set them before each payment.
/// Losing a record and starting again from an older one repeats addresses, so save
/// [`Self::record`] before anything is published. `pay::Unsent` asks for exactly that.
pub struct Sender {
    channel: SenderChannel,
    /// The highest counter whose payment is final. 0 if none is.
    pub included: u128,
    /// The lowest counter that was sent and may still be included.
    pub unconfirmed: Option<u128>,
}

impl Sender {
    pub(crate) fn new(channel: SenderChannel) -> Self {
        Self { channel, included: 0, unconfirmed: None }
    }

    /// The counter the next payment uses.
    #[must_use]
    pub fn next(&self) -> u128 {
        self.channel.next_counter()
    }

    /// What to save. Secret.
    #[must_use]
    pub fn record(&self) -> Zeroizing<Vec<u8>> {
        self.channel.to_bytes()
    }

    /// Restores [`Self::record`]. The caller sets the two public numbers from the chain.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if the record does not decode.
    pub fn restore(record: &[u8]) -> Result<Self, Error> {
        SenderChannel::from_bytes(record).map(Self::new).map_err(|_| Error::Malformed)
    }
}

/// A counter's payment, before it is announced.
pub struct Draft(Memo);

/// A payment that matches one of the receiver's channels.
pub struct Candidate {
    secret: Secret,
    memo: Memo,
    /// Its counter on the channel.
    pub counter: u128,
    /// The channel, by its public identifier.
    pub channel: Bytes32,
}

impl AsRef<Secret> for Candidate {
    fn as_ref(&self) -> &Secret {
        &self.secret
    }
}

impl Viewing for Channel {
    type Receiver = ();
    type SendState = Sender;
    type Draft = Draft;
    type ScanKey = ();
    type ScanState = ScannerChannels;
    type Candidate = Candidate;

    /// The channel knows whom it pays, and there is no suite to ask the guard about: the payment that
    /// opened it went through the guard.
    fn begin(&self, (): &(), side: &mut Sender, _: &dyn Guard, _: &mut dyn Random) -> Result<(Draft, Secret), Error> {
        let (from, before) = (side.next(), side.record());
        let memo = side.channel.pay(side.included, side.unconfirmed).map_err(|_| Error::Malformed)?;
        let memo = memo.ok_or(Error::Wait)?;
        // The vendored call gives the address and keeps the secret, so the chain is walked once more
        // from the record made before the call. A counter without a valid offset was skipped there,
        // hence the used counter is the one before the next.
        let key: Bytes32 = before[CHAIN_KEY].try_into().map_err(|_| Error::Malformed)?;
        let secret = Chain::resume(from, Zeroizing::new(key)).secret_at(sap::DS_PAYMENT, side.next() - 1);
        Ok((Draft(memo), Secret::new(PQ_STEALTH, secret.ok_or(Error::Malformed)?)))
    }

    fn finish(&self, Draft(memo): Draft, target: &[u8], _: &[u8], note: &[u8]) -> Result<Notification, Error> {
        if !note.is_empty() {
            return Err(Error::Malformed);
        }
        let (address, eph, metadata) = memo.to_bytes();
        // The spending row computed another address: its key is not the channel's payee.
        if target != address {
            return Err(Error::WrongKey);
        }
        Ok(Notification { target: address.to_vec(), parts: vec![eph, metadata] })
    }

    /// The vendored scanner finds a payment and moves its window in one call, so this runs it on a
    /// copy of each channel, and [`Self::confirm`] runs it on the real one.
    fn candidates(&self, (): &(), channels: &ScannerChannels, n: &Notification) -> Vec<Candidate> {
        let memo = fields(n).and_then(|(address, eph, metadata)| Memo::from_bytes(address, eph, metadata));
        let Some(memo) = memo else { return vec![] };
        let found = channels.iter().find_map(|c| c.clone().match_memo(&memo)).map(|m| Candidate {
            secret: Secret::new(PQ_STEALTH, m.shared_secret),
            memo,
            counter: m.counter,
            channel: m.channel_id,
        });
        found.into_iter().collect()
    }

    fn open(&self, _: &Candidate, _: &Notification, _: &[u8]) -> Note {
        Note::Absent
    }

    fn confirm(&self, channels: &mut ScannerChannels, c: &Candidate) {
        channels.match_memo(&c.memo);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test::{Deny, Fixed};
    use pqsa_channel::sap::{payment_at, payment_secret};

    const KEY: Bytes32 = [7; 32];

    fn sides() -> (Sender, ScannerChannels, pqsa_ec::CompressedPoint) {
        let spending = pqsa_ec::public_point(&[5; 32]).unwrap();
        let mut channels = ScannerChannels::default();
        assert!(channels.open(&KEY, spending));
        (Sender::new(SenderChannel::new(Zeroizing::new(KEY), spending)), channels, spending)
    }

    fn pay(side: &mut Sender) -> Result<(Draft, Secret), Error> {
        Channel.begin(&(), side, &Deny(vec![]), &mut Fixed(vec![]))
    }

    #[test]
    fn the_secret_is_the_one_of_the_counter() {
        let (mut side, mut channels, spending) = sides();
        for i in 1..50 {
            let (draft, s) = pay(&mut side).unwrap();
            assert_eq!(s.expose(PQ_STEALTH).unwrap(), &*payment_secret(&KEY, i));
            let (tag, address) = payment_at(&KEY, i, &spending).unwrap();
            let n = Channel.finish(draft, &address, &[], &[]).unwrap();
            assert_eq!(n.parts, vec![vec![], tag.to_vec()]);

            let found = Channel.candidates(&(), &channels, &n);
            assert_eq!((found.len(), found[0].counter), (1, i));
            assert_eq!(found[0].as_ref().expose(PQ_STEALTH), s.expose(PQ_STEALTH));
            // Looking does not move the window, confirming does.
            assert_eq!(channels.iter().next().unwrap().highest_counter(), i - 1);
            Channel.confirm(&mut channels, &found[0]);
            assert_eq!(channels.iter().next().unwrap().highest_counter(), i);
            assert!(Channel.candidates(&(), &channels, &n).is_empty(), "a repeated announcement is not a payment");
            side.included = i;
            side = Sender { included: i, ..Sender::restore(&side.record()).unwrap() };
        }
    }

    #[test]
    fn waits_where_the_window_ends() {
        let (mut side, _, _) = sides();
        for _ in 0..pqsa_channel::pairwise::SCAN_LOOKAHEAD {
            pay(&mut side).unwrap();
        }
        let next = side.next();
        assert_eq!(pay(&mut side).err(), Some(Error::Wait));
        assert_eq!(side.next(), next, "waiting uses no counter");
        side.included = 1;
        assert!(pay(&mut side).is_ok());
        side.unconfirmed = Some(1);
        assert_eq!(pay(&mut side).err(), Some(Error::Wait), "an unconfirmed payment holds the window back too");
    }

    #[test]
    fn refusals() {
        let (mut side, channels, _) = sides();
        let (draft, _) = pay(&mut side).unwrap();
        assert_eq!(Channel.finish(draft, &[1; 20], &[], &[]).err(), Some(Error::WrongKey));
        let (Draft(memo), _) = pay(&mut side).unwrap();
        let address = memo.stealth_address;
        assert_eq!(Channel.finish(Draft(memo), &address, &[], b"x").err(), Some(Error::Malformed));
        assert!(Sender::restore(&[0; 5]).is_err());
        let n = |eph: &[u8], meta: &[u8]| Notification {
            target: address.to_vec(),
            parts: vec![eph.to_vec(), meta.to_vec()],
        };
        assert_eq!(Channel.candidates(&(), &channels, &n(&[], &memo.view_tag)).len(), 1);
        assert!(Channel.candidates(&(), &channels, &n(&[1], &memo.view_tag)).is_empty());
        assert!(Channel.candidates(&(), &channels, &n(&[], &[])).is_empty());
        assert!(Channel.candidates(&(), &channels, &n(&[], &[memo.view_tag[0] ^ 1])).is_empty());
    }
}
